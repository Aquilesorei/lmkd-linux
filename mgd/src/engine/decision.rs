use mgd_common::types::{Kb, Pid};

use crate::config::CompiledConfig;
use crate::monitor::process::Process;
use crate::monitor::psi::PressureLevel;

/// Action for a process under pressure, ordered by severity.
#[derive(Debug, PartialEq)]
pub enum Action {
    None,

    /// SIGSTOP. Reversible via SIGCONT. Frees no RAM directly — only stops
    /// further allocation; reclaim is left to the kernel.
    Freeze,

    /// CRIU dump to disk, then kill. Frees RSS; restorable. checkpoint=true only.
    Checkpoint,

    /// SIGTERM, then SIGKILL after a 5s grace. Not restorable.
    Terminate,

    /// SIGKILL. Last resort: Emergency, or SIGTERM timeout.
    Kill,
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Action::None => write!(f, "NONE      "),
            Action::Freeze => write!(f, "FREEZE    "),
            Action::Checkpoint => write!(f, "CHECKPOINT"),
            Action::Terminate => write!(f, "TERMINATE "),
            Action::Kill => write!(f, "KILL      "),
        }
    }
}

pub struct Decision {
    pub pid: Pid,
    pub name: String,
    pub action: Action,
    pub rss: Kb,
    pub reason: String,
    pub prio: u8,
    /// Process start time observed when the decision was made. Executors act only
    /// on this exact process generation (PID-reuse protection).
    pub start: Option<u64>,
}

impl Decision {
    pub fn with_start(mut self, start: Option<u64>) -> Self {
        self.start = start;
        self
    }

    pub fn new(
        pid: Pid,
        name: impl Into<String>,
        action: Action,
        rss: Kb,
        reason: impl Into<String>,
        prio: u8,
    ) -> Self {
        Self {
            pid,
            name: name.into(),
            action,
            rss,
            reason: reason.into(),
            prio,
            start: None,
        }
    }
}

/// Priority 0-100 (higher = sacrifice first), from config (`[[apps]]` regex,
/// then `.desktop` category by exe_basename, then default).
pub fn get_priority(name: &str, exe_basename: Option<&str>, cfg: &CompiledConfig) -> u8 {
    cfg.priority_for(name, exe_basename)
}

/// Calculate how many KB of RAM need to be freed to meet the target free-RAM threshold.
///
/// Returns a positive value if the system is in a deficit (needs to free memory).
/// Returns a negative value if available memory is comfortably above the target threshold.
pub fn calculate_ram_deficit_kb(available_kb: Kb, total_kb: Kb, target_available_pct: f64) -> i64 {
    let target_pct = target_available_pct / 100.0;

    // Calculate target using f64 for fractional percentages, then cast safely back
    let target_kb = (total_kb.0 as f64 * target_pct) as i64;

    target_kb - (available_kb.0 as i64)
}

/// Decide actions for the current pressure level (dry run — no side effects).
/// Walks candidates least-important-first, stopping once the deficit is covered.
pub fn plan(
    level: &PressureLevel,
    procs: &[&Process],
    available_kb: Kb,
    total_kb: Kb,
    swap_exhausted: bool,
    cfg: &CompiledConfig,
) -> Vec<Decision> {
    if *level == PressureLevel::Normal {
        return vec![];
    }
    let mut deficit = calculate_ram_deficit_kb(available_kb, total_kb, cfg.target_available_pct);
    if deficit <= 0 {
        return vec![];
    }
    let count_gpu = *level >= PressureLevel::High;
    let active_pid = crate::plugin_server::get_active_foreground_pid();
    // (priority, sort_footprint_kb, proc). GPU read once per candidate.
    let mut candidates: Vec<(u8, Kb, &Process)> = procs
        .iter()
        .filter(|p| p.rss_kb + p.swap_kb > Kb(10 * 1024))
        .map(|p| {
            let prio = mgd_common::settings::foreground_priority(
                cfg.priority_for(&p.name, p.exe_basename.as_deref()),
                Some(p.pid) == active_pid,
            );
            let gpu_kb = if count_gpu {
                crate::plugin_server::get_gpu_kb(p.pid)
            } else {
                Kb(0)
            };
            (prio, p.rss_kb.saturating_add(gpu_kb), *p)
        })
        .collect();
    // Sort: highest priority score first (least important), then largest footprint, then high OOM score.
    candidates.sort_by(|(pa, fa, a), (pb, fb, b)| {
        pb.cmp(pa)
            .then(fb.cmp(fa))
            .then(b.oom_score.cmp(&a.oom_score))
    });
    let mut decisions = vec![];
    for (prio, _sort_footprint_kb, proc) in candidates {
        if deficit <= 0 {
            break;
        }
        // Never touch the system/critical tier or the protect list.
        if prio <= 19 {
            continue;
        }
        if cfg.protects(&proc.name, proc.exe_basename.as_deref()) {
            continue;
        }
        let total_memory = proc.rss_kb + proc.swap_kb;
        let swap_ratio = if total_memory.0 > 0 {
            proc.swap_kb.0 as f64 / total_memory.0 as f64
        } else {
            0.0
        };
        let checkpoint_override = cfg.checkpoint_override(&proc.name, proc.exe_basename.as_deref());
        let cp_supported = crate::executor::checkpoint::is_checkpoint_eligible(&proc.name);
        let action = determine_process_action(
            level,
            prio,
            swap_ratio,
            checkpoint_override,
            swap_exhausted,
            cp_supported,
        );
        if action == Action::None {
            continue;
        }
        // The verified focused window and its application share protection below
        // Critical (the foreground priority discount still applies at Critical+).
        // Counted only when it actually vetoes an action.
        if crate::app_recovery::protects_at(proc.pid, proc.start, *level) {
            crate::app_recovery::note_veto();
            continue;
        }
        let reason = format!(
            "priority={prio} rss={:.0}MB swap={:.0}MB swap_ratio={:.0}% deficit={:.0}MB",
            proc.rss_kb.mib(),
            proc.swap_kb.mib(),
            swap_ratio * 100.0,
            deficit as f64 / 1024.0,
        );
        // NOTE: deficit is reduced by bare rss_kb, not rss_kb + gpu_kb, even at
        // High pressure. GPU memory isn't reclaimed by kill/terminate directly
        // (the driver frees it asynchronously), so counting it would cause the
        // planner to underestimate how many processes need to be evicted.
        // Revisit if gpu_kb becomes synchronously reclaimable.
        //
        // Freeze frees no RAM, so it doesn't count toward the deficit — the process
        // is still frozen to stop allocation growth, but the loop keeps hunting.
        // Kill/Terminate/Checkpoint free full RSS; the next cycle re-measures.
        let freed = match action {
            Action::Freeze => 0,
            _ => proc.rss_kb.0 as i64,
        };
        deficit -= freed;
        decisions.push(
            Decision::new(proc.pid, &proc.name, action, proc.rss_kb, reason, prio)
                .with_start(proc.start),
        );
    }
    decisions
}

/// Action for one process from pressure level, priority, swap ratio, and the
/// per-process checkpoint override.
fn determine_process_action(
    level: &PressureLevel,
    prio: u8,
    swap_ratio: f64,
    checkpoint_override: Option<bool>,
    swap_exhausted: bool,
    cp_supported: bool,
) -> Action {
    if swap_exhausted && prio >= 80 {
        return Action::Kill;
    }

    match level {
        PressureLevel::Normal => Action::None,

        PressureLevel::Elevated => {
            if prio >= 60 {
                Action::Freeze
            } else {
                Action::None
            }
        }

        PressureLevel::High => {
            if prio >= 80 {
                Action::Terminate
            } else if prio >= 60 {
                Action::Freeze
            } else {
                Action::None
            }
        }

        PressureLevel::Critical => {
            if let Some(cp) = checkpoint_override {
                return if cp {
                    if cp_supported {
                        Action::Checkpoint
                    } else {
                        Action::None
                    }
                } else {
                    if swap_ratio > 0.5 {
                        Action::Kill
                    } else {
                        Action::Terminate
                    }
                };
            }
            if swap_ratio > 0.5 && prio >= 60 {
                // Mostly in swap already — its data is effectively on disk, so
                // checkpointing buys nothing. Kill.
                Action::Kill
            } else if prio >= 75 {
                Action::Terminate
            } else if cp_supported {
                Action::Checkpoint
            } else {
                // A missing/disabled helper or a failed dump is not permission
                // to destroy a process we would otherwise checkpoint.
                Action::None
            }
        }

        PressureLevel::Emergency => Action::Kill,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::LazyLock;

    /// Shared fixture — compiled once (the .desktop scan is not free).
    static CFG: LazyLock<CompiledConfig> = LazyLock::new(crate::config::test_config);

    fn proc(name: &str, rss_kb: u64, swap_kb: u64) -> Process {
        Process {
            pid: Pid(1000),
            name: name.to_string(),
            exe_basename: None,
            rss_kb: Kb(rss_kb),
            swap_kb: Kb(swap_kb),
            oom_score: 0,
            cgroup_path: None,
            cpu_pct: 0.0,
            majflt: 0,
            start: None,
            cmdline: String::new(),
        }
    }

    #[test]
    fn normal_pressure_produces_no_decisions() {
        let procs = [proc("firefox", 500_000, 0)];
        let decisions = plan(
            &PressureLevel::Normal,
            &procs.iter().collect::<Vec<_>>(),
            Kb(4_000_000),
            Kb(16_000_000),
            false,
            &CFG,
        );
        assert!(decisions.is_empty());
    }

    #[test]
    fn elevated_freezes_low_priority_only() {
        let procs = [proc("baloo_file_extractor", 200_000, 0)];
        let decisions = plan(
            &PressureLevel::Elevated,
            &procs.iter().collect::<Vec<_>>(),
            Kb(1_000_000),
            Kb(16_000_000),
            false,
            &CFG,
        );
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].action, Action::Freeze);
    }

    #[test]
    fn elevated_skips_normal_tier_entirely() {
        let procs = [proc("some_app", 500_000, 0)]; // default priority 50
        let decisions = plan(
            &PressureLevel::Elevated,
            &procs.iter().collect::<Vec<_>>(),
            Kb(1_000_000),
            Kb(16_000_000),
            false,
            &CFG,
        );
        assert!(decisions.is_empty());
    }

    #[test]
    fn critical_never_touches_system_tier() {
        let procs = [proc("kwin_wayland", 300_000, 0)];
        let decisions = plan(
            &PressureLevel::Critical,
            &procs.iter().collect::<Vec<_>>(),
            Kb(500_000),
            Kb(16_000_000),
            false,
            &CFG,
        );
        assert!(decisions.is_empty());
    }

    #[test]
    fn critical_kills_high_swap_ratio() {
        let procs = [proc("msedge", 100_000, 200_000)];
        let decisions = plan(
            &PressureLevel::Critical,
            &procs.iter().collect::<Vec<_>>(),
            Kb(500_000),
            Kb(16_000_000),
            false,
            &CFG,
        );
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].action, Action::Kill);
    }

    #[test]
    fn emergency_kills_everything_non_critical() {
        let procs = [proc("firefox", 500_000, 0)];
        let decisions = plan(
            &PressureLevel::Emergency,
            &procs.iter().collect::<Vec<_>>(),
            Kb(500_000),
            Kb(16_000_000),
            false,
            &CFG,
        );
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].action, Action::Kill);
    }

    #[test]
    fn stops_when_deficit_covered() {
        let procs = [proc("msedge", 2_000_000, 0), proc("msedge", 2_000_000, 0)];
        // deficit = 16M*0.15 - 1M = 1.4M KB; first 2M kill covers it.
        let decisions = plan(
            &PressureLevel::Emergency,
            &procs.iter().collect::<Vec<_>>(),
            Kb(1_000_000),
            Kb(16_000_000),
            false,
            &CFG,
        );
        assert_eq!(decisions.len(), 1);
    }

    #[test]
    fn freeze_does_not_count_toward_deficit() {
        // Freeze credits nothing, so a tiny deficit must not stop the loop short:
        // all 4 expendable procs freeze.
        let procs = [
            proc("baloo_file_extractor", 200_000, 0),
            proc("baloo_file_extractor", 200_000, 0),
            proc("baloo_file_extractor", 200_000, 0),
            proc("baloo_file_extractor", 200_000, 0),
        ];
        let target = 16_000_000u64 * 15 / 100;
        let decisions = plan(
            &PressureLevel::Elevated,
            &procs.iter().collect::<Vec<_>>(),
            Kb(target - 1024),
            Kb(16_000_000),
            false,
            &CFG,
        );
        assert_eq!(decisions.len(), 4);
        assert!(decisions.iter().all(|d| d.action == Action::Freeze));
    }

    #[test]
    fn ignores_tiny_processes() {
        let procs = [proc("tiny", 5_000, 0)];
        let decisions = plan(
            &PressureLevel::Emergency,
            &procs.iter().collect::<Vec<_>>(),
            Kb(500_000),
            Kb(16_000_000),
            false,
            &CFG,
        );
        assert!(decisions.is_empty());
    }

    #[test]
    fn high_pressure_deficit_credits_rss_only() {
        // Guard: GPU ranking must not leak into the deficit. Synthetic pids have
        // no GPU mem, so High behaves as RSS-only.
        let procs = [proc("msedge", 2_000_000, 0), proc("msedge", 2_000_000, 0)];
        let decisions = plan(
            &PressureLevel::High,
            &procs.iter().collect::<Vec<_>>(),
            Kb(1_000_000),
            Kb(16_000_000),
            false,
            &CFG,
        );
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].action, Action::Terminate);
        assert_eq!(decisions[0].rss.mib() as u64, 1953); // 2_000_000 KB / 1024
    }

    #[test]
    fn ram_deficit_positive_when_low() {
        let deficit = calculate_ram_deficit_kb(Kb(1_000_000), Kb(16_000_000), 15.0);
        assert!(deficit > 0);
    }

    #[test]
    fn ram_deficit_negative_when_plenty() {
        let deficit = calculate_ram_deficit_kb(Kb(8_000_000), Kb(16_000_000), 15.0);
        assert!(deficit < 0);
    }

    #[test]
    fn swap_exhausted_escalates_expendable_to_kill() {
        let procs = [proc("msedge", 500_000, 0)]; // priority 90 (EXPENDABLE)
        // Deficit must be positive for plan to evaluate candidates (e.g. 15% target on 16M is 2.4M, avail is 1M, so deficit is 1.4M)
        let decisions = plan(
            &PressureLevel::Elevated,
            &procs.iter().collect::<Vec<_>>(),
            Kb(1_000_000),
            Kb(16_000_000),
            true,
            &CFG,
        );
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].action, Action::Kill);
    }

    // Tests for determine_process_action directly — verifies the prio<60 + high-swap fix.
    // Previously, swap_ratio > 0.5 → Kill with no priority check, so a protected process
    // (prio<60) would be killed without attempting checkpoint. Now prio >= 60 is required
    // for the fast-kill path; protected processes fall through to the checkpoint branch.

    #[test]
    fn critical_protected_high_swap_checkpoints_with_criu() {
        // prio=45 (protected), swap_ratio=0.7, CRIU available → must Checkpoint, not Kill
        let action = determine_process_action(&PressureLevel::Critical, 45, 0.7, None, false, true);
        assert_eq!(action, Action::Checkpoint);
    }

    #[test]
    fn critical_protected_high_swap_is_preserved_without_criu() {
        let action =
            determine_process_action(&PressureLevel::Critical, 45, 0.7, None, false, false);
        assert_eq!(action, Action::None);
    }

    #[test]
    fn unavailable_checkpoint_never_turns_checkpoint_candidates_into_kills() {
        for prio in 20..=100 {
            for swap_ratio in [0.0, 0.5, 0.9] {
                for checkpoint_override in [None, Some(true), Some(false)] {
                    let before = determine_process_action(
                        &PressureLevel::Critical,
                        prio,
                        swap_ratio,
                        checkpoint_override,
                        false,
                        true,
                    );
                    if before == Action::Checkpoint {
                        let after = determine_process_action(
                            &PressureLevel::Critical,
                            prio,
                            swap_ratio,
                            checkpoint_override,
                            false,
                            false,
                        );
                        assert_eq!(
                            after,
                            Action::None,
                            "prio={prio}, swap={swap_ratio}, override={checkpoint_override:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn explicit_checkpoint_opt_out_keeps_its_existing_policy() {
        for supported in [true, false] {
            for (swap_ratio, expected) in [(0.0, Action::Terminate), (0.9, Action::Kill)] {
                assert_eq!(
                    determine_process_action(
                        &PressureLevel::Critical,
                        45,
                        swap_ratio,
                        Some(false),
                        false,
                        supported,
                    ),
                    expected
                );
            }
        }
    }

    #[test]
    fn foreground_protection_vetoes_below_critical_only() {
        let _g = crate::app_recovery::test_guard();
        crate::app_recovery::reset_for_test();
        let mut p = proc("baloo_file_extractor", 200_000, 0);
        p.start = Some(7);
        crate::app_recovery::protect_for_test(p.pid, 7, "/app/fg");
        let procs = [p];
        let run = |level: PressureLevel| {
            plan(
                &level,
                &procs.iter().collect::<Vec<_>>(),
                Kb(1_000_000),
                Kb(16_000_000),
                false,
                &CFG,
            )
        };
        assert!(
            run(PressureLevel::Elevated).is_empty(),
            "protected window not planned"
        );
        assert!(
            !run(PressureLevel::Critical).is_empty(),
            "no unlimited immunity in an emergency"
        );
        crate::app_recovery::reset_for_test();
    }

    #[test]
    fn critical_expendable_high_swap_still_kills() {
        // prio=90 (expendable), swap_ratio=0.7 → Kill (data on disk, no checkpoint needed)
        let action = determine_process_action(&PressureLevel::Critical, 90, 0.7, None, false, true);
        assert_eq!(action, Action::Kill);
    }
}
