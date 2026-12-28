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

/// Freezes allowed in one cycle at `level` (`None` = unlimited).
fn freeze_cap(level: &PressureLevel, cfg: &CompiledConfig) -> Option<usize> {
    if *level >= PressureLevel::Critical {
        return None;
    }
    match cfg.freeze_max_per_cycle {
        Some(0) => None,
        Some(n) => Some(n as usize),
        None if *level == PressureLevel::High => Some(6),
        None => Some(3),
    }
}

/// [`plan_with_frozen`] with nothing frozen yet.
#[cfg(test)]
pub fn plan(
    level: &PressureLevel,
    procs: &[&Process],
    available_kb: Kb,
    total_kb: Kb,
    swap_exhausted: bool,
    cfg: &CompiledConfig,
) -> Vec<Decision> {
    plan_with_frozen(
        level,
        procs,
        available_kb,
        total_kb,
        swap_exhausted,
        cfg,
        Kb(0),
    )
}

type Candidate<'a> = (u8, Kb, &'a Process);

/// An application's main process never comes before its own helpers (language
/// server, embedded browser, builds), however large it is: killing it loses the
/// unsaved work and takes the helpers down with it. When the turn of a main process
/// comes, its remaining descendants go first. Processes ranked more expendable than
/// the default keep the plain order.
fn helpers_first<'a>(
    candidates: Vec<Candidate<'a>>,
    default_priority: u8,
    parent: &dyn Fn(u32) -> Option<u32>,
) -> Vec<Candidate<'a>> {
    const MAX_HOPS: usize = 32;
    let index: std::collections::HashMap<u32, usize> = candidates
        .iter()
        .enumerate()
        .map(|(i, c)| (c.2.pid.0, i))
        .collect();
    let mut cache = std::collections::HashMap::new();
    let mut helpers = vec![Vec::new(); candidates.len()];
    for (i, c) in candidates.iter().enumerate() {
        let mut pid = c.2.pid.0;
        for _ in 0..MAX_HOPS {
            let up = *cache.entry(pid).or_insert_with(|| parent(pid));
            let Some(up) = up.filter(|p| *p > 1) else {
                break;
            };
            if let Some(&main) = index.get(&up)
                && main != i
                && candidates[main].0 <= default_priority
            {
                helpers[main].push(i);
            }
            pid = up;
        }
    }
    fn visit(i: usize, helpers: &[Vec<usize>], done: &mut [bool], order: &mut Vec<usize>) {
        if std::mem::replace(&mut done[i], true) {
            return;
        }
        for &h in &helpers[i] {
            visit(h, helpers, done, order);
        }
        order.push(i);
    }
    let mut done = vec![false; candidates.len()];
    let mut order = Vec::with_capacity(candidates.len());
    for i in 0..candidates.len() {
        visit(i, &helpers, &mut done, &mut order);
    }
    order.into_iter().map(|i| candidates[i]).collect()
}

/// Decide actions for the current pressure level (dry run — no side effects).
/// Walks candidates least-important-first, stopping once the deficit is covered.
/// `frozen_rss_kb` is the RSS already held by frozen processes (freeze budget).
pub fn plan_with_frozen(
    level: &PressureLevel,
    procs: &[&Process],
    available_kb: Kb,
    total_kb: Kb,
    swap_exhausted: bool,
    cfg: &CompiledConfig,
    frozen_rss_kb: Kb,
) -> Vec<Decision> {
    use crate::appgroup::ProcSource;
    plan_with_parents(
        level,
        procs,
        available_kb,
        total_kb,
        swap_exhausted,
        cfg,
        frozen_rss_kb,
        &|pid| crate::appgroup::ProcFs.stat(pid).map(|(ppid, _)| ppid),
    )
}

#[allow(clippy::too_many_arguments)]
fn plan_with_parents(
    level: &PressureLevel,
    procs: &[&Process],
    available_kb: Kb,
    total_kb: Kb,
    swap_exhausted: bool,
    cfg: &CompiledConfig,
    frozen_rss_kb: Kb,
    parent: &dyn Fn(u32) -> Option<u32>,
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
    // With swap exhausted, swap is what must be freed: a process holding gigabytes
    // of it with a tiny resident set has to come first within its tier.
    let mut candidates: Vec<Candidate> = procs
        .iter()
        .filter(|p| p.rss_kb + p.swap_kb > Kb(10 * 1024))
        .map(|p| {
            let prio = mgd_common::settings::foreground_priority(
                cfg.priority_for(&p.name, p.exe_basename.as_deref()),
                Some(p.pid) == active_pid,
            );
            let extra_kb = if swap_exhausted {
                p.swap_kb
            } else if count_gpu {
                crate::plugin_server::get_gpu_kb(p.pid)
            } else {
                Kb(0)
            };
            (prio, p.rss_kb.saturating_add(extra_kb), *p)
        })
        // Never touch the system/critical tier or the protect list.
        .filter(|(prio, _, p)| *prio > 19 && !cfg.protects_proc(p))
        .collect();
    // Sort: highest priority score first (least important), then largest footprint, then high OOM score.
    candidates.sort_by(|(pa, fa, a), (pb, fb, b)| {
        pb.cmp(pa)
            .then(fb.cmp(fa))
            .then(b.oom_score.cmp(&a.oom_score))
    });
    let candidates = helpers_first(candidates, cfg.default_priority, parent);
    let mut decisions = vec![];
    let freeze_cap = freeze_cap(level, cfg);
    let frozen_rss_limit = (cfg.freeze_max_frozen_rss_pct > 0.0)
        .then(|| (total_kb.0 as f64 * cfg.freeze_max_frozen_rss_pct / 100.0) as u64);
    let mut freezes = 0usize;
    let mut frozen_rss = frozen_rss_kb.0;
    for (prio, _sort_footprint_kb, proc) in candidates {
        if deficit <= 0 {
            break;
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
        // Freeze budget: skip (not stop) so Terminate/Kill candidates still run.
        if action == Action::Freeze
            && (freeze_cap.is_some_and(|cap| freezes >= cap)
                || frozen_rss_limit.is_some_and(|limit| frozen_rss >= limit))
        {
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
        // Credit stays 0 even with a post-freeze `memory.reclaim`: the planner runs
        // before execution, so the reclaim result is unknown. The next cycle
        // re-measures `available`, which is where a successful reclaim shows up.
        if action == Action::Freeze {
            freezes += 1;
            frozen_rss += proc.rss_kb.0;
        }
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

    /// Regression (2026-12-25): kboard (session.slice) and kactivitymanagerd
    /// (background.slice) were frozen, being ranked 60 or more. krunner has such a
    /// rank in the shipped config and stands in for kboard.
    #[test]
    fn session_services_are_never_selected() {
        let base = "/user.slice/user-1000.slice/user@1000.service";
        let mut service = proc("krunner", 200_000, 0);
        let mut activity = proc("kactivitymanage", 200_000, 0);
        activity.exe_basename = Some("kactivitymanagerd".into());
        activity.cgroup_path = Some(format!(
            "{base}/background.slice/plasma-kactivitymanagerd.service"
        ));
        let count = |procs: [&Process; 2], level| {
            plan(&level, &procs, Kb(500_000), Kb(16_000_000), false, &CFG).len()
        };
        // Control: the name alone protects nothing.
        assert_eq!(count([&service, &activity], PressureLevel::Elevated), 1);
        service.cgroup_path = Some(format!("{base}/session.slice/plasma-kwin_wayland.service"));
        for level in [
            PressureLevel::Elevated,
            PressureLevel::High,
            PressureLevel::Critical,
            PressureLevel::Emergency,
        ] {
            assert_eq!(count([&service, &activity], level), 0, "{level:?}");
        }
        // A login scope is not the session slice.
        assert!(!crate::config::is_session_service(Some(
            "/user.slice/user-1000.slice/session-3.scope"
        )));
    }

    /// Regression (2026-12-22): powerdevil, kaccess, kwalletd and kdeconnectd were
    /// killed. The first two run in background.slice, the others in app.slice.
    #[test]
    fn plasma_background_units_and_shared_daemons_are_protected() {
        let base = "/user.slice/user-1000.slice/user@1000.service";
        let service =
            |unit: &str| crate::config::is_session_service(Some(&format!("{base}/{unit}")));
        assert!(service("background.slice/plasma-powerdevil.service"));
        assert!(service("background.slice/plasma-kaccess.service"));
        assert!(!service("background.slice/kde-baloo.service"));
        assert!(!service("app.slice/plasma-lookalike.service"));
        assert!(!service("background.slice/x.scope/plasma-nested.service"));
        for name in ["kwalletd6", "kwalletd5", "ksecretd", "kdeconnectd"] {
            assert!(CFG.protects(name, Some(name)), "{name}");
        }
        assert!(!CFG.protects("systemsettings", None));
    }

    /// The main process of an IDE is never chosen before its own helpers, even when
    /// it holds more swap, whatever the ranks say.
    #[test]
    fn an_ide_comes_after_its_own_helpers() {
        const GB: u64 = 1024 * 1024;
        let make = |pid, name: &str, rss, swap| {
            let mut p = proc(name, rss, swap);
            p.pid = Pid(pid);
            p
        };
        // 901_000 is the IDE; 901_002 starts the build 901_003; 901_009 is unrelated.
        let parent = |pid| match pid {
            901_001 | 901_002 | 901_004 | 901_005 => Some(901_000),
            901_003 => Some(901_002),
            _ => Some(1),
        };
        let order = |ide: &str| -> Vec<u32> {
            let procs = [
                make(901_000, ide, 2 * GB, 6 * GB),
                make(901_001, "rust-analyzer", 34 * 1024, 3 * GB),
                make(901_002, "cargo", 30 * 1024, 0),
                make(901_003, "rustc", 600 * 1024, 0),
                make(901_004, "cef_server", 200 * 1024, 0),
                make(901_005, "claude", 200 * 1024, 0), // ranked above the default
                make(901_009, "unrelated", 50 * 1024, 0),
            ];
            plan_with_parents(
                &PressureLevel::Emergency,
                &procs.iter().collect::<Vec<_>>(),
                Kb(0),
                Kb(1000 * GB),
                true,
                &CFG,
                Kb(0),
                &parent,
            )
            .into_iter()
            .map(|d| d.pid.0)
            .collect()
        };
        // Ranked by the shipped config, then an IDE no rule knows (default rank).
        for ide in ["rustrover", "unknown-ide"] {
            let order = order(ide);
            assert_eq!(order.len(), 7, "{ide}");
            let at = |pid| order.iter().position(|p| *p == pid).unwrap();
            for helper in 901_001..=901_005 {
                assert!(at(helper) < at(901_000), "{ide}: {helper} in {order:?}");
            }
        }
    }

    /// Regression (2026-12-22): the terminal was killed while rust-analyzer, 34 MB
    /// resident and 3.4 GB in swap, was ranked last of its tier.
    #[test]
    fn exhausted_swap_targets_the_swap_holder_and_never_the_terminal() {
        let mut procs = [
            proc("cosmic-term", 38 * 1024, 26 * 1024),
            proc("bash", 12 * 1024, 5 * 1024),
            proc("some_app", 67 * 1024, 92 * 1024),
            proc("rust-analyzer", 34 * 1024, 3_400 * 1024),
        ];
        for (i, p) in procs.iter_mut().enumerate() {
            p.pid = Pid(902_000 + i as u32);
        }
        let names = |exhausted| -> Vec<String> {
            plan(
                &PressureLevel::Emergency,
                &procs.iter().collect::<Vec<_>>(),
                Kb(0),
                Kb(16_000_000),
                exhausted,
                &CFG,
            )
            .into_iter()
            .map(|d| d.name)
            .collect()
        };
        assert_eq!(names(true), ["rust-analyzer", "some_app"]);
        assert_eq!(names(false), ["some_app", "rust-analyzer"]);
    }

    /// The foreground is never frozen, and stays killable from Critical on.
    #[test]
    fn foreground_is_never_frozen_but_killable_at_critical() {
        let _g = crate::app_recovery::test_guard();
        crate::app_recovery::reset_for_test();
        let mut build = proc("baloo_file_extractor", 100_000, 200_000);
        build.pid = Pid(900_500);
        build.start = Some(7);
        crate::app_recovery::protect_for_test(build.pid, 7, "/fg.scope");
        let actions = |level| {
            plan(&level, &[&build], Kb(500_000), Kb(16_000_000), false, &CFG)
                .into_iter()
                .map(|d| d.action)
                .collect::<Vec<_>>()
        };
        assert!(actions(PressureLevel::Elevated).is_empty());
        assert!(actions(PressureLevel::High).is_empty());
        assert_eq!(actions(PressureLevel::Critical), vec![Action::Kill]);
        assert_eq!(actions(PressureLevel::Emergency), vec![Action::Kill]);
        let (pid, start) = (build.pid, build.start);
        assert!(crate::app_recovery::never_freeze(pid, start));
        assert!(!crate::app_recovery::protects_at(
            pid,
            start,
            PressureLevel::Critical
        ));
        crate::app_recovery::reset_for_test();
        assert_eq!(actions(PressureLevel::Elevated), vec![Action::Freeze]);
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
        // max_per_cycle = 0 (unlimited): the freeze budget is tested separately.
        let mut cfg = crate::config::test_config();
        cfg.freeze_max_per_cycle = Some(0);
        let decisions = plan(
            &PressureLevel::Elevated,
            &procs.iter().collect::<Vec<_>>(),
            Kb(target - 1024),
            Kb(16_000_000),
            false,
            &cfg,
        );
        assert_eq!(decisions.len(), 4);
        assert!(decisions.iter().all(|d| d.action == Action::Freeze));
    }

    fn freezes(level: PressureLevel, n: usize, cfg: &CompiledConfig, frozen_kb: u64) -> usize {
        let procs: Vec<Process> = (0..n)
            .map(|_| proc("baloo_file_extractor", 200_000, 0))
            .collect();
        plan_with_frozen(
            &level,
            &procs.iter().collect::<Vec<_>>(),
            Kb(100_000),
            Kb(16_000_000),
            false,
            cfg,
            Kb(frozen_kb),
        )
        .iter()
        .filter(|d| d.action == Action::Freeze)
        .count()
    }

    #[test]
    fn freeze_budget_caps_one_cycle() {
        // 40 candidates, huge deficit: at most 3 freezes at Elevated by default.
        assert_eq!(freezes(PressureLevel::Elevated, 40, &CFG, 0), 3);
        let mut cfg = crate::config::test_config();
        cfg.freeze_max_per_cycle = Some(5);
        assert_eq!(freezes(PressureLevel::Elevated, 40, &cfg, 0), 5);
        cfg.freeze_max_per_cycle = Some(0);
        // Unlimited count, but 20 x 200 MB reaches the 25% RSS share and stops.
        assert_eq!(freezes(PressureLevel::Elevated, 40, &cfg, 0), 20);
        cfg.freeze_max_frozen_rss_pct = 0.0;
        assert_eq!(freezes(PressureLevel::Elevated, 40, &cfg, 0), 40);
        // Default per level; Critical and above are never capped.
        assert_eq!(freeze_cap(&PressureLevel::Elevated, &CFG), Some(3));
        assert_eq!(freeze_cap(&PressureLevel::High, &CFG), Some(6));
        assert_eq!(freeze_cap(&PressureLevel::Critical, &CFG), None);
    }

    #[test]
    fn freeze_budget_stops_when_frozen_rss_is_over_the_share() {
        // 25% of 16 GB = 4_000_000 KB already frozen: no further freeze.
        assert_eq!(freezes(PressureLevel::Elevated, 40, &CFG, 4_000_000), 0);
        assert_eq!(freezes(PressureLevel::Elevated, 40, &CFG, 3_999_000), 1);
        let mut cfg = crate::config::test_config();
        cfg.freeze_max_frozen_rss_pct = 0.0; // disabled
        assert_eq!(freezes(PressureLevel::Elevated, 40, &cfg, 9_000_000), 3);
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
