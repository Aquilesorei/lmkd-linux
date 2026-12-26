use mgd_common::logger::{LogAction, Logger};
use mgd_common::types::{Kb, Pid};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::CompiledConfig;
use crate::executor::registry::FrozenRegistry;
use crate::monitor;
use crate::monitor::process::Process;

use super::reclaim_primitive::{ReclaimOutcome, try_reclaim_cgroup};

/// CLOCK_BOOTTIME seconds of the last successful idle cgroup reclaim (0 = never).
static LAST_IDLE_RECLAIM: AtomicU64 = AtomicU64::new(0);

pub(super) fn gate_state() -> u64 {
    LAST_IDLE_RECLAIM.load(Ordering::Relaxed)
}

/// The worker carried out an idle reclaim.
pub(super) fn note_reclaimed() {
    LAST_IDLE_RECLAIM.store(mgd_common::util::boottime_secs(), Ordering::Relaxed);
}

/// Less than 1.5 GB of free swap is too risky to push more, whatever the limit.
/// No swap at all is not "full".
pub(super) fn swap_allows(mem: &monitor::meminfo::MemInfo, max_used_pct: f64) -> bool {
    mem.swap_total_kb.0 == 0
        || (mem.swap_free_kb.0 / 1024 >= 1500 && mem.swap_used_pct() <= max_used_pct)
}

/// Idle-cycle work on PSI trigger timeout: no pressure event fired, so release any
/// due spike victims and run idle cgroup reclaim on its cooldown. Shared by the
/// subprocess and direct-trigger wait paths; the caller `continue`s afterwards to
/// skip the full cycle — victim release must happen here too (not just in the full
/// cycle), or spike victims of a process that never exits (e.g. a browser tab)
/// never get released while pressure stays Normal.
#[allow(clippy::too_many_arguments)]
pub(crate) fn idle_timeout_reclaim(
    cfg: &CompiledConfig,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    spike_tracker: &mut crate::spike_mode::SpikeTracker,
    spike_snapshot: &Arc<Mutex<crate::spike_mode::SpikeSnapshot>>,
    log: &Logger,
    idle_reclaim_pid_tracker: &mut HashMap<Pid, std::time::Instant>,
    idle_freeze_pid_tracker: &mut HashMap<Pid, std::time::Instant>,
    last_idle_reclaim_check: &mut std::time::Instant,
    manual_release: &[Pid],
) {
    let procs = monitor::process::list_processes_as(monitor::process::Observer::IdleReclaim);
    crate::app_recovery::refresh_members(&procs);
    let meminfo = monitor::meminfo::read_meminfo();
    sync_idle_trackers(
        &procs,
        crate::plugin_server::get_active_foreground_pid(),
        idle_reclaim_pid_tracker,
        idle_freeze_pid_tracker,
    );

    if cfg.behavior.mode != mgd_common::settings::BehaviorMode::Off
        && let Ok(p) = monitor::psi::read_pressure()
    {
        let active = crate::plugin_server::get_active_foreground_pid();
        // Hint one cycle EARLY: a group first sampled when it becomes due has no
        // baseline for the very request that sampled it. Looking ahead lets the
        // baseline exist before the write.
        let due = std::time::Instant::now()
            .duration_since(*last_idle_reclaim_check)
            .as_secs()
            + crate::behavior::HINT_LOOKAHEAD_SECS
            >= cfg.idle_reclaim_global_cooldown_sec;
        let imminent = if due && crate::behavior::ready() {
            let held = super::excluded_pids(frozen, spike_tracker, true);
            imminent_cgroups(
                cfg,
                &procs,
                active,
                idle_reclaim_pid_tracker,
                &meminfo,
                &held,
            )
        } else {
            Vec::new()
        };
        crate::behavior::submit(
            cfg.behavior,
            &procs,
            active,
            false,
            crate::behavior::SystemView {
                pressure: &p,
                vm: &std::fs::read_to_string("/proc/vmstat").unwrap_or_default(),
                mem: &meminfo,
            },
            imminent,
        );
    }
    super::spike::run_spike_cycle(
        cfg,
        spike_tracker,
        frozen,
        log,
        meminfo.available_kb,
        spike_snapshot,
        &procs,
        manual_release,
        false,
    );

    if !cfg.idle_reclaim_enabled {
        return;
    }
    let now_inst = std::time::Instant::now();
    if now_inst.duration_since(*last_idle_reclaim_check).as_secs()
        < cfg.idle_reclaim_global_cooldown_sec
    {
        return;
    }
    *last_idle_reclaim_check = now_inst;
    let frozen_set = super::excluded_pids(frozen, spike_tracker, false);
    let plan_procs: Vec<&Process> = procs
        .iter()
        .filter(|p| !frozen_set.contains(&p.pid))
        .collect();
    let active_pid = crate::plugin_server::get_active_foreground_pid();
    check_idle_process_reclaim(
        cfg,
        &plan_procs,
        active_pid,
        idle_reclaim_pid_tracker,
        idle_freeze_pid_tracker,
        frozen,
        log,
    );
}

thread_local! {
    /// pid → generation the trackers' entries were started for (evictor thread only).
    static TRACKER_GENERATIONS: std::cell::RefCell<HashMap<Pid, Option<u64>>> =
        std::cell::RefCell::new(HashMap::new());
}

/// Keep the idle timers honest, EVERY cycle (not only when the global cooldown
/// opens): a process that became foreground, or whose PID now names a different
/// process, starts its background clock from zero (F2).
pub(crate) fn sync_idle_trackers(
    procs: &[Process],
    active: Option<Pid>,
    reclaim: &mut HashMap<Pid, std::time::Instant>,
    freeze: &mut HashMap<Pid, std::time::Instant>,
) {
    TRACKER_GENERATIONS.with(|g| {
        sync_trackers(procs, active, reclaim, freeze, &mut g.borrow_mut());
    });
}

fn sync_trackers(
    procs: &[Process],
    active: Option<Pid>,
    reclaim: &mut HashMap<Pid, std::time::Instant>,
    freeze: &mut HashMap<Pid, std::time::Instant>,
    generations: &mut HashMap<Pid, Option<u64>>,
) {
    for p in procs {
        if generations.get(&p.pid).is_some_and(|g| *g != p.start) {
            reclaim.remove(&p.pid);
            freeze.remove(&p.pid);
        }
        generations.insert(p.pid, p.start);
    }
    if let Some(a) = active {
        reclaim.remove(&a);
        freeze.remove(&a);
    }
    // Helpers of the focused application are as "in use" as its window: their
    // idle timers restart so they do not look idle the moment focus leaves.
    for p in procs {
        if crate::app_recovery::is_fg_member(p.pid, p.start) {
            reclaim.remove(&p.pid);
            freeze.remove(&p.pid);
        }
    }
    let live: HashSet<Pid> = procs.iter().map(|p| p.pid).collect();
    generations.retain(|pid, _| live.contains(pid));
}

pub(crate) fn check_idle_process_reclaim(
    cfg: &CompiledConfig,
    plan_procs: &[&Process],
    active_pid: Option<Pid>,
    pid_tracker: &mut HashMap<Pid, std::time::Instant>,
    freeze_pid_tracker: &mut HashMap<Pid, std::time::Instant>,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    log: &Logger,
) {
    let meminfo = crate::monitor::meminfo::read_meminfo();

    if !swap_allows(&meminfo, 100.0) {
        return;
    }
    let swap_used_pct = meminfo.swap_used_pct();

    // Prune entries for processes no longer alive (shared by both reclaim and freeze trackers)
    let live_pids: HashSet<Pid> = plan_procs.iter().map(|p| p.pid).collect();
    pid_tracker.retain(|pid, _| live_pids.contains(pid));

    // Delegate candidate selection to the pure helper
    let idle_cfg = idle_config(cfg);
    let candidates = select_idle_candidates(
        plan_procs,
        active_pid,
        pid_tracker,
        swap_used_pct,
        &idle_cfg,
        cfg,
    );

    // Start the background clock for all eligible processes not yet tracked
    for p in plan_procs {
        if Some(p.pid) != active_pid {
            pid_tracker
                .entry(p.pid)
                .or_insert_with(std::time::Instant::now);
        }
    }

    // Execute: write to each candidate's cgroup memory.reclaim (cap at 3)
    let mut targeted = HashSet::new();
    let mut budget = super::reclaim_primitive::PassBudget::default();
    for (pid, bytes_to_reclaim_size) in &candidates {
        if !budget.allows() {
            break;
        }
        if *bytes_to_reclaim_size == 0 {
            continue;
        }

        let proc_entry = plan_procs.iter().find(|p| p.pid == *pid).copied();
        let name = proc_entry.map(|p| p.name.as_str()).unwrap_or("unknown");
        let cgroup = match proc_entry.and_then(|p| p.cgroup_path.as_deref()) {
            Some(c) => c,
            None => continue,
        };

        if targeted.contains(cgroup)
            || proc_entry.is_some_and(|p| cfg.protects_proc(p))
            // A valid cached refusal costs nothing further: no membership I/O, no
            // slot, and no timer reset (the original retry deadline stands).
            || crate::behavior::denied::check(cgroup) == crate::behavior::denied::Verdict::Avoid
            // memory.reclaim acts on the whole leaf: every member must be eligible.
            || !super::cgroup_guard::leaf_members_allow(
                cfg,
                cgroup,
                plan_procs.iter().copied(),
                active_pid,
                crate::executor::cgroup_members(cgroup),
            )
        {
            continue;
        }
        let bytes_to_reclaim_size = &crate::behavior::budget(
            cfg.behavior.mode,
            cgroup,
            *bytes_to_reclaim_size,
            &mut targeted,
        );
        if *bytes_to_reclaim_size == 0 {
            continue;
        }
        if cfg.policy_mode == crate::policy::Mode::Observe {
            targeted.insert(cgroup);
            budget.record(&ReclaimOutcome::Accepted);
            crate::policy::record(
                log,
                *pid,
                name,
                &format!("memory.reclaim={} cgroup={cgroup}", bytes_to_reclaim_size),
                "idle candidate selected by current policy",
            );
            continue;
        }
        // One attempt per leaf per pass, recorded BEFORE the write: an EAGAIN or a
        // failure must not let a sibling process re-issue it.
        targeted.insert(cgroup);
        let outcome = try_reclaim_cgroup(cgroup, *bytes_to_reclaim_size, "idle");
        budget.record(&outcome);
        if outcome.resets_idle_timers() {
            // Reclaim acts on the cgroup, so after a real intervention (partial
            // or refused) its siblings must not re-trigger it immediately.
            for p in plan_procs
                .iter()
                .filter(|p| p.cgroup_path.as_deref() == Some(cgroup))
            {
                pid_tracker.insert(p.pid, std::time::Instant::now());
            }
        }
        match outcome {
            ReclaimOutcome::Accepted => {
                let mib = Kb(*bytes_to_reclaim_size / 1024).mib();
                mgd_common::sync_print!(
                    "[reclaim] Requested reclaim of {:.0}MB from idle background process {} (PID {})",
                    mib,
                    name,
                    pid
                );
                if let Some(p) = proc_entry {
                    log.log(
                        LogAction::EarlyReclaim,
                        p.pid,
                        &p.name,
                        mib,
                        "idle reclaim request accepted",
                    );
                }
                // Reclaim affects the entire leaf, including sibling processes.
                for p in plan_procs
                    .iter()
                    .filter(|p| p.cgroup_path.as_deref() == Some(cgroup))
                {
                    pid_tracker.insert(p.pid, std::time::Instant::now());
                }
                LAST_IDLE_RECLAIM.store(mgd_common::util::boottime_secs(), Ordering::Relaxed);
            }
            // Avoided/Skipped: nothing attempted. Denied (kernel refusal, backed
            // off 5m/30m/1h by behavior::denied) and Blocked (EAGAIN: less
            // reclaimed than asked) already re-armed the leaf's timers above.
            ReclaimOutcome::Avoided
            | ReclaimOutcome::Skipped
            | ReclaimOutcome::Denied
            | ReclaimOutcome::Blocked => {}
            ReclaimOutcome::Failed(e) => {
                mgd_common::sync_print!(
                    "[reclaim] Proactive idle reclaim failed for PID {} ({}): {}",
                    pid,
                    name,
                    e
                );
            }
        }
    }

    // Proactive idle freeze: SIGSTOP processes idle >= freeze_after_sec.
    // Uses a PID-keyed tracker so duplicate process names don't share timers.
    freeze_pid_tracker.retain(|pid, _| live_pids.contains(pid));

    if let Some(freeze_secs) = cfg.idle_reclaim_freeze_after_sec {
        let mut freeze_count = 0;
        for p in plan_procs {
            if freeze_count >= 2 {
                break;
            }
            if Some(p.pid) == active_pid
                || cfg.protects_proc(p)
                || cfg.priority_for(&p.name, p.exe_basename.as_deref()) < 20
            {
                continue;
            }
            if p.rss_kb < Kb(cfg.idle_reclaim_rss_min_mb * 1024) {
                continue;
            }

            let elapsed = freeze_pid_tracker
                .entry(p.pid)
                .or_insert_with(std::time::Instant::now)
                .elapsed()
                .as_secs();
            if elapsed < freeze_secs {
                continue;
            }
            // Counted only for a process that would otherwise have been frozen.
            if crate::app_recovery::protects(p.pid, p.start) {
                crate::app_recovery::note_veto();
                continue;
            }

            if cfg.policy_mode == crate::policy::Mode::Observe {
                crate::policy::record(
                    log,
                    p.pid,
                    &p.name,
                    &format!("idle freeze pid={}", p.pid),
                    &format!("background={elapsed}s threshold={freeze_secs}s"),
                );
                freeze_count += 1;
                continue;
            }

            // Freeze the generation that was scanned, never a fresh lookup.
            let Some(st) = p.start else {
                continue;
            };
            // Write-ahead ownership (see freeze_process): durable intent first.
            let ev = crate::app_recovery::evidence(p.pid, st);
            let id = match crate::app_recovery::register_freeze(
                frozen,
                p.pid,
                &p.name,
                st,
                crate::executor::registry::Owner::Idle,
                "idle background",
                p.rss_kb.0,
                ev,
            ) {
                Ok(id) => id,
                Err(e) => {
                    mgd_common::sync_eprint!(
                        "[idle-freeze] ownership for PID {} not saved ({e}); not frozen",
                        p.pid
                    );
                    continue;
                }
            };
            let r = crate::executor::freezer::freeze_checked(p.pid, st);
            if !r.success {
                frozen.lock().unwrap().rollback_stop(p.pid, st, id);
            } else if !frozen.lock().unwrap().has_stop(p.pid, st, id) {
                // The intent was consumed concurrently: do not leave an unowned stop.
                let _ = crate::executor::freezer::unfreeze_checked(p.pid, st);
            } else {
                mgd_common::sync_print!(
                    "[idle-freeze] Froze idle background process {} (PID {}, idle {}s)",
                    p.name,
                    p.pid,
                    elapsed
                );
                log.log(
                    LogAction::IdleFreeze,
                    p.pid,
                    &p.name,
                    p.rss_kb.mib(),
                    "proactively froze idle background process",
                );
                freeze_pid_tracker.remove(&p.pid);
                freeze_count += 1;
            }
        }
    }
}

fn idle_config(cfg: &CompiledConfig) -> IdleReclaimConfig {
    IdleReclaimConfig {
        max_swap_occupancy_pct: cfg.idle_reclaim_max_swap_occupancy_pct,
        idle_sec: cfg.idle_reclaim_sec,
        rss_min_mb: cfg.idle_reclaim_rss_min_mb,
        reclaim_pct: cfg.idle_reclaim_pct,
        important_enabled: cfg.idle_reclaim_important_enabled,
        important_min_priority: cfg.idle_reclaim_important_min_priority,
        important_idle_sec: cfg.idle_reclaim_important_idle_sec,
        important_pct: cfg.idle_reclaim_important_pct,
    }
}

/// Cgroups the idle pass is about to reclaim, for the behavior worker to
/// sample first. Pure and cheap (no I/O beyond the cached refusal peek); never
/// waits on telemetry and does not alter which candidates are chosen.
pub(crate) fn imminent_cgroups(
    cfg: &CompiledConfig,
    procs: &[Process],
    active_pid: Option<Pid>,
    tracker: &HashMap<Pid, std::time::Instant>,
    mem: &crate::monitor::meminfo::MemInfo,
    held: &std::collections::HashSet<Pid>,
) -> Vec<String> {
    const MAX: usize = 4;
    if !cfg.idle_reclaim_enabled
        || cfg.behavior.mode == mgd_common::settings::BehaviorMode::Off
        || (mem.swap_total_kb.0 > 0 && mem.swap_free_kb.0 / 1024 < 1500)
    {
        return Vec::new();
    }
    let swap_used_pct = if mem.swap_total_kb.0 > 0 {
        mem.swap_used_pct()
    } else {
        0.0
    };
    // Same eligible population as the real reclaim pass: frozen processes, spike
    // victims and spike processes are excluded, and so is any cgroup they share
    // with other members (a hint there would spend sampling budget on a group the
    // reclaim pass will never touch).
    let held_cgroups: std::collections::HashSet<&str> = procs
        .iter()
        .filter(|p| held.contains(&p.pid))
        .filter_map(|p| p.cgroup_path.as_deref())
        .collect();
    let refs: Vec<&Process> = procs
        .iter()
        .filter(|p| !held.contains(&p.pid))
        .filter(|p| {
            p.cgroup_path
                .as_deref()
                .is_none_or(|c| !held_cgroups.contains(c))
        })
        .collect();
    let mut out: Vec<String> = Vec::new();
    for (pid, bytes) in select_idle_candidates(
        &refs,
        active_pid,
        tracker,
        swap_used_pct,
        &idle_config(cfg),
        cfg,
    ) {
        let Some(p) = procs.iter().find(|p| p.pid == pid) else {
            continue;
        };
        let Some(c) = p.cgroup_path.as_deref() else {
            continue;
        };
        if bytes == 0
            || cfg.protects_proc(p)
            || crate::behavior::denied::known_denied(c)
            || out.iter().any(|x| x == c)
        {
            continue;
        }
        out.push(c.to_owned());
        if out.len() == MAX {
            break;
        }
    }
    out
}

pub(crate) struct IdleReclaimConfig {
    pub max_swap_occupancy_pct: f64,
    pub idle_sec: u64,
    pub rss_min_mb: u64,
    pub reclaim_pct: u64,
    pub important_enabled: bool,
    pub important_min_priority: u8,
    pub important_idle_sec: u64,
    pub important_pct: u64,
}

pub(crate) fn select_idle_candidates(
    procs: &[&crate::monitor::process::Process],
    active_pid: Option<Pid>,
    background_tracker: &std::collections::HashMap<Pid, std::time::Instant>,
    swap_used_pct: f64,
    idle_cfg: &IdleReclaimConfig,
    cfg: &CompiledConfig,
) -> Vec<(Pid, u64)> {
    if swap_used_pct > idle_cfg.max_swap_occupancy_pct {
        return vec![];
    }
    let mut candidates = vec![];
    let mut selected = HashSet::new();
    for p in procs {
        if Some(p.pid) == active_pid || crate::app_recovery::is_fg_member(p.pid, p.start) {
            continue;
        }
        let prio = crate::engine::decision::get_priority(&p.name, p.exe_basename.as_deref(), cfg);
        if prio < 20 || cfg.protects_proc(p) {
            continue;
        }
        let duration = background_tracker
            .get(&p.pid)
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);

        if prio >= 50 {
            if p.rss_kb < Kb(idle_cfg.rss_min_mb * 1024) {
                continue;
            }
            if duration < idle_cfg.idle_sec {
                continue;
            }
            let reclaim_bytes = p.rss_kb.percent_of(idle_cfg.reclaim_pct).bytes();
            if reclaim_bytes > 0
                && p.cgroup_path
                    .as_deref()
                    .is_none_or(|path| selected.insert(path))
            {
                candidates.push((p.pid, reclaim_bytes));
            }
        } else if idle_cfg.important_enabled && prio >= idle_cfg.important_min_priority {
            if p.rss_kb < Kb(idle_cfg.rss_min_mb * 1024) {
                continue;
            }
            if duration < idle_cfg.important_idle_sec {
                continue;
            }
            let reclaim_bytes = p.rss_kb.percent_of(idle_cfg.important_pct).bytes();
            if reclaim_bytes > 0
                && p.cgroup_path
                    .as_deref()
                    .is_none_or(|path| selected.insert(path))
            {
                candidates.push((p.pid, reclaim_bytes));
            }
        }
    }
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::LazyLock;
    use std::time::{Duration, Instant};

    /// Shared fixture — compiled once (the .desktop scan is not free).
    static CFG: LazyLock<CompiledConfig> = LazyLock::new(crate::config::test_config);

    fn make_process(pid: u32, name: &str, rss_kb: u64) -> Process {
        Process {
            pid: Pid(pid),
            name: name.to_string(),
            exe_basename: None,
            rss_kb: Kb(rss_kb),
            swap_kb: Kb(0),
            oom_score: 0,
            cgroup_path: None,
            cpu_pct: 0.0,
            majflt: 0,
            start: None,
            cmdline: String::new(),
        }
    }

    fn default_idle_cfg() -> IdleReclaimConfig {
        IdleReclaimConfig {
            max_swap_occupancy_pct: 60.0,
            idle_sec: 180,
            rss_min_mb: 50,
            reclaim_pct: 20,
            important_enabled: false,
            important_min_priority: 20,
            important_idle_sec: 300,
            important_pct: 10,
        }
    }

    fn proc_gen(pid: u32, start: u64) -> Process {
        let mut p = make_process(pid, "app", 100_000);
        p.start = Some(start);
        p
    }

    /// F2: a foreground interval wipes the accumulated background time.
    #[test]
    fn foreground_activity_resets_background_timers() {
        let mut r = make_pid_tracker(10, 290);
        let mut f = make_pid_tracker(10, 290);
        let mut gens = HashMap::new();
        let procs = [proc_gen(10, 1)];
        sync_trackers(&procs, None, &mut r, &mut f, &mut gens);
        assert!(r.contains_key(&Pid(10)), "background keeps its clock");
        sync_trackers(&procs, Some(Pid(10)), &mut r, &mut f, &mut gens);
        assert!(!r.contains_key(&Pid(10)) && !f.contains_key(&Pid(10)));
    }

    /// F2: a recycled PID (new start time, no empty scan between) inherits nothing.
    #[test]
    fn recycled_pid_does_not_inherit_a_timer() {
        let mut r = make_pid_tracker(10, 290);
        let mut f = make_pid_tracker(10, 290);
        let mut gens = HashMap::new();
        sync_trackers(&[proc_gen(10, 1)], None, &mut r, &mut f, &mut gens);
        assert!(r.contains_key(&Pid(10)));
        sync_trackers(&[proc_gen(10, 2)], None, &mut r, &mut f, &mut gens);
        assert!(!r.contains_key(&Pid(10)) && !f.contains_key(&Pid(10)));
        // Vanished processes are forgotten too.
        sync_trackers(&[], None, &mut r, &mut f, &mut gens);
        assert!(gens.is_empty());
    }

    /// C4: the hints name the groups the real pass will act on — never a frozen
    /// process, a spike victim, or any cgroup they share with other members.
    #[test]
    fn imminent_hints_exclude_held_processes_and_their_cgroups() {
        let mut cfg = crate::config::test_config();
        cfg.idle_reclaim_enabled = true;
        cfg.behavior.mode = mgd_common::settings::BehaviorMode::Observe;
        let mem = crate::monitor::meminfo::MemInfo {
            available_kb: Kb(8_000_000),
            total_kb: Kb(16_000_000),
            swap_free_kb: Kb(8_000_000),
            swap_total_kb: Kb(8_000_000),
        };
        let mut procs = Vec::new();
        for (pid, cg) in [
            (1, "/user.slice/a"),
            (2, "/user.slice/b"),
            (3, "/user.slice/b"),
        ] {
            let mut p = make_process(pid, "app", 200_000);
            p.cgroup_path = Some(cg.into());
            procs.push(p);
        }
        let mut tracker = HashMap::new();
        for pid in [1, 2, 3] {
            tracker.insert(Pid(pid), Instant::now() - Duration::from_secs(100_000));
        }
        let none = std::collections::HashSet::new();
        let all = imminent_cgroups(&cfg, &procs, None, &tracker, &mem, &none);
        assert!(
            all.iter().any(|c| c == "/user.slice/a") && all.iter().any(|c| c == "/user.slice/b"),
            "control: without held processes both groups are hinted: {all:?}"
        );
        // Process 3 is frozen: its cgroup is shared with 2, so neither is hinted.
        let held = std::collections::HashSet::from([Pid(3)]);
        let hinted = imminent_cgroups(&cfg, &procs, None, &tracker, &mem, &held);
        assert_eq!(hinted, vec!["/user.slice/a".to_string()]);
    }

    fn make_pid_tracker(pid: u32, secs_ago: u64) -> HashMap<Pid, Instant> {
        let mut m = HashMap::new();
        m.insert(Pid(pid), Instant::now() - Duration::from_secs(secs_ago));
        m
    }

    // ── select_idle_candidates ───────────────────────────────────────────────

    #[test]
    fn idle_reclaim_skips_foreground_pid() {
        let p = make_process(1234, "firefox", 200_000);
        let r = select_idle_candidates(
            &[&p],
            Some(Pid(1234)),
            &make_pid_tracker(1234, 300),
            10.0,
            &default_idle_cfg(),
            &CFG,
        );
        assert!(r.is_empty());
    }

    #[test]
    fn idle_reclaim_skips_rss_below_minimum() {
        let p = make_process(5678, "app", 40 * 1024); // 40 MB < 50 MB min
        let r = select_idle_candidates(
            &[&p],
            None,
            &make_pid_tracker(5678, 300),
            10.0,
            &default_idle_cfg(),
            &CFG,
        );
        assert!(r.is_empty());
    }

    #[test]
    fn idle_reclaim_skips_swap_saturated() {
        let p = make_process(5678, "app", 200_000);
        let r = select_idle_candidates(
            &[&p],
            None,
            &make_pid_tracker(5678, 300),
            61.0,
            &default_idle_cfg(),
            &CFG,
        );
        assert!(r.is_empty());
    }

    #[test]
    fn idle_reclaim_skips_not_yet_idle() {
        let p = make_process(5678, "app", 200_000);
        let r = select_idle_candidates(
            &[&p],
            None,
            &make_pid_tracker(5678, 100),
            10.0,
            &default_idle_cfg(),
            &CFG,
        );
        assert!(r.is_empty());
    }

    #[test]
    fn idle_reclaim_skips_not_in_tracker() {
        let p = make_process(5678, "app", 200_000);
        let r = select_idle_candidates(
            &[&p],
            None,
            &HashMap::<Pid, Instant>::new(),
            10.0,
            &default_idle_cfg(),
            &CFG,
        );
        assert!(r.is_empty());
    }

    #[test]
    fn idle_reclaim_selects_eligible() {
        let p = make_process(5678, "app", 200_000);
        let r = select_idle_candidates(
            &[&p],
            None,
            &make_pid_tracker(5678, 300),
            10.0,
            &default_idle_cfg(),
            &CFG,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0, Pid(5678));
        assert_eq!(r[0].1, 40_000 * 1024); // 20% of 200_000 KB * 1024
    }

    #[test]
    fn idle_candidates_count_distinct_targets() {
        let mut tracker = HashMap::new();
        let procs: Vec<_> = (1..=4)
            .map(|i| {
                tracker.insert(Pid(i), Instant::now() - Duration::from_secs(400));
                let mut p = make_process(i, "fixture", 200_000);
                p.cgroup_path = Some(format!("/group{}", i.max(2)));
                p
            })
            .collect();
        let refs: Vec<_> = procs.iter().collect();
        let candidates =
            select_idle_candidates(&refs, None, &tracker, 10., &default_idle_cfg(), &CFG);
        assert_eq!(
            candidates.iter().map(|v| v.0.0).collect::<Vec<_>>(),
            [1, 3, 4]
        );
    }
    #[test]
    fn idle_reclaim_selects_multiple() {
        let p1 = make_process(100, "app_a", 100_000);
        let p2 = make_process(200, "app_b", 150_000);
        let mut tracker = make_pid_tracker(100, 300);
        tracker.insert(Pid(200), Instant::now() - Duration::from_secs(250));
        let r = select_idle_candidates(
            &[&p1, &p2],
            None,
            &tracker,
            10.0,
            &IdleReclaimConfig {
                max_swap_occupancy_pct: 60.0,
                idle_sec: 180,
                rss_min_mb: 50,
                reclaim_pct: 10,
                important_enabled: false,
                important_min_priority: 20,
                important_idle_sec: 300,
                important_pct: 10,
            },
            &CFG,
        );
        assert_eq!(r.len(), 2);
        let pids: Vec<Pid> = r.iter().map(|(pid, _)| *pid).collect();
        assert!(pids.contains(&Pid(100)));
        assert!(pids.contains(&Pid(200)));
    }
}
