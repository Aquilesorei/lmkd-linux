mod cache_drop;
pub(crate) mod calm_swap;
mod cgroup_guard;
mod compact_zram;
mod cycle_watch;
mod early_reclaim;
mod execute;
mod gates;
mod idle_reclaim;
mod leak;
mod reclaim_primitive;
pub(crate) mod reclaim_worker;
mod scoring;
pub(crate) use scoring::headroom_spares;
mod spike;

pub(crate) use gates::feature_gates;

use mgd_common::types::{Kb, Pid};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::config::CompiledConfig;
use crate::engine::decision::{get_priority, plan_with_frozen};
use crate::executor::registry::{CheckpointRegistry, FrozenRegistry};
use crate::monitor;
use crate::monitor::meminfo::MemInfo;
use crate::monitor::process::Process;
use crate::monitor::psi::PressureLevel;
use mgd_common::logger::{LogAction, Logger};

use idle_reclaim::idle_timeout_reclaim;
use scoring::{ScoreTracker, StateMachine};

/// Frozen + spike-victim PIDs (optionally + the spikes themselves) to exclude from
/// `plan()`/candidate lists — their RSS is already accounted for or off-limits.
fn excluded_pids(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    spike_tracker: &crate::spike_mode::SpikeTracker,
    include_spike_pids: bool,
) -> HashSet<Pid> {
    let base = frozen
        .lock()
        .unwrap()
        .frozen_pids()
        .into_iter()
        .chain(spike_tracker.victim_pids());
    if include_spike_pids {
        base.chain(spike_tracker.spike_pids()).collect()
    } else {
        base.collect()
    }
}

#[allow(clippy::too_many_arguments)]
fn try_elevate_scheduler_priority() {
    if crate::policy::observing() {
        return;
    }
    use mgd_common::output::locked_print;
    unsafe {
        let param = libc::sched_param { sched_priority: 20 };
        // Set policy to SCHED_RR (Real-Time Round Robin) with priority 20
        if libc::sched_setscheduler(0, libc::SCHED_RR, &param) == 0 {
            locked_print("[responder] Evictor thread set to SCHED_RR (priority 20)");
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EPERM) {
                // If unprivileged and CAP_SYS_NICE is missing, fall back to setting highest normal priority (nice -20)
                if libc::setpriority(libc::PRIO_PROCESS, 0, -20) == 0 {
                    locked_print(
                        "[responder] Set scheduler priority to nice -20 (highest normal priority)",
                    );
                } else {
                    locked_print(
                        "[responder] Running with standard priority (CAP_SYS_NICE missing for RT/Nice elevation)",
                    );
                }
            } else {
                mgd_common::sync_print!(
                    "[responder] Warning: failed to set scheduler policy: {}",
                    err
                );
            }
        }
    }
}

/// Back to ordinary scheduling, for a thread the evictor starts: it inherits the
/// evictor's priority, and bulk work must not compete with the desktop at that level.
fn leave_realtime() {
    // SAFETY: plain syscalls on the calling thread; lowering is always allowed.
    unsafe {
        let param = libc::sched_param { sched_priority: 0 };
        libc::sched_setscheduler(0, libc::SCHED_OTHER, &param);
        libc::setpriority(libc::PRIO_PROCESS, 0, 0);
    }
}

/// E1: true when the lightweight swap gate says the quiet-wait shortcut must not
/// be taken. Unreadable meminfo does not open the gate (it is "unknown").
fn swap_gate_open() -> bool {
    crate::monitor::meminfo::try_read_meminfo().is_some_and(|m| scoring::swap_gate_trips(&m))
}

/// Record one metrics sample if due (see `metrics::Sampler::tick`).
fn sample(
    sampler: &mut crate::metrics::Sampler,
    level: PressureLevel,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    throttle_snapshot: &Arc<Mutex<HashMap<String, crate::throttle::ThrottledState>>>,
) {
    let cfg = crate::config::get();
    sampler.tick(level, &cfg, || crate::metrics::Inputs {
        frozen: frozen.lock().unwrap().count(),
        checkpointed: checkpointed.lock().unwrap().count(),
        throttled: throttle_snapshot
            .lock()
            .unwrap()
            .values()
            .filter(|s| **s != crate::throttle::ThrottledState::None)
            .count(),
        policy_mode: cfg.policy_mode.as_str(),
    });
}

/// The former 5 s cycle sleep, in 1 s slices so the sampler can run at 1 Hz.
fn sleep_sampling(
    sampler: &mut crate::metrics::Sampler,
    level: PressureLevel,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    throttle_snapshot: &Arc<Mutex<HashMap<String, crate::throttle::ThrottledState>>>,
) {
    for _ in 0..5 {
        crate::lifecycle::interruptible_sleep(Duration::from_secs(1));
        if crate::lifecycle::should_shutdown() {
            return;
        }
        sample(sampler, level, frozen, checkpointed, throttle_snapshot);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    frozen: Arc<Mutex<FrozenRegistry>>,
    checkpointed: Arc<Mutex<CheckpointRegistry>>,
    log: Arc<Logger>,
    recovery_wake: Arc<(Mutex<bool>, Condvar)>,
    reclaim_wake: Arc<(Mutex<bool>, Condvar)>,
    calibrator: Arc<Mutex<crate::engine::calibrate::Calibrator>>,
    throttle_snapshot: Arc<Mutex<HashMap<String, crate::throttle::ThrottledState>>>,
    event_log: crate::events::EventLog,
    spike_snapshot: Arc<Mutex<crate::spike_mode::SpikeSnapshot>>,
    leak_snapshot: Arc<Mutex<crate::leak_guard::LeakSnapshot>>,
    spike_release_requests: Arc<Mutex<Vec<Pid>>>,
) {
    try_elevate_scheduler_priority();

    mgd_common::sync_print!(
        "[responder] PSI source: {}",
        monitor::psi::pressure_source()
    );

    let mut psi_elevated_pct = crate::config::get().psi.elevated_pct;
    let mut psi_subprocess = monitor::psi::PsiSubprocess::new(psi_elevated_pct);
    let mut psi_trigger = if psi_subprocess.is_none() {
        monitor::psi::PsiTrigger::new(psi_elevated_pct).ok()
    } else {
        None
    };
    if psi_subprocess.is_some() {
        mgd_common::sync_print!(
            "[responder] PSI kernel trigger armed via mgd-psi-trigger (zero-CPU idle)."
        );
    } else if let Some(t) = &psi_trigger {
        mgd_common::sync_print!(
            "[responder] PSI epoll trigger registered on {} (zero-CPU idle).",
            t.source
        );
    } else {
        mgd_common::sync_print!(
            "[responder] PSI kernel trigger unavailable (mgd-psi-trigger not found or cap_perfmon absent; cgroup file not writable) — 5s polling."
        );
    }

    let mut last_level = PressureLevel::Normal;
    let mut sampler = crate::metrics::Sampler::new();
    let mut score_tracker = ScoreTracker::new();
    let mut state_machine = StateMachine::new();
    let mut calm_cycles = 0u32;
    let mut throttle = crate::throttle::ThrottleManager::new();
    let mut idle_reclaim_pid_tracker: HashMap<Pid, std::time::Instant> = HashMap::new();
    let mut idle_freeze_pid_tracker: HashMap<Pid, std::time::Instant> = HashMap::new();
    let mut last_idle_reclaim_check = std::time::Instant::now();
    let mut last_swap_top: Option<std::time::Instant> = None;
    let mut calm_swap_tracker = calm_swap::Tracker::default();
    let mut last_active_pid = None;
    let mut recently_killed_cgroups: HashMap<String, std::time::Instant> = HashMap::new();
    let mut sustained_critical_swap_start: Option<std::time::Instant> = None;
    let mut memcap = crate::throttle::MemCapManager::new();
    let mut sustained_emergency_start: Option<std::time::Instant> = None;
    let mut hibernate_triggered = false;
    let mut spike_tracker = crate::spike_mode::SpikeTracker::new();
    spike_tracker.adopt_startup_unresolved();
    let mut leak_tracker = crate::leak_guard::LeakTracker::new();

    loop {
        if crate::lifecycle::should_shutdown() {
            throttle.restore_all();
            memcap.restore_all();
            for cg in spike_tracker.throttled_cgroup_paths() {
                crate::throttle::restore_cpu_weight(&cg);
            }
            // Candidates that exited while throttled, then anything still owned.
            for cg in spike_tracker.take_pending_restores() {
                crate::throttle::restore_cpu_weight(&cg);
            }
            crate::throttle::restore_every_owned();
            // Rescue sweep (intentionally not memory-gated: nothing may stay
            // stopped behind an exiting daemon). A record leaves the file only after
            // its resume was verified; failures stay owned for the next start.
            let pids: Vec<Pid> = spike_tracker.all_victims().map(|v| v.pid).collect();
            for v in spike_tracker.release_requested(&pids) {
                if !spike::release_victim(&v).success {
                    spike_tracker.record_victim_frozen(v);
                }
            }
            // Wake maintenance so it exits immediately instead of blocking up to 60s.
            let (lock, cvar) = &*reclaim_wake;
            if let Ok(_g) = lock.lock() {
                cvar.notify_all();
            }
            return;
        }

        if crate::lifecycle::should_reload() {
            match crate::config::reload() {
                Ok(()) => crate::plugin_server::broadcast_config_reload(),
                Err(e) => {
                    mgd_common::sync_eprint!("[config] {e}");
                    crate::notify::config_problem(
                        "mgd kept its previous configuration",
                        format!("The new one was refused: {e}"),
                    );
                }
            }
        }

        let cfg_generation = crate::config::generation();
        let cfg = crate::config::get();

        if (cfg.psi.elevated_pct - psi_elevated_pct).abs() > 0.001 {
            psi_elevated_pct = cfg.psi.elevated_pct;
            psi_subprocess = monitor::psi::PsiSubprocess::new(psi_elevated_pct);
            psi_trigger = if psi_subprocess.is_none() {
                monitor::psi::PsiTrigger::new(psi_elevated_pct).ok()
            } else {
                None
            };
            if psi_subprocess.is_some() {
                mgd_common::sync_print!(
                    "[responder] PSI trigger respawned at elevated_pct={:.1}%.",
                    psi_elevated_pct
                );
            }
        }

        if last_level == PressureLevel::Normal {
            let helper_died = if let Some(sub) = &psi_subprocess {
                // 5s in 1s slices so shutdown is noticed within a second.
                let mut slices = 0;
                let waited = loop {
                    let w = sub.wait(1000);
                    sample(
                        &mut sampler,
                        last_level,
                        &frozen,
                        &checkpointed,
                        &throttle_snapshot,
                    );
                    slices += 1;
                    if !matches!(w, monitor::psi::WaitResult::Timeout)
                        || slices >= 5
                        || crate::lifecycle::should_shutdown()
                    {
                        break w;
                    }
                };
                if crate::lifecycle::should_shutdown() {
                    continue;
                }
                match waited {
                    monitor::psi::WaitResult::Event => false,
                    monitor::psi::WaitResult::Timeout => {
                        // Quiet triggers must not hide exhausted swap: the gate sends
                        // the cycle down the full path, where the overrides live.
                        if !swap_gate_open() {
                            let manual: Vec<Pid> =
                                std::mem::take(&mut *spike_release_requests.lock().unwrap());
                            let _watch = cycle_watch::CycleWatch::start("idle cycle");
                            idle_timeout_reclaim(
                                &cfg,
                                &frozen,
                                &mut spike_tracker,
                                &spike_snapshot,
                                &log,
                                &mut idle_reclaim_pid_tracker,
                                &mut idle_freeze_pid_tracker,
                                &mut last_idle_reclaim_check,
                                &manual,
                            );
                            continue; // no pressure event → skip full cycle
                        }
                        false
                    }
                    monitor::psi::WaitResult::HelperDied => true,
                }
            } else if let Some(trigger) = &psi_trigger {
                let mut slices = 0;
                let fired = loop {
                    let hit = trigger.wait(1000);
                    sample(
                        &mut sampler,
                        last_level,
                        &frozen,
                        &checkpointed,
                        &throttle_snapshot,
                    );
                    slices += 1;
                    if hit || slices >= 5 || crate::lifecycle::should_shutdown() {
                        break hit;
                    }
                };
                if crate::lifecycle::should_shutdown() {
                    continue;
                }
                if !fired && !swap_gate_open() {
                    let manual: Vec<Pid> =
                        std::mem::take(&mut *spike_release_requests.lock().unwrap());
                    let _watch = cycle_watch::CycleWatch::start("idle cycle");
                    idle_timeout_reclaim(
                        &cfg,
                        &frozen,
                        &mut spike_tracker,
                        &spike_snapshot,
                        &log,
                        &mut idle_reclaim_pid_tracker,
                        &mut idle_freeze_pid_tracker,
                        &mut last_idle_reclaim_check,
                        &manual,
                    );
                    continue;
                }
                false
            } else {
                sleep_sampling(
                    &mut sampler,
                    last_level,
                    &frozen,
                    &checkpointed,
                    &throttle_snapshot,
                );
                false
            };
            if helper_died {
                if crate::lifecycle::should_shutdown() {
                    continue;
                }
                mgd_common::sync_print!("[psi] mgd-psi-trigger exited — attempting respawn");
                psi_subprocess = monitor::psi::PsiSubprocess::new(psi_elevated_pct);
                if psi_subprocess.is_none() && psi_trigger.is_none() {
                    psi_trigger = monitor::psi::PsiTrigger::new(psi_elevated_pct).ok();
                    if let Some(t) = &psi_trigger {
                        mgd_common::sync_print!(
                            "[psi] subprocess respawn failed — fell back to epoll trigger on {}",
                            t.source
                        );
                    }
                }
            }
        } else {
            // When Elevated or higher, poll actively so we can monitor recovery
            // or escalate if pressure rises further. 1 s slices feed the metrics sampler.
            sleep_sampling(
                &mut sampler,
                last_level,
                &frozen,
                &checkpointed,
                &throttle_snapshot,
            );
        }

        // Shutdown may have been requested while waiting: no further intervention
        // cycle once it is (the loop top performs the restoration work).
        if crate::lifecycle::should_shutdown() {
            continue;
        }

        // The wait above can last seconds. A reload acknowledged meanwhile (new
        // protections, thresholds) must govern this cycle, not the snapshot taken
        // before the wait.
        let cfg = if crate::config::generation() != cfg_generation {
            crate::config::get()
        } else {
            cfg
        };

        let mut watch = cycle_watch::CycleWatch::start("readings");
        let pressure = match monitor::psi::read_pressure() {
            Ok(p) => p,
            Err(e) => {
                drop(watch);
                mgd_common::sync_print!("[responder] PSI error: {e}");
                crate::lifecycle::interruptible_sleep(Duration::from_secs(5));
                continue;
            }
        };

        // An unreadable or incomplete /proc/meminfo is "unknown", not "zero free
        // memory / exhausted swap": skip the cycle rather than act on it.
        let Some(meminfo) = crate::monitor::meminfo::try_read_meminfo() else {
            drop(watch);
            mgd_common::sync_print!("[responder] /proc/meminfo incomplete — cycle skipped");
            crate::lifecycle::interruptible_sleep(Duration::from_secs(5));
            continue;
        };
        crate::notify::Reading::set_cycle(meminfo.available_kb, pressure.some_avg10);
        let now = std::time::Instant::now();
        let vm = std::fs::read_to_string("/proc/vmstat").unwrap_or_default();
        let score = score_tracker.update(pressure.some_avg10, &meminfo, now, &vm);

        let target_state = scoring::target_state_for(
            score.p_score,
            score.trend,
            pressure.some_avg10,
            score.swap_io_kbs,
        );
        if state_machine.advance(target_state, score.trend) {
            mgd_common::sync_print!(
                "[controller] Instant escalation triggered due to rapid pressure spike (trend: {:.3})",
                score.trend
            );
        }

        let mut effective_level = state_machine.current.to_pressure_level();

        let swap_used_pct = meminfo.swap_used_pct();

        let calm_swap_step = calm_swap_tracker.step(
            calm_swap::holds(
                pressure.some_avg10,
                &meminfo,
                cfg.target_available_pct,
                Kb(0),
            ),
            score.swap_io_kbs,
        );
        let calm_swap_active = cfg.calm_swap_enabled && calm_swap_tracker.active();

        // Lifted by the calm-swap rule: neither the forced level nor the kill
        // shortcut for expendable processes applies.
        let swap_exhausted =
            meminfo.swap_total_kb.0 > 0 && swap_used_pct >= 95.0 && !calm_swap_active;

        let prev_effective = effective_level;
        let prev_sustained = sustained_critical_swap_start;
        (effective_level, sustained_critical_swap_start) = if calm_swap_active {
            (effective_level, None)
        } else {
            scoring::apply_swap_overrides(
                effective_level,
                swap_used_pct,
                meminfo.swap_total_kb,
                sustained_critical_swap_start,
                now,
            )
        };
        if swap_exhausted
            && effective_level >= PressureLevel::Critical
            && prev_effective < PressureLevel::Critical
        {
            mgd_common::sync_print!(
                "[controller] Swap exhausted ({:.1}% used) — forcing effective pressure to CRITICAL to trigger eviction",
                swap_used_pct
            );
        }
        if effective_level >= PressureLevel::Emergency && prev_effective < PressureLevel::Emergency
        {
            if let Some(start) = sustained_critical_swap_start.or(prev_sustained) {
                let elapsed = now.duration_since(start).as_secs();
                mgd_common::sync_print!(
                    "[controller] Sustained Critical pressure with exhausted swap (>=98% used for {}s) — escalating to EMERGENCY to evict HIGH-tier candidates",
                    elapsed
                );
            } else {
                mgd_common::sync_print!(
                    "[controller] Escalating to EMERGENCY (composite pressure score threshold exceeded: score={:.2})",
                    score.p_score
                );
            }
        }

        last_level = effective_level;
        calm_cycles = if target_state == scoring::ControlState::Calm {
            calm_cycles.saturating_add(1)
        } else {
            0
        };
        crate::pressure_state::publish(effective_level, calm_cycles, calm_swap_active);
        // Every effective transition reaches plugins — including the return to
        // Normal, which the Normal fast-path below would otherwise skip (G4).
        crate::plugin_server::broadcast_pressure(effective_level.as_str());

        // Hibernate last-resort: if Emergency sustained beyond threshold (disabled by default)
        if effective_level >= PressureLevel::Emergency {
            let start = sustained_emergency_start.get_or_insert(now);
            let threshold = cfg.emergency_hibernate_after_sec;
            if !hibernate_triggered
                && threshold > 0
                && now.duration_since(*start).as_secs() >= threshold
            {
                hibernate_triggered = true;
                if cfg.policy_mode == crate::policy::Mode::Observe {
                    crate::policy::record(
                        &log,
                        Pid::NONE,
                        "system",
                        "system hibernate",
                        &format!("Emergency pressure sustained {threshold}s"),
                    );
                } else if let Err(e) = hibernate_system() {
                    mgd_common::sync_eprint!("[hibernate] {e}");
                }
            }
        } else {
            sustained_emergency_start = None;
        }

        {
            let frozen_n = frozen.lock().unwrap().count();
            let checkpointed_n = checkpointed.lock().unwrap().count();
            let acting = frozen_n > 0
                || checkpointed_n > 0
                || !spike_tracker.victim_pids().is_empty()
                || !recently_killed_cgroups.is_empty();
            if acting {
                crate::pressure_state::note_intervention();
            }
            // Elapsed time between feeders (not a nominal 5s) keeps this and the
            // maintenance sampler from counting the same interval twice.
            calibrator.lock().unwrap().observe_elapsed(
                pressure.some_avg10,
                pressure.full_avg10,
                acting || crate::pressure_state::recently_intervened(),
                std::time::Instant::now(),
            );
        }

        watch.phase("process scan");
        let mut procs = monitor::process::list_processes();
        // Reuse this scan for the foreground-group membership (no extra /proc walk).
        crate::app_recovery::refresh_members(&procs);

        // Background CPU Throttling and Idle cgroup reclaim manager
        let active_pid = crate::plugin_server::get_active_foreground_pid();
        let now_inst = std::time::Instant::now();
        let idle_reclaim_interval_elapsed =
            now_inst.duration_since(last_idle_reclaim_check).as_secs()
                >= cfg.idle_reclaim_global_cooldown_sec;
        // Sampling lookahead: hint groups one cycle before the interval elapses so
        // the baseline predates the write (see behavior::HINT_LOOKAHEAD_SECS).
        let hint_window = now_inst.duration_since(last_idle_reclaim_check).as_secs()
            + crate::behavior::HINT_LOOKAHEAD_SECS
            >= cfg.idle_reclaim_global_cooldown_sec;
        // Hint only at Normal pressure: under pressure the evictor owns actions
        // and the sampling budget stays with the working-set groups.
        // A saturated behavior worker means the hints would be dropped: skip the work.
        let imminent = if effective_level == PressureLevel::Normal
            && hint_window
            && crate::behavior::ready()
        {
            let held = excluded_pids(&frozen, &spike_tracker, true);
            idle_reclaim::imminent_cgroups(
                &cfg,
                &procs,
                active_pid,
                &idle_reclaim_pid_tracker,
                &meminfo,
                &held,
            )
        } else {
            Vec::new()
        };
        // Critical/Emergency: the responder's whole budget belongs to eviction;
        // behaviour telemetry (extra /proc reads, allocations) waits.
        if effective_level < PressureLevel::Critical {
            crate::behavior::submit(
                cfg.behavior,
                &procs,
                active_pid,
                effective_level != PressureLevel::Normal,
                crate::behavior::SystemView {
                    pressure: &pressure,
                    vm: &vm,
                    mem: &meminfo,
                },
                imminent,
            );
        }
        // Foreground / PID-reuse housekeeping runs every cycle, independent of the
        // global idle-reclaim cooldown below.
        idle_reclaim::sync_idle_trackers(
            &procs,
            active_pid,
            &mut idle_reclaim_pid_tracker,
            &mut idle_freeze_pid_tracker,
        );
        let active_pid_changed = active_pid != last_active_pid;
        watch.phase("throttle and idle reclaim");

        if active_pid_changed || idle_reclaim_interval_elapsed {
            last_active_pid = active_pid;
            if idle_reclaim_interval_elapsed {
                last_idle_reclaim_check = now_inst;
            }

            // Unfreeze idle-frozen process when it becomes the active window
            if cfg.policy_mode == crate::policy::Mode::Apply
                && active_pid_changed
                && let Some(apid) = active_pid
            {
                // Exclusive claim (never Manual): the plugin handler or the recovery
                // thread may be resuming the same stop concurrently.
                let (name, claim) = {
                    let mut reg = frozen.lock().unwrap();
                    if reg.is_frozen(apid) {
                        let st = reg.start_time(apid);
                        let name = reg.name(apid).to_string();
                        (name, reg.begin_resume(apid, st, None, false))
                    } else {
                        (String::new(), None)
                    }
                };
                if let Some(claim) = claim {
                    let r = crate::executor::freezer::unfreeze_checked(apid, claim.start);
                    frozen.lock().unwrap().finish_resume(&claim, r.success);
                    if r.success {
                        mgd_common::sync_print!(
                            "[idle-freeze] Unfroze {} (PID {}) on focus",
                            name,
                            apid
                        );
                        if let Some(p) = procs.iter().find(|p| p.pid == apid) {
                            crate::notify::post(crate::notify::Event::Resumed(
                                crate::notify::App::of(p),
                            ));
                        }
                    } else {
                        mgd_common::sync_print!(
                            "[idle-freeze] Unfreeze on focus failed for PID {} ({}): {:?}",
                            apid,
                            name,
                            r.error
                        );
                    }
                }
            }

            let frozen_set = excluded_pids(&frozen, &spike_tracker, false);
            let plan_procs: Vec<&Process> = procs
                .iter()
                .filter(|p| !frozen_set.contains(&p.pid))
                .collect();

            throttle.update(
                &plan_procs,
                active_pid,
                effective_level >= PressureLevel::Elevated,
                pressure.some_avg10,
                &cfg,
            );
            *throttle_snapshot.lock().unwrap() = throttle.snapshot();

            memcap.update(&plan_procs, active_pid, &effective_level, &cfg);

            // A foreground change alone must not open the global idle-reclaim gate.
            if effective_level == PressureLevel::Normal
                && cfg.idle_reclaim_enabled
                && idle_reclaim_interval_elapsed
            {
                idle_reclaim::check_idle_process_reclaim(
                    &cfg,
                    &plan_procs,
                    active_pid,
                    &mut idle_reclaim_pid_tracker,
                    &mut idle_freeze_pid_tracker,
                    &frozen,
                    &log,
                );
            }
        }

        if effective_level < PressureLevel::High {
            memcap.restore_all();
        }

        watch.phase("spike and leak guard");
        let manual_release: Vec<Pid> = std::mem::take(&mut *spike_release_requests.lock().unwrap());
        spike::run_spike_cycle(
            &cfg,
            &mut spike_tracker,
            &frozen,
            &log,
            meminfo.available_kb,
            &spike_snapshot,
            &procs,
            &manual_release,
            calm_swap_active,
        );

        leak::run_leak_guard_cycle(
            &cfg,
            &mut leak_tracker,
            &log,
            &event_log,
            &leak_snapshot,
            &procs,
        );

        if calm_swap_step != calm_swap::Step::Quiet {
            let entries = frozen.lock().unwrap().entries(usize::MAX);
            let order = calm_swap::resume_order(entries, &|pid| {
                procs
                    .iter()
                    .find(|p| p.pid == pid)
                    .map_or(Kb(0), |p| p.swap_kb)
            });
            let state = format!(
                "swap={swap_used_pct:.0}% psi={:.1}% avail={:.0}% swap_io={:.0}KB/s",
                pressure.some_avg10,
                meminfo.available_kb.0 as f64 * 100.0 / meminfo.total_kb.0.max(1) as f64,
                score.swap_io_kbs,
            );
            if let Some(line) =
                calm_swap::describe(&calm_swap_step, cfg.calm_swap_enabled, &state, &order)
            {
                mgd_common::sync_print!("[calm-swap] {line}");
                log.log_system(LogAction::CalmSwap, "calm_swap", 0.0, &line);
            }
        }

        // Before the Normal return: a full swap is worth explaining at any level.
        if last_swap_top.is_none_or(|t| t.elapsed().as_secs() >= SWAP_TOP_INTERVAL_SECS) {
            last_swap_top = Some(std::time::Instant::now());
            let used = Kb(meminfo
                .swap_total_kb
                .0
                .saturating_sub(meminfo.swap_free_kb.0));
            let line = {
                let reg = frozen.lock().unwrap();
                swap_top(&procs, used, &|pid| reg.is_frozen(pid))
            };
            log.log_system(LogAction::SwapTop, "swap", 0.0, &line);
        }

        if effective_level == PressureLevel::Normal {
            continue;
        }

        watch.phase("status and zram compaction");
        procs.sort_by_key(|p| std::cmp::Reverse(p.rss_kb));

        print_status(&pressure, &effective_level, &procs, &meminfo, &frozen, &cfg);

        // Emergency fast path: optional housekeeping (zram compaction, page-cache
        // drop) never delays the eviction that the emergency is waiting for.
        let emergency = effective_level >= PressureLevel::Emergency;
        if !emergency {
            compact_zram::compact_zram(&effective_level, &log, &cfg);
        }

        let now_inst = std::time::Instant::now();
        recently_killed_cgroups.retain(|_, time| now_inst.duration_since(*time).as_secs() < 45);

        // Frozen + victim PIDs, plus only the QUALIFIED spikes (none in Emergency).
        let mut frozen_set = excluded_pids(&frozen, &spike_tracker, false);
        frozen_set
            .extend(spike_tracker.eviction_shield(effective_level >= PressureLevel::Emergency));
        let plan_procs: Vec<&Process> = procs
            .iter()
            .filter(|p| !frozen_set.contains(&p.pid))
            .filter(|p| {
                if let Some(ref cgroup_path) = p.cgroup_path
                    && recently_killed_cgroups.contains_key(cgroup_path)
                {
                    return false; // Skip recently targeted cgroup
                }
                true
            })
            .collect();

        let active_pid = crate::plugin_server::get_active_foreground_pid();
        watch.phase("early reclaim");
        early_reclaim::check_early_process_reclaim(
            &effective_level,
            &plan_procs,
            active_pid,
            &log,
            &cfg,
        );
        watch.phase("cache drop");
        if !emergency {
            cache_drop::check_cache_drop(&effective_level, &log, &cfg);
        }

        watch.phase("plan and actions");
        let frozen_rss_kb = Kb(procs
            .iter()
            .filter(|p| frozen_set.contains(&p.pid))
            .map(|p| p.rss_kb.0)
            .sum());
        let mut decisions = plan_with_frozen(
            &effective_level,
            &plan_procs,
            // What the reclaim in progress will free is not missing any more.
            meminfo.available_kb + reclaim_worker::credit(effective_level),
            meminfo.total_kb,
            swap_exhausted,
            &cfg,
            frozen_rss_kb,
        );
        scoring::drop_freezes_when_calm(effective_level, target_state, &mut decisions);
        if calm_swap_active {
            // RAM is above the target, so the plan is empty already; keep it explicit.
            decisions.clear();
        }
        scoring::drop_kills_with_headroom(
            pressure.some_avg10,
            meminfo.available_kb,
            meminfo.total_kb,
            &mut decisions,
        );
        if decisions.is_empty() {
            mgd_common::sync_print!("✓ No action needed.");
        } else {
            let destructive_count = execute::execute_plan(
                &decisions,
                &plan_procs,
                &frozen,
                &checkpointed,
                &log,
                &event_log,
                &mut recently_killed_cgroups,
                &mut crate::executor::RealSink,
                cfg.policy_mode,
            );
            // Ring the doorbell — recovery thread may have new work.
            let (lock, cvar) = &*recovery_wake;
            *lock.lock().unwrap() = true;
            cvar.notify_one();

            if destructive_count > 0 {
                let (lock, cvar) = &*reclaim_wake;
                *lock.lock().unwrap() = true;
                cvar.notify_one();
            }
        }

        {
            let frozen_n = frozen.lock().unwrap().count();
            let throttled_n = throttle_snapshot
                .lock()
                .unwrap()
                .values()
                .filter(|s| **s != crate::throttle::ThrottledState::None)
                .count();
            let attribution = format!(
                "psi={:.1}% swap={:.0}% gpu={:.1}% swap_io={:.0}KB/s score={:.2} trend={:+.3} state={:?} level={} | frozen={} throttled={} memcap={} spike={}/{} decisions={}",
                pressure.some_avg10,
                swap_used_pct,
                score.gpu_val * 100.0,
                score.swap_io_kbs,
                score.p_score,
                score.trend,
                state_machine.current,
                effective_level,
                frozen_n,
                throttled_n,
                memcap.capped_count(),
                spike_tracker.spike_pids().len(),
                spike_tracker.victim_pids().len(),
                decisions.len(),
            );
            mgd_common::sync_print!("[cycle] {attribution}");
            log.log_system(
                LogAction::Cycle,
                "cycle",
                meminfo.available_kb.mib(),
                &attribution,
            );
        }
    }
}

/// At most one `SWAP_TOP` line per minute: cold swap moves slowly.
const SWAP_TOP_INTERVAL_SECS: u64 = 60;

/// The ten largest swap holders. `other` is the used swap no scanned process
/// accounts for: other users, system services, tmpfs and shared memory.
fn swap_top(procs: &[monitor::process::Process], used: Kb, frozen: &dyn Fn(Pid) -> bool) -> String {
    let listed: u64 = procs.iter().map(|p| p.swap_kb.0).sum();
    let mut top: Vec<_> = procs.iter().filter(|p| p.swap_kb.0 > 0).collect();
    top.sort_by_key(|p| std::cmp::Reverse(p.swap_kb.0));
    let mut out = format!(
        "used={:.0}MB listed={:.0}MB other={:.0}MB |",
        used.mib(),
        Kb(listed).mib(),
        Kb(used.0.saturating_sub(listed)).mib(),
    );
    for p in top.into_iter().take(10) {
        out += &format!(
            " {}({})={:.0}MB{}",
            p.name,
            p.pid,
            p.swap_kb.mib(),
            if frozen(p.pid) { "*frozen" } else { "" },
        );
    }
    out
}

pub(crate) fn hibernate_system() -> std::io::Result<()> {
    crate::policy::require_apply("system hibernate")?;
    std::process::Command::new(mgd_common::util::system_program("systemctl"))
        .arg("hibernate")
        .spawn()?;
    Ok(())
}

fn print_status(
    pressure: &monitor::psi::MemoryPressure,
    effective_level: &PressureLevel,
    procs: &[monitor::process::Process],
    meminfo: &MemInfo,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    cfg: &CompiledConfig,
) {
    let (total_rss, _) = procs.iter().fold((Kb(0), Kb(0)), |(r, s), p| {
        (r.saturating_add(p.rss_kb), s.saturating_add(p.swap_kb))
    });
    let frozen_count = frozen.lock().unwrap().count();

    mgd_common::sync_print!(
        "\n[responder] [{effective_level}] some avg10={:.2}% | RAM {:.0}/{:.0}MB | Swap {:.0}% | Avail {:.0}MB | Procs {} | Frozen {}",
        pressure.some_avg10,
        total_rss.mib(),
        meminfo.total_kb.mib(),
        meminfo.swap_used_pct(),
        meminfo.available_kb.mib(),
        procs.len(),
        frozen_count,
    );

    mgd_common::sync_print!(
        "{:<8} {:<22} {:>8} {:>8} {:>5}  PRI",
        "PID",
        "NAME",
        "RSS(MB)",
        "SWP(MB)",
        "OOM"
    );
    mgd_common::sync_print!("{}", "-".repeat(65));
    let reg = frozen.lock().unwrap();
    for p in procs.iter().take(10) {
        let marker = if reg.is_frozen(p.pid) { " ❄" } else { "" };
        mgd_common::sync_print!(
            "{:<8} {:<22} {:>8.1} {:>8.1} {:>5}  {}{}",
            p.pid,
            p.name,
            p.rss_kb.mib(),
            p.swap_kb.mib(),
            p.oom_score,
            get_priority(&p.name, p.exe_basename.as_deref(), cfg),
            marker,
        );
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn swap_top_lists_the_ten_largest_holders_and_the_unattributed_rest() {
        use mgd_common::types::{Kb, Pid};
        let proc = |pid: u32, swap_mb: u64| crate::monitor::process::Process {
            pid: Pid(pid),
            name: format!("p{pid}"),
            exe_basename: None,
            rss_kb: Kb(1),
            swap_kb: Kb(swap_mb * 1024),
            oom_score: 0,
            cgroup_path: None,
            cpu_pct: 0.0,
            majflt: 0,
            start: Some(1),
            cmdline: String::new(),
        };
        // PIDs 1..=12 hold 0..=11 MB: p1 has none, p2 is the eleventh holder.
        let procs: Vec<_> = (1..=12).map(|i| proc(i, u64::from(i) - 1)).collect();
        let line = super::swap_top(&procs, Kb(100 * 1024), &|pid| pid == Pid(11));
        assert!(
            line.starts_with(
                "used=100MB listed=66MB other=34MB | p12(12)=11MB p11(11)=10MB*frozen"
            ),
            "{line}"
        );
        assert!(line.ends_with(" p3(3)=2MB"), "{line}");
    }

    // ── ThrottledState ───────────────────────────────────────────────────────

    #[test]
    fn throttle_state_eq() {
        use crate::throttle::ThrottledState;
        assert_eq!(ThrottledState::None, ThrottledState::None);
        assert_ne!(ThrottledState::None, ThrottledState::WeightOnly);
        assert_ne!(ThrottledState::WeightOnly, ThrottledState::Full);
    }
}
