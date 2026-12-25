use mgd_common::logger::{LogAction, Logger};
use mgd_common::types::{Kb, Pid};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use crate::config::CompiledConfig;
use crate::engine::decision::get_priority;
use crate::executor::registry::FrozenRegistry;
use crate::monitor::process::Process;

/// Release victims (spike exited / timed out / orphaned / manually requested via
/// `mgctl unfreeze`). Called both from the full cycle below and from
/// `idle_timeout_reclaim`'s calm-tick path — release must not be gated behind a
/// pressure event, or victims of a spike process that never exits (e.g. a browser
/// tab) stay frozen forever once pressure drops back to Normal.
pub(crate) fn release_victims(
    cfg: &CompiledConfig,
    spike_tracker: &mut crate::spike_mode::SpikeTracker,
    log: &Logger,
    spike_procs: &[Process],
    manual_release: &[Pid],
) {
    let live_pids: HashSet<Pid> = spike_procs.iter().map(|p| p.pid).collect();

    // Unfreeze victims when their spike process exits
    let exited: Vec<Pid> = spike_tracker
        .spike_pids()
        .into_iter()
        .filter(|pid| !live_pids.contains(pid))
        .collect();
    if cfg.policy_mode == crate::policy::Mode::Observe {
        // No victims are recorded in observe mode; still prune dead candidates.
        for pid in exited {
            spike_tracker.on_spike_exit(pid);
        }
        return;
    }
    let mut total_released = 0usize;
    let mut last_spike_name: Option<String> = None;
    for spike_pid in exited {
        let victims = spike_tracker.on_spike_exit(spike_pid);
        // on_spike_exit returns names before draining; capture name from first victim
        if let Some(v) = victims.first() {
            last_spike_name = spike_procs
                .iter()
                .find(|p| p.pid == v.frozen_for_spike_pid)
                .map(|p| p.name.clone());
        }
        for v in victims {
            let r = release_victim(&v);
            if r.success {
                mgd_common::sync_print!(
                    "[spike] Unfroze {} (PID {}) — spike PID {} exited",
                    v.name,
                    v.pid,
                    v.frozen_for_spike_pid
                );
                log.log(
                    LogAction::SpikeUnfreeze,
                    v.pid,
                    &v.name,
                    0.0,
                    "spike exited",
                );
                total_released += 1;
            } else {
                // Resume not confirmed: keep ownership so the next cycle retries.
                spike_tracker.record_victim_frozen(v);
            }
        }
    }
    if total_released > 0 {
        let spike_name = last_spike_name.as_deref().unwrap_or("build");
        let msg = format!(
            "Build session ended — {} process{} resumed",
            total_released,
            if total_released == 1 { "" } else { "es" }
        );
        notify(spike_name, &msg);
    }

    // Release victims that have been frozen beyond max_victim_freeze_sec
    let max_secs = cfg.spike_max_victim_freeze_sec;
    for v in spike_tracker.drain_timed_out_victims(max_secs) {
        let r = release_victim(&v);
        if r.success {
            mgd_common::sync_print!(
                "[spike] Released timed-out victim {} (PID {}): frozen >{}s",
                v.name,
                v.pid,
                max_secs
            );
            log.log(
                LogAction::SpikeUnfreezeTimeout,
                v.pid,
                &v.name,
                0.0,
                "max_victim_freeze_sec",
            );
        } else {
            // Resume not confirmed: keep ownership so the next cycle retries.
            spike_tracker.record_victim_frozen(v);
        }
    }

    // Release victims whose initiator spike already exited but were deferred
    // (frozen_for_spike_pid no longer in the active spike set).
    for v in spike_tracker.drain_orphaned_victims() {
        let r = release_victim(&v);
        if r.success {
            mgd_common::sync_print!(
                "[spike] Released orphaned victim {} (PID {}): spike PID {} already gone",
                v.name,
                v.pid,
                v.frozen_for_spike_pid
            );
            log.log(
                LogAction::SpikeUnfreezeOrphan,
                v.pid,
                &v.name,
                0.0,
                "initiator exited",
            );
        } else {
            // Resume not confirmed: keep ownership so the next cycle retries.
            spike_tracker.record_victim_frozen(v);
        }
    }

    // Release victims manually requested via `mgctl unfreeze` (queued by the IPC
    // thread — it can't mutate spike_tracker directly, since only this thread owns it)
    if !manual_release.is_empty() {
        for v in spike_tracker.release_requested(manual_release) {
            // Foreground recovery may already have delivered this victim's SIGCONT:
            // complete the record (cooldown, persistence) without signalling twice.
            let r = release_victim(&v);
            if r.success {
                mgd_common::sync_print!(
                    "[spike] Released victim {} (PID {}) on manual request",
                    v.name,
                    v.pid
                );
                log.log(
                    LogAction::SpikeUnfreezeManual,
                    v.pid,
                    &v.name,
                    0.0,
                    "mgctl unfreeze",
                );
            } else {
                // Resume not confirmed: keep ownership so the next cycle retries.
                spike_tracker.record_victim_frozen(v);
            }
        }
    }
}

/// Spike-mode cycle: release victims, feed the tracker, and execute its decisions.
/// Runs on every full cycle (a PSI event fired). `release_victims` above also runs
/// standalone on PSI-timeout "calm" ticks via `idle_timeout_reclaim`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_spike_cycle(
    cfg: &CompiledConfig,
    spike_tracker: &mut crate::spike_mode::SpikeTracker,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    log: &Logger,
    available: Kb,
    spike_snapshot: &Arc<Mutex<crate::spike_mode::SpikeSnapshot>>,
    spike_procs: &[Process],
    manual_release: &[Pid],
    hold_freezes: bool,
) {
    release_victims(cfg, spike_tracker, log, spike_procs, manual_release);
    // Candidates that exited while throttled still owe their cgroup a restore.
    for cg in spike_tracker.take_pending_restores() {
        crate::throttle::restore_cpu_weight(&cg);
    }

    // Update tracker and execute decisions
    let spike_decisions = if cfg.spike_mode_enabled {
        let mut params = crate::spike_mode::Params::from_config(cfg);
        params.no_throttle = spike_procs
            .iter()
            .filter(|p| !crate::throttle::cpu_throttle_allowed(cfg, p))
            .map(|p| p.pid)
            .collect();
        spike_tracker.update(spike_procs, available, &params)
    } else {
        // Disabled (e.g. by reload): no candidate may keep its eviction shield or
        // its lowered CPU weight; frozen victims drain through the orphan path.
        for cg in spike_tracker.deactivate() {
            crate::throttle::restore_cpu_weight(&cg);
        }
        vec![]
    };
    let mut reclaimed = HashSet::new();
    for decision in spike_decisions {
        if cfg.policy_mode == crate::policy::Mode::Observe {
            crate::policy::record(
                log,
                Pid::NONE,
                "spike",
                &format!("{decision:?}"),
                "spike tracker recommendation; no victim or throttle applied",
            );
            continue;
        }
        match decision {
            crate::spike_mode::SpikeDecision::ReleaseVictims { victims } => {
                let mut total_released = 0usize;
                for v in victims {
                    let r = release_victim(&v);
                    if r.success {
                        mgd_common::sync_print!(
                            "[spike] Unfroze {} (PID {}) — spike PID {} went idle",
                            v.name,
                            v.pid,
                            v.frozen_for_spike_pid
                        );
                        log.log(
                            LogAction::SpikeUnfreeze,
                            v.pid,
                            &v.name,
                            0.0,
                            "spike idle demotion",
                        );
                        total_released += 1;
                    } else {
                        // Resume not confirmed: keep ownership so the next cycle retries.
                        spike_tracker.record_victim_frozen(v);
                    }
                }
                if total_released > 0 {
                    let msg = format!(
                        "Build idle — {} process{} resumed",
                        total_released,
                        if total_released == 1 { "" } else { "es" }
                    );
                    notify("build", &msg);
                }
            }
            // The calm-swap rule is letting frozen processes go: stop no new one.
            crate::spike_mode::SpikeDecision::FreezeForHeadroom { .. } if hold_freezes => {}
            crate::spike_mode::SpikeDecision::FreezeForHeadroom { needed } => {
                let spike_pids = spike_tracker.spike_pids();
                let exclude = super::excluded_pids(frozen, spike_tracker, true);
                let active_pid = crate::plugin_server::get_active_foreground_pid();
                // Highest-priority (most expendable) first, then largest RSS
                let mut candidates: Vec<&Process> = spike_procs
                    .iter()
                    .filter(|p| !exclude.contains(&p.pid))
                    .filter(|p| active_pid != Some(p.pid))
                    // Cooldown == freeze cap: a released victim gets at least as long
                    // thawed as it spent frozen (60s let it be re-frozen 5 min of every 6).
                    .filter(|p| {
                        !spike_tracker
                            .is_victim_cooldown(p.pid, cfg.spike_max_victim_freeze_sec.max(60))
                    })
                    // Tiny daemons free nothing measurable vs a multi-GB spike, and
                    // freezing them (gvfsd, fsnotifier) can stall unrelated processes.
                    .filter(|p| p.rss_kb + p.swap_kb >= Kb(cfg.spike_victim_min_rss_kb))
                    .filter(|p| !cfg.protects_proc(p))
                    .filter(|p| get_priority(&p.name, p.exe_basename.as_deref(), cfg) >= 60)
                    // Helpers of the focused application are not headroom donors.
                    // Last, so only an otherwise-eligible donor counts as a veto.
                    .filter(|p| {
                        let held = crate::app_recovery::never_freeze(p.pid, p.start);
                        if held {
                            crate::app_recovery::note_veto();
                        }
                        !held
                    })
                    .filter(|p| {
                        !cfg.spike_victim_exclude.iter().any(|re| {
                            mgd_common::settings::matches_process(
                                re,
                                &p.name,
                                p.exe_basename.as_deref(),
                            )
                        })
                    })
                    .collect();
                candidates.sort_by(|a, b| {
                    let pa = get_priority(&a.name, a.exe_basename.as_deref(), cfg);
                    let pb = get_priority(&b.name, b.exe_basename.as_deref(), cfg);
                    pb.cmp(&pa).then(b.rss_kb.cmp(&a.rss_kb))
                });
                let mut needed = needed;
                for proc in candidates {
                    if needed.0 == 0 {
                        break;
                    }
                    // The scanned generation, not a fresh lookup (PID-reuse safe).
                    let Some(st) = proc.start else {
                        continue;
                    };
                    // Write-ahead: the victim is recorded durably BEFORE the stop, so a
                    // crash in between cannot leave an untracked stopped process.
                    let victim = crate::spike_mode::SpikeVictim {
                        pid: proc.pid,
                        name: proc.name.clone(),
                        start_time: st,
                        // unwrap_or(Pid::NONE) is unreachable in practice: this arm only
                        // runs for FreezeForHeadroom, which spike_mode only emits when
                        // sum_rss_max > 0, i.e. at least one Tracking-phase spike exists
                        // — so spike_pids is never empty here.
                        frozen_for_spike_pid: spike_pids
                            .iter()
                            .next()
                            .copied()
                            .unwrap_or(Pid::NONE),
                        frozen_at: std::time::Instant::now(),
                    };
                    spike_tracker.record_victim_frozen(victim);
                    let r = crate::executor::freezer::freeze_checked(proc.pid, st);
                    if !r.success {
                        spike_tracker.forget_victim(proc.pid, st);
                    }
                    if r.success {
                        mgd_common::sync_print!(
                            "[spike] Froze {} (PID {}, {:.0}MB) for headroom",
                            proc.name,
                            proc.pid,
                            proc.rss_kb.mib()
                        );
                        log.log(
                            LogAction::SpikeFreeze,
                            proc.pid,
                            &proc.name,
                            proc.rss_kb.mib(),
                            "proactive headroom",
                        );
                        crate::app_recovery::note_freeze(proc.pid, st);
                        crate::app_recovery::note_victim_rss(proc.pid, st, proc.rss_kb.0);
                        // Push victim RSS to zram; SIGSTOP means no re-faults so 100% is safe.
                        if let Some(cg) = proc.cgroup_path.as_deref()
                            && !reclaimed.contains(cg)
                            && super::cgroup_guard::leaf_members_allow(
                                cfg,
                                cg,
                                spike_procs.iter(),
                                active_pid,
                                crate::executor::cgroup_members(cg),
                            )
                        {
                            // Recorded before the write: one attempt per leaf, even
                            // when the kernel answers EAGAIN or refuses.
                            reclaimed.insert(cg);
                            let _ = super::reclaim_primitive::reclaim_from(
                                cg,
                                proc.rss_kb.bytes(),
                                "spike",
                            );
                        }
                        needed = needed.saturating_sub(proc.rss_kb);
                    }
                }
            }
            crate::spike_mode::SpikeDecision::ThrottleSpike {
                spike_pid,
                cgroup_path,
            } => {
                let weight = cfg.spike_throttled_cpu_weight;
                // The write affects every process of the leaf: never the focused
                // application's cgroup (or a group still in grace).
                if crate::app_recovery::fg_cgroup(&cgroup_path) {
                    spike_tracker.mark_throttle_failed(spike_pid);
                    continue;
                }
                match crate::throttle::throttle_cpu_weight(&cgroup_path, weight) {
                    Ok(()) => mgd_common::sync_print!(
                        "[spike] Throttled PID {} cpu.weight={}",
                        spike_pid,
                        weight
                    ),
                    Err(e) => {
                        // Not applied: the tracker must not believe it is throttled.
                        spike_tracker.mark_throttle_failed(spike_pid);
                        mgd_common::sync_eprint!(
                            "[spike] Could not throttle PID {} ({cgroup_path}): {e}",
                            spike_pid
                        );
                    }
                }
            }
            crate::spike_mode::SpikeDecision::RestoreThrottle {
                spike_pid,
                cgroup_path,
            } => {
                if crate::throttle::restore_cpu_weight(&cgroup_path) {
                    mgd_common::sync_print!("[spike] Restored cpu.weight for PID {}", spike_pid);
                } else {
                    mgd_common::sync_eprint!(
                        "[spike] cpu.weight restore for {cgroup_path} failed; retained"
                    );
                }
            }
        }
    }
    *spike_snapshot.lock().unwrap() = spike_tracker.snapshot();
    // Victims live outside the FrozenRegistry; foreground recovery needs their
    // generations to resume them safely.
    crate::app_recovery::publish_victims(
        spike_tracker
            .all_victims()
            .map(|v| (v.pid, v.start_time, v.name.clone())),
    );
}

/// The single SIGCONT path for every Spike victim release (initiator exit, idle,
/// timeout, orphan, manual): foreground recovery may already have delivered this
/// victim's SIGCONT, in which case the record is completed without signalling a
/// second time. Also retires the victim from the foreground-recovery view so it
/// cannot be queued again.
pub(super) fn release_victim(v: &crate::spike_mode::SpikeVictim) -> crate::executor::OpResult {
    let r = if crate::app_recovery::take_delivered(v.pid, v.start_time) {
        crate::executor::OpResult::success()
    } else {
        crate::executor::freezer::unfreeze_checked(v.pid, v.start_time)
    };
    if r.success {
        crate::app_recovery::victim_released(v.pid, v.start_time);
    }
    r
}

/// Fire-and-forget desktop notification. The child is reaped on a short thread:
/// an unwaited child stays a zombie until the daemon exits.
fn notify(title: &str, msg: &str) {
    let mut cmd = std::process::Command::new("notify-send");
    cmd.args(["--urgency=low", "--app-name=mgd", title, msg]);
    spawn_reaped(&mut cmd);
}

/// Spawn `cmd` and wait for it on a detached thread. Returns the child PID.
fn spawn_reaped(cmd: &mut std::process::Command) -> Option<u32> {
    let mut child = cmd.spawn().ok()?;
    let pid = child.id();
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Some(pid)
}

#[cfg(test)]
mod reap_tests {
    use super::*;

    /// Regression: the child used to stay a zombie (`/proc/<pid>` present).
    #[test]
    fn finished_notifier_is_reaped() {
        let pid = spawn_reaped(std::process::Command::new("true").arg("x")).unwrap();
        let gone = (0..200).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            !std::path::Path::new(&format!("/proc/{pid}")).exists()
        });
        assert!(gone, "child {pid} was never waited on");
    }
}
