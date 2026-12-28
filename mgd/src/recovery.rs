use std::collections::HashSet;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::engine::health::HealthBaseline;
use crate::executor::registry::{CheckpointRegistry, FrozenRegistry};
use crate::monitor;
use crate::notify::{self, App, Event};
use mgd_common::logger::{LogAction, Logger};

const MAX_RESTORE_ATTEMPTS: u32 = 3;
const MIN_FREEZE_AGE_SECS: u64 = 15;

const MAX_UNFREEZE_PER_CYCLE: usize = 4;

/// A window frozen for longer than this is reported.
const LONG_FREEZE_SECS: u64 = 600;

/// Resume only while MemAvailable exceeds the planner's target by this many points
/// of total RAM: at the target itself the planner starts freezing again.
const RESUME_MARGIN_PCT: f64 = 5.0;

pub fn run(
    frozen: Arc<Mutex<FrozenRegistry>>,
    checkpointed: Arc<Mutex<CheckpointRegistry>>,
    log: Arc<Logger>,
    wake: Arc<(Mutex<bool>, Condvar)>,
) {
    let mut baseline = HealthBaseline::new();
    let mut reported = HashSet::new();

    loop {
        if crate::lifecycle::should_shutdown() {
            return;
        }

        wait_for_work(&frozen, &checkpointed, &wake);
        if crate::lifecycle::should_shutdown() {
            return;
        }

        // Before any pressure gate: a dead entry has nothing to wait for.
        purge_dead(&frozen, &crate::executor::probe_start_time);

        // No pressure gate either: the leftover of a closed application only has to
        // run to exit, and that gives its memory back.
        resume_orphans(&frozen, &log);

        let entries = frozen.lock().unwrap().entries(usize::MAX);
        let now = mgd_common::util::unix_timestamp_secs();
        report_long_freezes(&entries, &mut reported, now);

        // Foreground application recovery has its own memory gate and shares the
        // pacer with the generic passes below; it never replaces them (ordinary
        // recovery keeps its own cadence even while a session is active).
        crate::app_recovery::step(&frozen, &log);

        let pressure = match monitor::psi::read_pressure() {
            Ok(p) => p,
            Err(_) => {
                crate::lifecycle::interruptible_sleep(crate::app_recovery::next_nap());
                continue;
            }
        };
        // Cycle-scoped config snapshot (only the [psi] thresholds are needed).
        let cfg = crate::config::get();
        if monitor::psi::pressure_level_with(&pressure, &cfg.psi)
            != monitor::psi::PressureLevel::Normal
        {
            crate::lifecycle::interruptible_sleep(crate::app_recovery::next_nap());
            continue;
        }

        // The responder's effective state (composite score, swap overrides) must
        // agree with raw PSI before anything is resumed or restored. A resume may
        // start on a long calm run at Elevated; a restore waits for Normal.
        let calm_swap = crate::pressure_state::take_calm_swap_slot();
        if !calm_swap && !crate::pressure_state::calm_for_resume() {
            crate::lifecycle::interruptible_sleep(crate::app_recovery::next_nap());
            continue;
        }

        // Unknown memory state is not calm; exhausted swap is not calm.
        let Some(meminfo) = crate::monitor::meminfo::try_read_meminfo() else {
            crate::lifecycle::interruptible_sleep(crate::app_recovery::next_nap());
            continue;
        };
        if crate::pressure_state::swap_exhausted(&meminfo) {
            if calm_swap {
                calm_swap_resume(
                    &frozen,
                    cfg.target_available_pct,
                    pressure.some_avg10,
                    &meminfo,
                    &log,
                );
            }
            crate::lifecycle::interruptible_sleep(crate::app_recovery::next_nap());
            continue;
        }
        // Swap just dropped below the limit: back to the ordinary gate.
        if !crate::pressure_state::calm_for_resume() {
            crate::lifecycle::interruptible_sleep(crate::app_recovery::next_nap());
            continue;
        }
        let normal = crate::pressure_state::calm_for_recovery();
        if normal {
            baseline.observe(meminfo.available_kb);
        }
        let now = mgd_common::util::unix_timestamp_secs();

        unfreeze_pass(&frozen, cfg.target_available_pct, &meminfo, now, &log);
        if !normal {
            crate::lifecycle::interruptible_sleep(crate::app_recovery::next_nap());
            continue;
        }

        let Some(meminfo) = crate::monitor::meminfo::try_read_meminfo() else {
            crate::lifecycle::interruptible_sleep(crate::app_recovery::next_nap());
            continue;
        };
        restore_pass(&checkpointed, &baseline, &meminfo, &log);

        crate::lifecycle::interruptible_sleep(crate::app_recovery::next_nap());
    }
}

/// Forget frozen processes that no longer exist. Probed without the registry lock;
/// an unreadable identity is not a disappearance, so that entry is kept.
fn purge_dead(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    probe: &dyn Fn(mgd_common::types::Pid) -> std::io::Result<Option<u64>>,
) {
    let entries = frozen.lock().unwrap().entries(usize::MAX);
    let dead: Vec<_> = entries
        .iter()
        .filter(|e| probe(e.pid).is_ok_and(|start| start != Some(e.start)))
        .map(|e| (e.pid, e.start, e.meta.stop_id))
        .collect();
    if dead.is_empty() {
        return;
    }
    let n = frozen.lock().unwrap().forget_dead(&dead);
    if n > 0 {
        mgd_common::sync_print!("[recovery] Forgot {n} frozen entries whose process is gone");
    }
}

/// Tell the user, once per freeze, that a window has been frozen for long.
fn report_long_freezes(
    entries: &[crate::executor::registry::FrozenEntry],
    reported: &mut HashSet<(mgd_common::types::Pid, u64, u64)>,
    now: u64,
) {
    let key = |e: &crate::executor::registry::FrozenEntry| (e.pid, e.start, e.frozen_at);
    reported.retain(|k| entries.iter().any(|e| key(e) == *k));
    for e in entries {
        if e.meta.owner.resumable()
            && now.saturating_sub(e.frozen_at) > LONG_FREEZE_SECS
            && crate::app_recovery::had_window(e.pid, e.start)
            && reported.insert(key(e))
        {
            // A name the shell would not take as it is: the PID does as well.
            let plain = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
            let target = match e.name.chars().all(plain) && !e.name.starts_with('-') {
                true => e.name.clone(),
                false => e.pid.to_string(),
            };
            notify::problem(
                format!("{} has been frozen for 10 minutes", e.name),
                format!("To resume it, click its window or run mgctl unfreeze {target}"),
            );
        }
    }
}

/// Did the application close while this process was frozen? True when the root of
/// its group, or its parent, is verifiably gone. An unreadable identity is not.
fn app_closed(
    e: &crate::executor::registry::FrozenEntry,
    probe: &dyn Fn(mgd_common::types::Pid) -> std::io::Result<Option<u64>>,
) -> bool {
    let root = e.meta.group.as_ref().map(|g| (g.root_pid, g.root_start));
    [root, e.meta.parent]
        .into_iter()
        .flatten()
        .filter(|&(pid, _)| pid != e.pid.0)
        .any(|(pid, start)| probe(mgd_common::types::Pid(pid)).is_ok_and(|now| now != Some(start)))
}

/// Resume the frozen leftovers of closed applications at once, at any pressure.
/// systemd does not do it: desktop applications run with `ExitType=cgroup` (or in a
/// scope), whose unit stays active as long as one stopped process remains.
fn resume_orphans(frozen: &Arc<Mutex<FrozenRegistry>>, log: &Logger) {
    if crate::policy::observing() {
        return;
    }
    let entries = frozen.lock().unwrap().entries(usize::MAX);
    for e in entries {
        // An explicit user freeze is never resumed automatically.
        if !e.meta.owner.resumable() || !app_closed(&e, &crate::executor::probe_start_time) {
            continue;
        }
        let claim =
            frozen
                .lock()
                .unwrap()
                .begin_resume(e.pid, e.start, Some(e.meta.stop_id), false);
        let Some(claim) = claim else {
            continue;
        };
        let r = crate::executor::freezer::unfreeze_typed(e.pid, e.start);
        frozen.lock().unwrap().finish_resume(&claim, r.is_ok());
        match r {
            Ok(crate::executor::Signaled::Delivered) => {
                mgd_common::sync_print!(
                    "[recovery] Resumed {} (PID {}): its application has closed",
                    e.name,
                    e.pid
                );
                log.log(
                    LogAction::Unfreeze,
                    e.pid,
                    &e.name,
                    0.0,
                    "application closed",
                );
                notify::post(Event::Resumed(App::read(e.pid, &e.name)));
            }
            Ok(_) => {}
            Err(why) => mgd_common::sync_print!("[recovery] Resume PID {} failed: {why}", e.pid),
        }
    }
}

fn wait_for_work(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    wake: &Arc<(Mutex<bool>, Condvar)>,
) {
    wait_for_work_every(
        frozen,
        checkpointed,
        wake,
        Duration::from_secs(5),
        &crate::app_recovery::wants_attention,
    );
}

fn wait_for_work_every(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    wake: &Arc<(Mutex<bool>, Condvar)>,
    interval: Duration,
    extra_work: &dyn Fn() -> bool,
) {
    // Predicate-based wait: the work predicate (non-empty registries) is
    // re-evaluated after every timed wait, so a process frozen without a wake-up
    // (idle freeze, manual IPC freeze) is still noticed within one interval.
    // Sequential statements: the first guard is released before the second lock.
    let has_work = || {
        let frozen_n = frozen.lock().unwrap().count();
        let checkpointed_n = checkpointed.lock().unwrap().count();
        frozen_n > 0 || checkpointed_n > 0
    };
    let (lock, cvar) = &**wake;
    loop {
        // Evaluate the predicate WITHOUT holding the wake lock (lock ordering).
        if crate::lifecycle::should_shutdown() || has_work() || extra_work() {
            return;
        }
        let mut notified = lock.lock().unwrap();
        if *notified {
            *notified = false;
            return;
        }
        // Slices of at most 1s: shutdown is never signalled through this condvar.
        let _ = cvar
            .wait_timeout(notified, interval.min(Duration::from_secs(1)))
            .unwrap();
    }
}

/// An absolute need, not a comparison with a recent average: that average (still
/// used for CRIU restores) held processes frozen with 40% of RAM available.
fn resume_headroom(mem: &crate::monitor::meminfo::MemInfo, target_pct: f64) -> bool {
    mem.available_kb.0 as f64 > mem.total_kb.0 as f64 * (target_pct + RESUME_MARGIN_PCT) / 100.0
}

fn unfreeze_pass(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    target_available_pct: f64,
    meminfo: &crate::monitor::meminfo::MemInfo,
    now: u64,
    log: &Arc<Logger>,
) {
    // Snapshot under the lock; claims, signals and persistence happen one entry at
    // a time so nothing blocks the registry across a signal.
    let entries = frozen.lock().unwrap().entries(usize::MAX);
    if entries.is_empty() {
        return;
    }
    if crate::policy::observing() {
        crate::policy::record(
            log,
            mgd_common::types::Pid::NONE,
            "recovery",
            "check unfreeze candidates",
            &format!(
                "{} persisted frozen processes; recovery blocked",
                entries.len()
            ),
        );
        return;
    }
    mgd_common::sync_print!(
        "\n[recovery] 🌡 Pressure normal — checking {} frozen processes",
        entries.len()
    );
    // Members queued by a foreground session are released by that session's gate.
    let queued = crate::app_recovery::queued_pids();
    let mut unfrozen_this_cycle = 0;
    for e in entries {
        let pid = e.pid;
        if unfrozen_this_cycle >= MAX_UNFREEZE_PER_CYCLE {
            mgd_common::sync_print!(
                "  ⏸ Unfreeze cap reached ({MAX_UNFREEZE_PER_CYCLE}/cycle) — rest next cycle"
            );
            break;
        }
        // An explicit user freeze is never resumed automatically.
        if !e.meta.owner.resumable() || queued.contains(&pid.0) {
            continue;
        }
        if !resume_headroom(meminfo, target_available_pct) {
            mgd_common::sync_print!(
                "  ⏸ MemAvailable below {:.0}% — pausing unfreeze until headroom recovers",
                target_available_pct + RESUME_MARGIN_PCT
            );
            break;
        }
        let age = now.saturating_sub(e.frozen_at);
        if age < MIN_FREEZE_AGE_SECS {
            mgd_common::sync_print!("  ⏳ PID {pid} frozen only {age}s ago — waiting");
            continue;
        }
        // Same memory gate and pacer as foreground recovery, charged the entry's
        // estimated working set (freezing pushed its pages out).
        let est = crate::app_recovery::estimate_kb(
            e.meta.rss_kb,
            crate::config::get().app_recovery.working_set_pct,
        );
        if !crate::app_recovery::generic_admit(est) {
            mgd_common::sync_print!("  ⏸ PID {pid}: memory gate or pacing defers the resume");
            continue;
        }
        let claim = frozen
            .lock()
            .unwrap()
            .begin_resume(pid, e.start, Some(e.meta.stop_id), false);
        let Some(claim) = claim else {
            continue; // changed, manual or already being resumed by someone else
        };
        let r = crate::executor::freezer::unfreeze_typed(pid, e.start);
        frozen.lock().unwrap().finish_resume(&claim, r.is_ok());
        match r {
            Ok(crate::executor::Signaled::Delivered) => {
                mgd_common::sync_print!("  ✓ Unfroze PID {pid} name={} (frozen {age}s)", e.name);
                log.log(LogAction::Unfreeze, pid, &e.name, 0.0, "unfrozen");
                notify::post(Event::Resumed(App::read(pid, &e.name)));
                crate::pressure_state::note_intervention();
                unfrozen_this_cycle += 1;
            }
            // Died after the purge at the top of the cycle: nothing was resumed.
            Ok(_) => mgd_common::sync_print!("  ✗ PID {pid} name={} is gone", e.name),
            Err(why) => mgd_common::sync_print!("  ✗ Unfreeze PID {pid} failed: {why}"),
        }
    }
}

/// Full swap but calm memory (`[calm_swap]`): resume the frozen process holding the
/// least swap, and only that one. The conditions are checked again on fresh values,
/// with the RAM the process is expected to take back already deducted.
fn calm_swap_resume(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    target_available_pct: f64,
    psi_some_avg10: f64,
    meminfo: &crate::monitor::meminfo::MemInfo,
    log: &Logger,
) {
    use mgd_common::types::Kb;
    if crate::policy::observing() {
        return;
    }
    let entries = frozen.lock().unwrap().entries(usize::MAX);
    let queued = crate::app_recovery::queued_pids();
    let now = mgd_common::util::unix_timestamp_secs();
    let order = crate::evictor::calm_swap::resume_order(entries, &|pid| {
        crate::monitor::process::swap_of(pid)
    });
    let Some((swap, e)) = order.into_iter().find(|(_, e)| {
        !queued.contains(&e.pid.0) && now.saturating_sub(e.frozen_at) >= MIN_FREEZE_AGE_SECS
    }) else {
        return;
    };
    let est = crate::app_recovery::estimate_kb(
        e.meta.rss_kb,
        crate::config::get().app_recovery.working_set_pct,
    );
    // Its swapped pages may all come back.
    let need = Kb(est.max(swap.0));
    if !crate::evictor::calm_swap::holds(psi_some_avg10, meminfo, target_available_pct, need) {
        return;
    }
    let claim = frozen
        .lock()
        .unwrap()
        .begin_resume(e.pid, e.start, Some(e.meta.stop_id), false);
    let Some(claim) = claim else {
        return;
    };
    let r = crate::executor::freezer::unfreeze_typed(e.pid, e.start);
    frozen.lock().unwrap().finish_resume(&claim, r.is_ok());
    match r {
        Ok(crate::executor::Signaled::Delivered) => {
            mgd_common::sync_print!(
                "[calm-swap] Resumed {} (PID {}), {:.0}MB in swap",
                e.name,
                e.pid,
                swap.mib()
            );
            log.log(
                LogAction::Unfreeze,
                e.pid,
                &e.name,
                0.0,
                "calm swap: unfrozen",
            );
            notify::post(Event::Resumed(App::read(e.pid, &e.name)));
            crate::pressure_state::note_intervention();
        }
        Ok(_) => {}
        Err(why) => mgd_common::sync_print!("[calm-swap] Resume PID {} failed: {why}", e.pid),
    }
}

fn restore_pass(
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    baseline: &HealthBaseline,
    meminfo: &crate::monitor::meminfo::MemInfo,
    log: &Arc<Logger>,
) {
    // Select and reserve under the lock; the (slow) helper runs WITHOUT it so the
    // pressure responder and IPC are never blocked behind a restore.
    let (pid, name, snapshot_dir, rss, attempts) = {
        let mut cp_reg = checkpointed.lock().unwrap();
        if cp_reg.count() == 0 {
            return;
        }
        if crate::policy::observing() {
            crate::policy::record(
                log,
                mgd_common::types::Pid::NONE,
                "recovery",
                "check restore candidates",
                &format!(
                    "{} persisted checkpoints; recovery and cleanup blocked",
                    cp_reg.count()
                ),
            );
            return;
        }
        mgd_common::sync_print!(
            "[recovery] 🔄 {} awaiting restore | baseline {:.0}MB (n={})",
            cp_reg.count(),
            baseline.baseline_mb(),
            baseline.samples(),
        );
        // Entries that exhausted their attempts are kept (never deleted) for
        // manual recovery but must not shadow restorable ones.
        let Some((pid, name, snapshot_dir, rss, attempts)) = cp_reg
            .entries_lightest_first()
            .into_iter()
            .find(|(pid, _, _, _, attempts)| {
                *attempts < MAX_RESTORE_ATTEMPTS && !cp_reg.is_restoring(*pid)
            })
        else {
            mgd_common::sync_print!(
                "  ⚠ remaining checkpoints exhausted {MAX_RESTORE_ATTEMPTS} restore attempts — snapshots preserved; restore manually with `mgctl restore`"
            );
            return;
        };
        if !baseline.safe_to_restore(meminfo.available_kb, meminfo.total_kb, rss) {
            mgd_common::sync_print!(
                "  ⏸ Skip {name} ({:.0}MB) — RAM tight ({:.0}MB free)",
                rss.mib(),
                meminfo.available_kb.mib(),
            );
            return;
        }
        if cp_reg.reserve_restore(pid).is_none() {
            return;
        }
        (pid, name, snapshot_dir, rss, attempts)
    };

    // The recorded source must be gone before CRIU recreates it, otherwise the
    // restore would duplicate a still-running process.
    match crate::executor::checkpoint::preflight_restore(&snapshot_dir) {
        crate::executor::checkpoint::Preflight::Proceed => {}
        crate::executor::checkpoint::Preflight::Abandoned(why) => {
            mgd_common::sync_print!(
                "  ↺ {name} (PID {pid}): {why}; record dropped, images kept at {snapshot_dir:?}"
            );
            log.log(LogAction::RestoreFail, pid, &name, rss.mib(), &why);
            notify::problem(format!("{name} will not be restored"), why.as_str());
            checkpointed.lock().unwrap().abandon(pid);
            return;
        }
        crate::executor::checkpoint::Preflight::Blocked(why) => {
            mgd_common::sync_print!("  ⏸ {name} (PID {pid}): {why}; restore deferred");
            checkpointed.lock().unwrap().release_restore(pid);
            return;
        }
    }

    let result = crate::executor::checkpoint::restore(&snapshot_dir);
    let mut cp_reg = checkpointed.lock().unwrap();
    if result.success {
        mgd_common::sync_print!("  ✓ Restored {name} (was PID {pid}, {:.0}MB)", rss.mib());
        log.log(LogAction::Restore, pid, &name, rss.mib(), "restored");
        notify::post(Event::Restored(App::named(&name)));
        // Registry first (and its restore markers still on disk): a failed save then
        // can never be followed by a second restore of an already-restored process.
        cp_reg.finish_restore(pid, true);
        drop(cp_reg);
        let _ = std::fs::remove_dir_all(&snapshot_dir);
    } else {
        let err = result.error.unwrap_or_default();
        mgd_common::sync_print!(
            "  ✗ Restore failed for {name} (attempt {}/{MAX_RESTORE_ATTEMPTS}): {err}",
            attempts + 1
        );
        log.log(LogAction::RestoreFail, pid, &name, rss.mib(), &err);
        // Failure never deletes the snapshot: it may be the only copy of the state.
        cp_reg.finish_restore(pid, false);
        if attempts + 1 >= MAX_RESTORE_ATTEMPTS {
            notify::problem(
                format!("{name} could not be restored"),
                format!(
                    "mgd gave up after {MAX_RESTORE_ATTEMPTS} attempts. Its saved state is kept: run mgctl restore {pid}"
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mgd_common::types::{Kb, Pid};

    #[test]
    fn a_window_frozen_for_long_is_reported_once_per_freeze() {
        use crate::executor::registry::{FreezeMeta, FrozenEntry, Owner};
        let entry = |pid: u32, frozen_at, owner| FrozenEntry {
            pid: Pid(pid),
            name: if pid == 4_190_003 { "a b" } else { "foo" }.into(),
            frozen_at,
            start: 5,
            meta: FreezeMeta {
                owner,
                ..Default::default()
            },
        };
        for pid in [4_190_001, 4_190_002, 4_190_003] {
            crate::app_recovery::note_window(Pid(pid), 5);
        }
        let mut reported = HashSet::new();
        let mut run = |entries: &[FrozenEntry], now| {
            crate::notify::take_posted();
            report_long_freezes(entries, &mut reported, now);
            crate::notify::take_posted()
        };
        let auto = [entry(4_190_001, 1000, Owner::Reactive)];
        assert!(run(&auto, 1600).is_empty(), "not yet");
        let told = run(&auto, 1601);
        assert_eq!(told.len(), 1);
        assert!(format!("{told:?}").contains("click its window or run mgctl unfreeze foo"));
        assert!(run(&auto, 5000).is_empty(), "once");
        // Resumed, then frozen again.
        assert!(run(&[], 5001).is_empty());
        assert_eq!(run(&[entry(4_190_001, 6000, Owner::Idle)], 7000).len(), 1);
        // Frozen by the user, or without a known window.
        assert!(run(&[entry(4_190_002, 0, Owner::Manual)], 7000).is_empty());
        assert!(run(&[entry(4_190_009, 0, Owner::Reactive)], 7000).is_empty());
        let spaced = run(&[entry(4_190_003, 0, Owner::Reactive)], 7000);
        assert!(format!("{spaced:?}").contains("mgctl unfreeze 4190003"));
    }

    #[test]
    fn observation_preserves_recovery_state_even_after_attempt_limit() {
        let dir = crate::test_support::TestDir::new();
        let image = dir.0.join("image");
        std::fs::write(&image, b"checkpoint data").unwrap();
        let checkpointed = Arc::new(Mutex::new(CheckpointRegistry::new()));
        checkpointed
            .lock()
            .unwrap()
            .add(Pid(900_100), "fixture", dir.0.clone(), Kb(1024));
        let log = Arc::new(Logger::null());
        let baseline = HealthBaseline::new();
        let mem = crate::monitor::meminfo::MemInfo {
            available_kb: Kb(15_000_000),
            total_kb: Kb(16_000_000),
            swap_free_kb: Kb(0),
            swap_total_kb: Kb(0),
        };
        restore_pass(&checkpointed, &baseline, &mem, &log);
        assert_eq!(
            checkpointed.lock().unwrap().entries_lightest_first()[0].4,
            0
        );
        for _ in 0..MAX_RESTORE_ATTEMPTS {
            checkpointed
                .lock()
                .unwrap()
                .increment_attempts(Pid(900_100));
        }
        restore_pass(&checkpointed, &baseline, &mem, &log);
        assert_eq!(checkpointed.lock().unwrap().count(), 1);
        assert_eq!(std::fs::read(&image).unwrap(), b"checkpoint data");

        let child = crate::test_support::TestChild::new();
        let frozen = Arc::new(Mutex::new(FrozenRegistry::new()));
        assert!(frozen.lock().unwrap().add(child.pid(), "fixture"));
        unfreeze_pass(&frozen, 15.0, &mem, u64::MAX, &log);
        crate::lifecycle::shutdown_unfreeze(&frozen);
        assert_eq!(frozen.lock().unwrap().count(), 1);
    }

    #[test]
    fn resume_needs_the_target_plus_a_margin() {
        let mem = |pct: u64| crate::monitor::meminfo::MemInfo {
            available_kb: Kb(pct * 1_000),
            total_kb: Kb(100_000),
            swap_free_kb: Kb(0),
            swap_total_kb: Kb(0),
        };
        assert!(!resume_headroom(&mem(20), 20.0));
        assert!(!resume_headroom(&mem(25), 20.0));
        assert!(resume_headroom(&mem(26), 20.0));
    }

    #[test]
    fn a_frozen_process_is_an_orphan_once_its_root_or_parent_is_gone() {
        use crate::executor::registry::{FreezeMeta, FrozenEntry};
        let entry = |root: Option<(u32, u64)>, parent| FrozenEntry {
            pid: Pid(10),
            name: "x".into(),
            frozen_at: 0,
            start: 100,
            meta: FreezeMeta {
                group: root.map(|(root_pid, root_start)| crate::appgroup::GroupKey {
                    cgroup: "/a.scope".into(),
                    exe: "/opt/a".into(),
                    root_pid,
                    root_start,
                }),
                parent,
                ..FreezeMeta::default()
            },
        };
        let probe = |pid: Pid| match pid.0 {
            1..=4 => Ok(Some(50)),                         // alive
            5 => Ok(None),                                 // exited or zombie
            6 => Ok(Some(999)),                            // PID reused
            _ => Err(std::io::Error::other("unreadable")), // unknown
        };
        let closed = |root, parent| app_closed(&entry(root, parent), &probe);
        assert!(!closed(Some((1, 50)), Some((2, 50))));
        assert!(closed(Some((5, 50)), Some((2, 50))), "root gone");
        assert!(closed(Some((10, 100)), Some((5, 50))), "parent gone");
        assert!(closed(None, Some((6, 50))), "parent PID reused");
        assert!(!closed(None, Some((7, 50))), "unreadable keeps it frozen");
        assert!(!closed(None, None), "legacy entry");
        // Its own group root: its own death is the purge's business.
        assert!(!closed(Some((10, 1)), None));
    }

    #[test]
    fn purge_forgets_only_verifiably_dead_entries() {
        let frozen = Arc::new(Mutex::new(FrozenRegistry::new()));
        {
            let mut reg = frozen.lock().unwrap();
            for pid in 1..=5 {
                reg.add_verified(Pid(pid), "x", 100);
            }
            reg.begin_resume(Pid(5), 100, None, false).unwrap();
        }
        purge_dead(&frozen, &|pid| match pid.0 {
            1 => Ok(Some(100)),                            // alive
            2 => Ok(None),                                 // exited
            3 => Ok(Some(999)),                            // PID reused
            4 => Err(std::io::Error::other("unreadable")), // unknown: keep
            _ => Ok(None),                                 // dead, but a resume owns it
        });
        let mut left: Vec<u32> = frozen
            .lock()
            .unwrap()
            .frozen_pids()
            .iter()
            .map(|p| p.0)
            .collect();
        left.sort();
        assert_eq!(left, vec![1, 4, 5]);
    }

    /// Regression: 9 of the 54 processes frozen on 2026-12-25 had died and stayed
    /// listed until pressure was calm. Real zombie, then a reused PID.
    #[test]
    fn purge_drops_a_zombie_and_never_signals_a_reused_pid() {
        let mut dead = crate::test_support::TestChild::new();
        let alive = crate::test_support::TestChild::new();
        let frozen = Arc::new(Mutex::new(FrozenRegistry::new()));
        {
            let mut reg = frozen.lock().unwrap();
            assert!(reg.add(dead.pid(), "zombie"));
            let start = crate::executor::read_start_time(alive.pid()).unwrap();
            reg.add_verified(alive.pid(), "replaced", start - 1);
        }
        // SAFETY: stopping our own child.
        assert_eq!(
            unsafe { libc::kill(alive.pid().0 as i32, libc::SIGSTOP) },
            0
        );
        dead.0.kill().unwrap(); // not waited for: stays a zombie
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while frozen.lock().unwrap().count() > 0 || !alive.stopped() {
            assert!(std::time::Instant::now() < deadline);
            purge_dead(&frozen, &crate::executor::probe_start_time);
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            alive.stopped(),
            "no SIGCONT reached the new owner of the PID"
        );
    }

    /// D5: work that appears WITHOUT a notification (idle freeze, IPC freeze) is
    /// still noticed: the wait re-evaluates the registries every interval.
    #[test]
    fn wait_wakes_for_registry_work_added_without_notification() {
        let frozen = Arc::new(Mutex::new(FrozenRegistry::new()));
        let checkpointed = Arc::new(Mutex::new(CheckpointRegistry::new()));
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let adder = {
            let frozen = Arc::clone(&frozen);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(60));
                frozen
                    .lock()
                    .unwrap()
                    .add_verified(Pid(1), "idle-frozen", 1);
            })
        };
        let started = std::time::Instant::now();
        wait_for_work_every(
            &frozen,
            &checkpointed,
            &wake,
            Duration::from_millis(20),
            &|| false,
        );
        adder.join().unwrap();
        assert!(frozen.lock().unwrap().count() == 1);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// D1: exhausting restore attempts never destroys the snapshot, and the
    /// exhausted entry does not shadow a restorable one.
    #[test]
    fn exhausted_entries_keep_their_snapshot_and_are_skipped() {
        let mut reg = CheckpointRegistry::new();
        reg.add(Pid(5), "light", std::path::PathBuf::from("/s/5"), Kb(10));
        for _ in 0..MAX_RESTORE_ATTEMPTS {
            assert!(reg.reserve_restore(Pid(5)).is_some());
            reg.finish_restore(Pid(5), false);
        }
        reg.add(Pid(6), "heavy", std::path::PathBuf::from("/s/6"), Kb(99));
        assert_eq!(reg.count(), 2, "exhausted entry is retained");
        let pick = reg
            .entries_lightest_first()
            .into_iter()
            .find(|(pid, _, _, _, attempts)| {
                *attempts < MAX_RESTORE_ATTEMPTS && !reg.is_restoring(*pid)
            });
        assert_eq!(pick.map(|p| p.0), Some(Pid(6)));
    }
}
