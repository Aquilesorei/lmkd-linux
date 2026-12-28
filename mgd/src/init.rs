use crate::executor::registry::{CheckpointRegistry, FrozenRegistry};
use crate::{
    config, events, executor, leak_guard, lifecycle, maintenance, memlock, plugin_server,
    spike_mode, throttle,
};
use mgd_common::logger::Logger;
use mgd_common::types::Pid;

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};

pub struct AppState {
    pub frozen: Arc<Mutex<FrozenRegistry>>,
    pub checkpointed: Arc<Mutex<CheckpointRegistry>>,
    pub calibrator: Arc<Mutex<maintenance::Calibrator>>,
    pub logger: Arc<Logger>,
    pub recovery_wake: Arc<(Mutex<bool>, Condvar)>,
    pub reclaim_wake: Arc<(Mutex<bool>, Condvar)>,
    pub throttle_snapshot: Arc<Mutex<HashMap<String, throttle::ThrottledState>>>,
    pub event_log: events::EventLog, // <- swap in the real type from new_log()
    pub spike_snapshot: Arc<Mutex<spike_mode::SpikeSnapshot>>,
    pub leak_snapshot: Arc<Mutex<leak_guard::LeakSnapshot>>,
    /// Pids an IPC `unfreeze` call wants released early from `SpikeTracker.victims`
    /// (owned solely by the evictor thread — IPC can't mutate it directly). Drained
    /// by the evictor every cycle, including PSI-timeout calm ticks.
    pub spike_release_requests: Arc<Mutex<Vec<Pid>>>,
}

pub fn initialize() -> AppState {
    memlock::try_lock_memory();

    let frozen = Arc::new(Mutex::new(FrozenRegistry::load()));
    let checkpointed = Arc::new(Mutex::new(CheckpointRegistry::load()));
    spike_mode::SpikeTracker::load_and_unfreeze_victims();

    cleanup_orphaned_snapshots(&checkpointed);
    print_startup_banner();
    if crate::policy::observing() {
        mgd_common::sync_print!(
            "[observe] Previous frozen/checkpoint/spike state is retained. Recovery is blocked; finish recovery in apply mode before switching to observe."
        );
    }

    plugin_server::init_plugins();

    let calibrator = Arc::new(Mutex::new(maintenance::load_calibrator()));
    let logger = Arc::new(Logger::new(config::get().log_keep));
    executor::killer::set_audit_log(logger.clone());

    let event_log = events::new_log();
    events::set_global(&event_log);

    lifecycle::register_signal_handlers();

    AppState {
        frozen,
        checkpointed,
        calibrator,
        logger,
        recovery_wake: Arc::new((Mutex::new(false), Condvar::new())),
        reclaim_wake: Arc::new((Mutex::new(false), Condvar::new())),
        throttle_snapshot: Arc::new(Mutex::new(HashMap::new())),
        event_log,
        spike_snapshot: Arc::new(Mutex::new(spike_mode::SpikeSnapshot {
            active: vec![],
            victims: vec![],
        })),
        leak_snapshot: Arc::new(Mutex::new(leak_guard::LeakSnapshot { groups: vec![] })),
        spike_release_requests: Arc::new(Mutex::new(Vec::new())),
    }
}

fn print_startup_banner() {
    println!("Memory Guardian v{}", env!("CARGO_PKG_VERSION"));
    println!(
        "  Policy mode:        {} (change requires restart)",
        config::get().policy_mode.as_str()
    );
    println!("  PressureResponder:  PSI epoll trigger (zero-CPU idle)");
    println!("  RecoveryManager:    condvar sleep (wakes on freeze/checkpoint)");
    println!("  MaintenanceManager: 60s poll (idle reaps, housekeeping)");
    println!(
        "  IPC socket:         {}",
        mgd_common::socket::socket_path().display()
    );

    match executor::checkpoint::helper_path() {
        Some(p) => println!(
            "  Checkpoint Helper:  {} (usable only in apply mode; checks permissions and runs criu)",
            p.display()
        ),
        None => println!("  Checkpoint Helper:  not found (checkpoint candidates skipped)"),
    }
    println!("Press Ctrl+C to stop\n");
}

/// Report snapshot dirs that the persisted registry does not reference. They are
/// NEVER deleted automatically: such a directory can be the only surviving copy of
/// a process killed after a successful dump whose registry write was lost.
fn cleanup_orphaned_snapshots(checkpointed: &Arc<Mutex<CheckpointRegistry>>) {
    let dir = mgd_common::util::home_dir().join(".local/share/mgd/snapshots");
    // A previous daemon that died mid-dump left its source tree stopped: resume it
    // before anything else (apply mode only; observe mode never signals).
    if !crate::policy::observing() {
        let registered: std::collections::HashSet<std::path::PathBuf> = checkpointed
            .lock()
            .unwrap()
            .entries_lightest_first()
            .into_iter()
            .map(|(_, _, path, _, _)| path)
            .collect();
        let n = executor::checkpoint::recover_interrupted_dumps(&dir, &registered);
        if n > 0 {
            mgd_common::sync_print!(
                "[startup] Resumed {n} task(s) left stopped by an interrupted checkpoint"
            );
        }
    }
    report_orphaned_snapshots(checkpointed, &dir);
}

fn report_orphaned_snapshots(
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    dir: &std::path::Path,
) -> Vec<std::path::PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let active_dirs: std::collections::HashSet<std::path::PathBuf> = {
        let reg = checkpointed.lock().unwrap();
        reg.entries_lightest_first()
            .into_iter()
            .map(|(_, _, path, _, _)| path)
            .collect()
    };
    let mut orphans = Vec::new();
    for entry in entries.flatten() {
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            let path = entry.path();
            if !active_dirs.contains(&path) {
                mgd_common::sync_print!(
                    "[startup] Preserving unregistered snapshot for manual recovery: {:?}",
                    path
                );
                orphans.push(path);
            }
        }
    }
    orphans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orphaned_snapshot_data_is_preserved_on_startup() {
        let dir = crate::test_support::TestDir::new();
        let snapshot = dir.0.join("orphan");
        std::fs::create_dir(&snapshot).unwrap();
        std::fs::write(snapshot.join("image"), b"checkpoint data").unwrap();
        let orphans =
            report_orphaned_snapshots(&Arc::new(Mutex::new(CheckpointRegistry::new())), &dir.0);
        assert_eq!(orphans, vec![snapshot.clone()]);
        assert_eq!(
            std::fs::read(snapshot.join("image")).unwrap(),
            b"checkpoint data"
        );
    }
}
