mod app_recovery;
mod appgroup;
mod behavior;
mod config;
mod engine;
mod events;
mod evictor;
mod executor;
mod init;
mod ipc;
mod leak_guard;
mod lifecycle;
mod maintenance;
mod memlock;
mod metrics;
mod monitor;
mod plugin_server;
mod policy;
mod pressure_state;
mod recovery;
mod spike_mode;
#[cfg(test)]
mod test_support;
mod throttle;

use mgd_common::types::Pid;
use std::sync::Arc;
use std::thread;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if handle_legacy_cli(&args) {
        return;
    }

    // Exclusive ownership first: a second daemon must not reach recovery, snapshot
    // handling, plugin start or any intervention.
    let _instance_lock = match lifecycle::acquire_instance_lock(&lifecycle::instance_lock_path()) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!(
                "mgd: another instance owns {} ({e}); exiting without touching any state",
                lifecycle::instance_lock_path().display()
            );
            std::process::exit(1);
        }
    };

    let state = init::initialize();

    crate::app_recovery::register(
        Arc::clone(&state.recovery_wake),
        Arc::clone(&state.spike_release_requests),
    );

    let pressure_responder = {
        let f = Arc::clone(&state.frozen);
        let c = Arc::clone(&state.checkpointed);
        let l = Arc::clone(&state.logger);
        let w = Arc::clone(&state.recovery_wake);
        let rw = Arc::clone(&state.reclaim_wake);
        let cal = Arc::clone(&state.calibrator);
        let ts = Arc::clone(&state.throttle_snapshot);
        let el = Arc::clone(&state.event_log);
        let ss = Arc::clone(&state.spike_snapshot);
        let ls = Arc::clone(&state.leak_snapshot);
        let sr = Arc::clone(&state.spike_release_requests);
        thread::spawn(move || evictor::run(f, c, l, w, rw, cal, ts, el, ss, ls, sr))
    };

    let recovery_manager = {
        let f = Arc::clone(&state.frozen);
        let c = Arc::clone(&state.checkpointed);
        let l = Arc::clone(&state.logger);
        let w = Arc::clone(&state.recovery_wake);
        thread::spawn(move || recovery::run(f, c, l, w))
    };

    let ipc_server = {
        let f = Arc::clone(&state.frozen);
        let c = Arc::clone(&state.checkpointed);
        let ts = Arc::clone(&state.throttle_snapshot);
        let el = Arc::clone(&state.event_log);
        let ss = Arc::clone(&state.spike_snapshot);
        let ls = Arc::clone(&state.leak_snapshot);
        let sr = Arc::clone(&state.spike_release_requests);
        thread::spawn(move || ipc::run_server(f, c, ts, el, ss, ls, sr))
    };

    let maintenance_manager = {
        let l = Arc::clone(&state.logger);
        let f = Arc::clone(&state.frozen);
        let c = Arc::clone(&state.checkpointed);
        let cal = Arc::clone(&state.calibrator);
        let rw = Arc::clone(&state.reclaim_wake);
        thread::spawn(move || maintenance::run(l, f, c, cal, rw))
    };

    // Shutdown is bounded well inside systemd's TimeoutStopSec=10 whatever a worker
    // is blocked on (e.g. a 120s restore helper): no join waits past its deadline,
    // and unfreezing never depends on a join. Registry state is persisted on every
    // mutation, so anything left unresolved is recovered at the next start.
    //
    // The deadlines run from the shutdown REQUEST. Taking `began` before this wait
    // would start the clock at startup and shut the daemon down ~5 s after launch.
    lifecycle::wait_for_shutdown();
    let began = std::time::Instant::now();
    let in_secs = |s: u64| began + std::time::Duration::from_secs(s);
    // A worker that misses its deadline is reported, never silently ignored.
    let mut late = Vec::new();
    if !lifecycle::join_until(pressure_responder, in_secs(3)) {
        late.push("pressure responder");
    }
    if !lifecycle::join_until(recovery_manager, in_secs(3)) {
        late.push("recovery manager");
    }
    lifecycle::shutdown_unfreeze(&state.frozen);

    if !lifecycle::join_until(ipc_server, in_secs(5)) {
        late.push("ipc server");
    }
    if !lifecycle::join_until(maintenance_manager, in_secs(5)) {
        late.push("maintenance manager");
    }
    if !late.is_empty() {
        mgd_common::sync_eprint!(
            "[shutdown] still running at their deadline (state is durable; recovered at next start): {}",
            late.join(", ")
        );
    }

    behavior::flush();
    plugin_server::shutdown_plugins();

    // A freeze accepted by IPC while shutting down is resumed too (idempotent).
    lifecycle::shutdown_unfreeze(&state.frozen);
    // Whatever CPU/memory limits are still recorded as ours (the evictor may have
    // been abandoned at its join deadline) go back to their original values.
    throttle::restore_every_owned();

    maintenance::flush_calibration(&state.calibrator, &state.logger, &config::get().psi);
}

fn handle_legacy_cli(args: &[String]) -> bool {
    if args.len() < 2 {
        return false;
    }
    match args[1].as_str() {
        "freeze" if args.len() == 3 => {
            let pid: Pid = match args[2].parse() {
                Ok(p) => Pid(p),
                Err(_) => {
                    eprintln!("Error: PID must be a number");
                    return true;
                }
            };
            let r = executor::freezer::freeze(pid);
            if r.success {
                println!("✓ Frozen PID {pid}");
            } else {
                eprintln!("✗ Failed: {}", r.error.unwrap_or_default());
            }
            true
        }
        "unfreeze" if args.len() == 3 => {
            let pid: Pid = match args[2].parse() {
                Ok(p) => Pid(p),
                Err(_) => {
                    eprintln!("Error: PID must be a number");
                    return true;
                }
            };
            let r = executor::freezer::unfreeze(pid);
            if r.success {
                println!("✓ Unfrozen PID {pid}");
            } else {
                eprintln!("✗ Failed: {}", r.error.unwrap_or_default());
            }
            true
        }
        "freeze" | "unfreeze" => {
            eprintln!("Usage: mgd {} <pid>", args[1]);
            true
        }
        other => {
            eprintln!(
                "mgd: unknown subcommand '{other}'\nUsage: mgd freeze <pid> | mgd unfreeze <pid>"
            );
            true
        }
    }
}
