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
mod monitor;
mod plugin_server;
mod policy;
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

    // Actors that can freeze or restore stop first; resume the workload BEFORE the
    // potentially slow joins so a late systemd kill cannot strand stopped processes.
    let _ = pressure_responder.join();
    let _ = recovery_manager.join();
    lifecycle::shutdown_unfreeze(&state.frozen);

    let _ = ipc_server.join();
    let _ = maintenance_manager.join();

    behavior::flush();
    plugin_server::shutdown_plugins();

    // A freeze accepted by IPC while shutting down is resumed too (idempotent).
    lifecycle::shutdown_unfreeze(&state.frozen);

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
