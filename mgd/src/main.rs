mod app_recovery;
mod appgroup;
mod behavior;
mod cleanup;
mod config;
mod engine;
mod events;
mod evictor;
mod executor;
mod idle_apps;
mod init;
mod ipc;
mod leak_guard;
mod lifecycle;
mod maintenance;
mod memlock;
mod metrics;
mod monitor;
mod notify;
mod plugin_server;
mod policy;
mod pressure_state;
mod recovery;
mod spike_mode;
#[cfg(test)]
mod test_support;
mod throttle;
mod tmp_clean;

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

    // Detached: notify-send may be waiting for the desktop when the daemon stops.
    if let Err(e) = thread::Builder::new()
        .name("mgd-notify".into())
        .spawn(notify::run)
    {
        mgd_common::sync_eprint!("[notify] no desktop notifications: {e}");
    }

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

    let reclaim_worker = {
        let l = Arc::clone(&state.logger);
        thread::spawn(move || evictor::reclaim_worker::run(&l))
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
    // After the resume: nothing stopped waits for the step in progress.
    if !lifecycle::join_until(reclaim_worker, in_secs(3)) {
        late.push("reclaim worker");
    }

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

/// Ask the running daemon to freeze `pid`. No daemon means no freeze: a stop
/// without an ownership record is never resumed automatically.
fn legacy_freeze_via_ipc(socket: &std::path::Path, pid: Pid) -> Result<String, String> {
    let stream = std::os::unix::net::UnixStream::connect(socket).map_err(|e| {
        format!("mgd is not running ({e}); start it, then use `mgctl freeze {pid}`")
    })?;
    daemon_request(stream, "freeze", pid)
}

/// Resume `pid` through the running daemon, which owns the record. Only when no
/// daemon answers is it signalled here, still bound to one process generation:
/// the one the stopped daemon recorded, else the current one.
fn legacy_unfreeze(socket: &std::path::Path, pid: Pid) -> Result<String, String> {
    if let Ok(stream) = std::os::unix::net::UnixStream::connect(socket) {
        return daemon_request(stream, "unfreeze", pid);
    }
    let start = executor::registry::FrozenRegistry::load()
        .entry(pid)
        .map(|e| e.start)
        .or_else(|| executor::read_start_time(pid))
        .ok_or("no such process")?;
    match executor::freezer::unfreeze_typed(pid, start)? {
        executor::Signaled::Delivered => Ok(format!("✓ Unfrozen PID {pid}")),
        executor::Signaled::Gone => Err("process is gone".into()),
        executor::Signaled::Replaced => Err("PID now belongs to another process".into()),
    }
}

fn daemon_request(
    mut stream: std::os::unix::net::UnixStream,
    cmd: &str,
    pid: Pid,
) -> Result<String, String> {
    use std::io::{Read, Write};
    let timeout = Some(std::time::Duration::from_secs(5));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    writeln!(stream, "{cmd} {pid}").map_err(|e| e.to_string())?;
    let mut reply = String::new();
    stream
        .read_to_string(&mut reply)
        .map_err(|e| e.to_string())?;
    let reply = reply.trim();
    match reply.strip_prefix("ERR ") {
        Some(e) => Err(e.to_string()),
        None => Ok(reply.strip_prefix("OK ").unwrap_or(reply).to_string()),
    }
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
            // Through the daemon's `freeze`: a durable Manual ownership record is
            // written first, and observe mode is honoured. Signalling directly
            // would leave a stopped process nothing owns.
            match legacy_freeze_via_ipc(&mgd_common::socket::socket_path(), pid) {
                Ok(reply) => println!("{reply}"),
                Err(e) => eprintln!("✗ Failed: {e}"),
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
            match legacy_unfreeze(&mgd_common::socket::socket_path(), pid) {
                Ok(reply) => println!("{reply}"),
                Err(e) => eprintln!("✗ Failed: {e}"),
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

#[cfg(test)]
mod legacy_cli_tests {
    use super::*;

    #[test]
    fn legacy_freeze_goes_through_the_daemon_and_never_signals_alone() {
        let dir = std::env::temp_dir().join(format!("mgd-legacy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mgd.sock");
        // No daemon: refused, nothing signalled (pid 1 would be refused anyway).
        assert!(legacy_freeze_via_ipc(&sock, Pid(1)).is_err());

        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            use std::io::{BufRead, Write};
            let (mut s, _) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(s.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            writeln!(s, "OK frozen pid=4242").unwrap();
            line
        });
        let reply = legacy_freeze_via_ipc(&sock, Pid(4242)).unwrap();
        assert_eq!(reply, "frozen pid=4242");
        assert_eq!(server.join().unwrap().trim(), "freeze 4242");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_unfreeze_asks_the_daemon_first() {
        let dir = std::env::temp_dir().join(format!("mgd-legacy-un-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mgd.sock");
        assert_eq!(
            legacy_unfreeze(&sock, Pid(u32::MAX - 1)).unwrap_err(),
            "no such process"
        );
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            use std::io::{BufRead, Write};
            let (mut s, _) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(s.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            writeln!(s, "ERR no frozen process matching '4242'").unwrap();
            line
        });
        // The daemon's refusal is final: no direct signal behind its back.
        assert!(
            legacy_unfreeze(&sock, Pid(4242))
                .unwrap_err()
                .starts_with("no frozen")
        );
        assert_eq!(server.join().unwrap().trim(), "unfreeze 4242");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
