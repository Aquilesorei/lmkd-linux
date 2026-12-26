use crate::executor;
use crate::executor::registry::FrozenRegistry;
use mgd_common::output::locked_print;
use mgd_common::types::Pid;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Lock file guarding the single running daemon (next to the control socket).
pub fn instance_lock_path() -> std::path::PathBuf {
    mgd_common::socket::socket_path().with_extension("lock")
}

/// Take the exclusive daemon-ownership lock. Must succeed BEFORE any recovery,
/// cleanup, plugin start or intervention. The returned file must live as long
/// as the process; the kernel releases the lock when the process dies, so a
/// crash never leaves a stale lock behind.
pub fn acquire_instance_lock(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path)?;
    // SAFETY: valid, owned descriptor; flock has no memory effects.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static RELOAD_CONFIG: AtomicBool = AtomicBool::new(false);

pub fn should_shutdown() -> bool {
    SHUTDOWN.load(Ordering::Relaxed)
}

/// Sleep up to `total`, returning early once shutdown is requested. Keeps every
/// polling thread's exit latency well under systemd's stop timeout.
pub fn interruptible_sleep(total: std::time::Duration) {
    let end = std::time::Instant::now() + total;
    while !should_shutdown() {
        let now = std::time::Instant::now();
        if now >= end {
            break;
        }
        std::thread::sleep((end - now).min(std::time::Duration::from_millis(250)));
    }
}

/// Block the calling thread until shutdown is requested (SIGINT/SIGTERM or
/// `request_shutdown`). The daemon's lifetime is this wait: the join deadlines that
/// follow are measured from the moment of the request, never from startup.
pub fn wait_for_shutdown() {
    while !should_shutdown() {
        interruptible_sleep(std::time::Duration::from_secs(1));
    }
}

/// Join `handle` if it finishes before `deadline`; otherwise leave it running
/// (the process exit ends it) and return false. Shutdown must stay bounded no
/// matter what a worker is blocked on.
pub fn join_until<T>(handle: std::thread::JoinHandle<T>, deadline: std::time::Instant) -> bool {
    while !handle.is_finished() {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    if handle.join().is_err() {
        mgd_common::sync_eprint!("[shutdown] a worker thread had panicked");
    }
    true
}

/// Ask every thread to stop (used when the daemon cannot operate, e.g. no socket).
pub fn request_shutdown() {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

pub fn should_reload() -> bool {
    RELOAD_CONFIG.swap(false, Ordering::Relaxed)
}

pub fn register_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_sigterm as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_sigterm as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGHUP,
            handle_sighup as *const () as libc::sighandler_t,
        );
    }
}

pub extern "C" fn handle_sigterm(_: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

pub extern "C" fn handle_sighup(_: libc::c_int) {
    RELOAD_CONFIG.store(true, Ordering::Relaxed);
}

/// Unfreeze all processes still in the registry after both actors have stopped.
pub fn shutdown_unfreeze(frozen: &Arc<Mutex<FrozenRegistry>>) {
    if crate::policy::observing() {
        return;
    }
    let reg = frozen.lock().unwrap();
    let entries: Vec<(Pid, u64)> = reg
        .frozen_pids()
        .into_iter()
        .map(|pid| (pid, reg.start_time(pid)))
        .collect();
    drop(reg); // release lock before I/O

    if entries.is_empty() {
        return;
    }

    locked_print("\n[shutdown] Unfreezing all frozen processes...");
    for (pid, st) in &entries {
        let r = executor::freezer::unfreeze_checked(*pid, *st);
        if r.success {
            // Resumed (or verifiably gone/replaced): the record is complete. A
            // failure keeps it so the next start retries.
            frozen.lock().unwrap().remove(*pid);
            mgd_common::sync_print!("  ✓ Unfroze PID {pid}");
        } else {
            mgd_common::sync_eprint!("  ✗ PID {pid}: {}", r.error.unwrap_or_default());
        }
    }
    locked_print("[shutdown] Done.");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// D9: a second daemon cannot take the ownership lock while the first holds it,
    /// and can once the first died. The holder is another process, as in reality: a
    /// lock held here would be inherited by the children other tests fork, and
    /// outlive its `File` until they exec.
    #[test]
    fn second_instance_cannot_acquire_the_lock() {
        use std::io::Read;
        use std::process::{Command, Stdio};
        let dir = crate::test_support::TestDir::new();
        let path = dir.0.join("mgd.lock");
        let mut first = Command::new("flock")
            .args(["--nonblock", "--no-fork"])
            .arg(&path)
            .args(["sh", "-c", "echo; read x"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let ready = first.stdout.as_mut().unwrap().read_exact(&mut [0]);
        let while_held = acquire_instance_lock(&path);
        first.kill().unwrap();
        first.wait().unwrap();
        ready.unwrap();
        assert_eq!(
            while_held.unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(acquire_instance_lock(&path).is_ok(), "released by death");
    }

    /// Item 3: a worker blocked past its deadline is abandoned, not waited for.
    #[test]
    fn join_until_abandons_a_blocked_worker() {
        let blocked = std::thread::spawn(|| std::thread::sleep(std::time::Duration::from_secs(30)));
        let began = std::time::Instant::now();
        assert!(!join_until(
            blocked,
            began + std::time::Duration::from_millis(100)
        ));
        assert!(began.elapsed() < std::time::Duration::from_secs(5));
        let quick = std::thread::spawn(|| 7);
        assert!(join_until(quick, began + std::time::Duration::from_secs(5)));
    }
}
