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

    /// D9: a second daemon cannot take the ownership lock while the first holds it.
    #[test]
    fn second_instance_cannot_acquire_the_lock() {
        let path = std::env::temp_dir().join(format!("mgd-lock-{}.lock", std::process::id()));
        let first = acquire_instance_lock(&path).unwrap();
        assert!(acquire_instance_lock(&path).is_err());
        drop(first);
        assert!(acquire_instance_lock(&path).is_ok(), "released on drop/exit");
        let _ = std::fs::remove_file(&path);
    }
}
