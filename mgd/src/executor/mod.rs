pub mod checkpoint;
pub mod freezer;
pub mod killer;
pub mod registry;

use std::fs;

use mgd_common::types::Pid;

#[derive(Debug)]
pub struct OpResult {
    pub success: bool,
    pub error: Option<String>,
}

impl OpResult {
    pub fn success() -> Self {
        Self {
            success: true,
            error: None,
        }
    }

    pub fn fail<S: Into<String>>(error: S) -> Self {
        Self {
            success: false,
            error: Some(error.into()),
        }
    }
}
/// Start time of a live process; None when it is gone, a zombie or unreadable.
pub fn read_start_time(pid: Pid) -> Option<u64> {
    probe_start_time(pid).ok().flatten()
}

/// Process-start probe that distinguishes "the process is gone" (`Ok(None)`)
/// from "its identity could not be read" (`Err`). Callers that own recovery state
/// must not treat the second case as disappearance. A zombie is gone: it only
/// waits for its parent and can never run again.
pub fn probe_start_time(pid: Pid) -> std::io::Result<Option<u64>> {
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => s,
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.raw_os_error() == Some(libc::ESRCH) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    parse_live_start(&stat)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid process stat"))
}

/// `Some(None)` = dead (state X, or Z). A thread-group leader that exited while
/// other threads still run also reads Z, but its thread count stays above one.
/// Splits on the LAST ") ": comm may contain parentheses.
fn parse_live_start(stat: &str) -> Option<Option<u64>> {
    let fields: Vec<&str> = stat.rsplit_once(") ")?.1.split_whitespace().collect();
    let start = fields.get(19)?.parse().ok()?;
    let threads: i64 = fields.get(17)?.parse().ok()?;
    let dead = match *fields.first()? {
        "X" | "x" => true,
        "Z" => threads <= 1,
        _ => false,
    };
    Some((!dead).then_some(start))
}

/// PIDs the kernel lists in `cgroup`'s `cgroup.procs`; None when unreadable. A
/// membership that cannot be read is never assumed to be harmless.
pub fn cgroup_members(cgroup: &str) -> Option<Vec<u32>> {
    use std::io::Read;
    let path = crate::throttle::cgroup_sysfs_path(cgroup, "cgroup.procs");
    let mut text = String::new();
    fs::File::open(path)
        .ok()?
        .take(1 << 20)
        .read_to_string(&mut text)
        .ok()?;
    Some(text.lines().filter_map(|l| l.trim().parse().ok()).collect())
}

/// At most this many SIGTERM→wait→SIGKILL escalations run at once. Each blocks up
/// to seconds, so an unbounded one-thread-per-victim fan-out would itself become
/// a memory/thread problem exactly when the system is already starved.
const MAX_SIGNAL_WORKERS: usize = 8;
static SIGNAL_WORKERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Run a blocking signal escalation on a bounded worker. `false` (saturated, or
/// the OS refused a thread) means NOTHING was started: the caller reports a
/// failure and the next cycle re-plans — never a panic, never a silent drop.
pub fn spawn_signal_worker(job: impl FnOnce() + Send + 'static) -> bool {
    use std::sync::atomic::Ordering;
    if SIGNAL_WORKERS.fetch_add(1, Ordering::AcqRel) >= MAX_SIGNAL_WORKERS {
        SIGNAL_WORKERS.fetch_sub(1, Ordering::AcqRel);
        return false;
    }
    let started = std::thread::Builder::new()
        .name("mgd-signal".into())
        .spawn(move || {
            job();
            SIGNAL_WORKERS.fetch_sub(1, Ordering::AcqRel);
        });
    if started.is_err() {
        SIGNAL_WORKERS.fetch_sub(1, Ordering::AcqRel);
        return false;
    }
    true
}

/// Result of a pidfd-verified signal.
#[derive(Debug, PartialEq, Eq)]
pub enum Signaled {
    Delivered,
    /// No such process (never existed, or exited before the pidfd was opened).
    Gone,
    /// The PID now belongs to a different process generation. Nothing was sent.
    Replaced,
}

/// Send `signal` to `pid` only if it still is the process generation that started
/// at `expected_start`. The pidfd pins the target between the identity check and
/// the delivery, so a recycled PID can never receive the signal.
/// Callers add their own policy gating.
pub fn signal_verified(pid: Pid, expected_start: u64, signal: i32) -> std::io::Result<Signaled> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let target = i32::try_from(pid.0)
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid process PID")
        })?;
    // SAFETY: pidfd_open takes plain integers and returns a new descriptor or -1.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, target, 0) };
    if raw < 0 {
        let e = std::io::Error::last_os_error();
        return if e.raw_os_error() == Some(libc::ESRCH) {
            Ok(Signaled::Gone)
        } else {
            Err(e)
        };
    }
    // SAFETY: `raw` is a freshly opened descriptor owned by nobody else.
    let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    match probe_start_time(pid)? {
        None => return Ok(Signaled::Gone),
        Some(st) if st != expected_start => return Ok(Signaled::Replaced),
        Some(_) => {}
    }
    // SAFETY: valid pidfd, null siginfo, no flags.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if ret == 0 {
        return Ok(Signaled::Delivered);
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::ESRCH) {
        Ok(Signaled::Gone)
    } else {
        Err(e)
    }
}

/// Port over the destructive side effects of plan execution. `execute_plan()` /
/// `execute_decision()` (evictor.rs) orchestrate through this seam so their
/// branching — skip-frozen, destructive counting, post-freeze reclaim, checkpoint
/// failure handling — is unit-testable with a mock. Logging and event recording stay
/// outside the sink: they are already-tested infrastructure.
use crate::engine::decision::Decision;

pub trait ActionSink {
    // `start` is the start time observed when the process was selected: the real
    // sink refuses to signal when that identity is unknown or has changed.
    /// SIGSTOP.
    fn freeze(&mut self, pid: Pid, start: Option<u64>) -> OpResult;
    /// SIGCONT — rollback for a freeze whose registry fingerprint failed.
    fn unfreeze(&mut self, pid: Pid, start: Option<u64>) -> OpResult;
    /// SIGTERM→wait→SIGKILL, run asynchronously (returns immediately). `notice` is
    /// shown once the process is gone.
    fn terminate(
        &mut self,
        pid: Pid,
        start: Option<u64>,
        notice: crate::notify::Closing,
    ) -> OpResult;
    /// Immediate SIGKILL.
    fn kill(&mut self, pid: Pid, start: Option<u64>) -> OpResult;
    /// CRIU dump via the mgd-checkpoint helper; SIGKILL on successful dump.
    fn checkpoint(&mut self, pid: Pid, name: &str) -> checkpoint::CheckpointResult;
    /// Queue a reclaim of the cgroup of the process `d` just froze. Returns at once;
    /// `Ok(false)` = not queued (already pending, recently refused, queue full).
    fn reclaim(&mut self, d: &Decision, cgroup: &str, bytes: u64) -> std::io::Result<bool>;

    /// Kernel-reported members of a cgroup (None = unreadable ⇒ reclaim is denied).
    fn cgroup_members(&mut self, cgroup: &str) -> Option<Vec<u32>> {
        cgroup_members(cgroup)
    }

    /// Checkpoint with a durable recovery record made BEFORE the source is
    /// terminated. The default (test sinks) registers after the fact.
    fn checkpoint_registered(
        &mut self,
        pid: Pid,
        name: &str,
        ledger: checkpoint::Ledger<'_>,
    ) -> checkpoint::CheckpointResult {
        let result = self.checkpoint(pid, name);
        if result.success
            && let Some(dir) = result.snapshot_dir.as_deref()
            && let Err(e) = ledger(checkpoint::LedgerStage::Prepare(dir))
        {
            return checkpoint::CheckpointResult::err(
                pid,
                format!("cannot durably register checkpoint: {e}"),
            );
        }
        result
    }
}

/// The only production `ActionSink` — delegates to the real executors.
pub struct RealSink;

impl ActionSink for RealSink {
    fn checkpoint(&mut self, pid: Pid, name: &str) -> checkpoint::CheckpointResult {
        checkpoint::checkpoint(pid, name)
    }

    fn reclaim(&mut self, d: &Decision, cgroup: &str, bytes: u64) -> std::io::Result<bool> {
        use crate::evictor::reclaim_worker::{Request, Source, request};
        request(Request {
            pid: d.pid,
            start: d.start,
            name: d.name.clone(),
            cgroup: cgroup.to_owned(),
            bytes,
            source: Source::PostFreeze,
            advice: Some(crate::behavior::Advice::not_consulted(bytes)),
        })
    }

    fn freeze(&mut self, pid: Pid, start: Option<u64>) -> OpResult {
        match start {
            Some(st) => freezer::freeze_checked(pid, st),
            None => OpResult::fail("process identity unavailable — refusing to freeze"),
        }
    }

    fn unfreeze(&mut self, pid: Pid, start: Option<u64>) -> OpResult {
        match start {
            Some(st) => freezer::unfreeze_checked(pid, st),
            None => OpResult::fail("process identity unavailable — refusing to unfreeze"),
        }
    }

    fn terminate(
        &mut self,
        pid: Pid,
        start: Option<u64>,
        notice: crate::notify::Closing,
    ) -> OpResult {
        if let Err(e) = crate::policy::require_apply("terminate") {
            return OpResult::fail(e.to_string());
        }
        let Some(st) = start else {
            return OpResult::fail("process identity unavailable — refusing to terminate");
        };
        if !spawn_signal_worker(move || {
            killer::close(pid, st, notice, killer::sigterm_for_memory);
        }) {
            return OpResult::fail("terminate workers saturated — retry next cycle");
        }
        OpResult::success()
    }

    fn kill(&mut self, pid: Pid, start: Option<u64>) -> OpResult {
        match start {
            Some(st) => killer::sigkill_verified(pid, st),
            None => OpResult::fail("process identity unavailable — refusing to kill"),
        }
    }

    fn checkpoint_registered(
        &mut self,
        pid: Pid,
        name: &str,
        ledger: checkpoint::Ledger<'_>,
    ) -> checkpoint::CheckpointResult {
        checkpoint::checkpoint_registered(pid, name, ledger)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn sleeper() -> std::process::Child {
        Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .unwrap()
    }

    /// D3: a signal bound to a stale generation is never delivered.
    #[test]
    fn signal_to_a_different_generation_is_refused() {
        let mut child = sleeper();
        let pid = Pid(child.id());
        let start = read_start_time(pid).unwrap();
        assert_eq!(
            signal_verified(pid, start + 1, libc::SIGKILL).unwrap(),
            Signaled::Replaced
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "replacement must be untouched"
        );
        assert_eq!(signal_verified(pid, start, 0).unwrap(), Signaled::Delivered);
        assert_eq!(
            signal_verified(pid, start, libc::SIGKILL).unwrap(),
            Signaled::Delivered
        );
        child.wait().unwrap();
        assert_eq!(signal_verified(pid, start, 0).unwrap(), Signaled::Gone);
    }

    /// D6: "gone" and "unreadable" are different answers.
    #[test]
    fn start_time_probe_distinguishes_gone_from_alive() {
        assert!(probe_start_time(Pid(std::process::id())).unwrap().is_some());
        assert_eq!(probe_start_time(Pid(u32::MAX - 1)).unwrap(), None);
    }

    /// A zombie is dead for every caller; an exited leader with live threads is not.
    #[test]
    fn zombie_is_gone_but_a_leader_with_threads_is_not() {
        let stat = |state: &str, threads: u32| {
            format!("7 (a) b) {state} 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 {threads} 0 555 0 0")
        };
        assert_eq!(parse_live_start(&stat("T", 1)), Some(Some(555)));
        assert_eq!(parse_live_start(&stat("Z", 1)), Some(None));
        assert_eq!(parse_live_start(&stat("X", 0)), Some(None));
        assert_eq!(parse_live_start(&stat("Z", 4)), Some(Some(555)));
        assert_eq!(parse_live_start("garbage"), None);

        let mut child = sleeper();
        let pid = Pid(child.id());
        let start = read_start_time(pid).unwrap();
        child.kill().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while probe_start_time(pid).unwrap().is_some() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // Not reaped yet, so /proc still lists it.
        assert!(std::path::Path::new(&format!("/proc/{pid}")).exists());
        assert_eq!(
            signal_verified(pid, start, libc::SIGCONT).unwrap(),
            Signaled::Gone
        );
        child.wait().unwrap();
    }

    /// G5: the worker pool is bounded, reports saturation, and frees its slots.
    #[test]
    fn signal_workers_are_bounded_and_released() {
        use std::sync::mpsc::channel;
        let (release_tx, release_rx) = channel::<()>();
        let release_rx = std::sync::Arc::new(std::sync::Mutex::new(release_rx));
        let mut started = 0;
        for _ in 0..(MAX_SIGNAL_WORKERS + 4) {
            let rx = std::sync::Arc::clone(&release_rx);
            if spawn_signal_worker(move || {
                let _ = rx.lock().unwrap().recv();
            }) {
                started += 1;
            }
        }
        assert!(started <= MAX_SIGNAL_WORKERS, "started {started}");
        for _ in 0..started {
            release_tx.send(()).unwrap();
        }
        // Slots come back once the jobs finish.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while SIGNAL_WORKERS.load(std::sync::atomic::Ordering::Acquire) > 0
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(spawn_signal_worker(|| {}));
    }
}
