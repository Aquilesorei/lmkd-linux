use std::thread;
use std::time::Duration;

use mgd_common::logger::{LogAction, Logger};
use mgd_common::types::Pid;

use super::OpResult;

static AUDIT: std::sync::OnceLock<std::sync::Arc<Logger>> = std::sync::OnceLock::new();

/// Session log for signals sent away from a caller that holds the logger (worker
/// threads, checkpoint descendants). Set once at startup.
pub fn set_audit_log(log: std::sync::Arc<Logger>) {
    let _ = AUDIT.set(log);
}

pub fn audit_log() -> Option<&'static Logger> {
    AUDIT.get().map(|l| l.as_ref())
}

/// Every destructive signal leaves a line in the session log.
pub fn audit(action: LogAction, pid: Pid, name: &str, detail: &str) {
    if let Some(log) = AUDIT.get() {
        log.log(action, pid, name, 0.0, detail);
    }
}

pub fn comm(pid: Pid) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "?".into())
}

/// SIGTERM → 5s wait → SIGKILL, bound to one process generation. A recycled PID
/// is never signalled, and an unknown identity declines the operation.
pub fn sigterm_verified(pid: Pid, start: u64) -> OpResult {
    terminate_unless(pid, start, &|| false)
}

/// For the evictor: the SIGKILL is dropped if memory recovered during the grace.
/// Unreadable memory state does not count as recovered.
pub fn sigterm_for_memory(pid: Pid, start: u64) -> OpResult {
    terminate_unless(pid, start, &|| {
        let psi = crate::monitor::psi::read_pressure();
        let mem = crate::monitor::meminfo::try_read_meminfo();
        matches!((psi, mem), (Ok(p), Some(m))
            if crate::evictor::headroom_spares(p.some_avg10, m.available_kb, m.total_kb))
    })
}

/// Run `stop` on a process and announce it once it is confirmed closed by mgd.
/// Blocks as long as `stop` does.
pub fn close(
    pid: Pid,
    start: u64,
    notice: crate::notify::Closing,
    stop: impl FnOnce(Pid, u64) -> OpResult,
) -> OpResult {
    // `stop` also succeeds on a process that had already exited by itself.
    let alive = super::read_start_time(pid) == Some(start);
    let r = stop(pid, start);
    if alive && r.success {
        crate::notify::post(crate::notify::Event::Closed(notice));
    }
    r
}

fn terminate_unless(pid: Pid, start: u64, recovered: &dyn Fn() -> bool) -> OpResult {
    if let Err(e) = crate::policy::require_apply("terminate") {
        return OpResult::fail(e.to_string());
    }
    // Focus may have moved to this application since the decision was made.
    if crate::app_recovery::protects(pid, Some(start)) {
        return OpResult::fail("foreground application: termination declined");
    }
    let name = comm(pid);
    escalate(pid, start, Duration::from_secs(5), recovered, &|detail| {
        audit(LogAction::Kill, pid, &name, detail);
    })
}

/// The signals themselves, once policy and protection have been checked. `trace`
/// gets the outcome whenever the process outlived the grace period.
fn escalate(
    pid: Pid,
    start: u64,
    grace: Duration,
    recovered: &dyn Fn() -> bool,
    trace: &dyn Fn(&str),
) -> OpResult {
    match super::signal_verified(pid, start, libc::SIGTERM) {
        Ok(super::Signaled::Delivered) => {}
        Ok(super::Signaled::Gone) => return OpResult::success(),
        Ok(super::Signaled::Replaced) => return OpResult::fail("PID recycled — not terminating"),
        Err(e) => return OpResult::fail(format!("SIGTERM failed: {e}")),
    }
    for _ in 0..10 {
        thread::sleep(grace / 10);
        match super::probe_start_time(pid) {
            Ok(Some(st)) if st == start => {}
            Ok(_) => return OpResult::success(), // gone or replaced
            Err(_) => {}                         // keep waiting; SIGKILL is verified below
        }
    }
    // The escalation is a separate decision: re-check the foreground first.
    let r = if crate::app_recovery::protects(pid, Some(start)) {
        OpResult::fail("foreground application: SIGKILL escalation declined")
    } else if recovered() {
        OpResult::fail("memory recovered: SIGKILL escalation declined")
    } else {
        sigkill(pid, start)
    };
    match &r.error {
        None => trace("killed: SIGTERM ignored for the grace period"),
        Some(why) => trace(why),
    }
    r
}

/// Immediate SIGKILL bound to one process generation.
pub fn sigkill_verified(pid: Pid, start: u64) -> OpResult {
    if let Err(e) = crate::policy::require_apply("kill") {
        return OpResult::fail(e.to_string());
    }
    sigkill(pid, start)
}

fn sigkill(pid: Pid, start: u64) -> OpResult {
    match super::signal_verified(pid, start, libc::SIGKILL) {
        Ok(super::Signaled::Delivered) => OpResult::success(),
        Ok(super::Signaled::Gone) => OpResult::fail("SIGKILL failed: process gone"),
        Ok(super::Signaled::Replaced) => OpResult::fail("PID recycled — not killing"),
        Err(e) => OpResult::fail(format!("SIGKILL failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_closing_is_announced_only_when_mgd_caused_it() {
        use crate::notify::{App, Closing, How, take_posted};
        let notice = || {
            Closing::new(
                App::named("foo"),
                mgd_common::types::Kb(1),
                How::Closed,
                "x",
            )
        };
        let mut child = crate::test_support::TestChild::new();
        let pid = child.pid();
        let start = crate::executor::read_start_time(pid).unwrap();
        take_posted();
        close(pid, start, notice(), |_, _| OpResult::fail("spared"));
        // The tests run in observe mode: refused by the real function.
        assert!(!close(pid, start, notice(), sigterm_for_memory).success);
        assert!(take_posted().is_empty());
        close(pid, start, notice(), |_, _| OpResult::success());
        assert_eq!(take_posted().len(), 1);
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        // Gone before mgd did anything.
        close(pid, start, notice(), |_, _| OpResult::success());
        assert!(take_posted().is_empty());
    }

    #[test]
    fn sigkill_after_the_grace_is_dropped_when_memory_recovered() {
        let mut child = crate::test_support::TestChild::new();
        let pid = child.pid();
        let start = crate::executor::read_start_time(pid).unwrap();
        // A stopped process keeps SIGTERM pending: it outlives the grace period.
        child.stop();
        let grace = Duration::from_millis(50);
        let lines = std::cell::RefCell::new(Vec::new());
        let trace = |s: &str| lines.borrow_mut().push(s.to_owned());
        let spared = escalate(pid, start, grace, &|| true, &trace);
        assert!(spared.error.unwrap().contains("memory recovered"));
        assert!(child.0.try_wait().unwrap().is_none(), "still alive");
        assert!(escalate(pid, start, grace, &|| false, &trace).success);
        // Both outcomes are traced.
        let lines = lines.into_inner();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("declined") && lines[1].starts_with("killed"));
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
    }
}
