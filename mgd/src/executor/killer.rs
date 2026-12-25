use std::thread;
use std::time::Duration;

use mgd_common::types::Pid;

use super::OpResult;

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

fn terminate_unless(pid: Pid, start: u64, recovered: &dyn Fn() -> bool) -> OpResult {
    if let Err(e) = crate::policy::require_apply("terminate") {
        return OpResult::fail(e.to_string());
    }
    // Focus may have moved to this application since the decision was made.
    if crate::app_recovery::protects(pid, Some(start)) {
        return OpResult::fail("foreground application: termination declined");
    }
    escalate(pid, start, Duration::from_secs(5), recovered)
}

/// The signals themselves, once policy and protection have been checked.
fn escalate(pid: Pid, start: u64, grace: Duration, recovered: &dyn Fn() -> bool) -> OpResult {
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
    if crate::app_recovery::protects(pid, Some(start)) {
        return OpResult::fail("foreground application: SIGKILL escalation declined");
    }
    if recovered() {
        return OpResult::fail("memory recovered: SIGKILL escalation declined");
    }
    sigkill(pid, start)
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
    fn sigkill_after_the_grace_is_dropped_when_memory_recovered() {
        let mut child = crate::test_support::TestChild::new();
        let pid = child.pid();
        let start = crate::executor::read_start_time(pid).unwrap();
        // A stopped process keeps SIGTERM pending: it outlives the grace period.
        assert_eq!(unsafe { libc::kill(pid.0 as i32, libc::SIGSTOP) }, 0);
        let grace = Duration::from_millis(50);
        let spared = escalate(pid, start, grace, &|| true);
        assert!(spared.error.unwrap().contains("memory recovered"));
        assert!(child.0.try_wait().unwrap().is_none(), "still alive");
        assert!(escalate(pid, start, grace, &|| false).success);
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGKILL));
    }
}
