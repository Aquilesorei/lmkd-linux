use mgd_common::types::Pid;

use super::OpResult;

pub fn freeze(pid: Pid) -> OpResult {
    send_signal(pid, libc::SIGSTOP)
}

pub fn unfreeze(pid: Pid) -> OpResult {
    send_signal(pid, libc::SIGCONT)
}

/// Resume `pid` only if it is still the process frozen at `expected_start_time`.
/// Success means the process is verifiably running again OR verifiably gone /
/// replaced. A transient identity-read or signal failure is a FAILURE so the
/// caller keeps its recovery record and retries.
pub fn unfreeze_checked(pid: Pid, expected_start_time: u64) -> OpResult {
    if let Err(e) = crate::policy::require_apply("unfreeze") {
        return OpResult::fail(e.to_string());
    }
    match super::signal_verified(pid, expected_start_time, libc::SIGCONT) {
        Ok(_) => OpResult::success(), // Delivered, Gone, or Replaced
        Err(e) => OpResult::fail(format!("cannot verify or resume PID {pid}: {e}")),
    }
}

/// Aborts if PID start_time changed (recycle guard). The identity check and the
/// signal are bound together through a pidfd.
pub fn freeze_checked(pid: Pid, expected_start_time: u64) -> OpResult {
    if let Err(e) = crate::policy::require_apply("freeze") {
        return OpResult::fail(e.to_string());
    }
    match super::signal_verified(pid, expected_start_time, libc::SIGSTOP) {
        Ok(super::Signaled::Delivered) => OpResult::success(),
        Ok(super::Signaled::Gone) => OpResult::fail("process gone"),
        Ok(super::Signaled::Replaced) => OpResult::fail("PID recycled — aborting freeze"),
        Err(e) => OpResult::fail(e.to_string()),
    }
}

fn send_signal(pid: Pid, signal: i32) -> OpResult {
    match crate::policy::signal(pid, signal) {
        Ok(()) => OpResult::success(),
        Err(e) => OpResult::fail(e.to_string()),
    }
}
