use std::thread;
use std::time::Duration;

use mgd_common::types::Pid;

use super::{OpResult, read_start_time};

/// SIGTERM → 5s wait → SIGKILL.
pub fn sigterm(pid: Pid) -> OpResult {
    if let Err(e) = crate::policy::require_apply("terminate") {
        return OpResult::fail(e.to_string());
    }
    let original_start = read_start_time(pid);

    if let Err(e) = crate::policy::signal(pid, libc::SIGTERM) {
        return OpResult::fail(format!("SIGTERM failed: {e}"));
    }

    for _ in 0..10 {
        thread::sleep(Duration::from_millis(500));
        if !process_exists(pid) {
            return OpResult::success();
        }
    }

    // PID reused by different process — original is gone
    if original_start.is_some() && read_start_time(pid) != original_start {
        return OpResult::success();
    }

    sigkill(pid)
}

/// SIGTERM → 5s wait → SIGKILL, bound to one process generation. A recycled PID
/// is never signalled, and an unknown identity declines the operation.
pub fn sigterm_verified(pid: Pid, start: u64) -> OpResult {
    if let Err(e) = crate::policy::require_apply("terminate") {
        return OpResult::fail(e.to_string());
    }
    // Focus may have moved to this application since the decision was made.
    if crate::app_recovery::protects(pid, Some(start)) {
        return OpResult::fail("foreground application: termination declined");
    }
    match super::signal_verified(pid, start, libc::SIGTERM) {
        Ok(super::Signaled::Delivered) => {}
        Ok(super::Signaled::Gone) => return OpResult::success(),
        Ok(super::Signaled::Replaced) => return OpResult::fail("PID recycled — not terminating"),
        Err(e) => return OpResult::fail(format!("SIGTERM failed: {e}")),
    }
    for _ in 0..10 {
        thread::sleep(Duration::from_millis(500));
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
    sigkill_verified(pid, start)
}

/// Immediate SIGKILL bound to one process generation.
pub fn sigkill_verified(pid: Pid, start: u64) -> OpResult {
    if let Err(e) = crate::policy::require_apply("kill") {
        return OpResult::fail(e.to_string());
    }
    match super::signal_verified(pid, start, libc::SIGKILL) {
        Ok(super::Signaled::Delivered) => OpResult::success(),
        Ok(super::Signaled::Gone) => OpResult::fail("SIGKILL failed: process gone"),
        Ok(super::Signaled::Replaced) => OpResult::fail("PID recycled — not killing"),
        Err(e) => OpResult::fail(format!("SIGKILL failed: {e}")),
    }
}

pub fn sigkill(pid: Pid) -> OpResult {
    match crate::policy::signal(pid, libc::SIGKILL) {
        Ok(()) => OpResult::success(),
        Err(e) => OpResult::fail(format!("SIGKILL failed: {e}")),
    }
}

fn process_exists(pid: Pid) -> bool {
    unsafe { libc::kill(pid.0 as libc::pid_t, 0) == 0 }
}
