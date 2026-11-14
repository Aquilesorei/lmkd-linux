use std::time::Duration;
use std::thread;

use mgd_common::types::Pid;

use super::{read_start_time, OpResult};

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

pub fn sigkill(pid: Pid) -> OpResult {
    match crate::policy::signal(pid, libc::SIGKILL) {
        Ok(()) => OpResult::success(),
        Err(e) => OpResult::fail(format!("SIGKILL failed: {e}")),
    }
}

fn process_exists(pid: Pid) -> bool {
    unsafe { libc::kill(pid.0 as libc::pid_t, 0) == 0 }
}
