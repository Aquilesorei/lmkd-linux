//! Process-lifetime action policy. Reload cannot change modes: a restart is
//! required so queued work and plugin approvals cannot cross the boundary.

use mgd_common::logger::{LogAction, Logger};
use mgd_common::types::Pid;
use std::io;

pub use mgd_common::settings::Mode;

pub fn observing() -> bool {
    crate::config::get().policy_mode == Mode::Observe
}

pub fn require_apply(action: &str) -> io::Result<()> {
    crate::config::get().policy_mode.require_apply(action)
}

pub fn report(action: &str, reason: &str) -> String {
    let detail = format!("would {action}; {reason}; policy.mode=observe (not executed)");
    mgd_common::sync_print!("[observe] {detail}");
    detail
}

pub fn record(log: &Logger, pid: Pid, name: &str, action: &str, reason: &str) -> String {
    let detail = report(action, reason);
    log.log(LogAction::Observe, pid, name, 0.0, &detail);
    detail
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::{self, ActionSink};
    use crate::test_support::TestChild;

    #[test]
    fn observe_blocks_real_executor_signals_and_checkpoint() {
        assert!(observing());
        let mut child = TestChild::new();
        let pid = child.pid();
        let start = executor::read_start_time(pid).unwrap();
        for result in [
            executor::freezer::freeze_checked(pid, start),
            executor::killer::sigterm_verified(pid, start),
            executor::killer::sigkill_verified(pid, start),
            executor::RealSink.terminate(
                pid,
                Some(start),
                crate::notify::Closing::new(
                    crate::notify::App::named("test"),
                    mgd_common::types::Kb(0),
                    crate::notify::How::Closed,
                    "",
                ),
            ),
            executor::RealSink.unfreeze(pid, Some(start)),
        ] {
            assert!(!result.success);
            assert!(result.error.unwrap().contains("policy.mode=observe"));
        }
        let result = executor::checkpoint::checkpoint(pid, "observation-test");
        assert!(!result.success);
        assert!(result.error.unwrap().contains("policy.mode=observe"));
        assert!(child.0.try_wait().unwrap().is_none());
        assert!(!child.stopped());

        // A pre-existing stopped task must also remain untouched by observation.
        assert_eq!(unsafe { libc::kill(pid.0 as i32, libc::SIGSTOP) }, 0);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !child.stopped() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let result = executor::freezer::unfreeze_checked(pid, start);
        assert!(!result.success);
        assert!(child.stopped());
    }

    #[test]
    fn observe_blocks_memory_and_system_boundaries_before_io() {
        let dir = crate::test_support::TestDir::new();
        let result = executor::checkpoint::restore(&dir.0);
        assert!(!result.success);
        assert!(result.error.unwrap().contains("policy.mode=observe"));
        for result in [
            crate::evictor::reclaim_worker::request(crate::evictor::reclaim_worker::Request {
                pid: Pid(1),
                start: None,
                name: "test".into(),
                cgroup: "/mgd-nonexistent-test".into(),
                bytes: 4096,
                source: crate::evictor::reclaim_worker::Source::Early,
                advice: None,
            })
            .map(|_| ()),
            crate::throttle::write_cgroup_cpu_weight("/mgd-nonexistent-test", 1),
            crate::throttle::write_cgroup_cpu_max("/mgd-nonexistent-test", "50000 100000"),
            crate::monitor::zram::compact("mgd-nonexistent-test"),
            crate::monitor::cache::drop_caches(&[]).map(|_| ()),
            crate::evictor::hibernate_system(),
        ] {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(error.to_string().contains("policy.mode=observe"));
        }
    }
}
