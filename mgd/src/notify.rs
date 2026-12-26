//! Desktop notifications.

/// Fire-and-forget desktop notification. The child is reaped on a short thread:
/// an unwaited child stays a zombie until the daemon exits.
pub fn notify(title: &str, msg: &str) {
    // Unit tests must not reach the desktop of whoever runs them.
    if cfg!(test) {
        return;
    }
    let mut cmd = std::process::Command::new("notify-send");
    cmd.args(["--urgency=low", "--app-name=mgd", title, msg]);
    spawn_reaped(&mut cmd);
}

/// Spawn `cmd` and wait for it on a detached thread. Returns the child PID.
fn spawn_reaped(cmd: &mut std::process::Command) -> Option<u32> {
    let mut child = cmd.spawn().ok()?;
    let pid = child.id();
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Some(pid)
}

#[cfg(test)]
mod reap_tests {
    use super::*;

    /// Regression: the child used to stay a zombie (`/proc/<pid>` present).
    #[test]
    fn finished_notifier_is_reaped() {
        let pid = spawn_reaped(std::process::Command::new("true").arg("x")).unwrap();
        let gone = (0..200).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            !std::path::Path::new(&format!("/proc/{pid}")).exists()
        });
        assert!(gone, "child {pid} was never waited on");
    }
}
