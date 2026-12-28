//! Disposable fixtures for action-boundary tests. Never target the test runner
//! or the user's applications, even if an observation guard regresses.
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct TestDir(pub PathBuf);

impl TestDir {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mgd-observe-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct TestChild(pub Child);

impl TestChild {
    pub fn new() -> Self {
        Self(
            Command::new("/bin/sleep")
                .arg("60")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }

    pub fn pid(&self) -> mgd_common::types::Pid {
        mgd_common::types::Pid(self.0.id())
    }

    /// SIGSTOP, returning once the kernel reports the stop. Before that, a SIGTERM
    /// sent next would win: pending signals are taken lowest number first.
    pub fn stop(&self) {
        // SAFETY: our own unreaped child; `info` is only written to.
        unsafe {
            assert_eq!(libc::kill(self.0.id() as i32, libc::SIGSTOP), 0);
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let flags = libc::WSTOPPED | libc::WNOWAIT;
            assert_eq!(libc::waitid(libc::P_PID, self.0.id(), &mut info, flags), 0);
        }
    }

    pub fn stopped(&self) -> bool {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", self.0.id())).unwrap();
        matches!(
            stat.rsplit_once(") ").unwrap().1.split_whitespace().next(),
            Some("T" | "t")
        )
    }
}

impl Drop for TestChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
