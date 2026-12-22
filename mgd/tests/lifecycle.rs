//! Daemon lifetime regression: the daemon must stay up until it is asked to stop,
//! keep answering IPC while idle, and then stop gracefully within its deadline.
//!
//! The process runs with a private HOME and XDG_RUNTIME_DIR (own socket, lock,
//! config, state and logs), a cleared environment (no desktop session, so no
//! plugins) and the built-in default policy, which is `observe`: it takes no action
//! on any host process.
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn status(socket: &Path) -> Option<String> {
    let mut s = UnixStream::connect(socket).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    s.write_all(b"status\n").ok()?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).ok()?;
    line.starts_with("OK").then_some(line)
}

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        // Never leave a daemon behind when an assertion fails.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn daemon_stays_up_answers_ipc_and_stops_gracefully_on_sigterm() {
    let root = std::env::temp_dir().join(format!("mgd-lifecycle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (home, run) = (root.join("home"), root.join("run"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&run).unwrap();
    let errlog = root.join("stderr.log");
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_mgd"))
            .env_clear()
            .env("HOME", &home)
            .env("XDG_RUNTIME_DIR", &run)
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&errlog).unwrap())
            .spawn()
            .expect("start mgd"),
    );
    let socket = run.join("mgd.sock");
    let fail = |what: &str| -> ! {
        let log = std::fs::read_to_string(&errlog).unwrap_or_default();
        panic!("{what}\n--- daemon stderr ---\n{log}");
    };

    // Startup: the control socket appears.
    let started = Instant::now();
    while status(&socket).is_none() {
        if daemon.0.try_wait().unwrap().is_some() {
            fail("daemon exited during startup");
        }
        if started.elapsed() > Duration::from_secs(15) {
            fail("control socket never answered");
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    // The regression: it used to exit ~5 s after launch with status 0.
    let lived = Instant::now();
    while lived.elapsed() < Duration::from_secs(30) {
        if let Some(code) = daemon.0.try_wait().unwrap() {
            fail(&format!(
                "daemon exited on its own after {:?} ({code}) without a shutdown request",
                lived.elapsed()
            ));
        }
        if status(&socket).is_none() {
            fail(&format!("IPC unresponsive after {:?}", lived.elapsed()));
        }
        std::thread::sleep(Duration::from_secs(1));
    }

    // Explicit SIGTERM: graceful, successful, bounded by the shutdown deadlines (5 s).
    let asked = Instant::now();
    // SAFETY: plain signal delivery to the child we spawned.
    assert_eq!(
        unsafe { libc::kill(daemon.0.id() as i32, libc::SIGTERM) },
        0
    );
    let status_code = loop {
        if let Some(code) = daemon.0.try_wait().unwrap() {
            break code;
        }
        if asked.elapsed() > Duration::from_secs(8) {
            fail("daemon did not stop within the shutdown deadline");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        status_code.success(),
        "graceful shutdown must exit 0: {status_code}"
    );
    assert!(
        asked.elapsed() < Duration::from_secs(6),
        "shutdown took {:?}",
        asked.elapsed()
    );
    let log = std::fs::read_to_string(&errlog).unwrap_or_default();
    assert!(
        !log.contains("still running at their deadline"),
        "an idle daemon's workers must stop promptly:\n{log}"
    );
    let _ = std::fs::remove_dir_all(&root);
}
