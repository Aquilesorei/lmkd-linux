//! A `notify-send` that never answers (and ignores SIGTERM) must delay neither the
//! evictor's cycle nor the stop of the daemon, and must not outlive it.
//!
//! Isolated like `lifecycle.rs`. The configuration is invalid on purpose: that sends
//! a notification at startup and leaves the daemon in `observe`, harmless.
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_until(what: &str, limit: Duration, done: impl Fn() -> bool) -> Duration {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < limit, "{what}: not within {limit:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    started.elapsed()
}

#[test]
fn a_hung_notify_send_delays_neither_the_evictor_nor_the_shutdown() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!("mgd-hang-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (home, run, bin) = (root.join("home"), root.join("run"), root.join("bin"));
    for dir in [&home.join(".config/mgd"), &run, &bin] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(home.join(".config/mgd/priorities.toml"), "not = [ valid").unwrap();
    let pidfile = root.join("notify.pid");
    let fake = bin.join("notify-send");
    std::fs::write(
        &fake,
        format!(
            "#!/bin/sh\ntrap '' TERM\necho $$ >'{}'\nexec sleep 1000\n",
            pidfile.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let errlog = root.join("stderr.log");
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_mgd"))
            .env_clear()
            .env("HOME", &home)
            .env("XDG_RUNTIME_DIR", &run)
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&errlog).unwrap())
            .spawn()
            .expect("start mgd"),
    );
    let pid = daemon.0.id() as i32;
    let read = |p: &Path| std::fs::read_to_string(p).unwrap_or_default();
    let refusals = || read(&errlog).matches("[config] ").count();

    wait_until("notify-send started", Duration::from_secs(20), || {
        read(&pidfile).ends_with('\n')
    });
    let hung: i32 = read(&pidfile).trim().parse().unwrap();

    // The evictor posts one notification per refused reload, at the top of its cycle:
    // the cycles must keep their pace of 5 s.
    for _ in 0..3 {
        let before = refusals();
        // SAFETY: plain signal delivery to the child we spawned.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);
        wait_until("refused reload", Duration::from_secs(8), || {
            refusals() > before
        });
    }
    // SAFETY: signal 0 only checks that the process exists.
    assert_eq!(unsafe { libc::kill(hung, 0) }, 0, "still hanging");
    let log = read(&errlog);
    assert!(!log.contains("slow cycle"), "{log}");

    let asked = Instant::now();
    // SAFETY: plain signal delivery to the child we spawned.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    while daemon.0.try_wait().unwrap().is_none() {
        assert!(asked.elapsed() < Duration::from_secs(8), "did not stop");
        std::thread::sleep(Duration::from_millis(20));
    }
    let took = asked.elapsed();
    assert!(took < Duration::from_secs(4), "shutdown took {took:?}");
    println!("stopped in {took:?} with notify-send hanging");
    // Killed with the daemon: systemd has nothing left to wait for.
    wait_until("notify-send gone", Duration::from_secs(2), || {
        let stat = read(Path::new(&format!("/proc/{hung}/stat")));
        stat.is_empty() || stat.contains(") Z ")
    });
    let _ = std::fs::remove_dir_all(&root);
}
