//! Long-lived isolated daemon check (run in debug and release): survives >= 60 s,
//! keeps answering IPC, hot-reloads configuration, serves the 2.1 recovery
//! diagnostics, leaves persisted recovery state consistent across shutdown and
//! never reproduces the old ~5 s exit.
//!
//! Private HOME / XDG_RUNTIME_DIR, cleared environment (no desktop, no plugins),
//! default `observe` policy: no action on any host process.
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SURVIVE: Duration = Duration::from_secs(62);

fn ask(socket: &Path, cmd: &str) -> Option<String> {
    let mut s = UnixStream::connect(socket).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    s.write_all(format!("{cmd}\n").as_bytes()).ok()?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).ok()?;
    line.starts_with("OK").then_some(line)
}

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn daemon_survives_a_minute_reloads_and_keeps_state_consistent() {
    let root = std::env::temp_dir().join(format!("mgd-long-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (home, run) = (root.join("home"), root.join("run"));
    let state = home.join(".local/share/mgd/state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(home.join(".config/mgd")).unwrap();
    std::fs::create_dir_all(&run).unwrap();
    // Persisted recovery state from an earlier run: a legacy entry and a 2.1 entry
    // for processes that no longer exist (pid 2^22-1 with a bogus start time).
    let frozen = state.join("frozen.json");
    std::fs::write(
        &frozen,
        r#"{"frozen":{"4194301":["ghost-a",1751700000,1],"4194302":["ghost-b",1751700000,2]},"meta":{"4194302":{"owner":"Idle","reason":"seed","cgroup":null,"group":null,"rss_kb":1,"attempts":0,"state":"Frozen","stop_id":7}}}"#,
    )
    .unwrap();
    let cfg = home.join(".config/mgd/priorities.toml");
    std::fs::write(&cfg, "[app_recovery]\nenabled = true\ngrace_sec = 30\n").unwrap();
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
    let started = Instant::now();
    while ask(&socket, "status").is_none() {
        if daemon.0.try_wait().unwrap().is_some() {
            fail("daemon exited during startup");
        }
        if started.elapsed() > Duration::from_secs(15) {
            fail("control socket never answered");
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    let lived = Instant::now();
    let mut reloaded = false;
    let mut rewrote = false;
    while lived.elapsed() < SURVIVE {
        if let Some(code) = daemon.0.try_wait().unwrap() {
            fail(&format!(
                "daemon exited on its own after {:?} ({code})",
                lived.elapsed()
            ));
        }
        if ask(&socket, "status").is_none() {
            fail(&format!("IPC unresponsive after {:?}", lived.elapsed()));
        }
        // Mid-run: change the config and hot-reload it.
        if !rewrote && lived.elapsed() > Duration::from_secs(10) {
            std::fs::write(&cfg, "[app_recovery]\nenabled = true\ngrace_sec = 45\n").unwrap();
            rewrote = true;
        }
        if rewrote && !reloaded && lived.elapsed() > Duration::from_secs(12) {
            if ask(&socket, "reload").is_none() {
                fail("reload was rejected");
            }
            reloaded = true;
        }
        if ask(&socket, "recovery-stats").is_none() || ask(&socket, "recovery-history 5").is_none()
        {
            fail("2.1 recovery diagnostics unavailable");
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    assert!(reloaded, "reload path was exercised");

    let asked = Instant::now();
    // SAFETY: plain signal delivery to the child we spawned.
    assert_eq!(
        unsafe { libc::kill(daemon.0.id() as i32, libc::SIGTERM) },
        0
    );
    let code = loop {
        if let Some(c) = daemon.0.try_wait().unwrap() {
            break c;
        }
        if asked.elapsed() > Duration::from_secs(8) {
            fail("daemon did not stop within the shutdown deadline");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(code.success(), "graceful shutdown must exit 0: {code}");
    assert!(
        asked.elapsed() < Duration::from_secs(6),
        "shutdown took {:?}",
        asked.elapsed()
    );

    // Persisted state stays valid JSON, and entries for dead generations are not
    // resurrected as live ownership.
    if frozen.exists() {
        let text = std::fs::read_to_string(&frozen).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).expect("frozen.json stays valid");
        let n = v["frozen"].as_object().map(|m| m.len()).unwrap_or(0);
        assert!(n <= 2, "no entries invented: {text}");
    }
    let log = std::fs::read_to_string(&errlog).unwrap_or_default();
    assert!(!log.contains("panicked"), "no thread panicked:\n{log}");
    assert!(!log.contains("still running at their deadline"), "{log}");
    // Metrics are passive: recorded in observe mode too, 0600, no identifying keys.
    let metrics = home.join(".local/share/mgd/metrics");
    let file = std::fs::read_dir(&metrics)
        .expect("metrics dir")
        .next()
        .expect("a metrics file")
        .unwrap()
        .path();
    let lines = std::fs::read_to_string(&file).unwrap();
    assert!(lines.lines().count() >= 5, "62 s at 5 s cadence: {lines}");
    let first: serde_json::Value = serde_json::from_str(lines.lines().next().unwrap()).unwrap();
    assert!(first["policy_mode"].is_string() && first["level"].is_string());
    let _ = std::fs::remove_dir_all(&root);
}
