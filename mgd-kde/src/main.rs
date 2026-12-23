//! mgd-kde — KDE Plasma 6+ plasmashell + plasma-discover watcher plugin.
use mgd_common::protocol::{CoreMessage, PluginAction, PluginMessage};
use mgd_common::types::Pid;
use mgd_common::util::unix_timestamp_secs;
use std::fs;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const PLUGIN_NAME: &str = "mgd-kde";
const VERSION: &str = env!("CARGO_PKG_VERSION");

static LAST_PLASMA_RESTART: AtomicU64 = AtomicU64::new(0);
static LAST_PD_REAP: AtomicU64 = AtomicU64::new(0);

struct PidCache {
    pid: u32,
    start_time: u64,
}

fn read_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Field 2 (comm) is wrapped in parens and may contain spaces or ')'.
    // rsplit_once finds the *last* ") " so it is safe regardless of the name.
    // After that, field 22 (starttime) is at index 19 of the remaining tokens.
    let after_comm = stat.rsplit_once(") ")?.1;
    after_comm.split_whitespace().nth(19)?.parse().ok()
}

fn resolve_pid(name: &str, cache: &mut Option<PidCache>) -> Option<u32> {
    if let Some(c) = cache.as_ref() {
        if read_start_time(c.pid) == Some(c.start_time) {
            return Some(c.pid);
        }
        *cache = None;
    }
    let pid = mgd_common::process::find_pid_by_name(name)?;
    *cache = Some(PidCache {
        pid,
        start_time: read_start_time(pid)?,
    });
    Some(pid)
}

struct DiscoverTracker {
    pid: u32,
    ticks: u64,
    idle_since: u64,
}

fn main() {
    let stream = mgd_common::plugin::connect_and_identify(
        PLUGIN_NAME,
        VERSION,
        vec!["idle_reap", "foreground"],
    );

    let mut writer = stream.try_clone().expect("clone stream");

    watch_active_window(writer.try_clone().expect("clone writer"));

    let current_level = Arc::new(Mutex::new("normal".to_string()));
    let level_clone = current_level.clone();

    let gpu_kb_cache = Arc::new(Mutex::new(None));
    let gpu_kb_clone = gpu_kb_cache.clone();

    thread::spawn(move || {
        mgd_common::plugin::drain_lines(stream, |line| {
            if let Ok(msg) = serde_json::from_str::<CoreMessage>(line) {
                match msg {
                    CoreMessage::PressureChanged { level } => {
                        *level_clone.lock().unwrap() = level;
                    }
                    CoreMessage::GpuObservation { pid, kb, .. } => {
                        *gpu_kb_clone.lock().unwrap() = Some((pid.0, kb.0));
                    }
                    CoreMessage::ActionResponse {
                        action,
                        approved,
                        reason,
                    } => {
                        if !approved {
                            mgd_common::sync_print!("[mgd-kde] action denied: {:?}", reason);
                        } else if let PluginAction::RestartProcess { name } = action
                            && name == "plasmashell"
                            && load_plugin_config().plasma.watch_gpu_leak
                        {
                            let now = unix_timestamp_secs();
                            LAST_PLASMA_RESTART.store(now, Ordering::SeqCst);
                            let _ = std::process::Command::new("systemctl")
                                .arg("--user")
                                .arg("restart")
                                .arg("plasma-plasmashell.service")
                                .spawn();
                        }
                    }
                    CoreMessage::KdeSettings { settings } => {
                        *gpu_kb_clone.lock().unwrap() = None;
                        apply_settings(settings);
                    }
                    CoreMessage::ConfigReload => {
                        // Compatibility with older daemons. New daemons push the validated snapshot.
                        let settings = load_plugin_config_from_disk();
                        *gpu_kb_clone.lock().unwrap() = None;
                        apply_settings(settings);
                    }
                    CoreMessage::Shutdown => {
                        std::process::exit(0);
                    }
                }
            }
        });
    });

    let mut pd_tracker = DiscoverTracker {
        pid: 0,
        ticks: 0,
        idle_since: 0,
    };

    let mut plasmashell_pid_cache: Option<PidCache> = None;
    let mut discover_pid_cache: Option<PidCache> = None;

    loop {
        let level = current_level.lock().unwrap().clone();
        if level.eq_ignore_ascii_case("normal") {
            check_plasma_discover(&mut writer, &mut pd_tracker, &mut discover_pid_cache);
        }

        check_plasma_gpu(&mut writer, &gpu_kb_cache, &mut plasmashell_pid_cache);

        thread::sleep(Duration::from_secs(10));
    }
}

use mgd_common::protocol::PluginConfig;

static PLUGIN_CONFIG: std::sync::Mutex<Option<PluginConfig>> = std::sync::Mutex::new(None);

fn apply_settings(settings: PluginConfig) {
    *PLUGIN_CONFIG.lock().unwrap() = Some(settings);
}
fn load_plugin_config() -> PluginConfig {
    let guard = PLUGIN_CONFIG.lock().unwrap();
    if let Some(ref cfg) = *guard {
        return cfg.clone();
    }
    drop(guard);
    let cfg = load_plugin_config_from_disk();
    PLUGIN_CONFIG.lock().unwrap().get_or_insert(cfg).clone()
}

fn load_plugin_config_from_disk() -> PluginConfig {
    let home = std::env::var("HOME").unwrap_or_default();
    let paths = [
        std::path::PathBuf::from(&home).join(".config/mgd/priorities.toml"),
        std::path::PathBuf::from("/etc/mgd/priorities.toml"),
    ];
    for path in &paths {
        if let Ok(content) = std::fs::read_to_string(path) {
            match parse_plugin_config(&content) {
                Ok(cfg) => return cfg,
                Err(e) => eprintln!("[mgd-kde] {}: {e}; using defaults", path.display()),
            }
        }
    }
    PluginConfig::default()
}

fn parse_plugin_config(content: &str) -> Result<PluginConfig, toml::de::Error> {
    toml::from_str(content)
}

fn check_plasma_gpu(
    writer: &mut UnixStream,
    cache: &Arc<Mutex<Option<(u32, u64)>>>,
    pid_cache: &mut Option<PidCache>,
) {
    let now = unix_timestamp_secs();
    let last_restart = LAST_PLASMA_RESTART.load(Ordering::SeqCst);
    let cfg = load_plugin_config();
    if !cfg.plasma.watch_gpu_leak
        || now.saturating_sub(last_restart) < cfg.plasma.min_restart_interval_min.saturating_mul(60)
    {
        return; // cooldown
    }

    let Some(pid) = resolve_pid("plasmashell", pid_cache) else {
        return;
    };

    // Request latest GPU stats for this PID
    let req = PluginMessage::QueryGpu { pid: Pid(pid) };
    if send_event(writer, req).is_err() {
        std::process::exit(1);
    }

    // Use the currently cached value
    let Some((observed, gpu_kb)) = cache.lock().unwrap().take() else {
        return;
    };
    if observed != pid {
        return;
    }

    if gpu_kb / 1024 > cfg.plasma.gpu_leak_threshold_mb {
        let act = PluginMessage::ActionRequest {
            plugin: PLUGIN_NAME.to_string(),
            action: PluginAction::RestartProcess {
                name: "plasmashell".to_string(),
            },
            reason: format!(
                "gpu memory {}MB > {}MB",
                gpu_kb / 1024,
                cfg.plasma.gpu_leak_threshold_mb
            ),
        };
        if send_event(writer, act).is_err() {
            std::process::exit(1);
        }
        // Reset cache so we don't spam requests while waiting for core response
        *cache.lock().unwrap() = None;
    }
}

fn check_plasma_discover(
    writer: &mut UnixStream,
    tracker: &mut DiscoverTracker,
    pid_cache: &mut Option<PidCache>,
) {
    let now = unix_timestamp_secs();
    let cfg = load_plugin_config();

    if !cfg.plasma_discover.watch_memory {
        tracker.pid = 0;
        return;
    }
    let last_reap = LAST_PD_REAP.load(Ordering::SeqCst);
    let reap_cooldown_secs = cfg.plasma_discover.cooldown_min.saturating_mul(60);
    if now.saturating_sub(last_reap) < reap_cooldown_secs {
        return; // cooldown between reap attempts
    }

    let previous = pid_cache.as_ref().map(|c| c.start_time);
    let Some(pid) = resolve_pid("plasma-discover", pid_cache) else {
        tracker.pid = 0;
        return;
    };

    let Some(current_ticks) = mgd_common::process::read_proc_cpu_ticks(pid) else {
        tracker.pid = 0;
        return;
    };
    if tracker.pid != pid || previous != pid_cache.as_ref().map(|c| c.start_time) {
        tracker.pid = pid;
        tracker.ticks = current_ticks;
        tracker.idle_since = now;
        return;
    }

    if current_ticks > tracker.ticks {
        tracker.ticks = current_ticks;
        tracker.idle_since = now;
        return; // not idle
    }

    if now.saturating_sub(tracker.idle_since) >= cfg.plasma_discover.idle_check_secs {
        // Idle for at least configured seconds
        let status_path = format!("/proc/{pid}/status");
        let Ok(status) = fs::read_to_string(&status_path) else {
            return;
        };
        let mut rss_kb = 0;
        for line in status.lines() {
            if let Some(r) = line.strip_prefix("VmRSS:") {
                rss_kb = r
                    .split_whitespace()
                    .next()
                    .unwrap_or("0")
                    .parse()
                    .unwrap_or(0);
                break;
            }
        }

        if rss_kb / 1024 > cfg.plasma_discover.rss_threshold_mb {
            let req = PluginMessage::ActionRequest {
                plugin: PLUGIN_NAME.to_string(),
                action: PluginAction::KillPid { pid: Pid(pid) },
                reason: format!(
                    "RSS {}MB > {}MB and idle for {}s",
                    rss_kb / 1024,
                    cfg.plasma_discover.rss_threshold_mb,
                    cfg.plasma_discover.idle_check_secs
                ),
            };
            if send_event(writer, req).is_err() {
                std::process::exit(1);
            }
            LAST_PD_REAP.store(now, Ordering::SeqCst);
        }
    }
}

fn load_kwin_script() -> Option<i32> {
    let home = std::env::var("HOME").ok()?;
    let script_path = format!("{}/.config/mgd/active_window.js", home);
    let script_content = ACTIVE_SCRIPT;
    std::fs::create_dir_all(format!("{}/.config/mgd", home)).ok()?;
    std::fs::write(&script_path, script_content).ok()?;

    // Unload first
    let _ = std::process::Command::new("busctl")
        .args([
            "--user",
            "call",
            "org.kde.KWin",
            "/Scripting",
            "org.kde.kwin.Scripting",
            "unloadScript",
            "s",
            "mgd-active-window",
        ])
        .output();

    // Load
    let out = std::process::Command::new("busctl")
        .args([
            "--user",
            "call",
            "org.kde.KWin",
            "/Scripting",
            "org.kde.kwin.Scripting",
            "loadScript",
            "ss",
            &script_path,
            "mgd-active-window",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Parse "i <id>"
    let id_str = stdout.split_whitespace().nth(1)?;
    let id: i32 = id_str.parse().ok()?;

    if id < 0 {
        return None;
    }
    // Run
    let script_obj_path = format!("/Scripting/Script{}", id);
    let run_out = std::process::Command::new("busctl")
        .args([
            "--user",
            "call",
            "org.kde.KWin",
            &script_obj_path,
            "org.kde.kwin.Script",
            "run",
        ])
        .output();
    if let Ok(o) = run_out
        && o.status.success()
    {
        return Some(id);
    }
    None
}

// KWin debug logging is optional. Send only a PID, including the initial state.
const ACTIVE_SCRIPT: &str = r#"
    function report(window) {
        const pid = window && window.pid > 0 ? window.pid : 0;
        callDBus("org.mgd.Foreground", "/Foreground", "org.mgd.Foreground", "Active", String(pid));
    }
    workspace.windowActivated.connect(report);
    report(workspace.activeWindow);
"#;

fn send_event(writer: &mut UnixStream, msg: PluginMessage) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(&msg)?;
    bytes.push(b'\n');
    writer.write_all(&bytes)
}

fn active(value: &str) -> Option<PluginMessage> {
    let pid = value.parse::<u32>().ok()?;
    Some(PluginMessage::ActiveWindow {
        pid: (pid != 0).then_some(Pid(pid)),
    })
}

fn register_callback(bus: &dbus::blocking::Connection, kwin: &str, mut writer: UnixStream) {
    use dbus::{
        channel::{MatchingReceiver, Sender},
        message::MatchRule,
    };
    let rule = MatchRule::new_method_call()
        .with_strict_sender(kwin.to_owned())
        .with_path("/Foreground")
        .with_interface("org.mgd.Foreground")
        .with_member("Active");
    bus.start_receive(
        rule,
        Box::new(move |msg, c| {
            if let Ok(value) = msg.read1::<String>()
                && let Some(event) = active(&value)
                && send_event(&mut writer, event).is_err()
            {
                std::process::exit(1)
            }
            let _ = c.send(msg.method_return());
            true
        }),
    );
}
fn foreground_session(writer: UnixStream) -> Result<(), Box<dyn std::error::Error>> {
    use dbus::blocking::Connection;
    let bus = Connection::new_session()?;
    let owner = || -> Result<String, dbus::Error> {
        let (name,): (String,) = bus
            .with_proxy(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                Duration::from_secs(2),
            )
            .method_call("org.freedesktop.DBus", "GetNameOwner", ("org.kde.KWin",))?;
        Ok(name)
    };
    let kwin = owner()?;
    register_callback(&bus, &kwin, writer);
    if bus.request_name("org.mgd.Foreground", false, false, true)?
        != dbus::blocking::stdintf::org_freedesktop_dbus::RequestNameReply::PrimaryOwner
    {
        return Err("foreground bus name unavailable".into());
    }
    load_kwin_script().ok_or("KWin script failed")?;
    let mut checked = std::time::Instant::now();
    loop {
        bus.process(Duration::from_secs(10))?;
        if checked.elapsed() >= Duration::from_secs(10) {
            if owner()? != kwin {
                return Err("KWin changed".into());
            }
            checked = std::time::Instant::now();
        }
    }
}

fn watch_active_window(mut writer: UnixStream) {
    thread::spawn(move || {
        loop {
            if let Ok(socket) = writer.try_clone() {
                let _ = foreground_session(socket);
            }
            if send_event(&mut writer, PluginMessage::ForegroundUnavailable).is_err() {
                break;
            }
            thread::sleep(Duration::from_secs(30));
        }
    });
}

#[test]
fn kwin_pid_only_and_initial_state() {
    assert!(ACTIVE_SCRIPT.contains("report(workspace.activeWindow)"));
    assert!(matches!(
        active("42"),
        Some(PluginMessage::ActiveWindow { pid: Some(Pid(42)) })
    ));
    assert!(matches!(
        active("0"),
        Some(PluginMessage::ActiveWindow { pid: None })
    ));
    assert!(active("42:caption").is_none());
}

#[test]
fn reload_replaces_both_watcher_switches() {
    for enabled in [false, true, false] {
        let mut settings = PluginConfig::default();
        settings.plasma.watch_gpu_leak = enabled;
        settings.plasma_discover.watch_memory = !enabled;
        let wire = serde_json::to_string(&CoreMessage::KdeSettings { settings }).unwrap();
        let CoreMessage::KdeSettings { settings } = serde_json::from_str(&wire).unwrap() else {
            panic!()
        };
        apply_settings(settings);
        let active = load_plugin_config();
        assert_eq!(active.plasma.watch_gpu_leak, enabled);
        assert_eq!(active.plasma_discover.watch_memory, !enabled);
    }
}

#[test]
#[ignore = "requires dbus-run-session with MGD_PRIVATE_BUS_TEST=1"]
fn private_bus_routes_kwin_callback() {
    // Only the explicitly isolated invocation may open a session bus.
    assert_eq!(std::env::var("MGD_PRIVATE_BUS_TEST").as_deref(), Ok("1"));
    use dbus::blocking::Connection;
    use std::io::BufRead;
    let (socket, peer) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let client = Connection::new_session().unwrap();
    let bus = Connection::new_session().unwrap();
    register_callback(&bus, &client.unique_name(), socket);
    let destination = bus.unique_name().to_string();
    let send = thread::spawn(move || {
        let proxy = client.with_proxy(destination, "/Foreground", Duration::from_secs(2));
        let _: () = proxy
            .method_call("org.mgd.Foreground", "Active", ("42",))
            .unwrap();
    });
    let started = std::time::Instant::now();
    while !send.is_finished() && started.elapsed() < Duration::from_secs(3) {
        bus.process(Duration::from_millis(50)).unwrap();
    }
    send.join().unwrap();
    let line = std::io::BufReader::new(peer)
        .lines()
        .next()
        .unwrap()
        .unwrap();
    assert!(matches!(
        serde_json::from_str::<PluginMessage>(&line).unwrap(),
        PluginMessage::ActiveWindow { pid: Some(Pid(42)) }
    ));
}

#[cfg(test)]
mod disk_config_tests {
    use super::*;

    #[test]
    fn unparsable_file_is_an_error_not_a_silent_default() {
        assert!(
            parse_plugin_config(
                "[plasma
broken"
            )
            .is_err()
        );
        assert!(parse_plugin_config("").is_ok());
    }
}
