use std::collections::HashMap;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mgd_common::protocol::{CoreMessage, PluginAction, PluginMessage};
use mgd_common::types::{Kb, Pid};

use crate::executor::registry::{CheckpointRegistry, FrozenRegistry};

/// Senders to all active plugin connections
static PLUGIN_CLIENTS: LazyLock<Mutex<Vec<Sender<CoreMessage>>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

const GPU_CACHE_TTL: Duration = Duration::from_secs(30);

/// Cached GPU observations from plugins. Keyed by pid; entries expire after
/// GPU_CACHE_TTL so dead processes don't accumulate stale data.
static GPU_CACHE: LazyLock<
    Mutex<HashMap<Pid, (mgd_common::gpu::SingleProcessGpuMemory, Instant)>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Active foreground process PID reported by DE plugins
static ACTIVE_FOREGROUND_PID: Mutex<(Option<Pid>, Option<u64>, &str)> =
    Mutex::new((None, None, "awaiting_event"));

/// Tracked child processes for crash-restart watchdog. Keyed by plugin name.
static PLUGIN_CHILDREN: LazyLock<Mutex<HashMap<String, (std::process::Child, Instant)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn get_gpu_kb(pid: Pid) -> Kb {
    let now = Instant::now();
    GPU_CACHE
        .lock()
        .unwrap()
        .get(&pid)
        .filter(|(_, at)| now.duration_since(*at) < GPU_CACHE_TTL)
        .map(|(s, _)| Kb(s.resident_kb))
        .unwrap_or(Kb(0))
}

pub fn get_gpu_stats(pid: Pid) -> mgd_common::gpu::SingleProcessGpuMemory {
    let now = Instant::now();
    GPU_CACHE
        .lock()
        .unwrap()
        .get(&pid)
        .filter(|(_, at)| now.duration_since(*at) < GPU_CACHE_TTL)
        .map(|(s, _)| s.clone())
        .unwrap_or_default()
}

/// Upsert a single GPU metric field for `pid`. Refreshes TTL; prunes stale entries.
pub fn set_gpu_observation(pid: Pid, metric: &mgd_common::protocol::Metric, kb: u64) {
    use mgd_common::protocol::Metric;
    let now = Instant::now();
    let mut cache = GPU_CACHE.lock().unwrap();
    cache.retain(|_, (_, at)| now.duration_since(*at) < GPU_CACHE_TTL);
    let entry = cache
        .entry(pid)
        .or_insert_with(|| (mgd_common::gpu::SingleProcessGpuMemory::default(), now));
    entry.1 = now;
    match metric {
        Metric::GpuResidentKb => entry.0.resident_kb = kb,
        Metric::GpuSharedKb => entry.0.shared_kb = kb,
        Metric::GpuTotalKb => entry.0.total_kb = kb,
        Metric::GpuPurgeableKb => entry.0.purgeable_kb = kb,
        _ => {}
    }
}

/// True GPU pressure KB: resident minus shared (deduplicates compositor dma-buf).
pub fn get_total_gpu_kb() -> Kb {
    let now = Instant::now();
    GPU_CACHE
        .lock()
        .unwrap()
        .values()
        .filter(|(_, at)| now.duration_since(*at) < GPU_CACHE_TTL)
        .map(|(s, _)| Kb(s.resident_kb.saturating_sub(s.shared_kb)))
        .sum()
}

/// Returns (pid_count, pressure_kb, newest_obs_age_secs) from the live GPU cache.
pub fn gpu_cache_snapshot() -> (usize, Kb, Option<u64>) {
    let now = Instant::now();
    let cache = GPU_CACHE.lock().unwrap();
    let live: Vec<_> = cache
        .values()
        .filter(|(_, at)| now.duration_since(*at) < GPU_CACHE_TTL)
        .collect();
    if live.is_empty() {
        return (0, Kb(0), None);
    }
    let pressure_kb: Kb = live
        .iter()
        .map(|(s, _)| Kb(s.resident_kb.saturating_sub(s.shared_kb)))
        .sum();
    let newest_age = live
        .iter()
        .map(|(_, at)| now.duration_since(*at).as_secs())
        .min();
    (live.len(), pressure_kb, newest_age)
}

pub fn get_active_foreground_pid() -> Option<Pid> {
    ACTIVE_FOREGROUND_PID.lock().unwrap().0
}
pub fn foreground_status() -> &'static str {
    ACTIVE_FOREGROUND_PID.lock().unwrap().2
}
pub fn foreground_matches(pid: Pid, start: u64) -> bool {
    let current = ACTIVE_FOREGROUND_PID.lock().unwrap();
    current.0 == Some(pid) && current.1 == Some(start)
}
pub fn set_active_foreground_pid(pid: Option<Pid>) {
    let start = pid.and_then(|p| mgd_common::process::stat_identity(p.0).2);
    let status = match (pid, start) {
        (None, _) => "no_active_window",
        (_, None) => "process_disappeared",
        _ => "active",
    };
    *ACTIVE_FOREGROUND_PID.lock().unwrap() = (pid.filter(|_| start.is_some()), start, status);
}
fn unavailable() {
    *ACTIVE_FOREGROUND_PID.lock().unwrap() = (None, None, "provider_unavailable");
}

/// Detect environment and spawn appropriate plugins.
pub fn init_plugins() {
    // 1. Detect Desktop Environment
    init_de_environment();

    // 2. Detect GPU Driver
    init_gpu_driver();
}

fn init_de_environment() {
    let desktop = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_lowercase();
    if desktop.contains("kde") {
        spawn_plugin_binary("mgd-kde");
    } else if desktop.contains("gnome") || desktop.contains("cosmic") {
        // mgd-gnome / mgd-cosmic are todo!() scaffolds: they panic on startup and
        // the watchdog would respawn them every 60s forever. Don't spawn until
        // they're implemented.
        mgd_common::sync_print!(
            "[core] No working plugin for desktop '{}' yet — skipping",
            desktop
        );
    }
}

fn init_gpu_driver() {
    if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path().join("device/driver");
            if let Ok(target) = std::fs::read_link(&path) {
                let driver = target.file_name().unwrap_or_default().to_string_lossy();
                if driver == "i915" || driver == "xe" {
                    spawn_plugin_binary("mgd-gpu-intel");
                    break;
                } else if driver == "amdgpu" {
                    spawn_plugin_binary("mgd-gpu-amd");
                    break;
                }
            }
        }
    }
}
fn spawn_plugin_binary(name: &str) {
    // Check next to the current mgd executable first (good for dev)
    let exe = std::env::current_exe().unwrap_or_default();
    let dir = exe.parent().unwrap_or(std::path::Path::new("."));
    let mut candidate = dir.join(name);

    if !candidate.exists() {
        // Fallback to ~/.local/bin/ which is where install.sh places them
        if let Some(home) = std::env::var_os("HOME") {
            let mut path = std::path::PathBuf::from(home);
            path.push(".local");
            path.push("bin");
            path.push(name);
            if path.exists() {
                candidate = path;
            } else {
                candidate = std::path::PathBuf::from(name);
            }
        } else {
            candidate = std::path::PathBuf::from(name);
        }
    }

    match std::process::Command::new(&candidate).spawn() {
        Ok(child) => {
            mgd_common::sync_print!("[core] Autospawned plugin: {}", name);
            PLUGIN_CHILDREN
                .lock()
                .unwrap()
                .insert(name.to_string(), (child, Instant::now()));
        }
        Err(e) => mgd_common::sync_print!("[core] Failed to spawn {}: {}", name, e),
    }
}

/// Check all tracked plugins; restart any that have exited.
/// Called from the maintenance loop (~60s interval).
pub fn check_and_restart_plugins() {
    let now = Instant::now();
    let dead: Vec<String> = {
        let mut children = PLUGIN_CHILDREN.lock().unwrap();
        let dead: Vec<String> = children
            .iter_mut()
            .filter_map(|(name, (child, spawned_at))| {
                child.try_wait().ok().flatten().map(|status| {
                    let uptime = now.duration_since(*spawned_at).as_secs();
                    mgd_common::sync_print!(
                        "[core] Plugin {} exited ({}) after {}s — restarting",
                        name,
                        status,
                        uptime
                    );
                    name.clone()
                })
            })
            .collect();
        for name in &dead {
            children.remove(name);
        }
        dead
    };
    for name in dead {
        spawn_plugin_binary(&name);
    }
}

/// SIGTERM all tracked plugin children on daemon shutdown.
pub fn shutdown_plugins() {
    let mut children = PLUGIN_CHILDREN.lock().unwrap();
    for (name, (child, _)) in children.iter_mut() {
        let pid = child.id() as libc::pid_t;
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        mgd_common::sync_print!("[core] Sent SIGTERM to plugin {} (pid {})", name, pid);
    }
    children.clear();
}

/// Broadcast a new pressure level to all connected plugins.
pub fn broadcast_pressure(level: &str) {
    let msg = CoreMessage::PressureChanged {
        level: level.to_string(),
    };
    let mut clients = PLUGIN_CLIENTS.lock().unwrap();
    clients.retain(|tx| tx.send(msg.clone()).is_ok());
}

pub fn broadcast_config_reload() {
    let mut clients = PLUGIN_CLIENTS.lock().unwrap();
    let msg = CoreMessage::KdeSettings {
        settings: crate::config::get().kde.clone(),
    };
    clients.retain(|tx| tx.send(msg.clone()).is_ok());
}

pub fn serve_plugin_connection(
    stream: UnixStream,
    first_line: String,
    frozen: Arc<Mutex<FrozenRegistry>>,
    _checkpointed: Arc<Mutex<CheckpointRegistry>>,
    event_log: crate::events::EventLog,
) {
    // Disable timeout for long-lived connection
    stream.set_read_timeout(None).ok();

    // Channel for pushing CoreMessages to this specific connection
    let (tx, rx) = channel::<CoreMessage>();
    let identified = match serde_json::from_str::<PluginMessage>(&first_line) {
        Ok(PluginMessage::Identify { name, .. })
            if matches!(
                name.as_str(),
                "mgd-kde" | "mgd-gpu-intel" | "mgd-gpu-amd" | "mgd-gnome" | "mgd-cosmic"
            ) =>
        {
            Some(name)
        }
        _ => None,
    };
    let mut writer = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };

    {
        let mut clients = PLUGIN_CLIENTS.lock().unwrap();
        if identified.as_deref() == Some("mgd-kde") {
            let _ = tx.send(CoreMessage::KdeSettings {
                settings: crate::config::get().kde.clone(),
            });
        }
        clients.push(tx);
    }
    if let Some(name) = &identified {
        *CONNECTED.lock().unwrap().entry(name.clone()).or_default() += 1;
    }
    // Spawn a writer thread to push CoreMessages to the socket
    thread::spawn(move || {
        while let Ok(msg) = rx.recv() {
            if let Ok(json) = serde_json::to_string(&msg)
                && writeln!(writer, "{}", json).is_err()
            {
                break;
            }
        }
    });

    // Process the first line
    process_plugin_line(&first_line, &frozen, &event_log);

    // Continue reading
    mgd_common::plugin::drain_lines(stream, |line| {
        process_plugin_line(line, &frozen, &event_log);
    });
    if let Some(name) = identified
        && let Some(n) = CONNECTED.lock().unwrap().get_mut(&name)
    {
        *n -= 1;
        if *n == 0 && name == "mgd-kde" {
            unavailable();
        }
    }
}
static CONNECTED: LazyLock<Mutex<HashMap<String, usize>>> = LazyLock::new(Default::default);
pub fn connected() -> Vec<String> {
    CONNECTED
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, n)| **n > 0)
        .map(|(k, _)| k.clone())
        .collect()
}

fn process_plugin_line(
    line: &str,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    event_log: &crate::events::EventLog,
) {
    let Ok(msg) = serde_json::from_str::<PluginMessage>(line) else {
        return;
    };
    match msg {
        PluginMessage::Identify { name, version, .. } => {
            mgd_common::sync_print!("[plugin] Connected: {} v{}", name, version);
        }
        PluginMessage::Observation {
            plugin: _,
            metric,
            pid,
            value,
        } => {
            use mgd_common::protocol::Metric;
            if let Some(p) = pid
                && matches!(
                    metric,
                    Metric::GpuResidentKb
                        | Metric::GpuSharedKb
                        | Metric::GpuTotalKb
                        | Metric::GpuPurgeableKb
                )
            {
                set_gpu_observation(p, &metric, value as u64);
            }
        }
        PluginMessage::ActionRequest {
            plugin,
            action,
            reason,
        } => {
            mgd_common::sync_print!(
                "[plugin] {} requested action {:?}: {}",
                plugin,
                action,
                reason
            );

            let cfg = crate::config::get();
            let enabled = match &action {
                PluginAction::RestartProcess { name } if name == "plasmashell" => {
                    cfg.kde.plasma.watch_gpu_leak
                }
                PluginAction::KillPid { pid } if plugin == "mgd-kde" => {
                    cfg.kde.plasma_discover.watch_memory
                        && mgd_common::settings::identity(pid.0).is_some_and(|(_, name, exe)| {
                            name == "plasma-discover"
                                && !cfg.protects(&name, exe.as_deref())
                                && cfg.priority_for(&name, exe.as_deref()) >= 20
                        })
                }
                _ => true,
            };
            let approved = cfg.policy_mode == crate::policy::Mode::Apply && enabled;
            let denial_reason = if approved {
                None
            } else if !enabled && cfg.policy_mode == crate::policy::Mode::Apply {
                Some("watch disabled or target protected/unavailable".to_string())
            } else {
                let detail =
                    crate::policy::report(&format!("plugin {plugin}: {action:?}"), &reason);
                crate::events::push(
                    event_log,
                    mgd_common::logger::LogAction::Observe,
                    Pid::NONE,
                    &plugin,
                    &detail,
                );
                Some("policy.mode=observe: action denied".to_string())
            };

            if approved && let PluginAction::KillPid { pid } = &action {
                let pid = *pid;
                std::thread::spawn(move || {
                    let _ = crate::executor::killer::sigterm(pid);
                });
            }

            // Send approval back so the plugin can execute its own specific logic (e.g. restarting a DE service)
            let response = CoreMessage::ActionResponse {
                action,
                approved,
                reason: denial_reason,
            };

            let mut clients = PLUGIN_CLIENTS.lock().unwrap();
            clients.retain(|tx| tx.send(response.clone()).is_ok());
        }
        PluginMessage::QueryGpu { pid } => {
            let stats = get_gpu_stats(pid);
            let response = CoreMessage::GpuObservation {
                pid,
                kb: Kb(stats.resident_kb),
                shared_kb: Kb(stats.shared_kb),
                total_kb: Kb(stats.total_kb),
                purgeable_kb: Kb(stats.purgeable_kb),
            };
            let mut clients = PLUGIN_CLIENTS.lock().unwrap();
            clients.retain(|tx| tx.send(response.clone()).is_ok());
        }
        PluginMessage::ForegroundUnavailable => unavailable(),
        PluginMessage::ActiveWindow { pid } => {
            set_active_foreground_pid(pid);
            // If the newly-active process is frozen, unfreeze it immediately
            // rather than waiting for the next RecoveryManager poll.
            if let Some(p) = pid {
                let (is_frozen, start_time) = {
                    let reg = frozen.lock().unwrap();
                    (reg.is_frozen(p), reg.start_time(p))
                };
                if is_frozen {
                    if crate::policy::observing() {
                        let detail = crate::policy::report(
                            &format!("unfreeze pid={p}"),
                            "foreground activation",
                        );
                        crate::events::push(
                            event_log,
                            mgd_common::logger::LogAction::Observe,
                            p,
                            "foreground",
                            &detail,
                        );
                        return;
                    }
                    let frozen_clone = Arc::clone(frozen);
                    thread::spawn(move || {
                        let r = crate::executor::freezer::unfreeze_checked(p, start_time);
                        if r.success {
                            frozen_clone.lock().unwrap().remove(p);
                            mgd_common::sync_print!(
                                "[recovery] Instant-unfroze foreground PID {} (active window)",
                                p
                            );
                        }
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_denies_all_plugin_actions_but_accepts_observations() {
        let mut child = crate::test_support::TestChild::new();
        let pid = child.pid();
        let frozen = Arc::new(Mutex::new(FrozenRegistry::new()));
        assert!(frozen.lock().unwrap().add(pid, "fixture"));
        let events = crate::events::new_log();
        let (tx, rx) = channel();
        PLUGIN_CLIENTS.lock().unwrap().push(tx);
        for action in [
            PluginAction::KillPid { pid },
            PluginAction::FreezePid { pid },
            PluginAction::RestartProcess {
                name: "plasmashell".into(),
            },
        ] {
            let request = PluginMessage::ActionRequest {
                plugin: "test".into(),
                action,
                reason: "test pressure".into(),
            };
            process_plugin_line(&serde_json::to_string(&request).unwrap(), &frozen, &events);
            match rx.recv_timeout(Duration::from_secs(1)).unwrap() {
                CoreMessage::ActionResponse {
                    approved, reason, ..
                } => {
                    assert!(!approved);
                    assert!(reason.unwrap().contains("policy.mode=observe"));
                }
                other => panic!("unexpected response: {other:?}"),
            }
        }
        let foreground = PluginMessage::ActiveWindow { pid: Some(pid) };
        process_plugin_line(
            &serde_json::to_string(&foreground).unwrap(),
            &frozen,
            &events,
        );
        assert_eq!(get_active_foreground_pid(), Some(pid));
        assert!(frozen.lock().unwrap().is_frozen(pid));
        let observation = PluginMessage::Observation {
            plugin: "test".into(),
            metric: mgd_common::protocol::Metric::GpuResidentKb,
            pid: Some(pid),
            value: 1024.0,
        };
        process_plugin_line(
            &serde_json::to_string(&observation).unwrap(),
            &frozen,
            &events,
        );
        assert_eq!(get_gpu_kb(pid), Kb(1024));
        assert!(child.0.try_wait().unwrap().is_none());
        assert!(!child.stopped());
        assert_eq!(events.lock().unwrap().len(), 4);
        set_active_foreground_pid(None);
        GPU_CACHE.lock().unwrap().remove(&pid);
        drop(rx);
        broadcast_config_reload(); // prune the test connection
    }
}
