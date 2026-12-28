use std::collections::HashMap;
use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mgd_common::protocol::{CoreMessage, PluginAction, PluginMessage};
use mgd_common::types::{Kb, Pid};

use crate::executor::registry::{CheckpointRegistry, FrozenRegistry};
use crate::notify::{App, Closing, How};

/// One live plugin connection. The queue is BOUNDED: a plugin that stops reading
/// is disconnected rather than allowed to accumulate messages inside the daemon.
struct Client {
    id: u64,
    tx: SyncSender<CoreMessage>,
    /// Kept so a slow/dead client can be cut off (unblocks its reader thread).
    stream: UnixStream,
}

const QUEUE_DEPTH: usize = 64;
static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

/// All active plugin connections.
static PLUGIN_CLIENTS: LazyLock<Mutex<Vec<Client>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// Last pressure level broadcast, so a plugin that connects mid-pressure starts
/// from the real state instead of assuming Normal (G4).
static CURRENT_LEVEL: Mutex<Option<String>> = Mutex::new(None);

/// Queue a message to every client. A full queue means a reader that is not
/// keeping up: cut it off. A closed queue means it is already gone.
fn fan_out(clients: &mut Vec<Client>, msg: &CoreMessage) {
    clients.retain(|c| match c.tx.try_send(msg.clone()) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            mgd_common::sync_eprint!("[plugin] client {} not reading — disconnecting", c.id);
            let _ = c.stream.shutdown(std::net::Shutdown::Both);
            false
        }
        Err(TrySendError::Disconnected(_)) => false,
    });
}

fn unregister(id: u64) {
    PLUGIN_CLIENTS.lock().unwrap().retain(|c| c.id != id);
}

const GPU_CACHE_TTL: Duration = Duration::from_secs(30);

/// One process's GPU figures. Each field has its own freshness, and the entry is
/// bound to the process generation it was reported for: a single refreshed metric
/// must not keep the other (stale) fields alive, and a recycled PID must not
/// inherit the previous process's figures (G3).
#[derive(Clone, Default)]
struct GpuEntry {
    start: Option<u64>,
    stats: mgd_common::gpu::SingleProcessGpuMemory,
    /// resident, shared, total, purgeable
    seen: [Option<Instant>; 4],
}

impl GpuEntry {
    fn fresh(&self, i: usize, now: Instant) -> bool {
        self.seen[i].is_some_and(|t| now.duration_since(t) < GPU_CACHE_TTL)
    }

    /// The figures that are still fresh; stale fields read as 0.
    fn live(&self, now: Instant) -> mgd_common::gpu::SingleProcessGpuMemory {
        mgd_common::gpu::SingleProcessGpuMemory {
            resident_kb: if self.fresh(0, now) {
                self.stats.resident_kb
            } else {
                0
            },
            shared_kb: if self.fresh(1, now) {
                self.stats.shared_kb
            } else {
                0
            },
            total_kb: if self.fresh(2, now) {
                self.stats.total_kb
            } else {
                0
            },
            purgeable_kb: if self.fresh(3, now) {
                self.stats.purgeable_kb
            } else {
                0
            },
        }
    }

    fn any_fresh(&self, now: Instant) -> bool {
        (0..4).any(|i| self.fresh(i, now))
    }
}

/// Cached GPU observations from plugins, keyed by pid and bound to its generation.
static GPU_CACHE: LazyLock<Mutex<HashMap<Pid, GpuEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Active foreground process PID reported by DE plugins
static ACTIVE_FOREGROUND_PID: Mutex<(Option<Pid>, Option<u64>, &str)> =
    Mutex::new((None, None, "awaiting_event"));

/// A plugin started by this daemon.
struct PluginChild {
    child: std::process::Child,
    spawned_at: Instant,
    /// Start time from /proc: with the PID, identifies this very process.
    start: Option<u64>,
}

impl PluginChild {
    fn new(child: std::process::Child) -> Self {
        Self {
            start: current_start(Pid(child.id())),
            child,
            spawned_at: Instant::now(),
        }
    }
}

/// Tracked child processes for crash-restart watchdog. Keyed by plugin name.
static PLUGIN_CHILDREN: LazyLock<Mutex<HashMap<String, PluginChild>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Is this process a plugin started by this daemon? By identity, never by name:
/// another program with a plugin's name gets no protection.
pub fn is_own_plugin(pid: Pid, start: Option<u64>) -> bool {
    start.is_some()
        && PLUGIN_CHILDREN
            .lock()
            .unwrap()
            .values()
            .any(|p| p.child.id() == pid.0 && p.start == start)
}

fn current_start(pid: Pid) -> Option<u64> {
    mgd_common::process::stat_identity(pid.0).2
}

/// Entry for `pid`, only while it still describes the SAME process generation.
fn live_entry(cache: &HashMap<Pid, GpuEntry>, pid: Pid) -> Option<GpuEntry> {
    let e = cache.get(&pid)?;
    (e.start.is_some() && e.start == current_start(pid)).then(|| e.clone())
}

pub fn get_gpu_kb(pid: Pid) -> Kb {
    Kb(get_gpu_stats(pid).resident_kb)
}

pub fn get_gpu_stats(pid: Pid) -> mgd_common::gpu::SingleProcessGpuMemory {
    let now = Instant::now();
    let entry = live_entry(&GPU_CACHE.lock().unwrap(), pid);
    entry.map(|e| e.live(now)).unwrap_or_default()
}

/// Upsert a single GPU metric for `pid`. Only that field's freshness is renewed;
/// an entry recorded for an earlier process with the same PID is replaced.
pub fn set_gpu_observation(pid: Pid, metric: &mgd_common::protocol::Metric, kb: u64) {
    use mgd_common::protocol::Metric;
    let Some(start) = current_start(pid) else {
        return; // not a live process: nothing to attribute it to
    };
    let now = Instant::now();
    let mut cache = GPU_CACHE.lock().unwrap();
    cache.retain(|_, e| e.any_fresh(now));
    let entry = cache.entry(pid).or_default();
    if entry.start != Some(start) {
        *entry = GpuEntry {
            start: Some(start),
            ..GpuEntry::default()
        };
    }
    let slot = match metric {
        Metric::GpuResidentKb => {
            entry.stats.resident_kb = kb;
            0
        }
        Metric::GpuSharedKb => {
            entry.stats.shared_kb = kb;
            1
        }
        Metric::GpuTotalKb => {
            entry.stats.total_kb = kb;
            2
        }
        Metric::GpuPurgeableKb => {
            entry.stats.purgeable_kb = kb;
            3
        }
        _ => return,
    };
    entry.seen[slot] = Some(now);
}

/// Fresh entries whose process is still the one they were reported for.
fn live_entries() -> Vec<mgd_common::gpu::SingleProcessGpuMemory> {
    let now = Instant::now();
    let snapshot: Vec<(Pid, GpuEntry)> = GPU_CACHE
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, e)| e.any_fresh(now))
        .map(|(p, e)| (*p, e.clone()))
        .collect();
    // /proc is read after the cache lock is released.
    snapshot
        .into_iter()
        .filter(|(p, e)| e.start.is_some() && e.start == current_start(*p))
        .map(|(_, e)| e.live(now))
        .collect()
}

/// True GPU pressure KB: resident minus shared (deduplicates compositor dma-buf).
pub fn get_total_gpu_kb() -> Kb {
    live_entries()
        .iter()
        .map(|s| Kb(s.resident_kb.saturating_sub(s.shared_kb)))
        .sum()
}

/// Returns (pid_count, pressure_kb, newest_obs_age_secs) from the live GPU cache.
pub fn gpu_cache_snapshot() -> (usize, Kb, Option<u64>) {
    let now = Instant::now();
    let live = live_entries();
    if live.is_empty() {
        return (0, Kb(0), None);
    }
    let pressure_kb: Kb = live
        .iter()
        .map(|s| Kb(s.resident_kb.saturating_sub(s.shared_kb)))
        .sum();
    let newest_age = GPU_CACHE
        .lock()
        .unwrap()
        .values()
        .flat_map(|e| e.seen.iter().flatten())
        .map(|t| now.duration_since(*t).as_secs())
        .min();
    (live.len(), pressure_kb, newest_age)
}

/// The foreground PID — only while it is still the process that was reported
/// (same start time). A recycled PID is never treated as the foreground app (G3).
pub fn get_active_foreground_pid() -> Option<Pid> {
    let (pid, start, _) = *ACTIVE_FOREGROUND_PID.lock().unwrap();
    match (pid, start) {
        (Some(p), Some(s)) => (current_start(p) == Some(s)).then_some(p),
        _ => None,
    }
}
pub fn foreground_status() -> &'static str {
    ACTIVE_FOREGROUND_PID.lock().unwrap().2
}
#[cfg(test)]
pub(crate) fn test_serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}
#[cfg(test)]
pub(crate) fn forget_foreground_for_test() {
    *ACTIVE_FOREGROUND_PID.lock().unwrap() = (None, None, "awaiting_event");
}
/// Does the desktop currently tell which window is active (or that none is)?
pub fn foreground_known() -> bool {
    matches!(foreground_status(), "active" | "no_active_window")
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
    // No provider, no foreground: the application-level state must not outlive it.
    crate::app_recovery::provider_lost();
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
fn spawn_plugin_binary(name: &str) -> bool {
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

    // Held across the spawn: the plugin is never visible without its protection.
    let mut children = PLUGIN_CHILDREN.lock().unwrap();
    match std::process::Command::new(&candidate).spawn() {
        Ok(child) => {
            mgd_common::sync_print!("[core] Autospawned plugin: {}", name);
            children.insert(name.to_string(), PluginChild::new(child));
            true
        }
        Err(e) => {
            mgd_common::sync_print!("[core] Failed to spawn {}: {}", name, e);
            false
        }
    }
}

/// Recent deaths of each plugin.
static PLUGIN_DEATHS: LazyLock<Mutex<HashMap<String, Vec<Instant>>>> =
    LazyLock::new(Default::default);
const DEATHS_WINDOW: Duration = Duration::from_secs(600);

/// Record a death. True for the second one within ten minutes, and not for those
/// that follow while the plugin keeps crashing.
fn keeps_dying(deaths: &mut Vec<Instant>, now: Instant) -> bool {
    deaths.retain(|t| now.duration_since(*t) < DEATHS_WINDOW);
    deaths.push(now);
    deaths.len() == 2
}

/// Check all tracked plugins; restart any that have exited.
/// Called from the maintenance loop (~60s interval).
pub fn check_and_restart_plugins() {
    let now = Instant::now();
    let dead: Vec<String> = {
        let mut children = PLUGIN_CHILDREN.lock().unwrap();
        let dead: Vec<String> = children
            .iter_mut()
            .filter_map(|(name, plugin)| {
                plugin.child.try_wait().ok().flatten().map(|status| {
                    let uptime = now.duration_since(plugin.spawned_at).as_secs();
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
        if !spawn_plugin_binary(&name) {
            crate::notify::problem(
                format!("{name} could not be restarted"),
                "This mgd plugin stays off until mgd is restarted.",
            );
        } else if keeps_dying(
            PLUGIN_DEATHS
                .lock()
                .unwrap()
                .entry(name.clone())
                .or_default(),
            now,
        ) {
            crate::notify::problem(
                format!("{name} keeps stopping"),
                "This mgd plugin stopped twice in 10 minutes. mgd restarts it each time; see journalctl --user -u mgd.",
            );
        }
    }
}

/// SIGTERM all tracked plugin children on daemon shutdown.
pub fn shutdown_plugins() {
    let mut children = PLUGIN_CHILDREN.lock().unwrap();
    for (name, plugin) in children.iter() {
        let pid = plugin.child.id() as libc::pid_t;
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        mgd_common::sync_print!("[core] Sent SIGTERM to plugin {} (pid {})", name, pid);
    }
    children.clear();
}

/// Broadcast a pressure level to all connected plugins. Every effective
/// transition (including back to Normal) must come through here; an unchanged
/// level is not re-sent (new connections are told the current one on connect).
pub fn broadcast_pressure(level: &str) {
    {
        let mut cur = CURRENT_LEVEL.lock().unwrap();
        if cur.as_deref() == Some(level) {
            return;
        }
        *cur = Some(level.to_string());
    }
    let msg = CoreMessage::PressureChanged {
        level: level.to_string(),
    };
    fan_out(&mut PLUGIN_CLIENTS.lock().unwrap(), &msg);
}

pub fn broadcast_config_reload() {
    let msg = CoreMessage::KdeSettings {
        settings: crate::config::get().kde.clone(),
    };
    fan_out(&mut PLUGIN_CLIENTS.lock().unwrap(), &msg);
}

/// Plugin names this daemon accepts, and what each is allowed to do.
fn known_role(name: &str) -> bool {
    matches!(
        name,
        "mgd-kde" | "mgd-gpu-intel" | "mgd-gpu-amd" | "mgd-gnome" | "mgd-cosmic"
    )
}

fn is_desktop_role(role: &str) -> bool {
    matches!(role, "mgd-kde" | "mgd-gnome" | "mgd-cosmic")
}

fn is_gpu_role(role: &str) -> bool {
    matches!(role, "mgd-gpu-intel" | "mgd-gpu-amd")
}

/// Everything one connection's handlers need. `role` comes from the identification
/// handshake and is the ONLY identity used afterwards — never a self-reported field.
struct Conn<'a> {
    role: &'a str,
    tx: &'a SyncSender<CoreMessage>,
    frozen: &'a Arc<Mutex<FrozenRegistry>>,
    event_log: &'a crate::events::EventLog,
}

impl Conn<'_> {
    /// Reply to THIS plugin only. A full queue drops the reply (the plugin is not
    /// reading; the fan-out path will disconnect it).
    fn reply(&self, msg: CoreMessage) {
        let _ = self.tx.try_send(msg);
    }
}

/// Default-deny: which plugin roles may request which actions, with the shared
/// protection rules applied to any target process.
fn action_enabled(
    role: &str,
    action: &PluginAction,
    cfg: &crate::config::CompiledConfig,
    identity: impl Fn(u32) -> Option<(u64, String, Option<String>)>,
) -> bool {
    match action {
        PluginAction::RestartProcess { name } => {
            role == "mgd-kde" && name == "plasmashell" && cfg.kde.plasma.watch_gpu_leak
        }
        PluginAction::KillPid { pid } => {
            role == "mgd-kde"
                && cfg.kde.plasma_discover.watch_memory
                && identity(pid.0).is_some_and(|(start, name, exe)| {
                    name == "plasma-discover"
                        && !cfg.protects(&name, exe.as_deref())
                        && cfg.priority_for(&name, exe.as_deref()) >= 20
                        && !crate::app_recovery::protects(*pid, Some(start))
                })
        }
        // FreezePid and anything added later: not granted to any plugin.
        _ => false,
    }
}

/// Start a bounded worker for a SIGTERM. False when saturated or thread creation
/// fails — the caller then denies the request instead of panicking.
fn spawn_kill_worker(pid: Pid, reason: &str) -> bool {
    // Bind the worker to the generation that was approved, never a bare PID.
    let Some((start, _, _)) = mgd_common::settings::identity(pid.0) else {
        return false;
    };
    let reason = reason.to_owned();
    crate::executor::spawn_signal_worker(move || {
        use crate::executor::killer;
        let name = killer::comm(pid);
        let (ram, swap) = crate::idle_apps::gain_kb(pid).unwrap_or_default();
        let notice = Closing::new(App::read(pid, &name), Kb(ram + swap), How::Closed, reason);
        let r = killer::close(pid, start, notice, killer::sigterm_verified);
        let outcome = r.error.unwrap_or_else(|| "terminated".into());
        let detail = format!("requested by a plugin: {outcome}");
        let action = mgd_common::logger::LogAction::Terminate;
        killer::audit(action, pid, &name, &detail);
        crate::events::push_global(action, pid, &name, &detail);
    })
}

pub fn serve_plugin_connection(
    stream: UnixStream,
    mut reader: BufReader<UnixStream>,
    first_line: String,
    frozen: Arc<Mutex<FrozenRegistry>>,
    _checkpointed: Arc<Mutex<CheckpointRegistry>>,
    event_log: crate::events::EventLog,
) {
    // Disable timeout for long-lived connection
    stream.set_read_timeout(None).ok();

    // The handshake decides the role. Anything that does not identify as a known
    // plugin is dropped: default-deny.
    let role = match serde_json::from_str::<PluginMessage>(&first_line) {
        Ok(PluginMessage::Identify { name, .. }) if known_role(&name) => name,
        _ => {
            mgd_common::sync_eprint!("[plugin] rejected connection without a valid Identify");
            return;
        }
    };
    let (Ok(mut writer), Ok(registered)) = (stream.try_clone(), stream.try_clone()) else {
        return;
    };

    // Bounded queue: a slow reader cannot grow daemon memory.
    let (tx, rx) = sync_channel::<CoreMessage>(QUEUE_DEPTH);
    let id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);

    // Initial state first, so the plugin never runs on an assumed-Normal default.
    if role == "mgd-kde" {
        let _ = tx.try_send(CoreMessage::KdeSettings {
            settings: crate::config::get().kde.clone(),
        });
    }
    if let Some(level) = CURRENT_LEVEL.lock().unwrap().clone() {
        let _ = tx.try_send(CoreMessage::PressureChanged { level });
    }
    PLUGIN_CLIENTS.lock().unwrap().push(Client {
        id,
        tx: tx.clone(),
        stream: registered,
    });
    *CONNECTED.lock().unwrap().entry(role.clone()).or_default() += 1;

    // Writer thread pushes CoreMessages to the socket; it ends when the client is
    // unregistered (all senders dropped) or the socket breaks.
    let writer_started = thread::Builder::new()
        .name("mgd-plugin-writer".into())
        .spawn(move || {
            while let Ok(msg) = rx.recv() {
                if let Ok(json) = serde_json::to_string(&msg)
                    && writeln!(writer, "{}", json).is_err()
                {
                    break;
                }
            }
        })
        .is_ok();

    if writer_started {
        let conn = Conn {
            role: &role,
            tx: &tx,
            frozen: &frozen,
            event_log: &event_log,
        };
        process_plugin_line(&first_line, &conn);
        // Same buffered reader as the handshake: nothing it already consumed is lost.
        mgd_common::plugin::drain_buffered(&mut reader, |line| {
            process_plugin_line(line, &conn);
        });
    }

    // Disconnect: leave the registry immediately (not at the next broadcast).
    unregister(id);
    drop(tx);
    if let Some(n) = CONNECTED.lock().unwrap().get_mut(&role) {
        *n = n.saturating_sub(1);
        if *n == 0 && role == "mgd-kde" {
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

fn process_plugin_line(line: &str, conn: &Conn) {
    let (frozen, event_log) = (conn.frozen, conn.event_log);
    let Ok(msg) = serde_json::from_str::<PluginMessage>(line) else {
        return;
    };
    match msg {
        PluginMessage::Identify { name, version, .. } => {
            // The role was fixed at the handshake; a later Identify changes nothing.
            mgd_common::sync_print!(
                "[plugin] Connected: {} v{} (role {})",
                name,
                version,
                conn.role
            );
        }
        PluginMessage::Observation {
            plugin: _,
            metric,
            pid,
            value,
        } => {
            use mgd_common::protocol::Metric;
            if let Some(p) = pid
                && is_gpu_role(conn.role)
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
            plugin: _claimed,
            action,
            reason,
        } => {
            // Trust the handshake, not the self-reported name.
            let plugin = conn.role.to_string();
            mgd_common::sync_print!(
                "[plugin] {} requested action {:?}: {}",
                plugin,
                action,
                reason
            );

            let cfg = crate::config::get();
            let enabled = action_enabled(&plugin, &action, &cfg, mgd_common::settings::identity);
            let mut approved = cfg.policy_mode == crate::policy::Mode::Apply && enabled;
            let mut denial_reason = if approved {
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

            if approved
                && let PluginAction::KillPid { pid } = &action
                && !spawn_kill_worker(*pid, &reason)
            {
                approved = false;
                denial_reason = Some("too many pending terminations".to_string());
            }

            // The plugin restarts it once it reads the approval.
            if approved && let PluginAction::RestartProcess { name } = &action {
                crate::notify::problem(format!("mgd is restarting {name}"), reason.as_str());
            }

            // Send approval back so the plugin can execute its own specific logic (e.g. restarting a DE service)
            let response = CoreMessage::ActionResponse {
                action,
                approved,
                reason: denial_reason,
            };

            conn.reply(response);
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
            conn.reply(response);
        }
        PluginMessage::ForegroundUnavailable if is_desktop_role(conn.role) => unavailable(),
        PluginMessage::ForegroundUnavailable => {}
        PluginMessage::ActiveWindow { .. } if !is_desktop_role(conn.role) => {}
        PluginMessage::ActiveWindow { pid } => {
            set_active_foreground_pid(pid);
            // Group resolution, immediate CPU-limit restore and the paced recovery
            // of the rest of the application (no-ops in observe mode).
            crate::app_recovery::on_focus(pid);
            // If the newly-active process is frozen, unfreeze it immediately
            // rather than waiting for the next RecoveryManager poll.
            if let Some(p) = pid {
                let (is_frozen, start_time, owner) = {
                    let reg = frozen.lock().unwrap();
                    (reg.is_frozen(p), reg.start_time(p), reg.owner(p))
                };
                // A freeze the user asked for is never undone automatically.
                if is_frozen && owner != crate::executor::registry::Owner::Manual {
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
                    // Exclusive claim on this exact stop: a concurrent recovery
                    // pass cannot also resume it (no duplicate SIGCONT).
                    let claim = frozen
                        .lock()
                        .unwrap()
                        .begin_resume(p, start_time, None, false);
                    let Some(claim) = claim else {
                        return;
                    };
                    // Inline: a SIGCONT is quick, and no detached thread is needed.
                    let t0 = std::time::Instant::now();
                    let r = crate::executor::freezer::unfreeze_typed(p, start_time);
                    frozen.lock().unwrap().finish_resume(&claim, r.is_ok());
                    crate::app_recovery::note_window_resumed(
                        p,
                        start_time,
                        crate::app_recovery::window_outcome(&r),
                    );
                    if r.is_ok() {
                        if matches!(r, Ok(crate::executor::Signaled::Delivered)) {
                            crate::notify::post(crate::notify::Event::Resumed(App::read(
                                p, "window",
                            )));
                        }
                        mgd_common::sync_print!(
                            "[recovery] Instant-unfroze foreground PID {} (active window)",
                            p
                        );
                        crate::events::push(
                            event_log,
                            mgd_common::logger::LogAction::Unfreeze,
                            p,
                            "foreground",
                            &format!(
                                "foreground activation; SIGCONT accepted in {} us",
                                t0.elapsed().as_micros()
                            ),
                        );
                    } else {
                        crate::events::push(
                            event_log,
                            mgd_common::logger::LogAction::Observe,
                            p,
                            "foreground",
                            "foreground activation: SIGCONT failed; entry kept",
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_crashing_plugin_is_reported_at_its_second_death_only() {
        use super::*;
        let t = Instant::now();
        let mut deaths = Vec::new();
        let mut dies = |s| keeps_dying(&mut deaths, t + Duration::from_secs(s));
        assert_eq!(
            [0, 60, 120, 180].map(&mut dies),
            [false, true, false, false]
        );
        // Stable for ten minutes, then two deaths again.
        assert_eq!([800, 1500, 1560].map(&mut dies), [false, false, true]);
    }

    use super::*;
    use std::sync::mpsc::sync_channel;

    /// Whatever its size, a plugin started by mgd is off-limits; a process with the
    /// same name, or a later one with the same PID, is not.
    #[test]
    fn own_plugins_are_never_acted_on() {
        use crate::monitor::{process::Process, psi::PressureLevel};
        const GB: u64 = 1024 * 1024;
        let spawn = || {
            std::process::Command::new("/bin/sleep")
                .arg("60")
                .spawn()
                .unwrap()
        };
        let process = |pid: u32, start: Option<u64>| Process {
            pid: Pid(pid),
            name: "zz-test-plugin".into(),
            exe_basename: None,
            rss_kb: Kb(2 * GB),
            swap_kb: Kb(0),
            oom_score: 0,
            cgroup_path: Some("/zz-test".into()),
            cpu_pct: 0.0,
            majflt: 0,
            start,
            cmdline: String::new(),
        };
        // Expendable, so that only its identity can spare it.
        let mut cfg = crate::config::test_config();
        cfg.default_priority = 90;
        let planned = |p: &Process| {
            [
                PressureLevel::Elevated,
                PressureLevel::High,
                PressureLevel::Critical,
                PressureLevel::Emergency,
            ]
            .map(|level| {
                crate::engine::decision::plan(&level, &[p], Kb(GB), Kb(16 * GB), false, &cfg).len()
            })
        };
        let throttled = |p: &Process| crate::throttle::cpu_throttle_allowed(&cfg, p);

        let child = PluginChild::new(spawn());
        let (pid, start) = (child.child.id(), child.start);
        assert!(start.is_some());
        PLUGIN_CHILDREN
            .lock()
            .unwrap()
            .insert("zz-test-plugin".into(), child);
        let mut namesake = spawn();

        let plugin = process(pid, start);
        let same_name = process(namesake.id(), current_start(Pid(namesake.id())));
        let recycled = process(pid, start.map(|s| s + 1));
        let unknown = process(pid, None);
        let results = [&plugin, &same_name, &recycled, &unknown]
            .map(|p| (cfg.protects_proc(p), planned(p), throttled(p)));

        let mut child = PLUGIN_CHILDREN
            .lock()
            .unwrap()
            .remove("zz-test-plugin")
            .unwrap()
            .child;
        let _ = (child.kill(), child.wait());
        let _ = (namesake.kill(), namesake.wait());

        assert_eq!(results[0], (true, [0; 4], false));
        for other in &results[1..] {
            assert_eq!(*other, (false, [1; 4], true));
        }
        // Gone from the table: the PID protects nobody any more.
        assert!(!is_own_plugin(Pid(pid), start));
    }

    /// Tests share process-wide statics (GPU cache, foreground, level).
    use super::test_serial as serial;

    fn conn_parts() -> (
        SyncSender<CoreMessage>,
        std::sync::mpsc::Receiver<CoreMessage>,
        Arc<Mutex<FrozenRegistry>>,
        crate::events::EventLog,
    ) {
        let (tx, rx) = sync_channel(QUEUE_DEPTH);
        (
            tx,
            rx,
            Arc::new(Mutex::new(FrozenRegistry::new())),
            crate::events::new_log(),
        )
    }

    fn request(action: PluginAction) -> String {
        serde_json::to_string(&PluginMessage::ActionRequest {
            plugin: "mgd-kde".into(), // a claim, not an identity
            action,
            reason: "test pressure".into(),
        })
        .unwrap()
    }

    #[test]
    fn observation_denies_all_plugin_actions_but_accepts_observations() {
        let _g = serial();
        let mut child = crate::test_support::TestChild::new();
        let pid = child.pid();
        let (tx, rx, frozen, events) = conn_parts();
        assert!(frozen.lock().unwrap().add(pid, "fixture"));
        let kde = Conn {
            role: "mgd-kde",
            tx: &tx,
            frozen: &frozen,
            event_log: &events,
        };
        for action in [
            PluginAction::KillPid { pid },
            PluginAction::FreezePid { pid },
            PluginAction::RestartProcess {
                name: "plasmashell".into(),
            },
        ] {
            process_plugin_line(&request(action), &kde);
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
        let gpu = Conn {
            role: "mgd-gpu-intel",
            tx: &tx,
            frozen: &frozen,
            event_log: &events,
        };
        let foreground =
            serde_json::to_string(&PluginMessage::ActiveWindow { pid: Some(pid) }).unwrap();
        process_plugin_line(&foreground, &kde);
        assert_eq!(get_active_foreground_pid(), Some(pid));
        assert!(frozen.lock().unwrap().is_frozen(pid));
        let observation = serde_json::to_string(&PluginMessage::Observation {
            plugin: "test".into(),
            metric: mgd_common::protocol::Metric::GpuResidentKb,
            pid: Some(pid),
            value: 1024.0,
        })
        .unwrap();
        process_plugin_line(&observation, &gpu);
        assert_eq!(get_gpu_kb(pid), Kb(1024));
        assert!(child.0.try_wait().unwrap().is_none());
        assert!(!child.stopped());
        assert_eq!(events.lock().unwrap().len(), 4);
        set_active_foreground_pid(None);
        GPU_CACHE.lock().unwrap().remove(&pid);
    }

    /// G1: default-deny by role — GPU plugins and unknown roles get nothing, and
    /// the self-reported plugin name changes nothing.
    #[test]
    fn actions_are_default_deny_by_established_role() {
        let cfg = crate::config::test_config();
        let ident = |_| Some((1u64, "plasma-discover".to_string(), None));
        let kill = PluginAction::KillPid { pid: Pid(4242) };
        for role in ["mgd-gpu-intel", "mgd-gpu-amd", "mgd-gnome", "unknown"] {
            assert!(!action_enabled(role, &kill, &cfg, ident), "{role}");
            assert!(
                !action_enabled(
                    role,
                    &PluginAction::RestartProcess {
                        name: "plasmashell".into()
                    },
                    &cfg,
                    ident
                ),
                "{role}"
            );
        }
        // Not granted to ANY role, whatever the target.
        assert!(!action_enabled(
            "mgd-kde",
            &PluginAction::FreezePid { pid: Pid(1) },
            &cfg,
            ident
        ));
        // Only plasmashell may be restarted.
        assert!(!action_enabled(
            "mgd-kde",
            &PluginAction::RestartProcess {
                name: "sshd".into()
            },
            &cfg,
            ident
        ));
    }

    /// G1: GPU observations and window events from the wrong role are ignored.
    #[test]
    fn observations_and_foreground_require_the_matching_role() {
        let _g = serial();
        let _fg = crate::app_recovery::test_guard();
        crate::app_recovery::reset_for_test();
        let (tx, _rx, frozen, events) = conn_parts();
        let kde = Conn {
            role: "mgd-kde",
            tx: &tx,
            frozen: &frozen,
            event_log: &events,
        };
        let gpu = Conn {
            role: "mgd-gpu-amd",
            tx: &tx,
            frozen: &frozen,
            event_log: &events,
        };
        let me = Pid(std::process::id());
        let obs = serde_json::to_string(&PluginMessage::Observation {
            plugin: "x".into(),
            metric: mgd_common::protocol::Metric::GpuSharedKb,
            pid: Some(me),
            value: 7.0,
        })
        .unwrap();
        process_plugin_line(&obs, &kde);
        assert!(GPU_CACHE.lock().unwrap().get(&me).is_none());
        process_plugin_line(&obs, &gpu);
        assert_eq!(get_gpu_stats(me).shared_kb, 7);
        let win = serde_json::to_string(&PluginMessage::ActiveWindow { pid: Some(me) }).unwrap();
        set_active_foreground_pid(None);
        process_plugin_line(&win, &gpu);
        assert_eq!(get_active_foreground_pid(), None);
        GPU_CACHE.lock().unwrap().remove(&me);
    }

    /// G3: figures recorded for an earlier process with the same PID are not
    /// served; one refreshed metric does not renew the others.
    #[test]
    fn gpu_figures_are_bound_to_generation_and_per_field_freshness() {
        let _g = serial();
        let me = Pid(std::process::id());
        let start = current_start(me).unwrap();
        let mut stale = GpuEntry {
            start: Some(start + 1),
            ..GpuEntry::default()
        };
        stale.stats.resident_kb = 999;
        stale.seen[0] = Some(Instant::now());
        GPU_CACHE.lock().unwrap().insert(me, stale);
        assert_eq!(
            get_gpu_stats(me).resident_kb,
            0,
            "recycled PID inherits nothing"
        );
        set_gpu_observation(me, &mgd_common::protocol::Metric::GpuResidentKb, 5);
        assert_eq!(
            get_gpu_stats(me).resident_kb,
            5,
            "new generation replaces the entry"
        );

        let mut e = GpuEntry {
            start: Some(start),
            ..GpuEntry::default()
        };
        e.stats.resident_kb = 10;
        e.stats.shared_kb = 4;
        let now = Instant::now();
        e.seen[0] = Some(now);
        e.seen[1] = now.checked_sub(GPU_CACHE_TTL + Duration::from_secs(1));
        let live = e.live(now);
        assert_eq!((live.resident_kb, live.shared_kb), (10, 0));
        GPU_CACHE.lock().unwrap().remove(&me);
    }

    /// G5: a client whose bounded queue fills is cut off and unregistered.
    #[test]
    fn slow_client_is_disconnected_not_buffered() {
        let (a, _b) = UnixStream::pair().unwrap();
        let (tx, rx) = sync_channel(2);
        let id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
        let mut clients = vec![Client { id, tx, stream: a }];
        let msg = CoreMessage::PressureChanged {
            level: "high".into(),
        };
        fan_out(&mut clients, &msg);
        fan_out(&mut clients, &msg);
        assert_eq!(clients.len(), 1);
        fan_out(&mut clients, &msg); // third exceeds the depth of 2
        assert!(clients.is_empty());
        assert!(rx.try_recv().is_ok(), "queued messages stay deliverable");
    }

    /// G5: a client whose receiver is gone leaves at the next fan-out.
    #[test]
    fn closed_client_is_pruned() {
        let (a, _b) = UnixStream::pair().unwrap();
        let (tx, rx) = sync_channel(2);
        drop(rx);
        let mut clients = vec![Client {
            id: 1,
            tx,
            stream: a,
        }];
        fan_out(
            &mut clients,
            &CoreMessage::PressureChanged {
                level: "high".into(),
            },
        );
        assert!(clients.is_empty());
    }

    /// G4: only changes are broadcast, and the current level is remembered for
    /// plugins that connect later.
    #[test]
    fn pressure_transitions_including_normal_are_remembered() {
        let _g = serial();
        *CURRENT_LEVEL.lock().unwrap() = None;
        broadcast_pressure("elevated");
        assert_eq!(CURRENT_LEVEL.lock().unwrap().as_deref(), Some("elevated"));
        broadcast_pressure("normal");
        assert_eq!(CURRENT_LEVEL.lock().unwrap().as_deref(), Some("normal"));
        *CURRENT_LEVEL.lock().unwrap() = None;
    }
}
