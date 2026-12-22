//! Plugin ↔ Core IPC protocol types.
//!
//! Plugins connect to the mgd Unix socket, identify themselves, receive
//! `PressureChanged` broadcasts, and send observations / action requests.
//! Core makes all kill/freeze decisions — plugins are observers only.

use serde::{Deserialize, Serialize};

use crate::types::{Kb, Pid};

// ── Plugin → Core ─────────────────────────────────────────────────────────────

/// Messages that a plugin sends to the core daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PluginMessage {
    /// First message after connect: plugin introduces itself.
    Identify {
        name: String,
        version: String,
        capabilities: Vec<String>,
    },

    /// A new measurement the plugin wants core to factor into decisions.
    Observation {
        plugin: String,
        metric: Metric,
        pid: Option<Pid>,
        value: f64,
    },

    /// Plugin requests that core take an action (core decides whether to approve).
    ActionRequest {
        plugin: String,
        action: PluginAction,
        reason: String,
    },

    /// Request the latest cached GPU footprint for a specific PID.
    QueryGpu {
        pid: Pid,
    },

    /// Active window change reported by a desktop watcher plugin.
    ActiveWindow {
        pid: Option<Pid>,
    },
    ForegroundUnavailable,
}

/// Typed metric kinds a plugin can report.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    /// GPU memory currently resident in system RAM (includes shared), KB.
    GpuResidentKb,
    /// Imported dma-buf KB also counted by other clients — subtract from resident for true pressure.
    GpuSharedKb,
    /// All GEM BOs the client has handles to (resident + non-resident + shared overhead), KB.
    GpuTotalKb,
    /// Purgeable KB — shrinker free path, no migration needed.
    GpuPurgeableKb,
    /// Process RSS, KB (alternative source, e.g. cgroup accounting).
    RssKb,
    /// Custom metric — name identifies the plugin-specific meaning.
    Custom { name: String },
}

/// Actions a plugin may request from core.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginAction {
    /// Restart a named DE process (e.g. plasmashell).
    RestartProcess { name: String },
    /// Suggest freezing a specific PID.
    FreezePid { pid: Pid },
    /// Suggest killing a specific PID.
    KillPid { pid: Pid },
}

// ── Core → Plugin ─────────────────────────────────────────────────────────────

/// Messages the core daemon broadcasts to connected plugins.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CoreMessage {
    KdeSettings {
        settings: PluginConfig,
    },
    /// Sent whenever the effective pressure level changes.
    PressureChanged {
        /// New level name: `"normal"`, `"elevated"`, `"high"`, `"critical"`, `"emergency"`.
        level: String,
    },

    /// Response to a plugin's `ActionRequest`.
    ActionResponse {
        /// The action being responded to.
        action: PluginAction,
        /// Whether core will perform the action.
        approved: bool,
        /// Reason for denial, if not approved.
        reason: Option<String>,
    },

    /// Response to `QueryGpu`.
    GpuObservation {
        pid: Pid,
        /// GPU resident KB (includes shared).
        kb: Kb,
        /// Shared/imported dma-buf KB (double-counted in resident).
        shared_kb: Kb,
        /// Total allocated KB (diagnostic only).
        total_kb: Kb,
        /// Purgeable KB (shrinker free path).
        purgeable_kb: Kb,
    },

    /// Sent by core immediately before it exits. Plugins should disconnect.
    Shutdown,

    /// Sent after the daemon reloads its config (SIGHUP or `mgctl reload`).
    /// Plugins should discard cached config and re-read from disk.
    ConfigReload,
}

fn enabled() -> bool {
    true
}
fn default_plasma_cooldown_min() -> u64 {
    30
}
fn default_plasma_gpu_threshold_mb() -> u64 {
    1024
}
fn default_discover_cooldown_min() -> u64 {
    30
}
fn default_discover_idle_check_secs() -> u64 {
    60
}
fn default_discover_rss_threshold_mb() -> u64 {
    400
}

#[derive(serde::Deserialize, serde::Serialize, Debug, Clone)]
pub struct PlasmaConfig {
    #[serde(default)]
    pub watch_gpu_leak: bool,
    #[serde(default = "default_plasma_cooldown_min")]
    pub min_restart_interval_min: u64,
    #[serde(default = "default_plasma_gpu_threshold_mb")]
    pub gpu_leak_threshold_mb: u64,
}

impl Default for PlasmaConfig {
    fn default() -> Self {
        PlasmaConfig {
            watch_gpu_leak: false,
            min_restart_interval_min: default_plasma_cooldown_min(),
            gpu_leak_threshold_mb: default_plasma_gpu_threshold_mb(),
        }
    }
}

#[derive(serde::Deserialize, serde::Serialize, Debug, Clone)]
pub struct PlasmaDiscoverConfig {
    #[serde(default = "enabled")]
    pub watch_memory: bool,
    #[serde(default = "default_discover_cooldown_min")]
    pub cooldown_min: u64,
    #[serde(default = "default_discover_idle_check_secs")]
    pub idle_check_secs: u64,
    #[serde(default = "default_discover_rss_threshold_mb")]
    pub rss_threshold_mb: u64,
}

impl Default for PlasmaDiscoverConfig {
    fn default() -> Self {
        PlasmaDiscoverConfig {
            watch_memory: true,
            cooldown_min: default_discover_cooldown_min(),
            idle_check_secs: default_discover_idle_check_secs(),
            rss_threshold_mb: default_discover_rss_threshold_mb(),
        }
    }
}

#[derive(serde::Deserialize, serde::Serialize, Debug, Default, Clone)]
pub struct PluginConfig {
    #[serde(default)]
    pub plasma: PlasmaConfig,
    #[serde(default)]
    pub plasma_discover: PlasmaDiscoverConfig,
}
