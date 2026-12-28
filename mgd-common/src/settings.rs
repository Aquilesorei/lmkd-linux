use serde::Deserialize;
use std::{collections::HashMap, io};
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Observe,
    Apply,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Apply => "apply",
        }
    }

    pub fn require_apply(self, action: &str) -> io::Result<()> {
        if self == Self::Observe {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("policy.mode=observe: {action} blocked"),
            ))
        } else {
            Ok(())
        }
    }
}

#[derive(serde::Serialize, Deserialize)]
pub struct RawConfig {
    #[serde(default)]
    pub calibration: Calibration,
    #[serde(default)]
    pub plasma: crate::protocol::PlasmaConfig,
    #[serde(default)]
    pub plasma_discover: crate::protocol::PlasmaDiscoverConfig,
    #[serde(default)]
    pub behavior: Behavior,
    #[serde(default)]
    pub app_recovery: AppRecovery,
    #[serde(default)]
    pub generated: HashMap<String, u8>,
    #[serde(default = "backups")]
    pub backup_retention: usize,
    #[serde(default)]
    pub policy: Policy,
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub apps: Vec<AppEntry>,
    #[serde(default)]
    pub protect: Vec<ProtectEntry>,
    #[serde(default)]
    pub category_priorities: HashMap<String, u8>,
    #[serde(default)]
    pub zram: Zram,
    #[serde(default)]
    pub reclaim: Reclaim,
    #[serde(default)]
    pub cache_drop: CacheDrop,
    #[serde(default)]
    pub idle_reclaim: IdleReclaim,
    #[serde(default)]
    pub thresholds: Thresholds,
    #[serde(default)]
    pub psi: Psi,
    #[serde(default)]
    pub emergency: EmergencyConfig,
    #[serde(default)]
    pub calm_swap: CalmSwapConfig,
    #[serde(default)]
    pub notifications: Notifications,
    #[serde(default)]
    pub cleanup: Cleanup,
    #[serde(default = "default_clean_paths")]
    pub clean_paths: Vec<CleanPath>,
    #[serde(default)]
    pub checkpoint: CheckpointConfig,
    #[serde(default)]
    pub freeze_budget: FreezeBudget,
    #[serde(default)]
    pub metrics: Metrics,
    #[serde(default)]
    pub spike_mode: SpikeMode,
    #[serde(default)]
    pub throttle: ThrottleConfig,
    #[serde(default)]
    pub process_leak_guard: ProcessLeakGuard,
}

#[derive(serde::Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub mode: Mode,
}

#[derive(serde::Serialize, Deserialize)]
pub struct ThrottleConfig {
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default = "default_throttle_max_duration_sec")]
    pub max_duration_sec: u64,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        ThrottleConfig {
            exclude: Vec::new(),
            max_duration_sec: default_throttle_max_duration_sec(),
        }
    }
}

fn default_throttle_max_duration_sec() -> u64 {
    300
}

#[derive(serde::Serialize, Deserialize)]
pub struct Psi {
    #[serde(default = "default_psi_elevated")]
    pub elevated_pct: f64,
    #[serde(default = "default_psi_high")]
    pub high_pct: f64,
    #[serde(default = "default_psi_critical")]
    pub critical_pct: f64,
    #[serde(default = "default_psi_emergency")]
    pub emergency_pct: f64,
    #[serde(default = "default_psi_full_critical")]
    pub full_critical_pct: f64,
}

impl Default for Psi {
    fn default() -> Self {
        Psi {
            elevated_pct: default_psi_elevated(),
            high_pct: default_psi_high(),
            critical_pct: default_psi_critical(),
            emergency_pct: default_psi_emergency(),
            full_critical_pct: default_psi_full_critical(),
        }
    }
}

fn default_psi_elevated() -> f64 {
    5.0
}
fn default_psi_high() -> f64 {
    25.0
}
fn default_psi_critical() -> f64 {
    50.0
}
fn default_psi_emergency() -> f64 {
    70.0
}
fn default_psi_full_critical() -> f64 {
    20.0
}

#[derive(serde::Serialize, Deserialize, Default)]
pub struct Thresholds {
    pub target_available_pct: Option<f64>,
}

/// `[zram]` — compaction pre-action (on by default). See priorities.toml.
#[derive(serde::Serialize, Deserialize)]
pub struct Zram {
    #[serde(default = "default_zram_compact")]
    pub compact_on_elevated: bool,
    #[serde(default = "default_zram_min_used")]
    pub min_used_mb: u64,
}

impl Default for Zram {
    fn default() -> Self {
        Zram {
            compact_on_elevated: default_zram_compact(),
            min_used_mb: default_zram_min_used(),
        }
    }
}

fn default_zram_compact() -> bool {
    true
}
fn default_zram_min_used() -> u64 {
    128
}

#[derive(serde::Serialize, Deserialize)]
pub struct Reclaim {
    #[serde(default)] // off unless explicitly enabled
    pub proactive_swap_reclaim: bool,
    #[serde(default = "default_reclaim_threshold_pct")]
    pub threshold_pct: f64,
    #[serde(default = "default_reclaim_cooldown")]
    pub cooldown_min: u64,
    #[serde(default = "default_reclaim_min_used")]
    pub min_zram_used_mb: u64,
    /// OOM guard: require MemAvailable > decompressed_footprint × this.
    #[serde(default = "default_reclaim_headroom_mult")]
    pub decompressed_headroom_mult: f64,
}

impl Default for Reclaim {
    fn default() -> Self {
        Reclaim {
            proactive_swap_reclaim: false,
            threshold_pct: default_reclaim_threshold_pct(),
            cooldown_min: default_reclaim_cooldown(),
            min_zram_used_mb: default_reclaim_min_used(),
            decompressed_headroom_mult: default_reclaim_headroom_mult(),
        }
    }
}

fn default_reclaim_threshold_pct() -> f64 {
    30.0
}
fn default_reclaim_cooldown() -> u64 {
    10
}
fn default_reclaim_min_used() -> u64 {
    2048
}
fn default_reclaim_headroom_mult() -> f64 {
    1.5
}

#[derive(serde::Serialize, Deserialize)]
pub struct CacheDrop {
    #[serde(default = "default_cache_enabled")]
    pub enabled: bool,
    #[serde(default = "default_cache_trigger")]
    pub trigger_level: String,
    #[serde(default = "default_cache_cooldown")]
    pub cooldown_min: u64,
    #[serde(default)]
    pub paths: Vec<String>,
}

impl Default for CacheDrop {
    fn default() -> Self {
        CacheDrop {
            enabled: default_cache_enabled(),
            trigger_level: default_cache_trigger(),
            cooldown_min: default_cache_cooldown(),
            paths: Vec::new(),
        }
    }
}

fn default_cache_enabled() -> bool {
    true
}
fn default_cache_trigger() -> String {
    "High".to_string()
}
fn default_cache_cooldown() -> u64 {
    5
}

#[derive(serde::Serialize, Deserialize)]
pub struct IdleReclaim {
    #[serde(default = "default_idle_reclaim_enabled")]
    pub enabled: bool,
    #[serde(default = "default_idle_reclaim_sec")]
    pub idle_sec: u64,
    #[serde(default = "default_idle_reclaim_rss_min_mb")]
    pub rss_min_mb: u64,
    #[serde(default = "default_idle_reclaim_reclaim_pct")]
    pub reclaim_pct: u64,
    #[serde(default = "default_idle_reclaim_global_cooldown_sec")]
    pub global_cooldown_sec: u64,
    #[serde(default = "default_idle_reclaim_max_swap_occupancy_pct")]
    pub max_swap_occupancy_pct: f64,
    #[serde(default)]
    pub freeze_after_sec: Option<u64>,

    #[serde(default)]
    pub important_enabled: bool,

    #[serde(default = "default_idle_reclaim_important_min_priority")]
    pub important_min_priority: u8,

    #[serde(default = "default_idle_reclaim_important_idle_sec")]
    pub important_idle_sec: u64,

    #[serde(default = "default_idle_reclaim_important_pct")]
    pub important_pct: u64,
}

impl Default for IdleReclaim {
    fn default() -> Self {
        IdleReclaim {
            enabled: default_idle_reclaim_enabled(),
            idle_sec: default_idle_reclaim_sec(),
            rss_min_mb: default_idle_reclaim_rss_min_mb(),
            reclaim_pct: default_idle_reclaim_reclaim_pct(),
            global_cooldown_sec: default_idle_reclaim_global_cooldown_sec(),
            max_swap_occupancy_pct: default_idle_reclaim_max_swap_occupancy_pct(),
            freeze_after_sec: None,
            important_enabled: false,
            important_min_priority: default_idle_reclaim_important_min_priority(),
            important_idle_sec: default_idle_reclaim_important_idle_sec(),
            important_pct: default_idle_reclaim_important_pct(),
        }
    }
}

fn default_idle_reclaim_enabled() -> bool {
    true
}
fn default_idle_reclaim_sec() -> u64 {
    180
}
fn default_idle_reclaim_rss_min_mb() -> u64 {
    50
}
fn default_idle_reclaim_reclaim_pct() -> u64 {
    20
}
fn default_idle_reclaim_global_cooldown_sec() -> u64 {
    30
}
fn default_idle_reclaim_max_swap_occupancy_pct() -> f64 {
    60.0
}
fn default_idle_reclaim_important_min_priority() -> u8 {
    20
}
fn default_idle_reclaim_important_idle_sec() -> u64 {
    300
}
fn default_idle_reclaim_important_pct() -> u64 {
    10
}

/// `[freeze_budget]`: bounds how many freezes one planning cycle can issue.
#[derive(serde::Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FreezeBudget {
    /// Freezes per cycle at Elevated/High. Unset: 3 at Elevated, 6 at High.
    /// `0` = unlimited (the pre-budget behaviour). Critical+ is always unlimited.
    pub max_per_cycle: Option<u32>,
    /// Stop issuing freezes once frozen processes hold this percent of MemTotal.
    /// `0` = no limit.
    pub max_total_frozen_rss_pct: f64,
}

impl Default for FreezeBudget {
    fn default() -> Self {
        Self {
            max_per_cycle: None,
            max_total_frozen_rss_pct: 25.0,
        }
    }
}

/// `[metrics]`: passive time series for predicting stalls (no process names).
#[derive(serde::Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Metrics {
    pub enabled: bool,
    pub retention_days: u32,
    pub max_total_mb: u64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 90,
            max_total_mb: 200,
        }
    }
}

/// `[calm_swap]` settings.
#[derive(serde::Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct CalmSwapConfig {
    /// Lift the Critical level forced by full swap once memory is calm. Off by
    /// default: the daemon then only logs when the rule would have applied.
    pub enabled: bool,
}

/// `[notifications]` settings.
#[derive(serde::Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Notifications {
    pub level: NotifyLevel,
}

/// Which events reach the desktop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifyLevel {
    Off,
    /// Applications closed by mgd, and problems.
    #[default]
    Important,
    /// Freezes, resumes and restores as well.
    All,
}

/// What cleanup may do with the targets of a rule. Every mode still needs
/// `policy.mode = "apply"` to act.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", try_from = "String")]
pub enum CleanMode {
    /// Without asking, and `mgctl clean`.
    #[default]
    Auto,
    /// `mgctl clean` only, one confirmed target at a time.
    ManualOnly,
    /// Listed and logged.
    Observe,
}

impl TryFrom<String> for CleanMode {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        match s.as_str() {
            "auto" => Ok(Self::Auto),
            "manual-only" => Ok(Self::ManualOnly),
            "observe" => Ok(Self::Observe),
            "manual" => Err("cleanup mode \"manual\" is now called \"manual-only\"".into()),
            _ => Err(format!(
                "unknown cleanup mode \"{s}\"; use \"auto\", \"manual-only\" or \"observe\""
            )),
        }
    }
}

impl CleanMode {
    /// May a confirmed request act?
    pub fn require_clean(self) -> Result<(), String> {
        match self {
            Self::Auto | Self::ManualOnly => Ok(()),
            Self::Observe => Err(
                "cleanup mode is \"observe\"; use \"auto\" or \"manual-only\" to allow it".into(),
            ),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::ManualOnly => "manual-only",
            Self::Observe => "observe",
        }
    }
}

/// `[cleanup]`: values for every rule that does not set its own.
#[derive(serde::Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Cleanup {
    pub mode: CleanMode,
    /// A target holding less than this (RAM + swap) is left alone.
    pub min_gain_mb: u64,
    /// Least time between two automatic actions of the same rule. 0: none.
    pub cooldown_sec: u64,
    /// Names no idle rule may match. The list of the built-in configuration applies
    /// when absent.
    pub never_match: Option<Vec<String>>,
}
impl Default for Cleanup {
    fn default() -> Self {
        Self {
            mode: CleanMode::Auto,
            min_gain_mb: 200,
            cooldown_sec: 0,
            never_match: None,
        }
    }
}

/// `cleanup.never_match` of the built-in configuration file.
fn builtin_never_match() -> &'static [String] {
    static NAMES: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
        toml::from_str::<toml::Value>(TEMPLATE)
            .ok()
            .and_then(|v| {
                v.get("cleanup")?
                    .get("never_match")?
                    .clone()
                    .try_into()
                    .ok()
            })
            .expect("built-in cleanup.never_match")
    });
    &NAMES
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum CleanAction {
    /// Recognized builds only.
    Delete,
    /// Listed and logged, never touched.
    Report,
}

impl TryFrom<String> for CleanAction {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        match s.as_str() {
            "delete" => Ok(Self::Delete),
            "report" => Ok(Self::Report),
            "trash" => {
                Err("clean_paths action \"trash\" is not available yet; use \"report\"".into())
            }
            _ => Err(format!(
                "unknown clean_paths action \"{s}\"; use \"delete\" or \"report\""
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CleanKind {
    /// A Cargo target directory, recognized by its content whatever its name.
    CargoBuild,
}

/// One `[[clean_paths]]` rule: exactly one of `kind` and `min_size_mb`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanPath {
    pub root: std::path::PathBuf,
    #[serde(default)]
    pub kind: Option<CleanKind>,
    #[serde(default)]
    pub min_size_mb: Option<u64>,
    /// Seconds without use before the element counts as forgotten.
    pub idle_after: u64,
    pub action: CleanAction,
    /// These three apply to `delete`, instead of the `[cleanup]` values.
    #[serde(default)]
    pub cleanup_mode: Option<CleanMode>,
    #[serde(default)]
    pub min_gain_mb: Option<u64>,
    #[serde(default)]
    pub cooldown_sec: Option<u64>,
}

/// Used when the configuration has no `clean_paths` at all. Inactive on a machine
/// whose `/tmp` is not a tmpfs.
pub fn default_clean_paths() -> Vec<CleanPath> {
    vec![
        CleanPath {
            root: "/tmp".into(),
            kind: Some(CleanKind::CargoBuild),
            min_size_mb: None,
            idle_after: 2 * 3600,
            action: CleanAction::Delete,
            cleanup_mode: None,
            min_gain_mb: None,
            cooldown_sec: None,
        },
        CleanPath {
            root: "/tmp".into(),
            kind: None,
            min_size_mb: Some(100),
            idle_after: 24 * 3600,
            action: CleanAction::Report,
            cleanup_mode: None,
            min_gain_mb: None,
            cooldown_sec: None,
        },
    ]
}

/// Does `re` match names without relation to each other (`.*`, a lone letter, an
/// empty alternative)?
fn too_broad(re: &regex::Regex) -> bool {
    re.is_match("")
        || re.is_match("zz-unrelated-name")
        || ('a'..='z')
            .chain('0'..='9')
            .any(|c| re.is_match(c.encode_utf8(&mut [0; 4])))
}

/// Roots refused whatever the configuration says.
fn forbidden_root(p: &std::path::Path) -> bool {
    use std::path::{Component, Path};
    !p.is_absolute()
        || p.components().any(|c| c == Component::ParentDir)
        || p == Path::new("/")
        || ["/home", "/run"].iter().any(|r| p.starts_with(r))
        || std::fs::canonicalize("/home").is_ok_and(|r| p.starts_with(r))
}

/// Is `p` (symlinks resolved by the caller) on a tmpfs?
pub fn on_tmpfs(p: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: zeroed statfs is valid storage and `c` is NUL-terminated.
    unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        libc::statfs(c.as_ptr(), &mut st) == 0 && st.f_type == libc::TMPFS_MAGIC
    }
}

/// The directory a rule really designates, or why it is refused. Called when the
/// configuration loads and again before every scan and deletion.
pub fn clean_root(root: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let shown = root.display();
    if forbidden_root(root) {
        return Err(format!("root {shown} is not allowed"));
    }
    let real = std::fs::canonicalize(root).map_err(|e| format!("root {shown}: {e}"))?;
    if forbidden_root(&real) {
        return Err(format!("root {shown} is not allowed"));
    }
    if !on_tmpfs(&real) {
        return Err(format!("root {shown} is not on a tmpfs"));
    }
    Ok(real)
}

fn check_cleanup(r: &RawConfig) -> Result<(), String> {
    for a in &r.apps {
        let Some(secs) = a.auto_kill_idle_after else {
            continue;
        };
        if !(60..=MAX_CONFIG_SECS).contains(&secs) {
            return Err(format!(
                "apps rule '{}': auto_kill_idle_after must be at least 60 seconds",
                a.name
            ));
        }
        let re = regex::Regex::new(&a.pattern).map_err(|e| e.to_string())?;
        if too_broad(&re) {
            return Err(format!(
                "apps rule '{}': pattern too broad for auto_kill_idle_after",
                a.name
            ));
        }
        let never = match &r.cleanup.never_match {
            Some(names) => names,
            None => builtin_never_match(),
        };
        if let Some(hit) = never.iter().find(|n| re.is_match(n)) {
            return Err(format!(
                "apps rule '{}': auto_kill_idle_after must not match \"{hit}\", listed in cleanup.never_match",
                a.name
            ));
        }
    }
    // The built-in rules are merely inactive where /tmp is not a tmpfs.
    let explicit = r.clean_paths != default_clean_paths();
    for (i, p) in r.clean_paths.iter().enumerate() {
        let fail = |why: &str| Err(format!("clean_paths[{}]: {why}", i + 1));
        if explicit && let Err(e) = clean_root(&p.root) {
            return fail(&e);
        }
        if p.kind.is_some() == p.min_size_mb.is_some() {
            return fail("set exactly one of kind and min_size_mb");
        }
        if p.min_size_mb == Some(0) {
            return fail("min_size_mb must be at least 1");
        }
        if p.action == CleanAction::Report
            && (p.cleanup_mode.is_some() || p.min_gain_mb.is_some() || p.cooldown_sec.is_some())
        {
            return fail(
                "cleanup_mode, min_gain_mb and cooldown_sec need action \"delete\"; other files are only reported",
            );
        }
        if p.action == CleanAction::Delete && p.kind.is_none() {
            return fail("action \"delete\" is only allowed with kind = \"cargo-build\"");
        }
        if !(3600..=MAX_CONFIG_SECS).contains(&p.idle_after) {
            return fail("idle_after must be at least 3600 seconds");
        }
    }
    Ok(())
}

/// `[checkpoint]` settings.
#[derive(serde::Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct CheckpointConfig {
    /// Experiment: pass `--unprivileged` to `criu dump`/`restore`. Off by default;
    /// only a hypothesis for the dump failures, see the CRIU log first.
    pub unprivileged: bool,
}

#[derive(serde::Serialize, Deserialize, Default)]
pub struct EmergencyConfig {
    #[serde(default)]
    pub hibernate_after_sec: u64,
}

#[derive(serde::Serialize, Deserialize)]
pub struct SpikeMode {
    #[serde(default = "default_spike_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub victim_exclude: Vec<String>,
    #[serde(default = "default_spike_window_sec")]
    pub window_sec: u64,
    #[serde(default = "default_spike_headroom_factor")]
    pub headroom_factor: f64,
    #[serde(default = "default_spike_min_rss_kb")]
    pub min_rss_kb: u64,
    #[serde(default = "default_spike_growth_threshold_kb")]
    pub growth_threshold_kb: u64,
    #[serde(default = "default_spike_majflt_threshold")]
    pub majflt_threshold: u64,
    #[serde(default = "default_spike_oscillation_drop_factor")]
    pub oscillation_drop_factor: f64,
    #[serde(default = "default_spike_cpu_threshold_pct")]
    pub cpu_threshold_pct: f32,
    #[serde(default = "default_spike_throttled_cpu_weight")]
    pub throttled_cpu_weight: u32,
    #[serde(default = "default_spike_min_samples")]
    pub min_samples: usize,
    #[serde(default)]
    pub max_victim_freeze_sec: u64,
    #[serde(default = "default_spike_victim_min_rss_kb")]
    pub victim_min_rss_kb: u64,
    #[serde(default = "default_spike_idle_cpu_threshold_pct")]
    pub idle_cpu_threshold_pct: f32,
    #[serde(default = "default_spike_idle_rss_delta_kb")]
    pub idle_rss_delta_kb: u64,
    #[serde(default = "default_spike_idle_ticks_required")]
    pub idle_ticks_required: u32,
}

impl Default for SpikeMode {
    fn default() -> Self {
        SpikeMode {
            enabled: default_spike_enabled(),
            include: vec![],
            exclude: vec![],
            victim_exclude: vec![],
            window_sec: default_spike_window_sec(),
            headroom_factor: default_spike_headroom_factor(),
            min_rss_kb: default_spike_min_rss_kb(),
            growth_threshold_kb: default_spike_growth_threshold_kb(),
            majflt_threshold: default_spike_majflt_threshold(),
            oscillation_drop_factor: default_spike_oscillation_drop_factor(),
            cpu_threshold_pct: default_spike_cpu_threshold_pct(),
            throttled_cpu_weight: default_spike_throttled_cpu_weight(),
            min_samples: default_spike_min_samples(),
            max_victim_freeze_sec: 0,
            victim_min_rss_kb: default_spike_victim_min_rss_kb(),
            idle_cpu_threshold_pct: default_spike_idle_cpu_threshold_pct(),
            idle_rss_delta_kb: default_spike_idle_rss_delta_kb(),
            idle_ticks_required: default_spike_idle_ticks_required(),
        }
    }
}

fn default_spike_enabled() -> bool {
    false
}
fn default_spike_window_sec() -> u64 {
    120
}
fn default_spike_headroom_factor() -> f64 {
    1.25
}
fn default_spike_min_rss_kb() -> u64 {
    524_288
}
fn default_spike_growth_threshold_kb() -> u64 {
    102_400
}
fn default_spike_majflt_threshold() -> u64 {
    500
}
fn default_spike_oscillation_drop_factor() -> f64 {
    0.90
}
fn default_spike_cpu_threshold_pct() -> f32 {
    80.0
}
fn default_spike_throttled_cpu_weight() -> u32 {
    20
}
fn default_spike_min_samples() -> usize {
    6
}
fn default_spike_idle_cpu_threshold_pct() -> f32 {
    3.0
}
fn default_spike_idle_rss_delta_kb() -> u64 {
    20_000
}
fn default_spike_idle_ticks_required() -> u32 {
    10
}
fn default_spike_victim_min_rss_kb() -> u64 {
    25_600
}

#[derive(serde::Serialize, Deserialize)]
pub struct ProcessLeakGuard {
    #[serde(default = "default_leak_guard_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default = "default_leak_guard_window_sec")]
    pub window_sec: u64,
    #[serde(default = "default_leak_guard_min_group_count")]
    pub min_group_count: usize,
    #[serde(default = "default_leak_guard_min_group_rss_kb")]
    pub min_group_rss_kb: u64,
    #[serde(default = "default_leak_guard_growth_over_window")]
    pub growth_over_window: usize,
    #[serde(default = "default_leak_guard_min_samples")]
    pub min_samples: usize,
    #[serde(default = "default_leak_guard_keep_newest")]
    pub keep_newest: usize,
    #[serde(default = "default_leak_guard_cooldown_sec")]
    pub cooldown_sec: u64,
}

impl Default for ProcessLeakGuard {
    fn default() -> Self {
        ProcessLeakGuard {
            enabled: default_leak_guard_enabled(),
            exclude: vec![],
            window_sec: default_leak_guard_window_sec(),
            min_group_count: default_leak_guard_min_group_count(),
            min_group_rss_kb: default_leak_guard_min_group_rss_kb(),
            growth_over_window: default_leak_guard_growth_over_window(),
            min_samples: default_leak_guard_min_samples(),
            keep_newest: default_leak_guard_keep_newest(),
            cooldown_sec: default_leak_guard_cooldown_sec(),
        }
    }
}

fn default_leak_guard_enabled() -> bool {
    false
}
fn default_leak_guard_window_sec() -> u64 {
    600
}
fn default_leak_guard_min_group_count() -> usize {
    8
}
fn default_leak_guard_min_group_rss_kb() -> u64 {
    256_000
}
fn default_leak_guard_growth_over_window() -> usize {
    5
}
fn default_leak_guard_min_samples() -> usize {
    4
}
fn default_leak_guard_keep_newest() -> usize {
    1
}
fn default_leak_guard_cooldown_sec() -> u64 {
    180
}

#[derive(serde::Serialize, Deserialize)]
pub struct Defaults {
    #[serde(default = "default_fifty")]
    pub priority: u8,
    #[serde(default = "default_log_keep")]
    pub log_keep: usize,
}

impl Default for Defaults {
    fn default() -> Self {
        Defaults {
            priority: 50,
            log_keep: 10,
        }
    }
}

fn default_fifty() -> u8 {
    50
}
fn default_log_keep() -> usize {
    10
}

#[derive(serde::Serialize, Deserialize)]
pub struct AppEntry {
    #[allow(dead_code)]
    pub name: String,
    pub pattern: String,
    /// Absent on a rule that only sets `auto_kill_idle_after`: such a rule never
    /// takes part in priority selection.
    #[serde(default)]
    pub priority: Option<u8>,

    #[serde(default)]
    pub checkpoint: Option<bool>,
    #[serde(default)]
    pub auto_kill_idle_after: Option<u64>,
    /// These three apply to `auto_kill_idle_after`, instead of the `[cleanup]` values.
    #[serde(default)]
    pub cleanup_mode: Option<CleanMode>,
    #[serde(default)]
    pub min_gain_mb: Option<u64>,
    #[serde(default)]
    pub cooldown_sec: Option<u64>,
    /// For `auto_kill_idle_after`: being part of the focused application does not
    /// count as use. Has no effect while the pattern matches the active window's own
    /// process.
    #[serde(default)]
    pub ignore_foreground: bool,
}

impl AppEntry {
    /// The pattern as priority selection sees it: an idle-only rule matches nothing,
    /// yet keeps its place so rule numbers stay those of the file.
    pub fn priority_regex(&self) -> Result<regex::Regex, regex::Error> {
        regex::Regex::new(match self.priority {
            Some(_) => &self.pattern,
            None => r"[^\s\S]",
        })
    }
}

#[derive(serde::Serialize, Deserialize)]
pub struct ProtectEntry {
    #[allow(dead_code)]
    pub name: String,
    pub pattern: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BehaviorMode {
    #[default]
    Off,
    Observe,
    Assist,
}
#[derive(Clone, Copy, Debug, serde::Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Behavior {
    pub mode: BehaviorMode,
    pub retention_days: u64,
    pub max_apps: usize,
}
impl Default for Behavior {
    fn default() -> Self {
        Self {
            mode: BehaviorMode::Off,
            retention_days: 90,
            max_apps: 512,
        }
    }
}
/// Application-aware foreground recovery (MGD 2.1). Independent of
/// `[behavior]`: the deterministic safety rules here never need behavioral
/// assistance and never enable it.
#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppRecovery {
    /// Resume the MGD-frozen members of the newly focused application.
    pub enabled: bool,
    /// Keep verified members of the foreground application out of automatic
    /// freezes, kills, reclaim and throttling (below Critical pressure).
    pub protect_group: bool,
    /// Seconds a resumed process (and a group that lost focus) stays protected.
    pub grace_sec: u64,
    /// Members resumed per recovery step (halved under High pressure).
    pub batch_size: usize,
    /// Milliseconds between recovery steps.
    pub pace_ms: u64,
    /// Percent of a member's recorded RSS expected to be faulted back in.
    pub working_set_pct: u64,
    /// Percent of total RAM that must stay available after a resume batch.
    pub headroom_pct: f64,
    /// Defer while swap-in exceeds this many MB/s.
    pub max_swapin_mb_s: u64,
    /// Defer while memory `full avg10` PSI (percent) is at or above this.
    pub max_full_pct: f64,
    /// After this many deferred seconds ONE member may resume (soft limits only;
    /// never under Critical pressure, exhausted swap or below the headroom).
    pub starvation_sec: u64,
    /// Automatic freezes older than this are reassessed (one gated resume per period).
    pub reassess_sec: u64,
    /// Recovery sessions kept in memory for `mgctl recovery history`.
    pub history_len: usize,
}

impl Default for AppRecovery {
    fn default() -> Self {
        Self {
            enabled: true,
            protect_group: true,
            grace_sec: 45,
            batch_size: 2,
            pace_ms: 750,
            working_set_pct: 25,
            headroom_pct: 5.0,
            max_swapin_mb_s: 20,
            max_full_pct: 10.0,
            starvation_sec: 20,
            reassess_sec: 120,
            history_len: 64,
        }
    }
}

impl AppRecovery {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=16).contains(&self.batch_size) {
            return Err("app_recovery.batch_size must be 1..=16");
        }
        if !(100..=10_000).contains(&self.pace_ms) {
            return Err("app_recovery.pace_ms must be 100..=10000");
        }
        if self.grace_sec > 3600 {
            return Err("app_recovery.grace_sec must be <= 3600");
        }
        if !(1..=100).contains(&self.working_set_pct) {
            return Err("app_recovery.working_set_pct must be 1..=100");
        }
        if !self.headroom_pct.is_finite() || !(0.0..=50.0).contains(&self.headroom_pct) {
            return Err("app_recovery.headroom_pct must be 0..=50");
        }
        if !(1..=10_000).contains(&self.max_swapin_mb_s) {
            return Err("app_recovery.max_swapin_mb_s must be 1..=10000");
        }
        if !self.max_full_pct.is_finite() || !(0.0..=100.0).contains(&self.max_full_pct) {
            return Err("app_recovery.max_full_pct must be 0..=100");
        }
        if !(1..=3600).contains(&self.starvation_sec) {
            return Err("app_recovery.starvation_sec must be 1..=3600");
        }
        if !(10..=86_400).contains(&self.reassess_sec) {
            return Err("app_recovery.reassess_sec must be 10..=86400");
        }
        if !(1..=1024).contains(&self.history_len) {
            return Err("app_recovery.history_len must be 1..=1024");
        }
        Ok(())
    }
}

fn backups() -> usize {
    20
}

pub fn valid_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}
pub fn parse(s: &str) -> Result<RawConfig, String> {
    let r: RawConfig = toml::from_str(s).map_err(|e| e.to_string())?;
    if !(1..=3650).contains(&r.behavior.retention_days)
        || !(1..=4096).contains(&r.behavior.max_apps)
        || !(1..=200).contains(&r.backup_retention)
        || r.generated.len() > 4096
        || r.generated
            .iter()
            .any(|(k, v)| !valid_id(k) || !(20..=59).contains(v))
    {
        return Err("invalid behavior, retention or generated rule".into());
    }
    r.app_recovery.validate().map_err(str::to_owned)?;
    if let Some(a) = r.apps.iter().find(|a| {
        a.priority.is_none() && (a.auto_kill_idle_after.is_none() || a.checkpoint.is_some())
    }) {
        return Err(format!("apps rule '{}': missing priority", a.name));
    }
    if let Some(a) = r.apps.iter().find(|a| {
        a.auto_kill_idle_after.is_none()
            && (a.cleanup_mode.is_some()
                || a.min_gain_mb.is_some()
                || a.cooldown_sec.is_some()
                || a.ignore_foreground)
    }) {
        return Err(format!(
            "apps rule '{}': cleanup_mode, min_gain_mb, cooldown_sec and ignore_foreground need auto_kill_idle_after",
            a.name
        ));
    }
    Ok(r)
}

/// Resolve an intentionally generated-only user file against current built-ins.
/// Full user files retain their existing complete-configuration semantics.
pub fn effective_config(user: &str, builtin: &str) -> Result<String, String> {
    let mut user_value: toml::Value = toml::from_str(user).map_err(|e| e.to_string())?;
    let table = user_value
        .as_table_mut()
        .ok_or("configuration root must be a table")?;
    if table.len() != 1 || !table.contains_key("generated") {
        return Ok(user.to_owned());
    }
    let generated = table.remove("generated").ok_or("missing generated table")?;
    let mut base: toml::Value = toml::from_str(builtin).map_err(|e| e.to_string())?;
    base.as_table_mut()
        .ok_or("built-in configuration root must be a table")?
        .insert("generated".into(), generated);
    toml::to_string(&base).map_err(|e| e.to_string())
}

/// Compact a generated-only priority change so embedded defaults can evolve.
pub fn generated_overlay(old: &str, next: &str) -> Result<Option<String>, String> {
    let mut before: toml::Value = toml::from_str(old).map_err(|e| e.to_string())?;
    let mut after: toml::Value = toml::from_str(next).map_err(|e| e.to_string())?;
    let old_generated = before.as_table_mut().and_then(|t| t.remove("generated"));
    let new_generated = after.as_table_mut().and_then(|t| t.remove("generated"));
    if before != after || old_generated == new_generated || new_generated.is_none() {
        return Ok(None);
    }
    let root = toml::Value::Table(toml::map::Map::from_iter([(
        "generated".into(),
        new_generated.unwrap(),
    )]));
    Ok(Some(format!(
        "# MGD generated application rules; built-in defaults follow daemon upgrades.\n{}",
        toml::to_string(&root).map_err(|e| e.to_string())?
    )))
}

pub fn is_generated_overlay(content: &str) -> bool {
    toml::from_str::<toml::Value>(content)
        .ok()
        .and_then(|v| {
            v.as_table()
                .map(|t| t.len() == 1 && t.contains_key("generated"))
        })
        .unwrap_or(false)
}
pub fn validate(s: &str) -> Result<RawConfig, String> {
    let r = parse(s)?;
    for pattern in r
        .apps
        .iter()
        .map(|a| &a.pattern)
        .chain(r.protect.iter().map(|a| &a.pattern))
        .chain(&r.spike_mode.include)
        .chain(&r.spike_mode.exclude)
        .chain(&r.spike_mode.victim_exclude)
        .chain(&r.throttle.exclude)
        .chain(&r.process_leak_guard.exclude)
    {
        regex::Regex::new(pattern).map_err(|e| e.to_string())?;
    }
    if !matches!(
        r.cache_drop.trigger_level.to_ascii_lowercase().as_str(),
        "normal" | "elevated" | "high" | "critical" | "emergency"
    ) || r.idle_reclaim.reclaim_pct > 100
        || r.idle_reclaim.important_pct > 100
        || r.thresholds
            .target_available_pct
            .is_some_and(|v| !(0.0..=100.).contains(&v))
    {
        return Err("invalid reclaim, cache or memory threshold".into());
    }
    // Safety-critical ranges live HERE, in the loader every entry point shares
    // (startup, reload, verified activation, migration, `mgctl`), so the daemon can
    // never accept what strict diagnostics call unsafe. Diagnostics keep their
    // explanatory and compatibility warnings on top of this.
    if let Some(bad) = unsafe_value(&r) {
        return Err(format!("unsafe configuration value: {bad}"));
    }
    let p = &r.psi;
    if r.defaults.priority > 100
        || r.apps.iter().any(|a| a.priority.is_some_and(|p| p > 100))
        || r.category_priorities.values().any(|v| *v > 100)
        || !(0. < p.elevated_pct
            && p.elevated_pct < p.high_pct
            && p.high_pct < p.critical_pct
            && p.critical_pct < p.emergency_pct
            && p.emergency_pct <= 100.
            && p.full_critical_pct > 0.)
    {
        return Err("invalid priority or PSI thresholds".into());
    }
    check_cleanup(&r)?;
    Ok(r)
}
/// Longest duration the daemon accepts, in seconds (ten years). Anything larger
/// risks `Instant + Duration` overflow, which panics.
pub const MAX_CONFIG_SECS: u64 = 315_360_000;

/// First unsafe value in a parsed configuration, as `section.key`, or None.
/// Pure and total: usable by the daemon, the CLI and the tests alike.
pub fn unsafe_value(r: &RawConfig) -> Option<&'static str> {
    let pct = |v: f64| (0.0..=100.).contains(&v);
    let secs = |v: u64| v <= MAX_CONFIG_SECS;
    let minutes = |v: u64| v <= MAX_CONFIG_SECS / 60;
    [
        ("psi.full_critical_pct", r.psi.full_critical_pct > 100.),
        (
            "freeze_budget.max_total_frozen_rss_pct",
            !r.freeze_budget.max_total_frozen_rss_pct.is_finite()
                || !pct(r.freeze_budget.max_total_frozen_rss_pct),
        ),
        (
            "metrics.retention_days",
            !(1..=3650).contains(&r.metrics.retention_days),
        ),
        (
            "metrics.max_total_mb",
            !(1..=100_000).contains(&r.metrics.max_total_mb),
        ),
        (
            "freeze_budget.max_per_cycle",
            r.freeze_budget.max_per_cycle.is_some_and(|n| n > 10_000),
        ),
        // 0 would make the deficit planner a no-op even at Emergency.
        (
            "thresholds.target_available_pct",
            r.thresholds
                .target_available_pct
                .is_some_and(|v| !v.is_finite() || v <= 0.),
        ),
        (
            "spike_mode.cpu_threshold_pct",
            !pct(r.spike_mode.cpu_threshold_pct.into()),
        ),
        (
            "spike_mode.idle_cpu_threshold_pct",
            !pct(r.spike_mode.idle_cpu_threshold_pct.into()),
        ),
        ("spike_mode.min_samples", r.spike_mode.min_samples == 0),
        (
            "spike_mode.idle_ticks_required",
            r.spike_mode.idle_ticks_required == 0,
        ),
        (
            "spike_mode.headroom_factor",
            !r.spike_mode.headroom_factor.is_finite() || r.spike_mode.headroom_factor <= 0.,
        ),
        (
            "spike_mode.oscillation_drop_factor",
            !(0.0..1.).contains(&r.spike_mode.oscillation_drop_factor),
        ),
        (
            "spike_mode.throttled_cpu_weight",
            !(1..=10000).contains(&r.spike_mode.throttled_cpu_weight),
        ),
        (
            "process_leak_guard.min_group_count",
            r.process_leak_guard.min_group_count == 0,
        ),
        (
            "process_leak_guard.min_samples",
            r.process_leak_guard.min_samples == 0,
        ),
        ("reclaim.threshold_pct", !pct(r.reclaim.threshold_pct)),
        (
            "reclaim.decompressed_headroom_mult",
            !r.reclaim.decompressed_headroom_mult.is_finite()
                || r.reclaim.decompressed_headroom_mult < 1.,
        ),
        (
            "idle_reclaim.max_swap_occupancy_pct",
            !pct(r.idle_reclaim.max_swap_occupancy_pct),
        ),
        // Unchecked Instant + Duration arithmetic panics on absurd durations.
        ("idle_reclaim.idle_sec", !secs(r.idle_reclaim.idle_sec)),
        (
            "idle_reclaim.important_idle_sec",
            !secs(r.idle_reclaim.important_idle_sec),
        ),
        (
            "idle_reclaim.global_cooldown_sec",
            !secs(r.idle_reclaim.global_cooldown_sec),
        ),
        (
            "idle_reclaim.freeze_after_sec",
            r.idle_reclaim.freeze_after_sec.is_some_and(|v| !secs(v)),
        ),
        (
            "emergency.hibernate_after_sec",
            !secs(r.emergency.hibernate_after_sec),
        ),
        ("spike_mode.window_sec", !secs(r.spike_mode.window_sec)),
        (
            "spike_mode.max_victim_freeze_sec",
            !secs(r.spike_mode.max_victim_freeze_sec),
        ),
        (
            "process_leak_guard.window_sec",
            !secs(r.process_leak_guard.window_sec),
        ),
        (
            "process_leak_guard.cooldown_sec",
            !secs(r.process_leak_guard.cooldown_sec),
        ),
        (
            "throttle.max_duration_sec",
            !secs(r.throttle.max_duration_sec),
        ),
        ("cleanup.cooldown_sec", !secs(r.cleanup.cooldown_sec)),
        (
            "apps.cooldown_sec",
            r.apps
                .iter()
                .any(|a| a.cooldown_sec.is_some_and(|v| !secs(v))),
        ),
        (
            "clean_paths.cooldown_sec",
            r.clean_paths
                .iter()
                .any(|p| p.cooldown_sec.is_some_and(|v| !secs(v))),
        ),
        ("reclaim.cooldown_min", !minutes(r.reclaim.cooldown_min)),
        (
            "cache_drop.cooldown_min",
            !minutes(r.cache_drop.cooldown_min),
        ),
    ]
    .into_iter()
    .find_map(|(name, bad)| bad.then_some(name))
}
pub fn digest(s: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(s.as_bytes()))
}
pub fn atomic(path: &std::path::Path, data: &[u8]) -> io::Result<()> {
    use io::Write;
    let dir = path.parent().unwrap();
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    f.write_all(data)?;
    f.as_file().sync_all()?;
    f.persist(path)?;
    std::fs::File::open(dir)?.sync_all()
}

#[derive(Default, Deserialize, serde::Serialize)]
pub struct Calibration {
    #[serde(default)]
    pub mode: CalibrationMode,
    /// Opt-in: use `~/.config/mgd/calibration.toml` (from `mgctl calibrate`) for
    /// `thresholds.target_available_pct`. Off: the file is ignored for the target
    /// whatever `mode` says. Does not affect the passive `[psi]` suggestion.
    #[serde(default)]
    pub sweep_target: bool,
}
#[derive(Default, Deserialize, serde::Serialize, PartialEq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationMode {
    #[default]
    PreferManual,
    Manual,
    Auto,
}

pub const TEMPLATE: &str = include_str!("../../config/priorities.toml");

/// Only scalar settings and safe metadata cross IPC. Paths, expressions and
/// unrecognized user tables stay local.
pub fn public_values(raw: &RawConfig) -> serde_json::Value {
    let mut v = serde_json::json!(raw);
    for key in [
        "apps",
        "protect",
        "generated",
        "category_priorities",
        "clean_paths",
    ] {
        v[key] = serde_json::json!(
            v[key]
                .as_array()
                .map(Vec::len)
                .or_else(|| v[key].as_object().map(|o| o.len()))
        );
    }
    for section in v.as_object_mut().unwrap().values_mut() {
        if let Some(fields) = section.as_object_mut() {
            for val in fields.values_mut() {
                if let Some(items) = val.as_array() {
                    *val = serde_json::json!({"count":items.len(),"redacted":true});
                }
            }
        }
    }
    v
}
pub fn resolve_psi(raw: &mut RawConfig, content: &str, suggestion: &str) -> serde_json::Value {
    use serde_json::json;
    let doc = content.parse::<toml::Value>().ok();
    let proposal = suggestion.parse::<toml::Value>().ok();
    let mut report = json!({});
    let high = raw.psi.high_pct;
    for (key, value) in [
        ("elevated_pct", &mut raw.psi.elevated_pct),
        ("full_critical_pct", &mut raw.psi.full_critical_pct),
    ] {
        let explicit = doc
            .as_ref()
            .and_then(|v| v.get("psi"))
            .and_then(|p| p.get(key))
            .is_some();
        let candidate = proposal
            .as_ref()
            .and_then(|v| v.get("psi"))
            .and_then(|p| p.get(key));
        let n = candidate.and_then(|n| n.as_float().or_else(|| n.as_integer().map(|i| i as f64)));
        let valid = n.filter(|v| *v > 0. && *v <= 100. && (key != "elevated_pct" || *v < high));
        let use_auto = match raw.calibration.mode {
            CalibrationMode::Manual => false,
            CalibrationMode::Auto => true,
            CalibrationMode::PreferManual => !explicit,
        };
        let before = *value;
        if use_auto && let Some(v) = valid {
            *value = v;
        }
        report[key] = json!({"configured":explicit.then_some(before),"calibrated":n,"applied":use_auto&&valid.is_some(),"invalid":candidate.is_some()&&valid.is_none(),"effective":*value});
    }
    report
}
pub fn read_suggestion() -> String {
    let path = crate::util::home_dir().join(".local/share/mgd/calibration_suggestion.toml");
    std::fs::read_to_string(path).unwrap_or_default()
}

pub fn shared_runtime(id: &str) -> bool {
    matches!(
        id,
        "sh" | "bash"
            | "zsh"
            | "env"
            | "node"
            | "nodejs"
            | "java"
            | "flatpak"
            | "systemd"
            | "wine"
            | "wine64"
            | "ruby"
            | "perl"
            | "php"
            | "bwrap"
            | "electron"
            | "AppRun"
            | "mgd"
            | "mgctl"
    ) || id.starts_with("python")
}
/// A full executable can supplement a truncated comm only when it
/// corroborates the complete kernel prefix.
pub fn expanded<'a>(name: &str, exe: Option<&'a str>) -> Option<&'a str> {
    exe.filter(|e| name.len() == 15 && e.len() > 15 && e.starts_with(name) && !shared_runtime(e))
}

pub fn identity(pid: u32) -> Option<(u64, String, Option<String>)> {
    let start = crate::process::stat_identity(pid).2?;
    let dir = std::path::PathBuf::from(format!("/proc/{pid}"));
    let name = std::fs::read_to_string(dir.join("comm"))
        .ok()?
        .trim_end_matches('\n')
        .to_owned();
    let exe = std::fs::read_link(dir.join("exe")).ok().and_then(|p| {
        let id = p.file_name()?.to_str()?;
        Some(id.strip_suffix(" (deleted)").unwrap_or(id).to_string())
    });
    (crate::process::stat_identity(pid).2 == Some(start)).then_some((start, name, exe))
}

/// Older releases parsed the first whitespace-delimited token of Name.
/// Consult that identity first so existing priority/protection rules survive.
pub fn legacy_name(name: &str) -> &str {
    name.split_whitespace().next().unwrap_or(name)
}

pub fn matching_names<'a>(name: &'a str, exe: Option<&'a str>) -> impl Iterator<Item = &'a str> {
    let legacy = legacy_name(name);
    std::iter::once(legacy)
        .chain((legacy != name).then_some(name))
        .chain(expanded(name, exe))
}
pub fn matches_process(re: &regex::Regex, name: &str, exe: Option<&str>) -> bool {
    matching_names(name, exe).any(|n| re.is_match(n))
}

pub fn rule_matches<'a>(
    rules: impl Iterator<Item = (&'a regex::Regex, Option<u8>)>,
    name: &str,
    exe: Option<&str>,
) -> Vec<(usize, u8)> {
    let mut groups = [Vec::new(), Vec::new(), Vec::new()];
    for (i, (re, p)) in rules.enumerate() {
        let Some(p) = p else { continue };
        if let Some(rank) = matching_names(name, exe).position(|s| re.is_match(s)) {
            groups[rank].push((i + 1, p));
        }
    }
    groups.into_iter().flatten().collect()
}
pub fn foreground_priority(priority: u8, foreground: bool) -> u8 {
    if foreground && priority >= 20 {
        priority.saturating_sub(25).max(20)
    } else {
        priority
    }
}

pub fn app_report(
    matches: Vec<(usize, u8)>,
    protected: bool,
    category: Option<u8>,
    generated: Option<u8>,
    default: u8,
    foreground: Option<bool>,
    behavior: BehaviorMode,
) -> serde_json::Value {
    let base = category.unwrap_or(default);
    let priority = matches.first().map(|m| m.1).unwrap_or_else(|| {
        if protected || base < 20 {
            base
        } else {
            generated.unwrap_or(base).min(base)
        }
    });
    let adjusted = foreground_priority(priority, foreground == Some(true));
    serde_json::json!({"matching_rule":matches.first(),"competing_rules":matches.get(1..).unwrap_or_default(),"category_priority":category,"generated_priority":generated,"explicit_protection":protected,"priority":priority,"foreground":foreground,"effective_priority":adjusted,"critical":priority<20,"behavior":behavior,"behavior_priority_adjustment":0,"assist_discretionary_only":behavior==BehaviorMode::Assist})
}

#[cfg(test)]
mod consistency {
    use super::*;

    #[test]
    fn app_recovery_defaults_validate_and_bad_values_are_rejected() {
        assert!(AppRecovery::default().validate().is_ok());
        assert!(parse("").unwrap().app_recovery.enabled);
        let r = parse("[app_recovery]\nbatch_size = 3\ngrace_sec = 10\n").unwrap();
        assert_eq!(
            (r.app_recovery.batch_size, r.app_recovery.grace_sec),
            (3, 10)
        );
        assert!(parse("[app_recovery]\nbatch_size = 0\n").is_err());
        assert!(parse("[app_recovery]\npace_ms = 5\n").is_err());
        assert!(parse("[app_recovery]\nheadroom_pct = 90.0\n").is_err());
        assert!(parse("[app_recovery]\nunknown_key = 1\n").is_err());
    }

    #[test]
    fn calibration_policy_is_per_field() {
        for (mode, full, elevated) in [
            ("manual", 11., 5.),
            ("auto", 7., 2.),
            ("prefer_manual", 11., 2.),
        ] {
            let text = format!("[calibration]\nmode='{mode}'\n[psi]\nfull_critical_pct=11.0");
            let mut r = validate(&text).unwrap();
            let v = resolve_psi(&mut r, &text, "[psi]\nfull_critical_pct=7\nelevated_pct=2");
            assert_eq!(r.psi.full_critical_pct, full);
            assert_eq!(r.psi.elevated_pct, elevated);
            assert_eq!(v["full_critical_pct"]["applied"], mode == "auto");
            let bad = resolve_psi(&mut r, &text, "[psi]\nelevated_pct=100");
            assert_eq!(bad["elevated_pct"]["invalid"], true);
        }
    }
    const SHIPPED: &str = include_str!("../../config/priorities.toml");
    /// H8: the visible retention setting is the one the daemon reads.
    #[test]
    fn shipped_log_keep_lives_in_defaults() {
        let r = validate(SHIPPED).unwrap();
        assert_eq!(r.defaults.log_keep, 10);
        assert!(!r.category_priorities.contains_key("log_keep"));
        let edited = SHIPPED.replacen("log_keep = 10", "log_keep = 0", 1);
        assert_eq!(validate(&edited).unwrap().defaults.log_keep, 0);
    }
    /// H5: values the strict diagnostics call unsafe are rejected by the loader.
    #[test]
    fn loader_rejects_what_diagnostics_call_unsafe() {
        for bad in [
            "[thresholds]\ntarget_available_pct = 0",
            "[spike_mode]\ncpu_threshold_pct = 150",
            "[spike_mode]\nheadroom_factor = 0",
            "[spike_mode]\nmin_samples = 0",
            "[reclaim]\ndecompressed_headroom_mult = 0.5",
            "[psi]\nfull_critical_pct = 101",
            "[idle_reclaim]\nidle_sec = 18446744073709551615",
            "[emergency]\nhibernate_after_sec = 18446744073709551615",
        ] {
            assert!(validate(bad).is_err(), "{bad}");
        }
        assert!(validate(SHIPPED).is_ok());
        assert!(validate("").is_ok());
    }
    #[test]
    fn inspection_hides_private_lists() {
        let r = validate("[cache_drop]\npaths=['/private/path']").unwrap();
        assert!(!public_values(&r).to_string().contains("/private"));
    }
}

#[cfg(test)]
mod cleanup_tests {
    use super::*;

    fn refused(text: &str, why: &str) {
        let e = validate(text).map(|_| ()).unwrap_err();
        assert!(e.contains(why), "{text}: {e}");
    }

    #[test]
    fn modes_and_actions_that_do_not_exist_are_refused_with_an_explanation() {
        refused("[cleanup]\nmode='manual'", "now called \"manual-only\"");
        refused("[cleanup]\nmode='always'", "unknown cleanup mode");
        let rule = |action| {
            format!(
                "[[clean_paths]]\nroot='/dev/shm'\nmin_size_mb=10\nidle_after=7200\naction='{action}'"
            )
        };
        refused(&rule("trash"), "not available yet");
        refused(&rule("shred"), "unknown clean_paths action");
        if on_tmpfs(std::path::Path::new("/dev/shm")) {
            refused(
                &format!("{}\ncleanup_mode='auto'", rule("report")),
                "only reported",
            );
        }
    }

    #[test]
    fn unsafe_clean_paths_are_refused() {
        let rule = |root: &str, what: &str, idle: u32, action: &str| {
            format!("[[clean_paths]]\nroot='{root}'\n{what}\nidle_after={idle}\naction='{action}'")
        };
        let build = "kind='cargo-build'";
        for root in [
            "/",
            "/home",
            "/home/x",
            "/run",
            "/run/user/1",
            "tmp",
            "/tmp/../home",
            "/var/run",
        ] {
            refused(&rule(root, build, 7200, "report"), "not allowed");
        }
        refused(&rule("/proc", build, 7200, "report"), "not on a tmpfs");
        if on_tmpfs(std::path::Path::new("/dev/shm")) {
            let shm = |what, idle, action| rule("/dev/shm", what, idle, action);
            assert!(validate(&shm(build, 7200, "delete")).is_ok());
            assert!(validate(&shm("min_size_mb=5", 7200, "report")).is_ok());
            refused(
                &shm("min_size_mb=5", 7200, "delete"),
                "only allowed with kind",
            );
            refused(&shm(build, 60, "delete"), "at least 3600");
            refused(&shm("", 7200, "report"), "exactly one of");
        }
    }

    #[test]
    fn broad_idle_patterns_are_refused() {
        let rule = |p: &str| format!("[[apps]]\nname='t'\npattern='{p}'\nauto_kill_idle_after=600");
        for p in [".*", "", "a", "^(foo-app|)$", "^[a-z]", "^.{1,15}$"] {
            // Whatever the configuration allows.
            refused(
                &format!("[cleanup]\nnever_match=[]\n{}", rule(p)),
                "too broad",
            );
        }
        // Names to spare come from the configuration, the built-in one by default.
        assert!(builtin_never_match().len() > 20);
        for name in builtin_never_match() {
            refused(&rule(&format!("^{}$", regex::escape(name))), "never_match");
        }
        refused(
            &format!(
                "[cleanup]\nnever_match=['foo-app']\n{}",
                rule("^(foo|bar)-app$")
            ),
            "must not match \"foo-app\"",
        );
        refused(
            "[[apps]]\nname='t'\npattern='^foo-app$'\nauto_kill_idle_after=0",
            "at least 60",
        );
    }

    #[test]
    fn older_configurations_stay_valid_and_get_the_defaults() {
        let r = validate(
            "[[apps]]\nname='s'\npattern='^(foo|bar)-app$'\npriority=58\nauto_kill_idle_after=300",
        )
        .unwrap();
        assert_eq!(r.cleanup.mode, CleanMode::Auto);
        assert_eq!(r.clean_paths, default_clean_paths());
        assert!(validate("clean_paths = []").unwrap().clean_paths.is_empty());
        validate(TEMPLATE).unwrap();
    }

    #[test]
    fn notification_levels() {
        let level = |text: &str| validate(text).map(|r| r.notifications.level);
        assert_eq!(level(""), Ok(NotifyLevel::Important));
        assert_eq!(level(TEMPLATE), Ok(NotifyLevel::Important));
        for (text, wanted) in [("off", NotifyLevel::Off), ("all", NotifyLevel::All)] {
            assert_eq!(
                level(&format!("[notifications]\nlevel='{text}'")),
                Ok(wanted)
            );
        }
        refused("[notifications]\nlevel='loud'", "important");
    }

    #[test]
    fn cleanup_options_need_an_idle_rule() {
        let rule = |extra: &str| format!("[[apps]]\nname='x'\npattern='^x-app$'\n{extra}");
        let r = validate(&rule(
            "auto_kill_idle_after=3600\ncleanup_mode='manual-only'\nmin_gain_mb=0\ncooldown_sec=60",
        ))
        .unwrap();
        assert_eq!(r.apps[0].cleanup_mode, Some(CleanMode::ManualOnly));
        for option in [
            "cleanup_mode='auto'",
            "min_gain_mb=0",
            "cooldown_sec=60",
            "ignore_foreground=true",
        ] {
            refused(
                &rule(&format!("priority=50\n{option}")),
                "need auto_kill_idle_after",
            );
        }
        refused(
            &rule("auto_kill_idle_after=3600\ncleanup_mode='manual'"),
            "manual-only",
        );
    }

    #[test]
    fn a_rule_without_priority_must_be_an_idle_rule() {
        refused("[[apps]]\nname='x'\npattern='^x$'", "missing priority");
        refused(
            "[[apps]]\nname='x'\npattern='^x$'\nauto_kill_idle_after=600\ncheckpoint=true",
            "missing priority",
        );
    }
}
