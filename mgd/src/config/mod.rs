mod calibration;
use mgd_common::desktop as desktop_scan;
mod sources;

use mgd_common::settings::*;
use regex::Regex;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

static CONFIG: std::sync::OnceLock<RwLock<Arc<CompiledConfig>>> = std::sync::OnceLock::new();

const BUILTIN_CONFIG: &str = include_str!("../../../config/priorities.toml");

fn config_cell() -> &'static RwLock<Arc<CompiledConfig>> {
    CONFIG.get_or_init(|| RwLock::new(Arc::new(load())))
}

pub fn get() -> Arc<CompiledConfig> {
    config_cell().read().unwrap().clone()
}

pub fn try_get() -> Option<Arc<CompiledConfig>> {
    CONFIG.get()?.try_read().ok().map(|cfg| cfg.clone())
}

/// Serialises every activation (SIGHUP reload, `mgctl reload`, verified
/// activation). Held across load AND replace: an older reload that is slow to
/// compile can no longer finish after, and overwrite, a newer one, and a verified
/// activation that its client already gave up on cannot land after the rollback.
/// The disk is read only once the lock is held, so the newest disk state wins.
static ACTIVATION: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// Bumped on every replacement. Long-running callers compare it to the generation
/// of their own snapshot before acting, so a snapshot taken before a successful
/// reload cannot authorise a new intervention.
static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn generation() -> u64 {
    GENERATION.load(std::sync::atomic::Ordering::Acquire)
}

pub fn activate(expected: &str) -> Result<(), String> {
    let _serial = ACTIVATION.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = load_checked()?;
    if cfg.snapshot["digest"] != expected {
        return Err("configuration digest changed".into());
    }
    replace_config(&mut config_cell().write().unwrap(), Arc::new(cfg))
}

pub fn reload() -> Result<(), String> {
    let _serial = ACTIVATION.lock().unwrap_or_else(|e| e.into_inner());
    let new_cfg = Arc::new(load_checked()?);
    replace_config(&mut config_cell().write().unwrap(), new_cfg)?;
    mgd_common::output::locked_eprint("[config] Reloaded.");
    Ok(())
}

fn replace_config(
    current: &mut Arc<CompiledConfig>,
    next: Arc<CompiledConfig>,
) -> Result<(), String> {
    if current.policy_mode != next.policy_mode {
        return Err(format!(
            "policy.mode change from {} to {} requires a daemon restart; configuration retained",
            current.policy_mode.as_str(),
            next.policy_mode.as_str()
        ));
    }
    if current.log_keep != next.log_keep {
        return Err("defaults.log_keep rotates session logs at startup and requires restart; configuration retained".into());
    }
    if current.behavior.mode != next.behavior.mode {
        crate::behavior::invalidate();
    }
    *current = next;
    GENERATION.fetch_add(1, std::sync::atomic::Ordering::Release);
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_config() -> CompiledConfig {
    let mut cfg = compile(BUILTIN_CONFIG).expect("built-in config must be valid");
    cfg.target_available_pct = 15.0;
    cfg
}

// ── compiled config (regex pre-built) ────────────────────────────────────────

pub struct CompiledConfig {
    pub snapshot: serde_json::Value,
    pub kde: mgd_common::protocol::PluginConfig,
    pub behavior: Behavior,
    pub app_recovery: AppRecovery,
    generated: HashMap<String, u8>,
    pub policy_mode: crate::policy::Mode,
    pub default_priority: u8,
    pub log_keep: usize,

    pub target_available_pct: f64,

    pub compact_zram_on_elevated: bool,
    pub zram_min_used_mb: u64,
    pub proactive_swap_reclaim: bool,

    pub reclaim_threshold_pct: f64,

    pub reclaim_cooldown_secs: u64,

    pub reclaim_min_zram_used_mb: u64,

    pub reclaim_headroom_mult: f64,

    pub cache_drop_enabled: bool,

    pub cache_drop_trigger: crate::monitor::psi::PressureLevel,

    pub psi: crate::monitor::psi::PsiThresholds,

    pub cache_drop_cooldown_secs: u64,

    pub cache_drop_paths: Vec<String>,
    pub idle_reclaim_enabled: bool,
    pub idle_reclaim_sec: u64,
    pub idle_reclaim_rss_min_mb: u64,
    pub idle_reclaim_pct: u64,
    pub idle_reclaim_global_cooldown_sec: u64,
    pub idle_reclaim_max_swap_occupancy_pct: f64,
    pub idle_reclaim_freeze_after_sec: Option<u64>,
    pub idle_reclaim_important_enabled: bool,
    pub idle_reclaim_important_min_priority: u8,
    pub idle_reclaim_important_idle_sec: u64,
    pub idle_reclaim_important_pct: u64,
    pub emergency_hibernate_after_sec: u64,
    pub calm_swap_enabled: bool,
    pub notify_level: NotifyLevel,
    pub checkpoint_unprivileged: bool,
    pub freeze_max_per_cycle: Option<u32>,
    pub metrics_enabled: bool,
    pub metrics_retention_days: u32,
    pub metrics_max_total_mb: u64,
    pub freeze_max_frozen_rss_pct: f64,
    pub spike_mode_enabled: bool,
    pub spike_include: Vec<Regex>,
    pub spike_exclude: Vec<Regex>,
    pub spike_victim_exclude: Vec<Regex>,
    pub spike_window_sec: u64,
    pub spike_headroom_factor: f64,
    pub spike_min_rss_kb: u64,
    pub spike_growth_threshold_kb: u64,
    pub spike_majflt_threshold: u64,
    pub spike_oscillation_drop_factor: f64,
    pub spike_cpu_threshold_pct: f32,
    pub spike_throttled_cpu_weight: u32,
    pub spike_min_samples: usize,
    pub spike_max_victim_freeze_sec: u64,
    pub spike_victim_min_rss_kb: u64,
    pub spike_idle_cpu_threshold_pct: f32,
    pub spike_idle_rss_delta_kb: u64,
    pub spike_idle_ticks_required: u32,
    pub throttle_exclude: Vec<Regex>,
    pub throttle_max_duration_sec: u64,
    pub leak_guard_enabled: bool,
    pub leak_guard_exclude: Vec<Regex>,
    pub leak_guard_window_sec: u64,
    pub leak_guard_min_group_count: usize,
    pub leak_guard_min_group_rss_kb: u64,
    pub leak_guard_growth_over_window: usize,
    pub leak_guard_min_samples: usize,
    pub leak_guard_keep_newest: usize,
    pub leak_guard_cooldown_sec: u64,
    /// `[[apps]]` in file order. No priority: an idle rule, skipped here.
    entries: Vec<(Regex, Option<u8>, Option<bool>)>,
    pub auto_kill_rules: Vec<IdleRule>,
    pub cleanup: Cleanup,
    /// Defaults resolved: no option is `None`.
    pub clean_paths: Vec<CleanPath>,
    pub(crate) protected: Vec<Regex>,
    desktop_index: HashMap<String, u8>,
    pub config_path: Option<PathBuf>,
}

/// An `[[apps]]` entry with `auto_kill_idle_after`, defaults resolved.
pub struct IdleRule {
    pub re: Regex,
    pub after: u64,
    pub mode: CleanMode,
    pub min_gain_mb: u64,
    pub cooldown_sec: u64,
    pub ignore_foreground: bool,
}

/// Is this cgroup an essential service of the desktop session? Everything under
/// systemd's `session.slice`, plus Plasma's own units in `background.slice` (power
/// management, accessibility, activities, polkit agent), but not the other
/// background units such as the Baloo indexer.
/// `session-N.scope`, a login session, is something else.
pub(crate) fn is_session_service(cgroup: Option<&str>) -> bool {
    cgroup.is_some_and(|c| {
        let mut background = false;
        c.split('/').any(|part| {
            let plasma = background && part.starts_with("plasma-") && part.ends_with(".service");
            background = part == "background.slice";
            part == "session.slice" || plasma
        })
    })
}

impl CompiledConfig {
    pub fn explain_app(&self, arg: &str) -> Result<serde_json::Value, &'static str> {
        let (name, exe, fg) = if let Ok(pid) = arg.parse::<u32>() {
            use std::os::unix::fs::MetadataExt;
            if !std::fs::metadata(format!("/proc/{pid}"))
                .is_ok_and(|m| m.uid() == mgd_common::util::current_uid())
            {
                return Err("process unavailable");
            }
            let (_, name, exe) = identity(pid).ok_or("process changed")?;
            (
                name,
                exe,
                crate::plugin_server::get_active_foreground_pid().map(|p| p.0 == pid),
            )
        } else {
            if !arg.is_ascii() || arg.len() > 128 || arg.contains('/') {
                return Err("invalid process name");
            }
            (
                arg[..arg.len().min(15)].to_owned(),
                Some(arg.to_owned()),
                None,
            )
        };
        let id = exe.as_deref();
        let matches = rule_matches(self.entries.iter().map(|(r, p, _)| (r, *p)), &name, id);
        let mut report = app_report(
            matches,
            self.protects(&name, id)
                || arg.parse().is_ok_and(|pid| {
                    is_session_service(mgd_common::util::read_process_cgroup_path(pid).as_deref())
                }),
            id.and_then(|e| self.desktop_index.get(e)).copied(),
            id.filter(|e| !shared_runtime(e))
                .and_then(|e| self.generated.get(e))
                .copied(),
            self.default_priority,
            fg,
            self.behavior.mode,
        );
        report["policy"] = serde_json::json!(self.policy_mode);
        report["digest"] = self.snapshot["digest"].clone();
        let idle = self.idle_rule_for(&name, id);
        report["auto_kill_idle_after"] = serde_json::json!(idle.map(|r| r.after));
        report["cleanup_mode"] = serde_json::json!(idle.map(|r| r.mode));
        report["checkpoint"] = serde_json::json!(self.checkpoint_override(&name, id));
        Ok(report)
    }

    pub fn priority_for(&self, process_name: &str, exe_basename: Option<&str>) -> u8 {
        if let Some(priority) = self
            .winner(process_name, exe_basename)
            .and_then(|i| self.entries[i].1)
        {
            return priority;
        }
        let base = exe_basename
            .and_then(|exe| self.desktop_index.get(exe))
            .copied()
            .unwrap_or(self.default_priority);
        if !self.generated.is_empty()
            && base >= 20
            && !self.protects(process_name, exe_basename)
            && exe_basename.is_some_and(|e| !shared_runtime(e))
            && let Some(&priority) = exe_basename.and_then(|id| self.generated.get(id))
        {
            return priority.min(base);
        }
        base
    }

    /// Does a `.desktop` file start this executable?
    pub fn is_desktop_app(&self, exe: &str) -> bool {
        self.desktop_index.contains_key(exe)
    }

    fn winner(&self, name: &str, exe: Option<&str>) -> Option<usize> {
        let find = |s: &str| {
            self.entries
                .iter()
                .position(|(re, p, _)| p.is_some() && re.is_match(s))
        };
        matching_names(name, exe).find_map(find)
    }
    pub fn protects(&self, name: &str, exe: Option<&str>) -> bool {
        matching_names(name, exe).any(|s| self.is_protected(s))
    }
    /// `[[protect]]`, or a service of the desktop session itself: stopping one
    /// (on-screen keyboard, portal, audio) breaks the session for no memory gain.
    /// Also the plugins and the PSI trigger this daemon started: without them it
    /// is blind.
    pub fn protects_proc(&self, p: &crate::monitor::process::Process) -> bool {
        self.protects(&p.name, p.exe_basename.as_deref())
            || is_session_service(p.cgroup_path.as_deref())
            || crate::plugin_server::is_own_plugin(p.pid, p.start)
            || crate::monitor::psi::is_own_trigger(p.pid, p.start)
    }
    pub fn checkpoint_override(&self, process_name: &str, exe: Option<&str>) -> Option<bool> {
        self.winner(process_name, exe)
            .and_then(|i| self.entries[i].2)
    }

    /// Same identities as priorities: a comm cut at 15 bytes is completed by the
    /// executable when both agree.
    pub fn idle_rule_for(&self, name: &str, exe: Option<&str>) -> Option<&IdleRule> {
        self.auto_kill_rules
            .iter()
            .find(|r| matches_process(&r.re, name, exe))
    }

    pub fn is_protected(&self, process_name: &str) -> bool {
        self.protected.iter().any(|re| re.is_match(process_name))
    }
}

// ── loading ───────────────────────────────────────────────────────────────────

fn load() -> CompiledConfig {
    load_checked().unwrap_or_else(|e| {
        eprintln!("mgd: startup configuration rejected ({e}); using built-in defaults; manual rules were not loaded");
        crate::notify::config_problem(
            "mgd is not protecting this session",
            format!("Its configuration is invalid, so built-in defaults apply and mgd only observes: {e}. Run mgctl validate, fix it, then restart mgd."),
        );
        compile(BUILTIN_CONFIG).expect("built-in config must be valid")
    })
}

fn load_checked() -> Result<CompiledConfig, String> {
    let (content, path) = sources::selected()?;
    let effective = effective_config(&content, BUILTIN_CONFIG)?;
    validate(&effective)?;
    let mut cfg = compile(&effective)?;
    cfg.snapshot["digest"] = digest(&content).into();
    cfg.snapshot["source"] = match &path {
        None => "builtin",
        Some(p) if p.starts_with("/etc") => "system",
        Some(_) => "user",
    }
    .into();
    cfg.config_path = path;
    Ok(cfg)
}

fn compile(content: &str) -> Result<CompiledConfig, String> {
    let mut raw: RawConfig = parse(content)?;
    let suggestion = if cfg!(test) {
        String::new()
    } else {
        read_suggestion()
    };
    let calibration = resolve_psi(&mut raw, content, &suggestion);
    let target = calibration::resolve_target(&mut raw);
    let target_available_pct = raw
        .thresholds
        .target_available_pct
        .expect("resolved target");
    let snapshot = serde_json::json!({"schema_version":1,"source":"startup_fallback","digest":digest(content),"values":public_values(&raw),"calibration":calibration,"target":target});
    let kde = mgd_common::protocol::PluginConfig {
        plasma: raw.plasma,
        plasma_discover: raw.plasma_discover,
    };

    for p in &mut raw.clean_paths {
        p.cleanup_mode.get_or_insert(raw.cleanup.mode);
        p.min_gain_mb.get_or_insert(raw.cleanup.min_gain_mb);
        p.cooldown_sec.get_or_insert(raw.cleanup.cooldown_sec);
    }
    let mut entries = Vec::with_capacity(raw.apps.len());
    let mut auto_kill_rules = Vec::new();
    for app in raw.apps {
        match Regex::new(&app.pattern) {
            Ok(re) => {
                if let Some(secs) = app.auto_kill_idle_after {
                    auto_kill_rules.push(IdleRule {
                        re: re.clone(),
                        after: secs,
                        mode: app.cleanup_mode.unwrap_or(raw.cleanup.mode),
                        min_gain_mb: app.min_gain_mb.unwrap_or(raw.cleanup.min_gain_mb),
                        cooldown_sec: app.cooldown_sec.unwrap_or(raw.cleanup.cooldown_sec),
                        ignore_foreground: app.ignore_foreground,
                    });
                }
                entries.push((re, app.priority, app.checkpoint));
            }
            Err(e) => {
                return Err(format!(
                    "invalid application pattern '{}': {e}",
                    app.pattern
                ));
            }
        }
    }

    let patterns = |kind: &str, values: &[String]| -> Result<Vec<Regex>, String> {
        values
            .iter()
            .map(|p| Regex::new(p).map_err(|e| format!("invalid {kind} pattern '{p}': {e}")))
            .collect()
    };

    let mut protected = Vec::with_capacity(raw.protect.len());
    for p in raw.protect {
        match Regex::new(&p.pattern) {
            Ok(re) => protected.push(re),
            Err(e) => return Err(format!("invalid protection pattern '{}': {e}", p.pattern)),
        }
    }

    let desktop_index = desktop_scan::scan_desktop_files(&raw.category_priorities);

    let psi = crate::monitor::psi::PsiThresholds {
        elevated_pct: raw.psi.elevated_pct,
        high_pct: raw.psi.high_pct,
        critical_pct: raw.psi.critical_pct,
        emergency_pct: raw.psi.emergency_pct,
        full_critical_pct: raw.psi.full_critical_pct,
    };
    let psi = if psi.valid() {
        psi
    } else {
        eprintln!(
            "mgd: invalid [psi] thresholds (must be 0 < elevated < high < critical \
             < emergency <= 100, full_critical_pct > 0), using defaults"
        );
        crate::monitor::psi::PsiThresholds::default()
    };

    Ok(CompiledConfig {
        snapshot,
        kde,
        behavior: raw.behavior,
        app_recovery: raw.app_recovery,
        generated: raw.generated,
        policy_mode: raw.policy.mode,
        default_priority: raw.defaults.priority,
        log_keep: raw.defaults.log_keep,
        target_available_pct,

        compact_zram_on_elevated: raw.zram.compact_on_elevated,
        zram_min_used_mb: raw.zram.min_used_mb,
        proactive_swap_reclaim: raw.reclaim.proactive_swap_reclaim,
        reclaim_threshold_pct: raw.reclaim.threshold_pct,
        reclaim_cooldown_secs: raw.reclaim.cooldown_min.saturating_mul(60),
        reclaim_min_zram_used_mb: raw.reclaim.min_zram_used_mb,
        reclaim_headroom_mult: raw.reclaim.decompressed_headroom_mult,
        cache_drop_enabled: raw.cache_drop.enabled,
        cache_drop_trigger: crate::monitor::psi::PressureLevel::parse(
            &raw.cache_drop.trigger_level,
        )
        .unwrap_or_else(|| {
            eprintln!(
                "mgd: invalid [cache_drop] trigger_level '{}', defaulting to High",
                raw.cache_drop.trigger_level
            );
            crate::monitor::psi::PressureLevel::High
        }),
        cache_drop_cooldown_secs: raw.cache_drop.cooldown_min.saturating_mul(60),
        cache_drop_paths: raw.cache_drop.paths,
        idle_reclaim_enabled: raw.idle_reclaim.enabled,
        idle_reclaim_sec: raw.idle_reclaim.idle_sec,
        idle_reclaim_rss_min_mb: raw.idle_reclaim.rss_min_mb,
        idle_reclaim_pct: raw.idle_reclaim.reclaim_pct,
        idle_reclaim_global_cooldown_sec: raw.idle_reclaim.global_cooldown_sec,
        idle_reclaim_max_swap_occupancy_pct: raw.idle_reclaim.max_swap_occupancy_pct,
        idle_reclaim_freeze_after_sec: raw.idle_reclaim.freeze_after_sec,
        idle_reclaim_important_enabled: raw.idle_reclaim.important_enabled,
        idle_reclaim_important_min_priority: raw.idle_reclaim.important_min_priority,
        idle_reclaim_important_idle_sec: raw.idle_reclaim.important_idle_sec,
        idle_reclaim_important_pct: raw.idle_reclaim.important_pct,
        emergency_hibernate_after_sec: raw.emergency.hibernate_after_sec,
        calm_swap_enabled: raw.calm_swap.enabled,
        notify_level: raw.notifications.level,
        checkpoint_unprivileged: raw.checkpoint.unprivileged,
        freeze_max_per_cycle: raw.freeze_budget.max_per_cycle,
        metrics_enabled: raw.metrics.enabled,
        metrics_retention_days: raw.metrics.retention_days,
        metrics_max_total_mb: raw.metrics.max_total_mb,
        freeze_max_frozen_rss_pct: raw.freeze_budget.max_total_frozen_rss_pct,
        spike_mode_enabled: raw.spike_mode.enabled,
        spike_include: patterns("spike include", &raw.spike_mode.include)?,
        spike_exclude: patterns("spike exclude", &raw.spike_mode.exclude)?,
        spike_victim_exclude: patterns("spike victim_exclude", &raw.spike_mode.victim_exclude)?,
        spike_window_sec: raw.spike_mode.window_sec,
        spike_headroom_factor: raw.spike_mode.headroom_factor,
        spike_min_rss_kb: raw.spike_mode.min_rss_kb,
        spike_growth_threshold_kb: raw.spike_mode.growth_threshold_kb,
        spike_majflt_threshold: raw.spike_mode.majflt_threshold,
        spike_oscillation_drop_factor: raw.spike_mode.oscillation_drop_factor,
        spike_cpu_threshold_pct: raw.spike_mode.cpu_threshold_pct,
        spike_throttled_cpu_weight: raw.spike_mode.throttled_cpu_weight,
        spike_min_samples: raw.spike_mode.min_samples,
        spike_max_victim_freeze_sec: raw.spike_mode.max_victim_freeze_sec,
        spike_victim_min_rss_kb: raw.spike_mode.victim_min_rss_kb,
        spike_idle_cpu_threshold_pct: raw.spike_mode.idle_cpu_threshold_pct,
        spike_idle_rss_delta_kb: raw.spike_mode.idle_rss_delta_kb,
        spike_idle_ticks_required: raw.spike_mode.idle_ticks_required,
        throttle_exclude: patterns("throttle exclude", &raw.throttle.exclude)?,
        throttle_max_duration_sec: raw.throttle.max_duration_sec,
        leak_guard_enabled: raw.process_leak_guard.enabled,
        leak_guard_exclude: patterns(
            "process_leak_guard exclude",
            &raw.process_leak_guard.exclude,
        )?,
        leak_guard_window_sec: raw.process_leak_guard.window_sec,
        leak_guard_min_group_count: raw.process_leak_guard.min_group_count,
        leak_guard_min_group_rss_kb: raw.process_leak_guard.min_group_rss_kb,
        leak_guard_growth_over_window: raw.process_leak_guard.growth_over_window,
        leak_guard_min_samples: raw.process_leak_guard.min_samples,
        leak_guard_keep_newest: raw.process_leak_guard.keep_newest,
        leak_guard_cooldown_sec: raw.process_leak_guard.cooldown_sec,
        psi,
        entries,
        auto_kill_rules,
        cleanup: raw.cleanup,
        clean_paths: raw.clean_paths,
        protected,
        desktop_index,
        config_path: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::psi::PsiThresholds;

    #[test]
    fn observation_is_default_and_apply_requires_explicit_valid_mode() {
        use crate::policy::Mode;
        for text in ["", "[policy]", BUILTIN_CONFIG] {
            assert_eq!(compile(text).unwrap().policy_mode, Mode::Observe);
        }
        let cfg = compile("[policy]\nmode='apply'").unwrap();
        assert_eq!(cfg.policy_mode, Mode::Apply);
        assert!(cfg.policy_mode.require_apply("test").is_ok());
        for text in ["[policy]\nmode='dry-run'", "[policy]\nmod='apply'"] {
            assert!(compile(text).is_err());
        }
    }

    #[test]
    fn reload_rejects_mode_changes_in_both_directions_and_keeps_old_config() {
        for (old_mode, new_mode) in [("observe", "apply"), ("apply", "observe")] {
            let original = Arc::new(compile(&format!("[policy]\nmode='{old_mode}'")).unwrap());
            let mut current = original.clone();
            let next = Arc::new(compile(&format!("[policy]\nmode='{new_mode}'")).unwrap());
            let error = replace_config(&mut current, next).unwrap_err();
            assert!(error.contains("requires a daemon restart"));
            assert!(Arc::ptr_eq(&original, &current));
            let same_mode = Arc::new(
                compile(&format!(
                    "[policy]\nmode='{old_mode}'\n[psi]\nelevated_pct=9.0"
                ))
                .unwrap(),
            );
            replace_config(&mut current, same_mode).unwrap();
            assert_eq!(current.psi.elevated_pct, 9.0);
        }
    }

    #[test]
    fn test_psi_block_overrides() {
        let cfg = compile(
            "[psi]\n\
             elevated_pct = 10.0\n\
             high_pct = 35.0\n\
             critical_pct = 60.0\n\
             emergency_pct = 80.0\n\
             full_critical_pct = 30.0\n",
        )
        .unwrap();
        assert_eq!(cfg.psi.elevated_pct, 10.0);
        assert_eq!(cfg.psi.high_pct, 35.0);
        assert_eq!(cfg.psi.full_critical_pct, 30.0);
    }

    #[test]
    fn test_psi_partial_block_keeps_other_defaults() {
        let cfg = compile("[psi]\nelevated_pct = 8.0\n").unwrap();
        assert_eq!(cfg.psi.elevated_pct, 8.0);
        assert_eq!(cfg.psi.high_pct, 25.0);
        assert_eq!(cfg.psi.emergency_pct, 70.0);
    }

    #[test]
    fn test_psi_defaults_when_absent() {
        let cfg = compile("").unwrap();
        assert_eq!(cfg.psi, PsiThresholds::default());
    }

    #[test]
    fn test_psi_invalid_falls_back_to_defaults() {
        // elevated >= high: rejected as a set, not silently reordered.
        let cfg = compile("[psi]\nelevated_pct = 50.0\nhigh_pct = 25.0\n").unwrap();
        assert_eq!(cfg.psi, PsiThresholds::default());
    }

    #[test]
    fn invalid_manual_protection_or_exclusion_rejects_whole_config() {
        for text in [
            "[[protect]]\nname='must remain'\npattern='['",
            "[spike_mode]\ninclude=['[']",
            "[throttle]\nexclude=['[']",
        ] {
            assert!(compile(text).is_err(), "invalid config accepted: {text}");
        }
    }
}

#[test]
fn generated_priorities_respect_manual_and_critical() {
    let cfg = compile(
        r#"
[generated]
editor=35
[[apps]]
name="Manual"
pattern="^manual$"
priority=55
[[protect]]
name="Protected"
pattern="^protected$"
"#,
    )
    .unwrap();
    assert_eq!(cfg.behavior.mode, BehaviorMode::Off);
    assert_eq!(cfg.priority_for("manual", Some("editor")), 55);
    assert_eq!(cfg.priority_for("protected", Some("editor")), 50);
    assert_eq!(cfg.priority_for("other", Some("editor")), 35);
    assert_eq!(cfg.priority_for("other", Some("editor2")), 50);
    assert!(compile("[generated]\neditor=0").is_err());
}

#[test]
fn truncated_match_preserves_comm_winner_and_idle_scope() {
    let full = "xwaylandvideobridge";
    let short = &full[..15];
    let text = "[[apps]]\nname='bridge'\npattern='^xwaylandvideobridge$'\npriority=95\nauto_kill_idle_after=120";
    let cfg = compile(text).unwrap();
    assert_eq!(cfg.priority_for(short, Some(full)), 95);
    assert_eq!(cfg.priority_for("helper", Some(full)), 50);
    assert_eq!(cfg.idle_rule_for(short, None).map(|r| r.after), None);
    assert_eq!(
        cfg.idle_rule_for(short, Some(full)).map(|r| r.after),
        Some(120)
    );
    assert_eq!(
        cfg.idle_rule_for("helper", Some(full)).map(|r| r.after),
        None
    );
    let cfg = compile(&format!(
        "{text}\n[[apps]]\nname='protected'\npattern='^xwaylandvideobr$'\npriority=10"
    ))
    .unwrap();
    assert_eq!(cfg.priority_for(short, Some(full)), 10);
    let report = cfg.explain_app(full).unwrap();
    assert_eq!(report["effective_priority"], 10);
    assert_eq!(report["competing_rules"][0][1], 95);
}

#[test]
fn changing_log_rotation_requires_restart() {
    let mut current = Arc::new(compile("[defaults]\nlog_keep=5").unwrap());
    let next = Arc::new(compile("[defaults]\nlog_keep=4").unwrap());
    assert!(
        replace_config(&mut current, next)
            .unwrap_err()
            .contains("restart")
    );
    assert_eq!(current.log_keep, 5);
}

#[test]
fn legacy_first_token_keeps_protection() {
    let cfg=compile("[[apps]]\nname='first'\npattern='^Web Content$'\npriority=80\n[[apps]]\nname='legacy'\npattern='^Web$'\npriority=10\n[[protect]]\nname='protected'\npattern='^Web$'").unwrap();
    assert_eq!(cfg.priority_for("Web Content", None), 10);
    assert!(cfg.protects("Web Content", None));
    assert_eq!(
        cfg.explain_app("Web Content").unwrap()["matching_rule"][0],
        2
    );
}

#[cfg(test)]
#[test]
fn replacing_a_configuration_advances_the_generation() {
    let before = generation();
    let mut current = Arc::new(test_config());
    replace_config(&mut current, Arc::new(test_config())).unwrap();
    assert!(
        generation() > before,
        "snapshots taken earlier become detectable"
    );
}

#[test]
fn idle_only_rule_leaves_priorities_and_rule_numbers_alone() {
    let cfg = compile("[defaults]\npriority=50\n[[apps]]\nname='idle'\npattern='^tool$'\nauto_kill_idle_after=600\n[[apps]]\nname='later'\npattern='^tool$'\npriority=70\ncheckpoint=true").unwrap();
    assert_eq!(cfg.priority_for("tool", None), 70);
    assert_eq!(cfg.checkpoint_override("tool", None), Some(true));
    assert_eq!(cfg.idle_rule_for("tool", None).map(|r| r.after), Some(600));
    let report = cfg.explain_app("tool").unwrap();
    assert_eq!(report["matching_rule"][0], 2);
    let alone =
        compile("[[apps]]\nname='idle'\npattern='^tool$'\nauto_kill_idle_after=600").unwrap();
    assert_eq!(
        alone.priority_for("tool", None),
        alone.priority_for("zz", None)
    );
}

#[cfg(test)]
pub(crate) fn test_compile(content: &str) -> CompiledConfig {
    compile(content).unwrap()
}

#[test]
fn a_rule_overrides_the_cleanup_defaults() {
    let rules = "[[apps]]\nname='own'\npattern='^own-app$'\nauto_kill_idle_after=3600\ncleanup_mode='manual-only'\nmin_gain_mb=0\ncooldown_sec=60\n[[apps]]\nname='plain'\npattern='^plain-app$'\nauto_kill_idle_after=7200\n[[clean_paths]]\nroot='/tmp'\nkind='cargo-build'\nidle_after=7200\naction='delete'\ncooldown_sec=5";
    let of = |cfg: &CompiledConfig, n| {
        let r = cfg.idle_rule_for(n, None).unwrap();
        (r.mode, r.min_gain_mb, r.cooldown_sec)
    };
    let path = |cfg: &CompiledConfig| {
        let p = &cfg.clean_paths[0];
        (
            p.cleanup_mode.unwrap(),
            p.min_gain_mb.unwrap(),
            p.cooldown_sec.unwrap(),
        )
    };
    // Nothing written: automatic.
    let cfg = compile(rules).unwrap();
    assert_eq!(of(&cfg, "plain-app"), (CleanMode::Auto, 200, 0));
    assert_eq!(of(&cfg, "own-app"), (CleanMode::ManualOnly, 0, 60));
    assert_eq!(path(&cfg), (CleanMode::Auto, 200, 5));
    assert!(cfg.idle_rule_for("other-app", None).is_none());
    // [cleanup] changes the first, never the second.
    let global = "[cleanup]\nmode='observe'\nmin_gain_mb=7\ncooldown_sec=9\n";
    let cfg = compile(&format!("{global}{rules}")).unwrap();
    assert_eq!(of(&cfg, "plain-app"), (CleanMode::Observe, 7, 9));
    assert_eq!(of(&cfg, "own-app"), (CleanMode::ManualOnly, 0, 60));
    assert_eq!(path(&cfg), (CleanMode::Observe, 7, 5));
    assert_eq!(
        cfg.explain_app("own-app").unwrap()["cleanup_mode"],
        "manual-only"
    );
}
