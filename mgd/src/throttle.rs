use crate::config::CompiledConfig;
use crate::monitor::process::Process;
use mgd_common::types::{Kb, Pid};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ThrottledState {
    None,
    WeightOnly,
    Full,
}

pub(crate) struct ThrottleManager {
    states: HashMap<String, ThrottledState>,
    tracker: HashMap<String, std::time::Instant>,
}

/// Below this raw PSI (`some_avg10`, percent) there is no active stall happening —
/// a fixed safety-valve detail, not a user-tunable knob.
const THROTTLE_RELEASE_PSI_FLOOR: f64 = 2.0;

/// True once a cgroup has been continuously throttle-eligible for `max_duration_secs`
/// while raw PSI shows no active stall (`psi_some_avg10 < psi_floor`). Guards against
/// the composite pressure score (which residual swap% alone can keep pinned at
/// Elevated long after a real event ends) throttling background daemons indefinitely.
pub(crate) fn should_force_release(
    background_duration_secs: u64,
    psi_some_avg10: f64,
    max_duration_secs: u64,
    psi_floor: f64,
) -> bool {
    background_duration_secs >= max_duration_secs && psi_some_avg10 < psi_floor
}

impl ThrottleManager {
    pub(crate) fn new() -> Self {
        Self {
            states: HashMap::new(),
            tracker: HashMap::new(),
        }
    }

    pub(crate) fn update(
        &mut self,
        plan_procs: &[&Process],
        active_pid: Option<Pid>,
        active: bool,
        psi_some_avg10: f64,
        cfg: &CompiledConfig,
    ) {
        let exclude = &cfg.throttle_exclude;
        if !active {
            for path in self.states.keys() {
                restore_cgroup_cpu(path);
            }
            self.states.clear();
            self.tracker.clear();
            return;
        }
        let mut cgroup_groups: HashMap<&str, Vec<&Process>> = HashMap::new();
        for p in plan_procs {
            if let Some(path) = p.cgroup_path.as_deref() {
                cgroup_groups.entry(path).or_default().push(p);
            }
        }

        let foreground_cgroup = find_foreground_cgroup(plan_procs, active_pid);

        let active_cgroups: HashSet<&str> = cgroup_groups.keys().copied().collect();
        self.tracker
            .retain(|p, _| active_cgroups.contains(p.as_str()));
        self.states
            .retain(|p, _| active_cgroups.contains(p.as_str()));

        use std::collections::hash_map::Entry;

        for (&cgroup_path, processes) in &cgroup_groups {
            // One hash lookup for the whole iteration: peek `current` without
            // inserting, consume `entry` to write only on the branch that
            // actually needs to (avoids get()+insert() double-hashing while
            // never populating `self.states` for cgroups that stay untouched).
            let entry = self.states.entry(cgroup_path.to_owned());
            let current = match &entry {
                Entry::Occupied(o) => *o.get(),
                Entry::Vacant(_) => ThrottledState::None,
            };

            if Some(cgroup_path) == foreground_cgroup {
                if current != ThrottledState::None {
                    restore_cgroup_cpu(cgroup_path);
                    set_entry(entry, ThrottledState::None);
                    mgd_common::sync_print!(
                        "[throttle] Restored foreground cgroup {} to normal CPU shares",
                        cgroup_path
                    );
                }
                self.tracker.remove(cgroup_path);
                continue;
            }

            let mut min_priority = 100u8;
            let mut debug_name: &str = "";
            for p in processes {
                let prio = if cfg.protects(&p.name, p.exe_basename.as_deref()) {
                    0
                } else {
                    crate::engine::decision::get_priority(&p.name, p.exe_basename.as_deref(), cfg)
                };
                if prio < min_priority {
                    min_priority = prio;
                    debug_name = &p.name;
                }
            }

            if min_priority < 60 {
                if current != ThrottledState::None {
                    restore_cgroup_cpu(cgroup_path);
                    set_entry(entry, ThrottledState::None);
                    mgd_common::sync_print!(
                        "[throttle] Restored background cgroup {} to normal CPU shares (priority < 60)",
                        cgroup_path
                    );
                }
                self.tracker.remove(cgroup_path);
                continue;
            }

            let excluded = !exclude.is_empty()
                && processes.iter().any(|p| {
                    let name = p.exe_basename.as_deref().unwrap_or(&p.name);
                    exclude.iter().any(|re| {
                        re.is_match(name)
                            || mgd_common::settings::matches_process(
                                re,
                                &p.name,
                                p.exe_basename.as_deref(),
                            )
                    })
                });
            if excluded {
                if current != ThrottledState::None {
                    restore_cgroup_cpu(cgroup_path);
                    set_entry(entry, ThrottledState::None);
                }
                self.tracker.remove(cgroup_path);
                continue;
            }

            let background_duration = self
                .tracker
                .entry(cgroup_path.to_owned())
                .or_insert_with(std::time::Instant::now)
                .elapsed()
                .as_secs();

            let force_release = should_force_release(
                background_duration,
                psi_some_avg10,
                cfg.throttle_max_duration_sec,
                THROTTLE_RELEASE_PSI_FLOOR,
            );

            let target = if force_release {
                ThrottledState::None
            } else if background_duration >= 10 {
                if min_priority >= 80 {
                    ThrottledState::Full
                } else {
                    ThrottledState::WeightOnly
                }
            } else {
                ThrottledState::None
            };

            if target != current {
                if cfg.policy_mode == crate::policy::Mode::Observe {
                    crate::policy::report(
                        &format!("CPU throttle {target:?} cgroup={cgroup_path}"),
                        &format!(
                            "background={background_duration}s priority={min_priority} PSI={psi_some_avg10:.1}%"
                        ),
                    );
                    continue;
                }
                match target {
                    ThrottledState::None => {
                        restore_cgroup_cpu(cgroup_path);
                        if force_release {
                            mgd_common::sync_print!(
                                "[throttle] Force-released cgroup {} — throttled {}s with no active stall (psi={:.1}%)",
                                cgroup_path,
                                background_duration,
                                psi_some_avg10
                            );
                        } else {
                            mgd_common::sync_print!(
                                "[throttle] Unthrottled cgroup {}",
                                cgroup_path
                            );
                        }
                    }
                    ThrottledState::WeightOnly => {
                        if write_cgroup_cpu_weight(cgroup_path, 1).is_ok() {
                            let _ = write_cgroup_cpu_max(cgroup_path, "max 100000");
                            mgd_common::sync_print!(
                                "[throttle] Set weight=1 for background cgroup {} (e.g. {})",
                                cgroup_path,
                                debug_name
                            );
                        }
                    }
                    ThrottledState::Full => {
                        if write_cgroup_cpu_weight(cgroup_path, 1).is_ok()
                            && write_cgroup_cpu_max(cgroup_path, "50000 100000").is_ok()
                        {
                            mgd_common::sync_print!(
                                "[throttle] Capped CPU & weight=1 for low-priority cgroup {} (e.g. {})",
                                cgroup_path,
                                debug_name
                            );
                        }
                    }
                }
                set_entry(entry, target);
            }
        }
    }

    /// Restore all throttled cgroups to default CPU shares. Called on daemon shutdown.
    pub(crate) fn restore_all(&self) {
        for path in self.states.keys() {
            restore_cgroup_cpu(path);
        }
    }

    pub(crate) fn snapshot(&self) -> HashMap<String, ThrottledState> {
        self.states.clone()
    }
}

pub(crate) fn cgroup_sysfs_path(cgroup_path: &str, attr: &str) -> std::path::PathBuf {
    std::path::Path::new("/sys/fs/cgroup")
        .join(cgroup_path.trim_start_matches('/'))
        .join(attr)
}

/// Write `value` into an already-hashed `Entry` — no second hash computation
/// whether it was vacant or occupied.
fn set_entry(
    entry: std::collections::hash_map::Entry<String, ThrottledState>,
    value: ThrottledState,
) {
    match entry {
        std::collections::hash_map::Entry::Occupied(mut o) => {
            o.insert(value);
        }
        std::collections::hash_map::Entry::Vacant(v) => {
            v.insert(value);
        }
    }
}

fn restore_cgroup_cpu(path: &str) {
    let _ = write_cgroup_cpu_weight(path, 100);
    let _ = write_cgroup_cpu_max(path, "max 100000");
}

pub fn write_cgroup_cpu_weight(cgroup_path: &str, weight: u32) -> Result<(), std::io::Error> {
    crate::policy::require_apply("cpu.weight write")?;
    let path = cgroup_sysfs_path(cgroup_path, "cpu.weight");
    if path.exists() {
        std::fs::write(&path, format!("{}", weight))?;
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "cpu.weight not found",
    ))
}

pub(crate) fn write_cgroup_cpu_max(
    cgroup_path: &str,
    max_limit: &str,
) -> Result<(), std::io::Error> {
    crate::policy::require_apply("cpu.max write")?;
    let path = cgroup_sysfs_path(cgroup_path, "cpu.max");
    if path.exists() {
        std::fs::write(&path, max_limit)?;
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "cpu.max not found",
    ))
}

// ---------------------------------------------------------------------------
// Memory cap management: memory.max on background cgroups at High+ pressure
// ---------------------------------------------------------------------------

/// Caps `memory.max` on expendable background cgroups at High+ pressure.
/// Restored automatically when pressure drops below High or on daemon shutdown.
pub(crate) struct MemCapManager {
    /// cgroup_path → cap in bytes currently written
    capped: HashMap<String, u64>,
    /// cgroup_path → when the process entered background (for 10s debounce)
    tracker: HashMap<String, std::time::Instant>,
}

impl MemCapManager {
    pub(crate) fn new() -> Self {
        Self {
            capped: HashMap::new(),
            tracker: HashMap::new(),
        }
    }

    /// Number of cgroups currently holding a memory.max cap (for cycle attribution).
    pub(crate) fn capped_count(&self) -> usize {
        self.capped.len()
    }

    /// Apply `memory.max` caps to eligible background cgroups at High+ pressure.
    /// No-op below High (caller is responsible for calling `restore_all` then).
    pub(crate) fn update(
        &mut self,
        plan_procs: &[&Process],
        active_pid: Option<Pid>,
        level: &crate::monitor::psi::PressureLevel,
        cfg: &CompiledConfig,
    ) {
        use crate::monitor::psi::PressureLevel;
        if *level < PressureLevel::High {
            return;
        }

        let foreground_cgroup = find_foreground_cgroup(plan_procs, active_pid);

        let mut cgroup_groups: HashMap<&str, (u8, Kb)> = HashMap::new();
        for p in plan_procs {
            if let Some(path) = p.cgroup_path.as_deref() {
                let prio = if cfg.protects(&p.name, p.exe_basename.as_deref()) {
                    0
                } else {
                    crate::engine::decision::get_priority(&p.name, p.exe_basename.as_deref(), cfg)
                };
                let entry = cgroup_groups.entry(path).or_insert((100u8, Kb(0)));
                entry.0 = entry.0.min(prio);
                entry.1 = entry.1.saturating_add(p.rss_kb);
            }
        }

        let active_paths: std::collections::HashSet<&str> = cgroup_groups.keys().copied().collect();
        self.tracker
            .retain(|p, _| active_paths.contains(p.as_str()));
        // Don't evict capped entries for dead paths — restore handles cleanup.

        for (&cgroup_path, (min_priority, total_rss)) in &cgroup_groups {
            // Never cap foreground or system/critical tier
            if Some(cgroup_path) == foreground_cgroup || *min_priority < 60 {
                if self.capped.remove(cgroup_path).is_some() {
                    restore_cgroup_memory(cgroup_path);
                }
                self.tracker.remove(cgroup_path);
                continue;
            }

            // Skip already-capped cgroups
            if self.capped.contains_key(cgroup_path) {
                continue;
            }

            // 10s debounce: don't cap a process that just moved to background
            let bg_secs = self
                .tracker
                .entry(cgroup_path.to_owned())
                .or_insert_with(std::time::Instant::now)
                .elapsed()
                .as_secs();
            if bg_secs < 10 {
                continue;
            }

            // Cap = current RSS + 512 MB headroom (bytes)
            let cap_bytes = (*total_rss + Kb(512 * 1024)).bytes();
            if cfg.policy_mode == crate::policy::Mode::Observe {
                crate::policy::report(
                    &format!("memory.max={cap_bytes} cgroup={cgroup_path}"),
                    &format!("background={bg_secs}s priority={min_priority} pressure={level}"),
                );
                continue;
            }
            if write_memory_max(cgroup_path, cap_bytes).is_ok() {
                self.capped.insert(cgroup_path.to_owned(), cap_bytes);
                mgd_common::sync_print!(
                    "[memcap] Set memory.max={} MB for background cgroup {}",
                    cap_bytes / 1024 / 1024,
                    cgroup_path
                );
            }
        }
    }

    /// Restore all capped cgroups to unlimited. Called on pressure drop and shutdown.
    pub(crate) fn restore_all(&mut self) {
        for path in self.capped.keys() {
            restore_cgroup_memory(path);
        }
        self.capped.clear();
        self.tracker.clear();
    }
}

fn restore_cgroup_memory(path: &str) {
    if crate::policy::require_apply("memory.max restore").is_err() {
        return;
    }
    let p = cgroup_sysfs_path(path, "memory.max");
    if p.exists() && std::fs::write(&p, "max\n").is_ok() {
        mgd_common::sync_print!("[memcap] Restored memory.max for cgroup {}", path);
    }
}

fn write_memory_max(cgroup_path: &str, bytes: u64) -> Result<(), std::io::Error> {
    crate::policy::require_apply("memory.max write")?;
    let path = cgroup_sysfs_path(cgroup_path, "memory.max");
    if path.exists() {
        std::fs::write(&path, format!("{}\n", bytes))?;
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "memory.max not found",
    ))
}

fn find_foreground_cgroup<'a>(
    plan_procs: &'a [&Process],
    active_pid: Option<Pid>,
) -> Option<&'a str> {
    active_pid.and_then(|apid| {
        plan_procs
            .iter()
            .find(|p| p.pid == apid)
            .and_then(|p| p.cgroup_path.as_deref())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_never_records_cpu_or_memory_limits_as_applied() {
        let mut cfg = crate::config::test_config();
        cfg.default_priority = 80;
        let p = make_proc(900_100, Some("/mgd-nonexistent-test"));
        let group = p.cgroup_path.as_ref().unwrap();
        let since = std::time::Instant::now() - std::time::Duration::from_secs(20);
        let mut cpu = ThrottleManager::new();
        cpu.tracker.insert(group.clone(), since);
        cpu.update(&[&p], None, true, 20.0, &cfg);
        assert!(cpu.snapshot().is_empty());
        let mut memory = MemCapManager::new();
        memory.tracker.insert(group.clone(), since);
        memory.update(&[&p], None, &crate::monitor::psi::PressureLevel::High, &cfg);
        assert_eq!(memory.capped_count(), 0);
        let error = write_memory_max(group, 4096).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    fn make_proc(pid: u32, cgroup: Option<&str>) -> Process {
        Process {
            pid: Pid(pid),
            name: format!("proc{pid}"),
            exe_basename: None,
            rss_kb: Kb(100_000),
            swap_kb: Kb(0),
            oom_score: 200,
            cgroup_path: cgroup.map(|s| s.to_string()),
            cpu_pct: 0.0,
            majflt: 0,
            start: None,
            cmdline: String::new(),
        }
    }

    #[test]
    fn cgroup_sysfs_path_strips_leading_slash() {
        let p = cgroup_sysfs_path("/user.slice/user-1000.slice", "cpu.weight");
        assert_eq!(
            p,
            std::path::Path::new("/sys/fs/cgroup/user.slice/user-1000.slice/cpu.weight")
        );
    }

    #[test]
    fn cgroup_sysfs_path_no_leading_slash() {
        let p = cgroup_sysfs_path("user.slice/user-1000.slice", "cpu.weight");
        assert_eq!(
            p,
            std::path::Path::new("/sys/fs/cgroup/user.slice/user-1000.slice/cpu.weight")
        );
    }

    #[test]
    fn find_foreground_cgroup_matches_active_pid() {
        let a = make_proc(100, Some("user.slice/app-A.slice"));
        let b = make_proc(200, Some("user.slice/app-B.slice"));
        let procs = [&a, &b];
        assert_eq!(
            find_foreground_cgroup(&procs, Some(Pid(100))),
            Some("user.slice/app-A.slice")
        );
    }

    #[test]
    fn find_foreground_cgroup_none_when_no_active_pid() {
        let a = make_proc(100, Some("user.slice/app-A.slice"));
        assert!(find_foreground_cgroup(&[&a], None).is_none());
    }

    #[test]
    fn find_foreground_cgroup_none_when_pid_not_in_list() {
        let a = make_proc(100, Some("user.slice/app-A.slice"));
        assert!(find_foreground_cgroup(&[&a], Some(Pid(999))).is_none());
    }

    #[test]
    fn find_foreground_cgroup_none_when_pid_has_no_cgroup() {
        let a = make_proc(100, None);
        assert!(find_foreground_cgroup(&[&a], Some(Pid(100))).is_none());
    }

    #[test]
    fn memcap_formula_adds_512mb_headroom() {
        let rss = Kb(1_024 * 1_024); // 1 GB in KB
        let cap_bytes = (rss + Kb(512 * 1024)).bytes();
        // Should be 1.5 GB in bytes
        assert_eq!(cap_bytes, 1_610_612_736);
        assert_eq!(cap_bytes / 1024 / 1024, 1536); // 1536 MB
    }

    #[test]
    fn throttled_state_eq() {
        assert_eq!(ThrottledState::None, ThrottledState::None);
        assert_ne!(ThrottledState::WeightOnly, ThrottledState::Full);
    }

    #[test]
    fn should_force_release_false_under_max_duration() {
        assert!(!should_force_release(299, 0.0, 300, 2.0));
    }

    #[test]
    fn should_force_release_false_when_psi_active() {
        assert!(!should_force_release(600, 5.0, 300, 2.0));
    }

    #[test]
    fn should_force_release_true_when_stale_and_calm() {
        assert!(should_force_release(300, 0.0, 300, 2.0));
        assert!(should_force_release(600, 1.9, 300, 2.0));
    }
}
