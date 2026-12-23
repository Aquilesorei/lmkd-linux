use crate::config::CompiledConfig;
use crate::monitor::process::Process;
use mgd_common::types::{Kb, Pid};
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{LazyLock, Mutex};

/// A cgroup control file MGD changed: the value found BEFORE the first write and
/// the value left behind by MGD's last write.
struct Control {
    orig: String,
    written: String,
}

/// Everything MGD currently owns on one cgroup, bound to the directory's inode so
/// a cgroup recreated at the same path is never "restored" with stale values.
struct Owned {
    ino: u64,
    controls: HashMap<&'static str, Control>,
}

/// Process-wide ownership ledger shared by every CPU/memory controller (regular
/// throttling, spike throttling, memory caps) so one cannot clobber another's
/// record, and each restore returns the USER's value, not an assumed default.
static OWNED: LazyLock<Mutex<HashMap<String, Owned>>> = LazyLock::new(Default::default);

/// Does MGD currently hold any cgroup control it must still restore?
pub(crate) fn any_owned() -> bool {
    !OWNED.lock().unwrap().is_empty()
}

fn read_attr(cgroup: &str, attr: &str) -> Option<String> {
    std::fs::read_to_string(cgroup_sysfs_path(cgroup, attr))
        .ok()
        .map(|s| s.trim().to_owned())
}

fn dir_ino(cgroup: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(cgroup_sysfs_path(cgroup, ""))
        .ok()
        .map(|m| m.ino())
}

/// Write `value` to `attr`, recording the original on first touch. The recorded
/// "written" value is read back, since the kernel normalizes some values (for
/// example `memory.max` is rounded to whole pages).
fn write_owned(cgroup: &str, attr: &'static str, value: &str, what: &str) -> io::Result<()> {
    crate::policy::require_apply(what)?;
    let ino = dir_ino(cgroup)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "cgroup not found"))?;
    let mut map = OWNED.lock().unwrap();
    let owned = map.entry(cgroup.to_owned()).or_insert_with(|| Owned {
        ino,
        controls: HashMap::new(),
    });
    if owned.ino != ino {
        *owned = Owned {
            ino,
            controls: HashMap::new(),
        };
    }
    let fresh = !owned.controls.contains_key(attr);
    if !fresh {
        // A second MGD write never silently adopts someone else's change: when the
        // control no longer holds what MGD last wrote, the old claim is released and
        // the value found now becomes the baseline to give back.
        match read_attr(cgroup, attr) {
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "control not readable",
                ));
            }
            Some(cur) => {
                if let Some(c) = owned.controls.get_mut(attr)
                    && !still_ours(Some(&cur), &c.written)
                {
                    c.orig = cur;
                    c.written = String::new();
                }
            }
        }
    }
    if fresh {
        let orig = read_attr(cgroup, attr)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "control not readable"))?;
        owned.controls.insert(
            attr,
            Control {
                orig,
                written: String::new(),
            },
        );
    }
    if let Err(e) = std::fs::write(cgroup_sysfs_path(cgroup, attr), value) {
        if fresh {
            owned.controls.remove(attr); // nothing was changed: nothing to restore
        }
        if owned.controls.is_empty() {
            map.remove(cgroup);
        }
        return Err(e);
    }
    let now = read_attr(cgroup, attr).unwrap_or_else(|| value.trim().to_owned());
    if let Some(c) = owned.controls.get_mut(attr) {
        c.written = now;
    }
    Ok(())
}

/// Give back the listed controls of `cgroup` — each only while it still holds the
/// value MGD wrote (a user's later change is theirs). True when nothing of those
/// remains pending, so callers keep their record after a failed restore.
fn restore_owned(cgroup: &str, attrs: &[&str]) -> bool {
    let mut map = OWNED.lock().unwrap();
    let Some(owned) = map.get_mut(cgroup) else {
        return true;
    };
    if dir_ino(cgroup) != Some(owned.ino) {
        map.remove(cgroup); // gone or replaced: the recorded values are meaningless
        return true;
    }
    let mut complete = true;
    owned.controls.retain(|attr, c| {
        if !attrs.contains(attr) {
            return true;
        }
        match read_attr(cgroup, attr) {
            cur if still_ours(cur.as_deref(), &c.written) => {
                if std::fs::write(cgroup_sysfs_path(cgroup, attr), &c.orig).is_ok() {
                    false
                } else {
                    complete = false;
                    true
                }
            }
            // A transient read failure is not a replacement: keep the claim, retry.
            None => {
                complete = false;
                true
            }
            Some(_) => false, // changed by someone else: not ours any more
        }
    });
    if owned.controls.is_empty() {
        map.remove(cgroup);
    }
    complete
}

/// Give back EVERY control MGD still owns (CPU and memory), whichever controller
/// recorded it. The last line of defence at shutdown: it covers records whose
/// owner thread already exited, panicked or was abandoned at its join deadline.
/// Returns the number of cgroups whose restore is still pending.
pub(crate) fn restore_every_owned() -> usize {
    let paths: Vec<String> = OWNED.lock().unwrap().keys().cloned().collect();
    paths
        .iter()
        .filter(|p| !restore_owned(p, &["cpu.weight", "cpu.max", "memory.max"]))
        .count()
}

/// The cap for a cgroup: its real usage (or the selected RSS if larger) plus
/// 512 MiB of headroom.
fn memcap_bytes(usage: u64, selected_rss: u64) -> u64 {
    usage.max(selected_rss) + 512 * 1024 * 1024
}

/// A cap is only ever applied when it tightens: an existing numeric limit at or
/// below it is left alone (`max`/unreadable counts as unlimited).
fn cap_tightens(existing: Option<u64>, cap: u64) -> bool {
    existing.is_none_or(|e| e > cap)
}

/// MGD may put the original back only while the control still holds exactly what
/// MGD wrote: anything else is a later change by the user/another tool.
fn still_ours(current: Option<&str>, written: &str) -> bool {
    current == Some(written)
}

/// Lower only `cpu.weight` (spike throttling), remembering the original.
pub(crate) fn throttle_cpu_weight(cgroup: &str, weight: u32) -> io::Result<()> {
    write_owned(
        cgroup,
        "cpu.weight",
        &weight.to_string(),
        "cpu.weight write",
    )
}

/// Give back only `cpu.weight`.
pub(crate) fn restore_cpu_weight(cgroup: &str) -> bool {
    restore_owned(cgroup, &["cpu.weight"])
}

/// Explicit throttle exclusions (`[throttle] exclude`), shared by every CPU
/// controller so spike throttling honours them too.
pub(crate) fn throttle_excluded(cfg: &CompiledConfig, p: &Process) -> bool {
    let name = p.exe_basename.as_deref().unwrap_or(&p.name);
    cfg.throttle_exclude.iter().any(|re| {
        re.is_match(name)
            || mgd_common::settings::matches_process(re, &p.name, p.exe_basename.as_deref())
    })
}

/// May CPU limits be applied to this process at all? Never to explicitly
/// protected or critical-tier (priority < 20) processes, nor to excluded ones.
pub(crate) fn cpu_throttle_allowed(cfg: &CompiledConfig, p: &Process) -> bool {
    !cfg.protects(&p.name, p.exe_basename.as_deref())
        && crate::engine::decision::get_priority(&p.name, p.exe_basename.as_deref(), cfg) >= 20
        && !throttle_excluded(cfg, p)
}

const CPU_ATTRS: [&str; 2] = ["cpu.weight", "cpu.max"];

/// Lower `cpu.weight` (and optionally cap `cpu.max`), remembering the originals.
pub(crate) fn throttle_cpu(cgroup: &str, weight: u32, cap: Option<&str>) -> io::Result<()> {
    write_owned(
        cgroup,
        "cpu.weight",
        &weight.to_string(),
        "cpu.weight write",
    )?;
    match cap {
        Some(max) => write_owned(cgroup, "cpu.max", max, "cpu.max write"),
        // A weight-only level must not leave an earlier cap behind.
        None => {
            if restore_owned(cgroup, &["cpu.max"]) {
                Ok(())
            } else {
                Err(io::Error::other("cpu.max restore pending"))
            }
        }
    }
}

/// Return the CPU controls MGD changed on `cgroup` to what they were.
pub(crate) fn restore_cpu(cgroup: &str) -> bool {
    restore_owned(cgroup, &CPU_ATTRS)
}

/// What a restore actually did (a no-op is not a restore).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CpuRestore {
    NothingOwned,
    Restored,
    Pending,
}

pub(crate) fn restore_cpu_status(cgroup: &str) -> CpuRestore {
    let owned = OWNED
        .lock()
        .unwrap()
        .get(cgroup)
        .is_some_and(|o| CPU_ATTRS.iter().any(|a| o.controls.contains_key(a)));
    if !owned {
        return CpuRestore::NothingOwned;
    }
    if restore_owned(cgroup, &CPU_ATTRS) {
        EXTERNAL_RESTORES.lock().unwrap().push(cgroup.to_owned());
        CpuRestore::Restored
    } else {
        CpuRestore::Pending
    }
}

/// Cgroups restored outside the controller's own tick; the manager drops its cached
/// state for them so a later identical target is written again instead of skipped.
static EXTERNAL_RESTORES: LazyLock<Mutex<Vec<String>>> = LazyLock::new(Default::default);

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
        for cg in std::mem::take(&mut *EXTERNAL_RESTORES.lock().unwrap()) {
            self.states.remove(&cg);
            self.tracker.remove(&cg);
        }
        if !active {
            // A failed restore keeps its record (retried next cycle / at shutdown).
            self.states.retain(|path, _| !restore_cpu(path));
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
        // A throttled group that left the plan (frozen, exited) must not keep its
        // limits: restore it, and keep the record only if that failed.
        self.states
            .retain(|p, _| active_cgroups.contains(p.as_str()) || !restore_cpu(p));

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

            if Some(cgroup_path) == foreground_cgroup || crate::app_recovery::fg_cgroup(cgroup_path)
            {
                if current != ThrottledState::None && restore_cpu(cgroup_path) {
                    set_entry(entry, ThrottledState::None);
                    mgd_common::sync_print!(
                        "[throttle] Restored foreground cgroup {} to its original CPU limits",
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
                if current != ThrottledState::None && restore_cpu(cgroup_path) {
                    set_entry(entry, ThrottledState::None);
                    mgd_common::sync_print!(
                        "[throttle] Restored background cgroup {} to its original CPU limits (priority < 60)",
                        cgroup_path
                    );
                }
                self.tracker.remove(cgroup_path);
                continue;
            }

            let excluded =
                !exclude.is_empty() && processes.iter().any(|p| throttle_excluded(cfg, p));
            if excluded {
                if current != ThrottledState::None && restore_cpu(cgroup_path) {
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
                // The recorded state follows what was actually achieved: a failed or
                // partial write is never recorded as applied (its originals stay
                // owned, so a later restore still returns them).
                let applied = match target {
                    ThrottledState::None => {
                        let done = restore_cpu(cgroup_path);
                        if done && force_release {
                            mgd_common::sync_print!(
                                "[throttle] Force-released cgroup {} — throttled {}s with no active stall (psi={:.1}%)",
                                cgroup_path,
                                background_duration,
                                psi_some_avg10
                            );
                        } else if done {
                            mgd_common::sync_print!(
                                "[throttle] Unthrottled cgroup {}",
                                cgroup_path
                            );
                        }
                        done
                    }
                    ThrottledState::WeightOnly => {
                        let done = throttle_cpu(cgroup_path, 1, None).is_ok();
                        if done {
                            mgd_common::sync_print!(
                                "[throttle] Set weight=1 for background cgroup {} (e.g. {})",
                                cgroup_path,
                                debug_name
                            );
                        }
                        done
                    }
                    ThrottledState::Full => {
                        let done = throttle_cpu(cgroup_path, 1, Some("50000 100000")).is_ok();
                        if done {
                            mgd_common::sync_print!(
                                "[throttle] Capped CPU & weight=1 for low-priority cgroup {} (e.g. {})",
                                cgroup_path,
                                debug_name
                            );
                        }
                        done
                    }
                };
                if applied {
                    set_entry(entry, target);
                }
            }
        }
    }

    /// Restore all throttled cgroups to default CPU shares. Called on daemon shutdown.
    pub(crate) fn restore_all(&mut self) {
        self.states.retain(|path, _| !restore_cpu(path));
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

// Low-level writers. Controllers go through `throttle_cpu`/`write_owned` (which
// remember originals); these stay for the policy-gate tests.
#[cfg_attr(not(test), allow(dead_code))]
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

#[cfg_attr(not(test), allow(dead_code))]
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
            if Some(cgroup_path) == foreground_cgroup
                || crate::app_recovery::fg_cgroup(cgroup_path)
                || *min_priority < 60
            {
                // Drop the record only once the user's limit is back in place.
                if self.capped.contains_key(cgroup_path) && restore_memory(cgroup_path) {
                    self.capped.remove(cgroup_path);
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

            // Cap = max(actual cgroup usage, selected-process RSS) + 512 MB. The
            // cgroup's own accounting is authoritative: process RSS alone can sit
            // below real usage (page cache, shmem, kernel memory) and would put the
            // cap under it. Unknown usage means no cap.
            let Some(usage) =
                read_attr(cgroup_path, "memory.current").and_then(|v| v.parse::<u64>().ok())
            else {
                continue;
            };
            let cap_bytes = memcap_bytes(usage, total_rss.bytes());
            // Never loosen a stricter limit the user (or a unit file) already set.
            let existing = read_attr(cgroup_path, "memory.max").and_then(|v| v.parse::<u64>().ok());
            if !cap_tightens(existing, cap_bytes) {
                continue;
            }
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
        // A cap whose restore failed stays recorded for the next attempt.
        self.capped.retain(|path, _| !restore_memory(path));
        self.tracker.clear();
    }
}

/// Put back the `memory.max` MGD replaced (only while it still holds MGD's cap).
fn restore_memory(path: &str) -> bool {
    let done = restore_owned(path, &["memory.max"]);
    if done {
        mgd_common::sync_print!("[memcap] Restored memory.max for cgroup {}", path);
    }
    done
}

fn write_memory_max(cgroup_path: &str, bytes: u64) -> Result<(), std::io::Error> {
    write_owned(
        cgroup_path,
        "memory.max",
        &format!("{bytes}\n"),
        "memory.max write",
    )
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

    /// E6: the cap follows the cgroup's real usage, never below it.
    #[test]
    fn memcap_uses_the_larger_of_usage_and_rss() {
        let gib = 1024 * 1024 * 1024u64;
        assert_eq!(memcap_bytes(2 * gib, gib), 2 * gib + 512 * 1024 * 1024);
        assert_eq!(memcap_bytes(gib, 2 * gib), 2 * gib + 512 * 1024 * 1024);
        assert!(
            memcap_bytes(3 * gib, 0) > 3 * gib,
            "never under current usage"
        );
    }

    /// E6: an existing stricter (or equal) limit is never loosened.
    #[test]
    fn cap_never_loosens_an_existing_limit() {
        assert!(
            cap_tightens(None, 100),
            "unlimited/unreadable may be capped"
        );
        assert!(cap_tightens(Some(200), 100));
        assert!(!cap_tightens(Some(100), 100));
        assert!(!cap_tightens(Some(50), 100));
    }

    /// E6: a value changed after MGD wrote it is not MGD's to restore.
    #[test]
    fn restore_only_while_the_value_is_still_ours() {
        assert!(still_ours(Some("1"), "1"));
        assert!(!still_ours(Some("100"), "1"), "user changed it afterwards");
        assert!(!still_ours(None, "1"), "control vanished");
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
