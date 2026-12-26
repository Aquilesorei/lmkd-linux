use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use mgd_common::error::MgdError;
use mgd_common::types::{Kb, Pid};

#[derive(Debug, Clone)]
pub struct Process {
    pub pid: Pid,
    pub name: String,
    /// Basename of /proc/PID/exe — untruncated, used for .desktop category lookup.
    pub exe_basename: Option<String>,
    pub rss_kb: Kb,
    pub swap_kb: Kb,
    pub oom_score: i32,
    /// Unified cgroup v2 path (e.g. `/user.slice/user-1000.slice/…`), cached to
    /// avoid re-reading `/proc/PID/cgroup` multiple times per evictor cycle.
    pub cgroup_path: Option<String>,
    /// CPU usage percent over the last sample interval (0.0 on first observation).
    pub cpu_pct: f32,
    pub majflt: u64,
    /// /proc/PID/cmdline with arguments joined by U+001F (boundaries preserved), "" if unreadable. Used by
    /// leak_guard to group process families by exact invocation rather than by
    /// exe_basename alone (which collapses unrelated same-interpreter processes).
    pub cmdline: String,
    /// Process generation from /proc/PID/stat field 22.
    pub start: Option<u64>,
}

/// Who is sampling. Each mutating observer keeps its OWN CPU baseline, so one
/// observer's scan can never consume the interval another is measuring (F1).
/// `Diagnostic` (IPC) is read-only: it compares against the responder's baseline
/// without moving it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Observer {
    Responder,
    IdleReclaim,
    Maintenance,
    Diagnostic,
}

/// (observer, pid) → (total_ticks, monotonic instant, start_ticks) of the last sample.
type CpuSample = (u64, Instant, Option<u64>);
static CPU_CACHE: LazyLock<Mutex<HashMap<(Observer, Pid), CpuSample>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Shorter than this and the percentage is noise: keep the old baseline so the
/// next sample covers a longer, meaningful interval.
const MIN_CPU_INTERVAL: Duration = Duration::from_millis(500);

static CLK_TCK: LazyLock<u64> =
    LazyLock::new(|| unsafe { libc::sysconf(libc::_SC_CLK_TCK).max(1) as u64 });

pub fn clk_tck() -> u64 {
    *CLK_TCK
}

/// Read all user processes from /proc, excluding ourselves and system processes.
/// Samples CPU against the responder's baseline.
pub fn list_processes() -> Vec<Process> {
    list_processes_as(Observer::Responder)
}

thread_local! {
    static SCAN_COMPLETE: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}
/// Did the last `list_processes*` call on THIS thread enumerate /proc without an
/// error? A directory that cannot be read, or an entry that fails mid-walk, makes
/// absence unverifiable. (A process exiting mid-read is normal and not an error.)
pub fn last_scan_complete() -> bool {
    SCAN_COMPLETE.with(|c| c.get())
}

/// As [`list_processes`], measuring CPU against `who`'s own baseline.
pub fn list_processes_as(who: Observer) -> Vec<Process> {
    let own_pid = std::process::id();
    SCAN_COMPLETE.with(|c| c.set(true));
    let Ok(entries) = fs::read_dir("/proc") else {
        SCAN_COMPLETE.with(|c| c.set(false));
        return vec![];
    };

    let procs: Vec<Process> = entries
        .filter_map(|e| {
            if e.is_err() {
                SCAN_COMPLETE.with(|c| c.set(false));
            }
            e.ok()
        })
        .filter_map(|e| {
            e.file_name()
                .to_str()?
                .parse::<u32>()
                .ok()
                .map(|pid| (pid, e.path()))
        })
        .filter(|(pid, _)| *pid != own_pid)
        .filter_map(|(pid, path)| read_process(Pid(pid), &path, who).ok())
        .collect();
    if who != Observer::Diagnostic {
        prune_cpu_cache(who, &procs);
    }
    procs
}

fn read_process(pid: Pid, path: &Path, who: Observer) -> Result<Process, MgdError> {
    let our_uid = mgd_common::util::current_uid();
    let meta = fs::metadata(path)?;
    if meta.uid() != our_uid {
        return Err(
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "not owned by user").into(),
        );
    }

    let cgroup_content = fs::read_to_string(path.join("cgroup"))?;
    if !mgd_common::process::is_cgroup_in_user_slice(&cgroup_content) {
        return Err(std::io::Error::other("not in user cgroup").into());
    }

    let mut cgroup_path = None;
    for line in cgroup_content.lines() {
        if let Some(p) = line.strip_prefix("0::") {
            let p = p.trim();
            if p != "/" {
                cgroup_path = Some(p.to_string());
                break;
            }
        }
    }

    let status = fs::read_to_string(path.join("status"))?;

    let name = parse_status_field(&status, "Name:")
        .unwrap_or("unknown")
        .to_string();

    let rss_kb = Kb(parse_status_kb(&status, "VmRSS:").unwrap_or(0));

    let swap_kb = Kb(parse_status_kb(&status, "VmSwap:").unwrap_or(0));

    let oom_score = fs::read_to_string(path.join("oom_score"))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(0);

    let exe_basename = fs::read_link(path.join("exe"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .and_then(normalize_exe_basename);

    let (ticks, majflt, start) = mgd_common::process::stat_identity(pid.0);
    let cpu_pct = compute_cpu_pct(who, pid, ticks, start);

    let cmdline = fs::read(path.join("cmdline"))
        .map(|bytes| {
            bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect::<Vec<_>>()
                // Unit separator, not a space: argument boundaries stay visible
                // ("a b" as one argument differs from "a" "b"). Bounded below.
                .join("\u{1f}")
        })
        .unwrap_or_default();

    Ok(Process {
        pid,
        name,
        exe_basename,
        rss_kb,
        swap_kb,
        oom_score,
        cgroup_path,
        cpu_pct,
        majflt,
        start,
        cmdline,
    })
}

fn normalize_exe_basename(name: String) -> Option<String> {
    let name = name.strip_suffix(" (deleted)").unwrap_or(&name);
    (!name.is_empty()).then(|| name.to_owned())
}

/// Pure: CPU% from a previous sample. `None` when the interval is too short or
/// the process generation changed (no usable baseline).
fn cpu_pct_between(
    prev: (u64, Instant, Option<u64>),
    ticks: u64,
    now: Instant,
    start: Option<u64>,
    clk_tck: u64,
    cpus: f32,
) -> Option<f32> {
    let (prev_ticks, prev_time, prev_start) = prev;
    if start != prev_start {
        return None;
    }
    let elapsed = now.saturating_duration_since(prev_time);
    if elapsed < MIN_CPU_INTERVAL {
        return None;
    }
    let delta = ticks.saturating_sub(prev_ticks) as f32;
    Some((delta / clk_tck as f32 / elapsed.as_secs_f32() * 100.0).min(100.0 * cpus))
}

fn compute_cpu_pct(who: Observer, pid: Pid, ticks: Option<u64>, start: Option<u64>) -> f32 {
    let Some(ticks) = ticks else {
        return 0.0;
    };
    let now = Instant::now();
    let mut cache = CPU_CACHE.lock().unwrap();
    // Diagnostics read the responder's baseline and never write.
    let owner = if who == Observer::Diagnostic {
        Observer::Responder
    } else {
        who
    };
    let prev = cache.get(&(owner, pid)).copied();
    let pct = prev.and_then(|p| cpu_pct_between(p, ticks, now, start, *CLK_TCK, num_cpus()));
    let generation_changed = prev.is_some_and(|p| p.2 != start);
    if who != Observer::Diagnostic && (pct.is_some() || prev.is_none() || generation_changed) {
        cache.insert((who, pid), (ticks, now, start));
    }
    pct.unwrap_or(0.0)
}

fn prune_cpu_cache(who: Observer, live: &[Process]) {
    let live_set: HashSet<Pid> = live.iter().map(|p| p.pid).collect();
    let mut cache = CPU_CACHE.lock().unwrap();
    cache.retain(|(o, pid), _| *o != who || live_set.contains(pid));
}

fn num_cpus() -> f32 {
    unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN).max(1) as f32 }
}

fn parse_status_field<'a>(status: &'a str, field: &str) -> Option<&'a str> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .map(str::trim)
}

/// Swap held by one process now (0 when unreadable).
pub fn swap_of(pid: Pid) -> Kb {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    Kb(parse_status_kb(&status, "VmSwap:").unwrap_or(0))
}

fn parse_status_kb(status: &str, field: &str) -> Option<u64> {
    status
        .lines()
        .find(|l| l.starts_with(field))?
        .split_whitespace()
        .nth(1)?
        .parse::<u64>()
        .ok()
}

#[cfg(test)]
mod deleted_executable_tests {
    use super::normalize_exe_basename;
    #[test]
    fn deleted_executable_keeps_stable_identity() {
        assert_eq!(
            normalize_exe_basename("editor (deleted)".into()).as_deref(),
            Some("editor")
        );
        assert_eq!(normalize_exe_basename(" (deleted)".into()), None);
    }
}

#[cfg(test)]
mod cpu_sampling_tests {
    use super::*;

    fn at(base: Instant, ms: u64) -> Instant {
        base + Duration::from_millis(ms)
    }

    /// F1: the percentage uses monotonic fractional time, not whole seconds.
    #[test]
    fn cpu_uses_fractional_elapsed_time() {
        let t0 = Instant::now();
        // 50 ticks @100Hz = 0.5 CPU-seconds over 1.5s ≈ 33.3%.
        let pct = cpu_pct_between((0, t0, Some(1)), 50, at(t0, 1500), Some(1), 100, 8.0).unwrap();
        assert!((pct - 33.3).abs() < 0.2, "{pct}");
    }

    /// F1: too short an interval or a new generation gives no figure.
    #[test]
    fn short_interval_or_new_generation_has_no_sample() {
        let t0 = Instant::now();
        assert!(cpu_pct_between((0, t0, Some(1)), 50, at(t0, 100), Some(1), 100, 8.0).is_none());
        assert!(cpu_pct_between((0, t0, Some(1)), 50, at(t0, 2000), Some(2), 100, 8.0).is_none());
    }

    /// F1: a diagnostic scan neither writes the baseline nor reads another's.
    #[test]
    fn diagnostic_scans_do_not_move_any_baseline() {
        let pid = Pid(4_100_001);
        compute_cpu_pct(Observer::Maintenance, pid, Some(10), Some(7));
        let before = CPU_CACHE
            .lock()
            .unwrap()
            .get(&(Observer::Maintenance, pid))
            .copied();
        compute_cpu_pct(Observer::Diagnostic, pid, Some(999), Some(7));
        compute_cpu_pct(Observer::Responder, pid, Some(500), Some(7));
        let after = CPU_CACHE
            .lock()
            .unwrap()
            .get(&(Observer::Maintenance, pid))
            .copied();
        assert_eq!(before, after);
        assert!(
            !CPU_CACHE
                .lock()
                .unwrap()
                .contains_key(&(Observer::Diagnostic, pid))
        );
        CPU_CACHE.lock().unwrap().retain(|(_, p), _| *p != pid);
    }
}
