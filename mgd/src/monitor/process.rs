use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{LazyLock, Mutex};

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
    /// Joined /proc/PID/cmdline (NUL→space, trimmed), "" if unreadable. Used by
    /// leak_guard to group process families by exact invocation rather than by
    /// exe_basename alone (which collapses unrelated same-interpreter processes).
    pub cmdline: String,
    /// Process generation from /proc/PID/stat field 22.
    pub start: Option<u64>,
}

/// pid → (total_ticks, unix_timestamp_secs, start_ticks) from previous list_processes() call.
type CpuSample = (u64, u64, Option<u64>);
static CPU_CACHE: LazyLock<Mutex<HashMap<Pid, CpuSample>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static CLK_TCK: LazyLock<u64> =
    LazyLock::new(|| unsafe { libc::sysconf(libc::_SC_CLK_TCK).max(1) as u64 });

/// Read all user processes from /proc, excluding ourselves and system processes
pub fn list_processes() -> Vec<Process> {
    let own_pid = std::process::id();
    let Ok(entries) = fs::read_dir("/proc") else {
        return vec![];
    };

    let procs: Vec<Process> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            e.file_name()
                .to_str()?
                .parse::<u32>()
                .ok()
                .map(|pid| (pid, e.path()))
        })
        .filter(|(pid, _)| *pid != own_pid)
        .filter_map(|(pid, path)| read_process(Pid(pid), &path).ok())
        .collect();
    prune_cpu_cache(&procs);
    procs
}

fn read_process(pid: Pid, path: &Path) -> Result<Process, MgdError> {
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
    let cpu_pct = compute_cpu_pct(pid, ticks, start);

    let cmdline = fs::read(path.join("cmdline"))
        .map(|bytes| {
            bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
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

fn compute_cpu_pct(pid: Pid, ticks: Option<u64>, start: Option<u64>) -> f32 {
    let ticks = match ticks {
        Some(t) => t,
        None => return 0.0,
    };
    let now = mgd_common::util::unix_timestamp_secs();
    let mut cache = CPU_CACHE.lock().unwrap();
    let cpu_pct = if let Some(&(prev_ticks, prev_time, previous_start)) = cache.get(&pid)
        && start == previous_start
    {
        let delta_ticks = ticks.saturating_sub(prev_ticks) as f32;
        let delta_secs = now.saturating_sub(prev_time).max(1) as f32;
        (delta_ticks / *CLK_TCK as f32 / delta_secs * 100.0).min(100.0 * num_cpus())
    } else {
        0.0
    };
    cache.insert(pid, (ticks, now, start));
    cpu_pct
}

fn prune_cpu_cache(live_pids: &[Process]) {
    let live_set: HashSet<Pid> = live_pids.iter().map(|p| p.pid).collect();
    let mut cache = CPU_CACHE.lock().unwrap();
    cache.retain(|pid, _| live_set.contains(pid));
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
