//! Discretionary cgroup-wide operations (`memory.reclaim`) affect EVERY member of
//! the leaf, not just the process that made the cgroup a candidate. This is the
//! one eligibility check all such paths share, independent of behavior mode.
use crate::config::CompiledConfig;
use crate::monitor::process::Process;
use mgd_common::types::Pid;
use std::collections::HashSet;

/// True only when every member of `cgroup` may be touched by a discretionary
/// operation: none is the foreground process, explicitly protected, or critical
/// (priority < 20), and the membership is fully known.
pub(crate) fn leaf_members_allow<'a>(
    cfg: &CompiledConfig,
    cgroup: &str,
    procs: impl IntoIterator<Item = &'a Process>,
    active_pid: Option<Pid>,
) -> bool {
    let procs: Vec<&Process> = procs.into_iter().collect();
    members_allow(cfg, cgroup, &procs, active_pid, kernel_members(cgroup))
}

/// Pure core. `kernel` is the PID list read from `cgroup.procs` (None when it
/// cannot be read — the reclaim primitive then fails closed on its own).
fn members_allow(
    cfg: &CompiledConfig,
    cgroup: &str,
    procs: &[&Process],
    active_pid: Option<Pid>,
    kernel: Option<Vec<u32>>,
) -> bool {
    let mut seen = 0usize;
    for p in procs.iter().filter(|p| p.cgroup_path.as_deref() == Some(cgroup)) {
        seen += 1;
        if Some(p.pid) == active_pid
            || cfg.protects(&p.name, p.exe_basename.as_deref())
            || cfg.priority_for(&p.name, p.exe_basename.as_deref()) < 20
        {
            return false;
        }
    }
    if seen == 0 {
        return false;
    }
    // A member the scanner did not report (another user, a helper, a process that
    // appeared after the scan) cannot be shown to be eligible.
    if let Some(pids) = kernel {
        let known: HashSet<u32> = procs.iter().map(|p| p.pid.0).collect();
        if pids.len() > 4096 || pids.iter().any(|p| !known.contains(p)) {
            return false;
        }
    }
    true
}

fn kernel_members(cgroup: &str) -> Option<Vec<u32>> {
    use std::io::Read;
    let path = crate::throttle::cgroup_sysfs_path(cgroup, "cgroup.procs");
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(1 << 20)
        .read_to_string(&mut text)
        .ok()?;
    Some(text.lines().filter_map(|l| l.trim().parse().ok()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mgd_common::types::Kb;

    fn proc(pid: u32, name: &str, cgroup: &str) -> Process {
        Process {
            pid: Pid(pid),
            name: name.into(),
            exe_basename: None,
            rss_kb: Kb(100_000),
            swap_kb: Kb(0),
            oom_score: 0,
            cgroup_path: Some(cgroup.into()),
            cpu_pct: 0.0,
            majflt: 0,
            start: Some(1),
            cmdline: String::new(),
        }
    }

    #[test]
    fn eligible_worker_alone_is_allowed() {
        let cfg = crate::config::get();
        let worker = proc(10, "zz-expendable-worker", "/app/x");
        assert!(members_allow(&cfg, "/app/x", &[&worker], None, Some(vec![10])));
    }

    #[test]
    fn foreground_sibling_blocks_the_leaf_in_every_mode() {
        let cfg = crate::config::get();
        let worker = proc(10, "zz-expendable-worker", "/app/x");
        let front = proc(11, "zz-expendable-front", "/app/x");
        assert!(!members_allow(&cfg, "/app/x", &[&worker, &front], Some(Pid(11)), None));
    }

    #[test]
    fn unreported_member_blocks_the_leaf() {
        let cfg = crate::config::get();
        let worker = proc(10, "zz-expendable-worker", "/app/x");
        assert!(!members_allow(&cfg, "/app/x", &[&worker], None, Some(vec![10, 99])));
        assert!(!members_allow(&cfg, "/app/other", &[&worker], None, None));
    }

    #[test]
    fn critical_sibling_blocks_the_leaf() {
        let cfg = crate::config::get();
        // `systemd` style critical names are configured at priority < 20.
        let critical = ["plasmashell", "kwin_wayland", "Xwayland", "sshd"]
            .into_iter()
            .map(|n| proc(12, n, "/app/x"))
            .find(|p| cfg.priority_for(&p.name, None) < 20 || cfg.protects(&p.name, None));
        let worker = proc(10, "zz-expendable-worker", "/app/x");
        if let Some(c) = critical {
            assert!(!members_allow(&cfg, "/app/x", &[&worker, &c], None, None));
        }
    }
}
