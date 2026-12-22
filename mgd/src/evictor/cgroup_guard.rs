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
///
/// `kernel_members` is the PID list of the cgroup as the kernel reports it
/// (`crate::executor::cgroup_members`). `None` means it could not be read, and the
/// answer is then ALWAYS "no": production and tests share these semantics.
pub(crate) fn leaf_members_allow<'a>(
    cfg: &CompiledConfig,
    cgroup: &str,
    procs: impl IntoIterator<Item = &'a Process>,
    active_pid: Option<Pid>,
    kernel_members: Option<Vec<u32>>,
) -> bool {
    let Some(kernel) = kernel_members else {
        return false;
    };
    let procs: Vec<&Process> = procs.into_iter().collect();
    let mut seen = 0usize;
    for p in procs
        .iter()
        .filter(|p| p.cgroup_path.as_deref() == Some(cgroup))
    {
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
    let known: HashSet<u32> = procs.iter().map(|p| p.pid.0).collect();
    kernel.len() <= 4096 && kernel.iter().all(|p| known.contains(p))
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
        assert!(leaf_members_allow(
            &cfg,
            "/app/x",
            [&worker],
            None,
            Some(vec![10])
        ));
    }

    #[test]
    fn unreadable_membership_is_denied() {
        let cfg = crate::config::get();
        let worker = proc(10, "zz-expendable-worker", "/app/x");
        assert!(!leaf_members_allow(&cfg, "/app/x", [&worker], None, None));
    }

    #[test]
    fn foreground_sibling_blocks_the_leaf() {
        let cfg = crate::config::get();
        let worker = proc(10, "zz-expendable-worker", "/app/x");
        let front = proc(11, "zz-expendable-front", "/app/x");
        assert!(!leaf_members_allow(
            &cfg,
            "/app/x",
            [&worker, &front],
            Some(Pid(11)),
            Some(vec![10, 11])
        ));
    }

    #[test]
    fn unreported_or_missing_member_blocks_the_leaf() {
        let cfg = crate::config::get();
        let worker = proc(10, "zz-expendable-worker", "/app/x");
        assert!(!leaf_members_allow(
            &cfg,
            "/app/x",
            [&worker],
            None,
            Some(vec![10, 99])
        ));
        assert!(!leaf_members_allow(
            &cfg,
            "/app/other",
            [&worker],
            None,
            Some(vec![10])
        ));
    }

    #[test]
    fn protected_sibling_blocks_the_leaf() {
        // A name the shipped config protects or ranks as critical (<20).
        let cfg = crate::config::get();
        let critical = ["mgd", "kswapd0"]
            .into_iter()
            .find(|n| cfg.protects(n, None) || cfg.priority_for(n, None) < 20)
            .expect("shipped config ranks mgd / kernel threads below priority 20");
        let worker = proc(10, "zz-expendable-worker", "/app/x");
        let guarded = proc(12, critical, "/app/x");
        assert!(!leaf_members_allow(
            &cfg,
            "/app/x",
            [&worker, &guarded],
            None,
            Some(vec![10, 12])
        ));
    }
}
