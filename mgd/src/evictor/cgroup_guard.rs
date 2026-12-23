//! Discretionary cgroup-wide operations (`memory.reclaim`) affect EVERY member of
//! the leaf, not just the process that made the cgroup a candidate. This is the
//! one eligibility check all such paths share, independent of behavior mode.
use crate::config::CompiledConfig;
use crate::monitor::process::Process;
use mgd_common::types::Pid;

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
    // The focused application's leaf is never reclaimed wholesale, even when the
    // process that made it a candidate is not itself a member.
    if crate::app_recovery::fg_cgroup(cgroup) {
        return false;
    }
    // Every kernel-reported member must be a scanned process that was seen in
    // THIS cgroup; each is then checked individually. A member that is unknown,
    // or was scanned elsewhere (it moved), cannot be shown to be eligible.
    if kernel.is_empty() || kernel.len() > 4096 {
        return false;
    }
    let by_pid: std::collections::HashMap<u32, &Process> =
        procs.iter().map(|p| (p.pid.0, *p)).collect();
    for pid in &kernel {
        let Some(p) = by_pid.get(pid) else {
            return false;
        };
        if p.cgroup_path.as_deref() != Some(cgroup) {
            return false;
        }
        if Some(p.pid) == active_pid
            || crate::app_recovery::is_fg_member(p.pid, p.start)
            || cfg.protects(&p.name, p.exe_basename.as_deref())
            || cfg.priority_for(&p.name, p.exe_basename.as_deref()) < 20
        {
            return false;
        }
    }
    remember(cgroup, kernel.iter().copied().collect());
    true
}

/// What was validated for a leaf: its directory identity and exact member set.
struct Validated {
    ino: u64,
    members: std::collections::HashSet<u32>,
}

const MAX_VALIDATED: usize = 64;
static VALIDATED: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, Validated>>,
> = std::sync::LazyLock::new(Default::default);

fn cgroup_ino(cgroup: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let procs = crate::throttle::cgroup_sysfs_path(cgroup, "cgroup.procs");
    std::fs::metadata(procs.parent()?).ok().map(|m| m.ino())
}

fn remember(cgroup: &str, members: std::collections::HashSet<u32>) {
    let Some(ino) = cgroup_ino(cgroup) else {
        return;
    };
    let mut v = VALIDATED.lock().unwrap_or_else(|e| e.into_inner());
    if v.len() >= MAX_VALIDATED && !v.contains_key(cgroup) {
        v.clear();
    }
    v.insert(cgroup.to_owned(), Validated { ino, members });
}

/// Pure write-time check: the leaf must still be the validated directory, hold no
/// member that was not validated, and contain nothing protected NOW (focus may
/// have moved since the eligibility check). `validated = None` (a caller that
/// never ran the eligibility check) still gets the protection checks.
fn recheck(
    validated: Option<&Validated>,
    ino_now: Option<u64>,
    members_now: Option<&[u32]>,
    fg_leaf: bool,
    protected: &dyn Fn(u32) -> bool,
) -> Result<(), &'static str> {
    if fg_leaf {
        return Err("focused application's leaf");
    }
    let Some(now) = members_now else {
        return Err("membership unreadable");
    };
    if let Some(v) = validated {
        if ino_now != Some(v.ino) {
            return Err("cgroup replaced since validation");
        }
        if now.iter().any(|p| !v.members.contains(p)) {
            return Err("new member since validation");
        }
    }
    if now.iter().any(|p| protected(*p)) {
        return Err("protected member");
    }
    Ok(())
}

/// Called immediately before a `memory.reclaim` write.
pub(crate) fn revalidate_before_write(cgroup: &str) -> Result<(), &'static str> {
    let validated = VALIDATED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(cgroup);
    let members = crate::executor::cgroup_members(cgroup);
    let active = crate::plugin_server::get_active_foreground_pid();
    recheck(
        validated.as_ref(),
        cgroup_ino(cgroup),
        members.as_deref(),
        crate::app_recovery::fg_cgroup(cgroup),
        &|pid| {
            Some(Pid(pid)) == active
                || crate::app_recovery::is_fg_member(
                    Pid(pid),
                    mgd_common::process::stat_identity(pid).2,
                )
        },
    )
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

    #[test]
    fn member_scanned_in_another_cgroup_blocks_the_leaf() {
        let cfg = crate::config::get();
        let worker = proc(10, "zz-expendable-worker", "/app/x");
        let moved = proc(11, "zz-expendable-moved", "/app/y");
        assert!(!leaf_members_allow(
            &cfg,
            "/app/x",
            [&worker, &moved],
            None,
            Some(vec![10, 11])
        ));
    }

    #[test]
    fn empty_kernel_membership_is_denied() {
        let cfg = crate::config::get();
        let worker = proc(10, "zz-expendable-worker", "/app/x");
        assert!(!leaf_members_allow(
            &cfg,
            "/app/x",
            [&worker],
            None,
            Some(vec![])
        ));
    }

    fn validated(ino: u64, members: &[u32]) -> Validated {
        Validated {
            ino,
            members: members.iter().copied().collect(),
        }
    }

    #[test]
    fn write_time_recheck_rejects_every_change_since_validation() {
        let v = validated(5, &[10, 11]);
        let none = |_: u32| false;
        assert_eq!(
            recheck(Some(&v), Some(5), Some(&[10, 11]), false, &none),
            Ok(())
        );
        // Subset (a member exited) is fine.
        assert_eq!(
            recheck(Some(&v), Some(5), Some(&[10]), false, &none),
            Ok(())
        );
        assert!(recheck(Some(&v), Some(6), Some(&[10, 11]), false, &none).is_err());
        assert!(recheck(Some(&v), None, Some(&[10, 11]), false, &none).is_err());
        assert!(recheck(Some(&v), Some(5), Some(&[10, 11, 12]), false, &none).is_err());
        assert!(recheck(Some(&v), Some(5), None, false, &none).is_err());
        assert!(recheck(Some(&v), Some(5), Some(&[10, 11]), true, &none).is_err());
        // Focus moved onto a member after validation.
        assert!(recheck(Some(&v), Some(5), Some(&[10, 11]), false, &|p| p == 11).is_err());
    }

    #[test]
    fn unvalidated_callers_still_get_protection_checks() {
        assert!(recheck(None, None, Some(&[1]), false, &|_| true).is_err());
        assert!(recheck(None, None, Some(&[1]), true, &|_| false).is_err());
        assert_eq!(recheck(None, None, Some(&[1]), false, &|_| false), Ok(()));
    }
}
