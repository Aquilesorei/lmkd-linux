use super::reclaim_worker::Stop;

/// Fails CLOSED: an unreadable directory or entry means leaf-ness is unknown, and
/// a cgroup-wide write on an unknown (possibly parent) cgroup is never attempted.
fn is_cgroup_leaf(cgroup_path: &str) -> bool {
    let sysfs_dir = crate::throttle::cgroup_sysfs_path(cgroup_path, "");
    let Ok(entries) = std::fs::read_dir(&sysfs_dir) else {
        return false;
    };
    for entry in entries {
        match entry.and_then(|e| e.file_type()) {
            Ok(ft) if ft.is_dir() => return false,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    true
}

/// Swap occupancy from which mgd stops pushing memory out. Reclaim moves pages to
/// swap: on 2026-12-22 most requests were made between 80% and 94%, helping fill it.
const RECLAIM_MAX_SWAP_PCT: f64 = 80.0;

/// No swap at all is not "full": the kernel can still drop file pages.
pub(super) fn swap_leaves_room(mem: &crate::monitor::meminfo::MemInfo) -> bool {
    mem.swap_used_pct() < RECLAIM_MAX_SWAP_PCT
}

/// One step of a request: blocks until the kernel has reclaimed `bytes` or gives up.
/// The caller has just verified the leaf's members.
pub(super) fn write_step(cgroup_path: &str, bytes: u64) -> Result<(), Stop> {
    use std::io::ErrorKind;
    crate::policy::require_apply("memory.reclaim").map_err(|e| Stop::Failed(e.to_string()))?;
    if !is_cgroup_leaf(cgroup_path) {
        return Err(Stop::NotLeaf);
    }
    // Identity BEFORE the write: a refusal is only ever cached against the cgroup
    // that received it.
    let before = crate::behavior::denied::snapshot(cgroup_path);
    let path = crate::throttle::cgroup_sysfs_path(cgroup_path, "memory.reclaim");
    // Never created: a missing file means the cgroup is gone.
    let result = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, bytes.to_string().as_bytes()));
    match result {
        Ok(()) => {
            crate::behavior::denied::record_granted(cgroup_path);
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            crate::behavior::denied::record_denied(cgroup_path, before);
            Err(Stop::Refused)
        }
        Err(e) if e.kind() == ErrorKind::WouldBlock => {
            // The target is writable; any earlier refusal is stale.
            crate::behavior::denied::record_granted(cgroup_path);
            Err(Stop::Partial)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            Err(Stop::Leaf(super::cgroup_guard::Change::Vanished))
        }
        Err(e) => Err(Stop::Failed(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_reclaim_once_swap_is_eighty_percent_full() {
        use mgd_common::types::Kb;
        let room = |total, free| {
            swap_leaves_room(&crate::monitor::meminfo::MemInfo {
                available_kb: Kb(1),
                total_kb: Kb(100),
                swap_total_kb: Kb(total),
                swap_free_kb: Kb(free),
            })
        };
        assert!(room(1000, 201));
        assert!(!room(1000, 200));
        assert!(!room(1000, 0));
        assert!(room(0, 0), "no swap configured");
    }
}
