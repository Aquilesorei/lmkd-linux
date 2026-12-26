use super::reclaim_worker::Stop;

pub(crate) enum ReclaimOutcome {
    Accepted,
    Skipped,
    /// The kernel refused the write (EACCES/EPERM); retried on a bounded backoff.
    Denied,
    /// A still-valid cached refusal made the write unnecessary. Nothing was
    /// attempted, so it is neither an intervention nor a reason to reset timers.
    Avoided,
    /// EAGAIN: the kernel may have reclaimed some, all, or none of the request.
    Blocked,
    Failed(std::io::Error),
}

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

impl ReclaimOutcome {
    /// Writes that did kernel work (fully or partially) use a productive slot.
    pub(crate) fn is_productive(&self) -> bool {
        matches!(self, Self::Accepted | Self::Blocked)
    }
    /// Real interventions and refusals re-arm sibling idle timers; cached skips
    /// and ineligible targets do not.
    pub(crate) fn resets_idle_timers(&self) -> bool {
        matches!(self, Self::Denied | Self::Blocked)
    }
    fn is_hard_failure(&self) -> bool {
        matches!(self, Self::Denied | Self::Failed(_))
    }
}

/// Productive writes allowed per pass (the historical limit of three).
pub(crate) const MAX_PRODUCTIVE_WRITES: usize = 3;
/// Separate bound on writes that only failed, so persistent refusals cannot make
/// one pass walk an unbounded candidate list.
pub(crate) const MAX_FAILED_WRITES: usize = 6;

/// Per-pass accounting shared by every candidate loop.
#[derive(Default)]
pub(crate) struct PassBudget {
    productive: usize,
    failed: usize,
}

impl PassBudget {
    pub(crate) fn allows(&self) -> bool {
        self.productive < MAX_PRODUCTIVE_WRITES && self.failed < MAX_FAILED_WRITES
    }
    pub(crate) fn record(&mut self, outcome: &ReclaimOutcome) {
        if outcome.is_productive() {
            self.productive += 1;
        } else if outcome.is_hard_failure() {
            self.failed += 1;
        }
    }
}

/// Swap occupancy from which mgd stops pushing memory out. Reclaim moves pages to
/// swap: on 2026-12-22 most requests were made between 80% and 94%, helping fill it.
const RECLAIM_MAX_SWAP_PCT: f64 = 80.0;

/// No swap at all is not "full": the kernel can still drop file pages.
pub(super) fn swap_leaves_room(mem: &crate::monitor::meminfo::MemInfo) -> bool {
    mem.swap_used_pct() < RECLAIM_MAX_SWAP_PCT
}

pub(crate) fn reclaim_cgroup(cgroup_path: &str, bytes_size: u64) -> Result<bool, std::io::Error> {
    reclaim_from(cgroup_path, bytes_size, "post_freeze")
}
pub(super) fn reclaim_from(
    cgroup_path: &str,
    bytes_size: u64,
    source: &'static str,
) -> std::io::Result<bool> {
    match try_reclaim_cgroup(cgroup_path, bytes_size, source) {
        ReclaimOutcome::Accepted => Ok(true),
        ReclaimOutcome::Skipped | ReclaimOutcome::Denied | ReclaimOutcome::Avoided => Ok(false),
        ReclaimOutcome::Blocked => Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
        ReclaimOutcome::Failed(e) => Err(e),
    }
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

pub(crate) fn try_reclaim_cgroup(
    cgroup_path: &str,
    bytes_size: u64,
    source: &'static str,
) -> ReclaimOutcome {
    use std::io::ErrorKind;
    if let Err(e) = crate::policy::require_apply("memory.reclaim") {
        return if e.kind() == ErrorKind::WouldBlock {
            ReclaimOutcome::Blocked
        } else {
            ReclaimOutcome::Failed(e)
        };
    }
    if bytes_size == 0 {
        return ReclaimOutcome::Skipped;
    }
    if cgroup_path == "/" || cgroup_path.is_empty() {
        return ReclaimOutcome::Failed(std::io::Error::new(
            ErrorKind::PermissionDenied,
            "cannot reclaim root cgroup",
        ));
    }
    // Every reclaim path (early, post-freeze, idle) ends here. Unknown occupancy
    // declines too: a skipped reclaim costs nothing.
    if !crate::monitor::meminfo::try_read_meminfo().is_some_and(|m| swap_leaves_room(&m)) {
        return ReclaimOutcome::Skipped;
    }
    // Advisory only, and first: a recently refused target is skipped before any
    // directory enumeration. Identity is revalidated, so a repaired or replaced
    // cgroup is attempted immediately; after the backoff the write is retried.
    if crate::behavior::denied::check(cgroup_path) == crate::behavior::denied::Verdict::Avoid {
        return ReclaimOutcome::Avoided;
    }
    if !is_cgroup_leaf(cgroup_path) {
        return ReclaimOutcome::Skipped;
    }
    let reclaim_path = crate::throttle::cgroup_sysfs_path(cgroup_path, "memory.reclaim");
    if !reclaim_path.exists() {
        return ReclaimOutcome::Failed(std::io::Error::new(
            ErrorKind::NotFound,
            "cgroup memory.reclaim not found",
        ));
    }
    // The leaf may have changed since the eligibility check (focus moved, a member
    // joined, the cgroup was replaced): verify at the write boundary.
    if let Err(why) = super::cgroup_guard::revalidate_before_write(cgroup_path) {
        mgd_common::sync_print!("[reclaim] skipped {cgroup_path}: {}", why.as_str());
        return ReclaimOutcome::Skipped;
    }
    // Identity BEFORE the write: a refusal is only ever cached against the cgroup
    // that received it.
    let before = crate::behavior::denied::snapshot(cgroup_path);
    match crate::behavior::track(cgroup_path, bytes_size, source, || {
        std::fs::write(&reclaim_path, format!("{}", bytes_size))
    }) {
        Ok(()) => {
            crate::behavior::denied::record_granted(cgroup_path);
            ReclaimOutcome::Accepted
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            crate::behavior::denied::record_denied(cgroup_path, before);
            ReclaimOutcome::Denied
        }
        Err(e) if e.kind() == ErrorKind::WouldBlock => {
            // The target is writable; any earlier refusal is stale.
            crate::behavior::denied::record_granted(cgroup_path);
            ReclaimOutcome::Blocked
        }
        Err(e) => ReclaimOutcome::Failed(e),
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

    fn eagain() -> ReclaimOutcome {
        ReclaimOutcome::Blocked
    }

    /// A4: partial (EAGAIN) writes use productive slots, so 100 EAGAIN candidates
    /// cannot produce more than three writes in one pass.
    #[test]
    fn eagain_writes_consume_the_three_slot_limit() {
        let mut budget = PassBudget::default();
        let mut writes = 0;
        for _ in 0..100 {
            if !budget.allows() {
                break;
            }
            writes += 1;
            budget.record(&eagain());
        }
        assert_eq!(writes, MAX_PRODUCTIVE_WRITES);
    }

    /// A4: cached denials and ineligible targets consume no slot of either kind.
    #[test]
    fn avoided_and_skipped_targets_keep_every_slot_available() {
        let mut budget = PassBudget::default();
        for _ in 0..1000 {
            budget.record(&ReclaimOutcome::Avoided);
            budget.record(&ReclaimOutcome::Skipped);
        }
        assert!(budget.allows());
        for _ in 0..MAX_PRODUCTIVE_WRITES {
            budget.record(&ReclaimOutcome::Accepted);
        }
        assert!(!budget.allows());
    }

    /// A4: persistent hard failures are bounded by their own budget and do not
    /// spend the productive slots.
    #[test]
    fn hard_failures_have_a_separate_bound() {
        let mut budget = PassBudget::default();
        let mut attempts = 0;
        while budget.allows() {
            attempts += 1;
            budget.record(&ReclaimOutcome::Denied);
            assert!(attempts < 100, "unbounded");
        }
        assert_eq!(attempts, MAX_FAILED_WRITES);
        let mut fresh = PassBudget::default();
        for _ in 0..MAX_FAILED_WRITES - 1 {
            fresh.record(&ReclaimOutcome::Failed(std::io::Error::other("x")));
        }
        assert!(fresh.allows(), "failures leave productive capacity");
    }

    /// A1: only real interventions re-arm sibling idle timers.
    #[test]
    fn only_real_interventions_reset_idle_timers() {
        assert!(ReclaimOutcome::Denied.resets_idle_timers());
        assert!(ReclaimOutcome::Blocked.resets_idle_timers());
        assert!(!ReclaimOutcome::Avoided.resets_idle_timers());
        assert!(!ReclaimOutcome::Skipped.resets_idle_timers());
        assert!(!ReclaimOutcome::Failed(std::io::Error::other("x")).resets_idle_timers());
    }
}
