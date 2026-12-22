pub(crate) enum ReclaimOutcome {
    Accepted,
    Skipped,
    /// Kernel refusal (or a still-valid cached one); retried on a bounded backoff.
    Denied,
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
        ReclaimOutcome::Skipped | ReclaimOutcome::Denied => Ok(false),
        ReclaimOutcome::Blocked => Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
        ReclaimOutcome::Failed(e) => Err(e),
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
    // Advisory only: skips a recently refused target without feedback work.
    // After the backoff the real write below is attempted again.
    if crate::behavior::denied::check(cgroup_path) == crate::behavior::denied::Verdict::Avoid {
        return ReclaimOutcome::Denied;
    }
    match crate::behavior::track(cgroup_path, bytes_size, source, || {
        std::fs::write(&reclaim_path, format!("{}", bytes_size))
    }) {
        Ok(()) => {
            crate::behavior::denied::record_granted(cgroup_path);
            ReclaimOutcome::Accepted
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            crate::behavior::denied::record_denied(cgroup_path);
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
