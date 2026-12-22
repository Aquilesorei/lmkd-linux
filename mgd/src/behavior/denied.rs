//! Bounded negative cache for cgroups whose `memory.reclaim` the kernel refused.
//!
//! Advisory only: the kernel write stays authoritative. A cached refusal merely
//! skips attempts (and the feedback preparation around them) until the next
//! retry step, and is dropped as soon as the cgroup identity or the permission
//! bits of `memory.reclaim` change. No privilege is requested or used.
use std::{
    collections::HashMap,
    os::unix::fs::MetadataExt,
    sync::{LazyLock, Mutex, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};

/// Retry delays after the 1st, 2nd, and every later refusal.
const STEPS: [u64; 3] = [300, 1800, 3600];
const MAX_ENTRIES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Identity {
    dir_ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}
struct Entry {
    id: Identity,
    failures: u32,
    retry_at: Instant,
}
#[derive(PartialEq, Eq, Debug)]
pub(crate) enum Verdict {
    Attempt,
    Avoid,
}
#[derive(Default)]
pub(crate) struct Cache {
    map: HashMap<String, Entry>,
}
impl Cache {
    /// `id` is the current identity of the target (None when unreadable).
    pub(crate) fn check(&mut self, path: &str, id: Option<Identity>, now: Instant) -> Verdict {
        let Some(e) = self.map.get(path) else {
            return Verdict::Attempt;
        };
        if id != Some(e.id) {
            self.map.remove(path);
            super::diag::DENY_INVALIDATED.fetch_add(1, Relaxed);
            return Verdict::Attempt;
        }
        if now < e.retry_at {
            super::diag::DENY_AVOIDED.fetch_add(1, Relaxed);
            return Verdict::Avoid;
        }
        super::diag::DENY_RETRIES.fetch_add(1, Relaxed);
        Verdict::Attempt
    }
    pub(crate) fn denied(&mut self, path: &str, id: Identity, now: Instant) {
        super::diag::DENY_KERNEL.fetch_add(1, Relaxed);
        let failures = self
            .map
            .get(path)
            .filter(|e| e.id == id)
            .map_or(1, |e| e.failures.saturating_add(1));
        if self.map.len() >= MAX_ENTRIES && !self.map.contains_key(path) {
            if let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, e)| e.retry_at)
                .map(|(k, _)| k.clone())
            {
                self.map.remove(&oldest);
            }
        }
        let step = STEPS[(failures as usize - 1).min(STEPS.len() - 1)];
        self.map.insert(
            path.to_owned(),
            Entry {
                id,
                failures,
                retry_at: now + Duration::from_secs(step),
            },
        );
    }
    pub(crate) fn granted(&mut self, path: &str) {
        self.map.remove(path);
    }
    pub(crate) fn blocked(&self, path: &str, now: Instant) -> bool {
        self.map.get(path).is_some_and(|e| now < e.retry_at)
    }
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}

static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Default::default);

fn identity(path: &str) -> Option<Identity> {
    let dir = std::fs::metadata(crate::throttle::cgroup_sysfs_path(path, "")).ok()?;
    let file =
        std::fs::metadata(crate::throttle::cgroup_sysfs_path(path, "memory.reclaim")).ok()?;
    Some(Identity {
        dir_ino: dir.ino(),
        mode: file.mode(),
        uid: file.uid(),
        gid: file.gid(),
    })
}

/// Cheap pre-write gate. `Avoid` means a recent kernel refusal is still valid.
pub(crate) fn check(path: &str) -> Verdict {
    let mut c = CACHE.lock().unwrap();
    if c.map.is_empty() {
        return Verdict::Attempt;
    }
    c.check(path, identity(path), Instant::now())
}
pub(crate) fn record_denied(path: &str) {
    if let Some(id) = identity(path) {
        CACHE.lock().unwrap().denied(path, id, Instant::now());
    }
}
pub(crate) fn record_granted(path: &str) {
    let mut c = CACHE.lock().unwrap();
    if !c.map.is_empty() {
        c.granted(path);
    }
}
/// Non-counting peek used to keep known-inaccessible targets out of sampling.
pub(crate) fn known_denied(path: &str) -> bool {
    CACHE.lock().unwrap().blocked(path, Instant::now())
}
pub(crate) fn entries() -> usize {
    CACHE.lock().unwrap().len()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(mode: u32) -> Identity {
        Identity {
            dir_ino: 7,
            mode,
            uid: 0,
            gid: 0,
        }
    }
    #[test]
    fn refusal_backs_off_5m_30m_1h_and_invalidates_on_change() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        assert_eq!(c.check("/a", Some(id(0o200)), t0), Verdict::Attempt);
        c.denied("/a", id(0o200), t0);
        let s = Duration::from_secs;
        assert_eq!(c.check("/a", Some(id(0o200)), t0 + s(299)), Verdict::Avoid);
        assert_eq!(
            c.check("/a", Some(id(0o200)), t0 + s(300)),
            Verdict::Attempt
        );
        c.denied("/a", id(0o200), t0 + s(300));
        assert_eq!(c.check("/a", Some(id(0o200)), t0 + s(2099)), Verdict::Avoid);
        c.denied("/a", id(0o200), t0 + s(2100));
        c.denied("/a", id(0o200), t0 + s(5700));
        assert_eq!(c.check("/a", Some(id(0o200)), t0 + s(9299)), Verdict::Avoid);
        assert_eq!(
            c.check("/a", Some(id(0o200)), t0 + s(9300)),
            Verdict::Attempt
        );
        // Permission bits changed: refusal dropped immediately.
        assert_eq!(c.check("/a", Some(id(0o220)), t0 + s(1)), Verdict::Attempt);
        assert_eq!(c.len(), 0);
        // Unreadable identity also invalidates.
        c.denied("/b", id(0o200), t0);
        assert_eq!(c.check("/b", None, t0 + s(1)), Verdict::Attempt);
        // Success clears.
        c.denied("/c", id(0o200), t0);
        c.granted("/c");
        assert_eq!(c.check("/c", Some(id(0o200)), t0 + s(1)), Verdict::Attempt);
    }
    #[test]
    fn cache_is_bounded() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        for i in 0..MAX_ENTRIES + 50 {
            c.denied(
                &format!("/g{i}"),
                id(0o200),
                t0 + Duration::from_secs(i as u64),
            );
        }
        assert_eq!(c.len(), MAX_ENTRIES);
        assert!(!c.blocked("/g0", t0));
    }
}
#[cfg(test)]
pub(crate) fn identity_for_test() -> Identity {
    Identity {
        dir_ino: 1,
        mode: 0o200,
        uid: 0,
        gid: 0,
    }
}
