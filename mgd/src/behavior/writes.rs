//! Registry of MGD's own `memory.reclaim` writes, keyed by the cgroup's inode.
//!
//! A write is REGISTERED before it is issued, synchronously and independent of
//! the feedback queue. That gives three guarantees the asynchronous feedback
//! worker cannot provide on its own:
//!
//! * an observation window learns about a LATER write to the same cgroup even
//!   when that write's feedback task is dropped (queue full) — B7;
//! * a telemetry sample that straddles a write is recognised as mixed and is
//!   never used as an attribution baseline — C3;
//! * the profiler can tell MGD-induced rebound from independent workload
//!   behaviour — F4.
//!
//! Bounded: at most `MAX_CGROUPS` cgroups, `MAX_MARKS` marks each, 10 minutes.
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const MAX_CGROUPS: usize = 512;
const MAX_MARKS: usize = 8;
const RETAIN: Duration = Duration::from_secs(600);
/// How long after a write its effects are still being observed (final feedback
/// observation at ~2s, plus margin).
pub const WINDOW: Duration = Duration::from_millis(3000);

#[derive(Clone, Copy, Debug)]
struct Mark {
    seq: u64,
    start: Instant,
    /// `None` while the write is still in flight.
    end: Option<Instant>,
}

static MARKS: LazyLock<Mutex<HashMap<u64, VecDeque<Mark>>>> = LazyLock::new(Default::default);
static SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub ino: u64,
    pub seq: u64,
    pub start: Instant,
    /// An earlier write to the same cgroup is still inside its observation window.
    pub prior_open: bool,
}

/// Record that a write to cgroup `ino` is about to be issued.
pub fn register(ino: u64, now: Instant) -> Ticket {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut map = MARKS.lock().unwrap();
    if map.len() >= MAX_CGROUPS && !map.contains_key(&ino) {
        map.retain(|_, v| {
            v.back()
                .is_some_and(|m| now.saturating_duration_since(m.start) < RETAIN)
        });
    }
    let marks = map.entry(ino).or_default();
    let prior_open = marks.back().is_some_and(|m| {
        m.end.is_none() || now.saturating_duration_since(m.end.unwrap_or(m.start)) < WINDOW
    });
    if marks.len() >= MAX_MARKS {
        marks.pop_front();
    }
    marks.push_back(Mark {
        seq,
        start: now,
        end: None,
    });
    Ticket {
        ino,
        seq,
        start: now,
        prior_open,
    }
}

/// The write finished (successfully or not).
pub fn finish(t: Ticket) {
    if let Some(marks) = MARKS.lock().unwrap().get_mut(&t.ino)
        && let Some(m) = marks.iter_mut().find(|m| m.seq == t.seq)
    {
        m.end = Some(Instant::now());
    }
}

/// Did another write to the same cgroup start after `t` and no later than `until`?
pub fn later_write(t: &Ticket, until: Instant) -> bool {
    MARKS
        .lock()
        .unwrap()
        .get(&t.ino)
        .is_some_and(|v| v.iter().any(|m| m.seq > t.seq && m.start <= until))
}

/// Does any write to `ino` overlap the interval `[a, b]`? (A write counts from its
/// registration until it finishes, or until `b` if still running.)
pub fn wrote_between(ino: u64, a: Instant, b: Instant) -> bool {
    MARKS
        .lock()
        .unwrap()
        .get(&ino)
        .is_some_and(|v| v.iter().any(|m| m.start <= b && m.end.unwrap_or(b) >= a))
}

#[cfg(test)]
pub fn clear_for_test(ino: u64) {
    MARKS.lock().unwrap().remove(&ino);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// B7: a later write is visible to the earlier window even though no feedback
    /// task for it exists.
    #[test]
    fn later_write_is_visible_without_any_feedback_task() {
        let ino = 9_100_001;
        clear_for_test(ino);
        let t0 = Instant::now();
        let a = register(ino, t0);
        finish(a);
        assert!(!later_write(&a, t0 + Duration::from_secs(5)));
        let b = register(ino, t0 + Duration::from_secs(1));
        assert!(b.prior_open, "second write starts inside the first window");
        assert!(later_write(&a, t0 + Duration::from_secs(2)));
        assert!(!later_write(&b, t0 + Duration::from_secs(5)));
        clear_for_test(ino);
    }

    /// C3: a sample interval that contains a write is mixed; one entirely before
    /// or after is clean.
    #[test]
    fn samples_spanning_a_write_are_mixed() {
        let ino = 9_100_002;
        clear_for_test(ino);
        let t0 = Instant::now();
        let w = register(ino, t0 + Duration::from_millis(100));
        finish(w);
        assert!(wrote_between(ino, t0, t0 + Duration::from_secs(1)));
        assert!(!wrote_between(
            ino,
            t0 + Duration::from_secs(60),
            t0 + Duration::from_secs(61)
        ));
        clear_for_test(ino);
    }

    #[test]
    fn a_replacement_cgroup_has_no_history() {
        clear_for_test(9_100_003);
        let t0 = Instant::now();
        let a = register(9_100_003, t0);
        finish(a);
        assert!(!register(9_100_004, t0).prior_open, "different inode");
        clear_for_test(9_100_003);
        clear_for_test(9_100_004);
    }
}
