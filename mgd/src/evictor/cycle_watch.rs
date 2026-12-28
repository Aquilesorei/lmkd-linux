//! Warns when one evictor cycle runs too long: while it does, nothing reacts to
//! pressure. Waits are not part of a cycle, and neither is a system suspend
//! (`Instant` stops with it).
use std::time::{Duration, Instant};

const SLOW: Duration = Duration::from_secs(1);

/// Measures from creation to drop, so every way out of the cycle is covered.
pub(super) struct CycleWatch {
    started: Instant,
    phase: (&'static str, Instant),
    longest: (&'static str, Duration),
}

impl CycleWatch {
    pub(super) fn start(phase: &'static str) -> Self {
        let now = Instant::now();
        Self {
            started: now,
            phase: (phase, now),
            longest: (phase, Duration::ZERO),
        }
    }

    /// The current phase ends and `name` begins.
    pub(super) fn phase(&mut self, name: &'static str) {
        let now = Instant::now();
        self.close_phase(now);
        self.phase = (name, now);
    }

    fn close_phase(&mut self, now: Instant) {
        let took = now.duration_since(self.phase.1);
        if took > self.longest.1 {
            self.longest = (self.phase.0, took);
        }
    }

    /// The warning due at `now`, if any.
    fn warning(&mut self, now: Instant) -> Option<String> {
        self.close_phase(now);
        let total = now.duration_since(self.started);
        (total > SLOW).then(|| {
            format!(
                "[responder] WARNING: slow cycle: {:.2}s, longest phase {} {:.2}s",
                total.as_secs_f64(),
                self.longest.0,
                self.longest.1.as_secs_f64()
            )
        })
    }
}

impl Drop for CycleWatch {
    fn drop(&mut self) {
        if let Some(w) = self.warning(Instant::now()) {
            mgd_common::sync_eprint!("{w}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_cycle_over_one_second_warns_and_names_its_longest_phase() {
        let mut w = CycleWatch::start("scan");
        let t0 = w.started;
        assert_eq!(w.warning(t0 + SLOW), None);

        w = CycleWatch::start("scan");
        let t0 = w.started;
        w.close_phase(t0 + Duration::from_millis(300));
        w.phase = ("reclaim", t0 + Duration::from_millis(300));
        let text = w.warning(t0 + Duration::from_millis(5300)).unwrap();
        assert!(
            text.contains("5.30s, longest phase reclaim 5.00s"),
            "{text}"
        );
        w.started = Instant::now(); // nothing to report on drop
    }
}
