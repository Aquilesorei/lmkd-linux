//! "Swap full but calm" (`[calm_swap]`, off by default).
//!
//! Swap at 95% forces Critical, which holds every frozen process. That is right when
//! memory is short; on 2026-12-22 it held 49 processes for 40 minutes with nothing
//! stalling and a third of RAM available. When enabled, a sustained calm lifts the
//! forced level and lets frozen processes go one per cycle. When disabled, the same
//! conditions are only logged.

use mgd_common::types::{Kb, Pid};

use crate::executor::registry::FrozenEntry;
use crate::monitor::meminfo::MemInfo;
use crate::pressure_state::RESUME_CALM_CYCLES;

/// Points of total RAM above `target_available_pct`. Full swap leaves no cushion:
/// in the replay, available RAM fell from 38% to 18% in 10 s.
const MARGIN_PCT: f64 = 10.0;
const MAX_PSI: f64 = 1.0;
const MAX_SWAP_IO_KBS: f64 = 1000.0;

/// Full swap, nothing stalling, RAM to spare. `need`: RAM about to be taken back.
pub(crate) fn holds(psi_some_avg10: f64, mem: &MemInfo, target_pct: f64, need: Kb) -> bool {
    crate::pressure_state::swap_exhausted(mem)
        && psi_some_avg10 < MAX_PSI
        && mem.available_kb.saturating_sub(need).0 as f64
            >= mem.total_kb.0 as f64 * (target_pct + MARGIN_PCT) / 100.0
}

/// Smallest swap first: the cheapest to bring back. Manual freezes never qualify.
pub(crate) fn resume_order(
    entries: Vec<FrozenEntry>,
    swap: &dyn Fn(Pid) -> Kb,
) -> Vec<(Kb, FrozenEntry)> {
    let mut order: Vec<_> = entries
        .into_iter()
        .filter(|e| e.meta.owner.resumable())
        .map(|e| (swap(e.pid), e))
        .collect();
    order.sort_by_key(|(kb, e)| (*kb, e.pid));
    order
}

#[derive(Debug, PartialEq)]
pub(super) enum Step {
    Quiet,
    Started,
    /// Number of cycles the rule was active.
    Ended(u32),
}

/// Consecutive calm cycles. One failed condition ends the run at once.
#[derive(Default)]
pub(super) struct Tracker {
    cycles: u32,
}

impl Tracker {
    pub(super) fn step(&mut self, holds: bool, swap_io_kbs: f64) -> Step {
        if holds && swap_io_kbs < MAX_SWAP_IO_KBS {
            self.cycles = self.cycles.saturating_add(1);
            if self.cycles == RESUME_CALM_CYCLES {
                return Step::Started;
            }
            return Step::Quiet;
        }
        let run = std::mem::take(&mut self.cycles);
        if run >= RESUME_CALM_CYCLES {
            Step::Ended(run - RESUME_CALM_CYCLES + 1)
        } else {
            Step::Quiet
        }
    }

    pub(super) fn active(&self) -> bool {
        self.cycles >= RESUME_CALM_CYCLES
    }
}

/// The log line for a transition; None when there is nothing to say.
pub(super) fn describe(
    step: &Step,
    enabled: bool,
    state: &str,
    order: &[(Kb, FrozenEntry)],
) -> Option<String> {
    match step {
        Step::Quiet => None,
        Step::Started => {
            let list: Vec<String> = order
                .iter()
                .map(|(kb, e)| format!("{}({})={:.0}MB", e.name, e.pid, kb.mib()))
                .collect();
            Some(format!(
                "{} ({state}); {} one per cycle, smallest swap first: {}",
                if enabled { "active" } else { "would activate" },
                if enabled { "resuming" } else { "would resume" },
                if list.is_empty() {
                    "nothing frozen".into()
                } else {
                    list.join(" ")
                },
            ))
        }
        Step::Ended(cycles) => Some(if enabled {
            format!("ended after {cycles} cycles ({state})")
        } else {
            format!(
                "would have ended after {cycles} cycles ({state}); would have resumed up to {}",
                order.len().min(*cycles as usize)
            )
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::registry::{FreezeMeta, Owner};

    fn mem(available: u64, swap_free: u64) -> MemInfo {
        MemInfo {
            available_kb: Kb(available),
            total_kb: Kb(1_000),
            swap_total_kb: Kb(1_000),
            swap_free_kb: Kb(swap_free),
        }
    }

    fn entry(pid: u32, owner: Owner) -> FrozenEntry {
        FrozenEntry {
            pid: Pid(pid),
            name: format!("p{pid}"),
            frozen_at: 0,
            start: 1,
            meta: FreezeMeta {
                owner,
                ..FreezeMeta::default()
            },
        }
    }

    #[test]
    fn needs_full_swap_no_stall_and_ten_points_above_the_target() {
        let ok = |psi, m: MemInfo, need| holds(psi, &m, 20.0, Kb(need));
        assert!(ok(0.99, mem(300, 50), 0));
        assert!(!ok(1.0, mem(300, 50), 0), "stall");
        assert!(!ok(0.0, mem(299, 50), 0), "RAM");
        assert!(!ok(0.0, mem(300, 51), 0), "swap below 95%");
        assert!(!ok(0.0, mem(300, 50), 1), "the resumed process counts");
    }

    #[test]
    fn starts_after_six_calm_cycles_and_ends_on_the_first_bad_one() {
        let mut t = Tracker::default();
        for _ in 1..RESUME_CALM_CYCLES {
            assert_eq!(t.step(true, 0.0), Step::Quiet);
            assert!(!t.active());
        }
        assert_eq!(t.step(true, 0.0), Step::Started);
        assert!(t.active());
        assert_eq!(t.step(true, 0.0), Step::Quiet);
        assert_eq!(t.step(true, MAX_SWAP_IO_KBS), Step::Ended(2), "swap I/O");
        assert!(!t.active());
        assert_eq!(t.step(false, 0.0), Step::Quiet, "an ended run is told once");
    }

    #[test]
    fn disabled_rule_logs_what_it_would_resume_smallest_first() {
        let entries = vec![
            entry(1, Owner::Reactive),
            entry(2, Owner::Manual),
            entry(3, Owner::Reactive),
        ];
        let order = resume_order(entries, &|pid| Kb((4 - u64::from(pid.0)) * 1024));
        let line = describe(&Step::Started, false, "swap=97%", &order).unwrap();
        assert_eq!(
            line,
            "would activate (swap=97%); would resume one per cycle, smallest swap first: p3(3)=1MB p1(1)=3MB"
        );
        let end = describe(&Step::Ended(1), false, "swap=97%", &order).unwrap();
        assert!(end.ends_with("would have resumed up to 1"), "{end}");
        assert!(describe(&Step::Quiet, false, "", &order).is_none());
    }
}
