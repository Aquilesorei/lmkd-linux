//! The responder's effective pressure, shared with recovery and maintenance.
//!
//! The responder derives its level from composite scoring, hysteresis, swap I/O
//! and the exhausted-swap overrides. Recovery and maintenance used to recompute
//! "calm" from raw PSI alone and could disagree (restoring consumers during a
//! swap-driven emergency). They now require BOTH this published state and their
//! own independent headroom checks.
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

use crate::monitor::meminfo::MemInfo;
use crate::monitor::psi::PressureLevel;

/// A non-Normal level older than this is ignored (the responder polls every 5s
/// while pressured, so a stale value means it is not running its cycle).
const STALE_SECS: u64 = 30;

static LEVEL: AtomicU8 = AtomicU8::new(0);
static AT: AtomicU64 = AtomicU64::new(0);

/// Consecutive responder cycles (5s each) whose score was calm, after which frozen
/// processes may resume while hysteresis still holds the level at Elevated. The
/// planner starts no new freeze on such cycles, so the two do not fight.
/// Replayed on 195 freezes: 6 gave no refreeze within 5 min, 3 gave 6%.
pub(crate) const RESUME_CALM_CYCLES: u32 = 6;

static CALM_CYCLES: AtomicU32 = AtomicU32::new(0);

/// One resume allowed by the calm-swap rule, granted by each responder cycle while
/// the rule is enabled and active.
static CALM_SWAP_SLOT: AtomicBool = AtomicBool::new(false);

/// `calm_cycles`: how many cycles in a row, this one included, had a calm score.
/// `calm_swap`: this cycle lifted the level that full swap would have forced.
pub(crate) fn publish(level: PressureLevel, calm_cycles: u32, calm_swap: bool) {
    CALM_SWAP_SLOT.store(
        calm_swap && level <= PressureLevel::Elevated,
        Ordering::Relaxed,
    );
    CALM_CYCLES.store(calm_cycles, Ordering::Relaxed);
    LEVEL.store(level as u8, Ordering::Relaxed);
    AT.store(mgd_common::util::boottime_secs(), Ordering::Relaxed);
}

static LAST_ACTION: AtomicU64 = AtomicU64::new(0);
/// How long after an intervention its effect still contaminates pressure samples.
pub(crate) const TAINT_SECS: u64 = 60;

/// The responder (or any actor) is intervening NOW: freezes, kills, spike victims,
/// reclaim. Calibration must not learn from pressure it is treating.
pub(crate) fn note_intervention() {
    LAST_ACTION.store(mgd_common::util::boottime_secs(), Ordering::Relaxed);
}

/// Was there an intervention (noted here, or a gated feature firing, or a throttle
/// still owned) within the taint window?
pub(crate) fn recently_intervened() -> bool {
    let now = mgd_common::util::boottime_secs();
    let g = crate::evictor::feature_gates();
    let (reclaim, _) = crate::maintenance::reclaim_gate();
    [
        LAST_ACTION.load(Ordering::Relaxed),
        g.last_zram_compact,
        g.last_cache_drop,
        g.last_early_reclaim,
        g.last_idle_reclaim,
        reclaim,
    ]
    .into_iter()
    .any(|t| t != 0 && now.saturating_sub(t) < TAINT_SECS)
        || crate::throttle::any_owned()
}

/// Pure: may recovery/maintenance act, given the published state?
fn calm_with(level: u8, published_at: u64, now: u64) -> bool {
    level == PressureLevel::Normal as u8 || now.saturating_sub(published_at) > STALE_SECS
}

/// Pure: may frozen processes resume? Wider than [`calm_with`] at exactly Elevated,
/// once the score has stayed calm long enough. Never at High or above.
fn resume_with(level: u8, calm_cycles: u32, published_at: u64, now: u64) -> bool {
    calm_with(level, published_at, now)
        || (level == PressureLevel::Elevated as u8 && calm_cycles >= RESUME_CALM_CYCLES)
}

/// Consume the resume granted by the last responder cycle, if any and still fresh.
pub(crate) fn take_calm_swap_slot() -> bool {
    CALM_SWAP_SLOT.swap(false, Ordering::Relaxed)
        && mgd_common::util::boottime_secs().saturating_sub(AT.load(Ordering::Relaxed))
            <= STALE_SECS
}

/// Pure: the published level, or Normal once it is stale / never published.
fn level_with(level: u8, published_at: u64, now: u64) -> PressureLevel {
    if now.saturating_sub(published_at) > STALE_SECS {
        return PressureLevel::Normal;
    }
    match level {
        1 => PressureLevel::Elevated,
        2 => PressureLevel::High,
        3 => PressureLevel::Critical,
        4 => PressureLevel::Emergency,
        _ => PressureLevel::Normal,
    }
}

/// The responder's effective level (Normal when not currently published).
pub(crate) fn level() -> PressureLevel {
    level_with(
        LEVEL.load(Ordering::Relaxed),
        AT.load(Ordering::Relaxed),
        mgd_common::util::boottime_secs(),
    )
}

/// True when the responder's own effective state permits restoration and
/// housekeeping. Never published yet (startup) counts as calm.
pub(crate) fn calm_for_recovery() -> bool {
    calm_with(
        LEVEL.load(Ordering::Relaxed),
        AT.load(Ordering::Relaxed),
        mgd_common::util::boottime_secs(),
    )
}

/// Swap so full that the responder forces Critical, whatever PSI says.
pub(crate) fn swap_exhausted(meminfo: &MemInfo) -> bool {
    meminfo.swap_total_kb.0 > 0 && meminfo.swap_used_pct() >= 95.0
}

/// True when frozen processes may resume (SIGCONT only: CRIU restores and
/// housekeeping need [`calm_for_recovery`]).
pub(crate) fn calm_for_resume() -> bool {
    resume_with(
        LEVEL.load(Ordering::Relaxed),
        CALM_CYCLES.load(Ordering::Relaxed),
        AT.load(Ordering::Relaxed),
        mgd_common::util::boottime_secs(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_opens_at_elevated_after_a_calm_run_and_never_above() {
        let at = |level: PressureLevel, run| resume_with(level as u8, run, 1_000, 1_001);
        assert!(at(PressureLevel::Normal, 0));
        assert!(!at(PressureLevel::Elevated, RESUME_CALM_CYCLES - 1));
        assert!(at(PressureLevel::Elevated, RESUME_CALM_CYCLES));
        for level in [
            PressureLevel::High,
            PressureLevel::Critical,
            PressureLevel::Emergency,
        ] {
            assert!(!at(level, 1_000), "{level:?}");
        }
        // Restores keep the strict gate.
        assert!(!calm_with(PressureLevel::Elevated as u8, 1_000, 1_001));
    }

    #[test]
    fn non_normal_state_blocks_until_it_goes_stale() {
        let normal = PressureLevel::Normal as u8;
        let emergency = PressureLevel::Emergency as u8;
        assert!(calm_with(normal, 1_000, 1_001));
        assert!(!calm_with(emergency, 1_000, 1_005));
        assert!(!calm_with(emergency, 1_000, 1_000 + STALE_SECS));
        assert!(calm_with(emergency, 1_000, 1_000 + STALE_SECS + 1));
    }

    #[test]
    fn level_maps_discriminants_and_ignores_stale_values() {
        assert_eq!(level_with(2, 1_000, 1_001), PressureLevel::High);
        assert_eq!(level_with(4, 1_000, 1_001), PressureLevel::Emergency);
        assert_eq!(
            level_with(4, 1_000, 1_000 + STALE_SECS + 1),
            PressureLevel::Normal
        );
        assert_eq!(level_with(9, 1_000, 1_001), PressureLevel::Normal);
    }

    #[test]
    fn exhausted_swap_is_detected_independently_of_psi() {
        use mgd_common::types::Kb;
        let m = |free| MemInfo {
            available_kb: Kb(1),
            total_kb: Kb(100),
            swap_free_kb: Kb(free),
            swap_total_kb: Kb(1000),
        };
        assert!(swap_exhausted(&m(40)));
        assert!(!swap_exhausted(&m(500)));
    }
}
