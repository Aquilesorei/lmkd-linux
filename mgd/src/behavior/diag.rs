//! Lock-free counters for the reclaim-quality diagnostics (`mgctl behavior stats`).
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

macro_rules! counters {
    ($($n:ident),*) => { $(pub(crate) static $n: AtomicU64 = AtomicU64::new(0);)* };
}
counters!(
    DENY_KERNEL,
    DENY_AVOIDED,
    DENY_RETRIES,
    DENY_INVALIDATED,
    EAGAIN_TOTAL,
    EAGAIN_CONFIRMED,
    EAGAIN_NONE,
    EAGAIN_CONCURRENT,
    EAGAIN_UNMEASURED,
    SIZING_SMALL_GROUP,
    SIZING_CAPPED,
    BASE_FRESH,
    BASE_MISSING,
    BASE_AGE_MS,
    IMMINENT_HINTED,
    IMMINENT_SAMPLED,
    IMMINENT_SAMPLE_US,
    CF_ALLOWED,
    CF_REDUCED,
    CF_SKIPPED,
    CF_REQUESTED_KB,
    CF_BUDGET_KB
);

pub(crate) fn add(c: &AtomicU64, n: u64) {
    c.fetch_add(n, Relaxed);
}
pub(crate) fn snapshot() -> Value {
    let g = |c: &AtomicU64| c.load(Relaxed);
    let (fresh, missing) = (g(&BASE_FRESH), g(&BASE_MISSING));
    let total = fresh + missing;
    json!({
        "permission": {
            "kernel_denied": g(&DENY_KERNEL),
            "avoided_requests": g(&DENY_AVOIDED),
            "retries": g(&DENY_RETRIES),
            "invalidated": g(&DENY_INVALIDATED),
            "cached_targets": super::denied::entries(),
        },
        "partial_reclaim": {
            "eagain": g(&EAGAIN_TOTAL),
            "confirmed_partial": g(&EAGAIN_CONFIRMED),
            "none_observed": g(&EAGAIN_NONE),
            "unattributed_concurrent": g(&EAGAIN_CONCURRENT),
            "unmeasured": g(&EAGAIN_UNMEASURED),
            "assist_small_group_skips": g(&SIZING_SMALL_GROUP),
            "assist_size_caps": g(&SIZING_CAPPED),
        },
        // Observe mode only: what Assist WOULD have done with each request, computed
        // from a shadow copy of the learned limits. Never read by a live decision.
        "counterfactual": {
            "would_allow": g(&CF_ALLOWED),
            "would_reduce": g(&CF_REDUCED),
            "would_skip": g(&CF_SKIPPED),
            "requested_kb": g(&CF_REQUESTED_KB),
            "would_request_kb": g(&CF_BUDGET_KB),
        },
        "baseline": {
            "requests": total,
            "fresh": fresh,
            "missing": missing,
            "hit_rate": (total > 0).then(|| fresh as f64 / total as f64),
            "mean_age_ms": (fresh > 0).then(|| g(&BASE_AGE_MS) as f64 / fresh as f64),
            "imminent_hinted": g(&IMMINENT_HINTED),
            "imminent_sampled": g(&IMMINENT_SAMPLED),
            "imminent_sample_us": g(&IMMINENT_SAMPLE_US),
            "imminent_mean_sample_us": (g(&IMMINENT_SAMPLED) > 0)
                .then(|| g(&IMMINENT_SAMPLE_US) as f64 / g(&IMMINENT_SAMPLED) as f64),
        }
    })
}
