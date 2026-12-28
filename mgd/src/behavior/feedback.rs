//! Only a retained and attributable reduction counts as relief.
use super::telemetry::{Sample, read};
use super::{outcomes, writes};
use serde::Serialize;
use std::{
    sync::{
        OnceLock,
        mpsc::{self, SyncSender},
    },
    time::{Duration, Instant},
};
#[derive(Serialize, Debug, PartialEq, Clone, Copy, Default)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Sustained,
    Temporary,
    Ineffective,
    Adverse,
    ConcurrentReclaim,
    Disappeared,
    #[default]
    Inconclusive,
}
impl Outcome {
    /// The name it has in JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sustained => "sustained",
            Self::Temporary => "temporary",
            Self::Ineffective => "ineffective",
            Self::Adverse => "adverse",
            Self::ConcurrentReclaim => "concurrent_reclaim",
            Self::Disappeared => "disappeared",
            Self::Inconclusive => "inconclusive",
        }
    }
}
#[derive(Default, Serialize, Clone)]
pub struct Point {
    elapsed_ms: u128,
    reduction: Option<u64>,
    proactive_pages: Option<u64>,
    direct_pages: Option<u64>,
    background_pages: Option<u64>,
    pub refaults: Option<u64>,
    anon_refaults: Option<u64>,
    file_refaults: Option<u64>,
    swap_change: Option<i128>,
    swap_in: Option<u64>,
    swap_out: Option<u64>,
    zswap_in: Option<u64>,
    zswap_out: Option<u64>,
    some_us: Option<u64>,
    full_us: Option<u64>,
    cpu_us: Option<u64>,
    progress: Option<u64>,
}
impl Point {
    fn from(a: &Sample, b: &Sample) -> Self {
        let d = |k: &str| b.delta(a, k);
        Self {
            elapsed_ms: b.at.duration_since(a.at).as_millis(),
            reduction: a
                .fields
                .get("bytes")
                .zip(b.fields.get("bytes"))
                .map(|(a, b)| a.saturating_sub(*b)),
            proactive_pages: d("local_pgsteal_proactive"),
            direct_pages: d("local_pgsteal_direct"),
            background_pages: d("local_pgsteal_kswapd"),
            anon_refaults: d("workingset_refault_anon"),
            file_refaults: d("workingset_refault_file"),
            refaults: d("workingset_refault_file")
                .zip(d("workingset_refault_anon"))
                .map(|(a, b)| a.saturating_add(b)),
            swap_change: b
                .fields
                .get("swap_bytes")
                .zip(a.fields.get("swap_bytes"))
                .map(|(b, a)| *b as i128 - *a as i128),
            swap_in: d("pswpin"),
            swap_out: d("pswpout"),
            zswap_in: d("zswpin"),
            zswap_out: d("zswpout"),
            some_us: d("memory_some_us"),
            full_us: d("memory_full_us"),
            cpu_us: d("usage_usec"),
            progress: None,
        }
    }
}
#[derive(Serialize, Default)]
pub struct Record {
    pub target: Option<u64>,
    pub application: Option<String>,
    pub requested: u64,
    pub before: Option<u64>,
    pub baseline_swap_in_rate: Option<f64>,
    pub baseline_local_stall_rate: Option<f64>,
    pub operation: String,
    pub timestamp: u64,
    pub points: Vec<Point>,
    pub outcome: Outcome,
    pub reason: &'static str,
    pub attribution_reason: &'static str,
    pub attribution_confidence: &'static str,
    pub request_count: u64,
    /// Per-result request counters. A merged window keeps every request's own
    /// result: the first request's outcome must not stand in for the others.
    pub accepted_requests: u64,
    pub eagain_requests: u64,
    pub overlapping: bool,
    pub retained_bytes: Option<u64>,
    pub proactive_bytes: Option<u64>,
    pub observed_reduction: Option<u64>,
    pub sustained_relief: Option<bool>,
    pub local_harm: Option<bool>,
    pub application_benefit: Option<bool>,
    pub baseline_age_ms: Option<u128>,
    pub source: &'static str,
    /// What the kernel said: accepted | eagain | denied | failed.
    pub kernel_result: &'static str,
    /// EAGAIN only: confirmed | none_observed | unattributed_concurrent | unmeasured.
    pub partial_reclaim: Option<&'static str>,
    /// Observe mode: what Assist would have answered to each request of this window.
    pub assist: Vec<outcomes::Advice>,
    #[serde(skip)]
    pub ledger_ids: Vec<u64>,
}
/// A baseline older than this (at the START of the request) is not used. Older than
/// the previous 2s, so the sample taken in the preceding cycle remains usable; the
/// extra interval is added to the elapsed time of every rate, and any concurrent
/// reclaim in it makes the window neutral rather than credited.
const MAX_FINGERPRINT: usize = 64;
pub const BASELINE_MAX_AGE: Duration = Duration::from_secs(6);
/// Beyond this age a baseline is usable for sizing evidence (proactive counters)
/// but not for credit or blame: see `assess`.
const AGED_BASELINE_MS: u128 = 2000;

/// How completely the cgroup's membership matched the one the request was made for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Continuity {
    /// Exactly the same processes (pid + start time).
    Stable,
    /// Every original process is still there; more were added (same executable).
    Grew,
    /// An original process is gone or was replaced: ownership is not established.
    Lost,
    /// No fingerprint was available; only the representative could be checked.
    Unknown,
}

/// Compare the membership recorded at request time with the current one.
pub fn continuity(fingerprint: Option<&[(u32, u64)]>, current: &[(u32, u64)]) -> Continuity {
    let Some(before) = fingerprint else {
        return Continuity::Unknown;
    };
    let now: std::collections::HashSet<_> = current.iter().copied().collect();
    if !before.iter().all(|m| now.contains(m)) {
        Continuity::Lost
    } else if before.len() == current.len() {
        Continuity::Stable
    } else {
        Continuity::Grew
    }
}

struct Task {
    representative: Option<(u32, u64)>,
    /// Every member (pid, start) when the request was made (bounded; None = too many).
    fingerprint: Option<Vec<(u32, u64)>>,
    /// Registered BEFORE the write: later writes to the same cgroup are visible to
    /// this window even if their own feedback task is never created.
    ticket: Option<writes::Ticket>,
    membership: Option<Continuity>,
    /// Suspend or a clock step happened inside the window.
    discontinuity: bool,
    generation: u64,
    enqueued: Instant,
    path: String,
    baseline: Option<Sample>,
    record: Record,
}
static TASKS: OnceLock<Option<SyncSender<Task>>> = OnceLock::new();

pub fn init() {
    TASKS.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel(16);
        std::thread::Builder::new()
            .name("mgd-feedback".into())
            .spawn(move || run(rx))
            .ok()?;
        Some(tx)
    });
}

// Only the feedback thread reads membership. A shared scope or unknown helper
// cannot be resolved by choosing the largest process in it.
fn owner(
    path: &str,
    expected: &str,
    representative: Option<(u32, u64)>,
    fingerprint: Option<&[(u32, u64)]>,
    target: Option<u64>,
) -> Option<Continuity> {
    if target.is_none() || super::telemetry::inode(path) != target {
        return None;
    }
    use std::io::{BufRead, BufReader, Read};
    let file =
        std::fs::File::open(crate::throttle::cgroup_sysfs_path(path, "cgroup.procs")).ok()?;
    let members: Vec<Option<(u32, u64, String)>> = BufReader::new(file.take(4096))
        .lines()
        .map(|line| {
            let pid = line.ok()?.parse().ok()?;
            let (start, _, exe) = mgd_common::settings::identity(pid)?;
            Some((pid, start, exe?))
        })
        .collect();
    let current: Vec<(u32, u64)> = members
        .iter()
        .flatten()
        .map(|(pid, start, _)| (*pid, *start))
        .collect();
    (same_owner(expected, representative, members.into_iter())
        && super::telemetry::inode(path) == target)
        .then(|| continuity(fingerprint, &current))
}

fn same_owner(
    expected: &str,
    representative: Option<(u32, u64)>,
    members: impl Iterator<Item = Option<(u32, u64, String)>>,
) -> bool {
    let mut continuous = false;
    for (i, member) in members.enumerate() {
        let Some((pid, start, exe)) = member else {
            return false;
        };
        if i >= 64 || exe != expected {
            return false;
        }
        continuous |= representative == Some((pid, start));
    }
    continuous
}

impl Task {
    fn verify_owner(&mut self) {
        if let Some(id) = self.record.application.as_deref() {
            match owner(
                &self.path,
                id,
                self.representative,
                self.fingerprint.as_deref(),
                self.record.target,
            ) {
                None | Some(Continuity::Lost) => {
                    self.record.application = None;
                    self.record.attribution_reason = "membership_changed_or_unverified";
                    self.membership = Some(Continuity::Lost);
                }
                found => self.membership = found,
            }
        }
    }
    fn merge(&mut self, next: Task) {
        let r = &mut self.record;
        r.request_count = r.request_count.saturating_add(1);
        r.requested = r.requested.saturating_add(next.record.requested);
        r.accepted_requests = r
            .accepted_requests
            .saturating_add(next.record.accepted_requests);
        r.eagain_requests = r
            .eagain_requests
            .saturating_add(next.record.eagain_requests);
        r.assist.extend(next.record.assist);
        r.ledger_ids.extend(next.record.ledger_ids);
        if r.kernel_result != next.record.kernel_result {
            r.kernel_result = "mixed";
        }
        // The earliest write owns the window: any later write must be detected.
        self.ticket = match (self.ticket, next.ticket) {
            (Some(a), Some(b)) => Some(if a.seq <= b.seq { a } else { b }),
            (a, b) => a.or(b),
        };
        r.overlapping = true;
        if r.source != next.record.source {
            r.source = "multiple";
        }
        if r.application != next.record.application || self.representative != next.representative {
            r.application = None;
            r.attribution_reason = "inconsistent_ownership";
        }
        // Keep one cumulative series from the original baseline. Never
        // independently credit the later request for the same deltas.
    }
    fn due(&self) -> Instant {
        self.enqueued
            + Duration::from_millis(if self.record.points.is_empty() {
                500
            } else {
                2000
            })
    }
    fn sample(&mut self) -> bool {
        let Some(base) = self.baseline.as_ref() else {
            return true;
        };
        match read(&self.path, None) {
            Ok(b) if b.ino == base.ino => {
                if b.discontinuity_since(base) {
                    self.discontinuity = true;
                }
                let mut point = Point::from(base, &b);
                point.elapsed_ms = self.enqueued.elapsed().as_millis();
                self.record.points.push(point);
                self.record.points.len() == 2
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                self.record.reason = "read_failed";
                true
            }
            _ => {
                self.record.application = None;
                self.record.attribution_reason = "target_disappeared";
                self.record.outcome = Outcome::Disappeared;
                self.record.reason = "target_disappeared";
                true
            }
        }
    }
    fn finish(mut self) {
        if self.generation != super::GENERATION.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        self.verify_owner();
        // A later write to the same cgroup (even one whose feedback task was
        // dropped) contaminates this window; so does an earlier one still open.
        let contaminated = self
            .ticket
            .is_some_and(|t| t.prior_open || writes::later_write(&t, Instant::now()));
        let r = &mut self.record;
        if contaminated {
            r.overlapping = true;
        }
        if r.application.is_some() {
            r.attribution_confidence = match self.membership {
                Some(Continuity::Grew) => "verified_executable_membership_grew",
                _ => "verified_single_executable",
            };
        }
        if self.discontinuity {
            // Counters advanced while the monotonic clock did not (suspend, clock
            // step): no rate in this window means anything.
            r.reason = "clock_discontinuity";
            r.outcome = Outcome::Inconclusive;
            if r.kernel_result == "eagain" {
                r.partial_reclaim = Some("unmeasured");
            }
        } else if r.points.len() == 2 {
            assess(r);
        }
        if r.kernel_result == "eagain" && r.partial_reclaim.is_none() {
            r.partial_reclaim = Some("unmeasured");
        }
        super::finish(self.record, self.generation)
    }
}

// One bounded deadline queue avoids serial two-second sleeps when more than
// two independent cgroups are targeted in a cycle.
fn run(rx: mpsc::Receiver<Task>) {
    let mut pending: Vec<Task> = Vec::new();
    let mut completed = std::collections::VecDeque::<(u64, Instant)>::new();
    loop {
        let now = Instant::now();
        let wait = pending
            .iter()
            .map(Task::due)
            .min()
            .map_or(Duration::from_secs(60), |at| {
                at.saturating_duration_since(now)
            })
            .min(outcomes::wait());
        match rx.recv_timeout(wait) {
            Ok(mut t) => {
                if t.generation != super::GENERATION.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                if t.record.target.is_none() {
                    t.record.target = super::telemetry::inode(&t.path);
                }
                // EAGAIN is measured like an accepted request: the kernel may
                // have reclaimed some, all, or none of it.
                if !matches!(t.record.kernel_result, "accepted" | "eagain") {
                    t.finish();
                } else if let Some(old) = pending.iter_mut().find(|p| {
                    p.path == t.path
                        && p.generation == t.generation
                        && p.record.target == t.record.target
                }) {
                    old.merge(t);
                } else if let Some(base) = &t.baseline
                    && completed
                        .iter()
                        .any(|(ino, at)| *ino == base.ino && *at >= base.at)
                {
                    t.record.overlapping = true;
                    t.record.reason = "overlapping_baseline";
                    t.finish();
                } else if t.baseline.is_none() || pending.len() >= 16 {
                    if t.baseline.is_some() {
                        t.record.reason = "feedback_capacity";
                        super::dropped();
                    }
                    t.finish();
                } else {
                    t.verify_owner();
                    pending.push(t);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        for i in (0..pending.len()).rev() {
            if pending[i].due() <= Instant::now() && pending[i].sample() {
                let t = pending.swap_remove(i);
                if let Some(id) = t.record.target {
                    if completed.len() >= 128 {
                        completed.pop_front();
                    }
                    completed.push_back((id, Instant::now()));
                }
                t.finish();
            }
        }
        outcomes::tick();
    }
}

/// Proactive reclaim far beyond the request means other (unattributable) activity.
fn disproportion_limit(requested: u64) -> u64 {
    requested.saturating_mul(2).saturating_add(2 * 1024 * 1024)
}

fn assess(r: &mut Record) {
    use Outcome::*;
    let [half, last] = r.points.as_slice() else {
        r.reason = "missing_observation";
        return;
    };
    r.observed_reduction = last.reduction;
    // SAFETY: sysconf takes no pointer for _SC_PAGESIZE.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page > 0 {
        r.proactive_bytes = last
            .proactive_pages
            .and_then(|n| n.checked_mul(page as u64));
    }
    let useful = r.requested.div_ceil(10);
    // A baseline sampled long before the write cannot separate "the write did it"
    // from "it was already happening". Kernel proactive counters are MGD-only and
    // stay attributable at any age; every judgement that depends on the baseline
    // (credit, blame, retention) is withheld.
    let aged = r.baseline_age_ms.is_some_and(|a| a > AGED_BASELINE_MS);
    // Proactive reclaim must be a meaningful share of what was asked for before a
    // retained reduction is credited to it.
    let attributable = r.proactive_bytes.is_some_and(|n| n >= useful);
    let timing = (400..=900).contains(&half.elapsed_ms) && (1900..=2700).contains(&last.elapsed_ms);
    if timing {
        r.retained_bytes = last.reduction;
        r.sustained_relief = half
            .reduction
            .zip(last.reduction)
            .map(|(a, b)| a.min(b) >= useful);
    }
    // Points are cumulative since the same baseline. Only the final counter
    // measures the entire interval. System swap alone cannot prove local harm.
    let elapsed = (last.elapsed_ms + r.baseline_age_ms.unwrap_or(0)) as f64 / 1000.;
    let proactive = last.proactive_pages > Some(0);
    let swap_in_rate = last.swap_in.unwrap_or(0) as f64 / elapsed.max(0.001);
    let elevated_swap = r
        .baseline_swap_in_rate
        .is_some_and(|v| swap_in_rate > v + 1.);
    let local_return = last.zswap_in > Some(0) || last.swap_change.is_some_and(|n| n < 0);
    let anon_reuse = last.anon_refaults > Some(0)
        && (last.zswap_out > Some(0)
            || last.zswap_in > Some(0)
            || (last.swap_out > Some(0) && last.swap_change.is_some_and(|n| n > 0)));
    let stall_rate = last.some_us.unwrap_or(0) as f64 / elapsed.max(0.001);
    // A stall is only ATTRIBUTABLE against a known baseline. Without one, heavy
    // stalls are reported but cannot make the request look harmful.
    let stalls = stall_rate > 50_000.
        && r.baseline_local_stall_rate
            .is_some_and(|v| stall_rate > v * 1.5);
    let stalls_unbaselined = stall_rate > 50_000. && r.baseline_local_stall_rate.is_none();
    let concurrent = r
        .points
        .iter()
        .any(|p| p.direct_pages > Some(0) || p.background_pages > Some(0));
    let missing = r.points.iter().any(|p| {
        p.reduction.is_none()
            || p.proactive_pages.is_none()
            || p.direct_pages.is_none()
            || p.background_pages.is_none()
            || p.refaults.is_none()
            || p.full_us.is_none()
            || p.some_us.is_none()
            || p.swap_change.is_none()
            || p.swap_in.is_none()
    });
    let harm = anon_reuse || stalls || (elevated_swap && local_return);
    if timing
        && !missing
        && !aged
        && (harm || (r.baseline_local_stall_rate.is_some() && r.baseline_swap_in_rate.is_some()))
    {
        r.local_harm = Some(harm);
    }
    (r.outcome, r.reason) = if r.overlapping {
        (Inconclusive, "overlapping_interventions")
    } else if aged {
        (Inconclusive, "aged_baseline")
    } else if concurrent {
        (ConcurrentReclaim, "concurrent_kernel_reclaim")
    } else if !timing {
        (Inconclusive, "observation_timing")
    } else if missing {
        (Inconclusive, "missing_counters")
    } else if stalls_unbaselined && !harm {
        (Inconclusive, "stalls_without_baseline")
    } else if proactive && harm {
        (
            Adverse,
            if stalls {
                "local_stalls"
            } else if anon_reuse {
                "anonymous_reuse"
            } else {
                "swap_in_with_local_return"
            },
        )
    } else if r
        .proactive_bytes
        .is_some_and(|n| n > disproportion_limit(r.requested))
    {
        (Inconclusive, "disproportionate_proactive_reclaim")
    } else if elevated_swap && proactive {
        (Inconclusive, "unattributed_system_swap_in")
    } else if proactive
        && !attributable
        && (half.reduction >= Some(useful) || last.reduction >= Some(useful))
    {
        // A page or two of proactive reclaim cannot account for a large drop:
        // something else released that memory.
        (Inconclusive, "small_proactive_unrelated_reduction")
    } else if !proactive && (half.reduction >= Some(useful) || last.reduction >= Some(useful)) {
        (Inconclusive, "unattributed_reduction")
    } else if r.sustained_relief == Some(true) {
        (Sustained, "retained_proactive_relief")
    } else if half.reduction >= Some(useful) {
        (Temporary, "relief_lost")
    } else if last.reduction >= Some(useful) {
        (Inconclusive, "late_reduction")
    } else {
        (Ineffective, "insufficient_relief")
    };
    if r.kernel_result == "eagain" || (r.kernel_result == "mixed" && r.eagain_requests > 0) {
        // Independent dimensions, not one conflated verdict:
        //   progress        = measured proactive bytes (did reclaim happen?)
        //   retention       = reduction that stayed (reported through `outcome`)
        //   attribution     = overlap / concurrency / proportionality
        // Only progress that is attributable teaches a size; only measured, clean
        // absence of progress counts against one.
        r.partial_reclaim = Some(if r.overlapping || concurrent {
            "unattributed_concurrent"
        } else if !timing || missing {
            "unmeasured"
        } else if r
            .proactive_bytes
            .is_some_and(|n| n > disproportion_limit(r.requested))
        {
            "unattributed_disproportionate"
        } else if r.proactive_bytes.is_some_and(|n| n > 0) {
            // Reclaim happened, even if the relief was later lost or accompanied by
            // new allocation: retention is judged separately.
            "confirmed"
        } else if r.proactive_bytes == Some(0) {
            "none_observed"
        } else {
            "unmeasured"
        });
    }
}

/// Runs `write`, which returns whether the kernel carried out any of it, and
/// observes its effects. `advice`: what Assist would have answered.
pub fn track(
    path: &str,
    bytes: u64,
    source: &'static str,
    advice: Option<outcomes::Advice>,
    write: impl FnOnce() -> (bool, std::io::Result<()>),
) -> std::io::Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    let Some(cfg) = crate::config::try_get() else {
        return write().1;
    };
    if cfg.behavior.mode == mgd_common::settings::BehaviorMode::Off {
        return write().1;
    }
    let Some(tx) = TASKS.get().and_then(Option::as_ref) else {
        return write().1;
    };
    let generation = super::GENERATION.load(Relaxed);
    // Identity and intent are fixed BEFORE the write: the target inode is the one
    // that existed when the request was made (a replacement cgroup can never
    // inherit this request's verdict), and the write is registered synchronously
    // so any observation window sees it whether or not a task is ever queued.
    let started = Instant::now();
    let pre_ino = super::telemetry::inode(path);
    let ticket = pre_ino.map(|ino| writes::register(ino, started));
    let (baseline, application, attribution_reason, swap, stall, representative, fingerprint) =
        super::STATE
            .try_lock()
            .ok()
            .map(|s| {
                // The baseline must be recent at the START of the request (write
                // latency is not baseline age), unmixed, and of the same cgroup.
                let entry = s.groups.get(path).filter(|e| {
                    started.saturating_duration_since(e.sample.at) <= BASELINE_MAX_AGE
                        && !e.sample.mixed
                        && pre_ino == Some(e.sample.ino)
                });
                let (app, reason) = match s.owners.get(path) {
                    _ if s.system_at.is_none_or(|a| {
                        started.saturating_duration_since(a) > Duration::from_secs(7)
                    }) =>
                    {
                        (None, "stale_mapping")
                    }
                    None => (None, "unmapped"),
                    Some(None) => (None, "shared_or_unknown_members"),
                    Some(Some(app)) => (Some(app.clone()), "single_executable"),
                };
                (
                    entry.map(|e| e.sample.clone()),
                    app,
                    reason,
                    s.system_at
                        .filter(|at| started.saturating_duration_since(*at) <= BASELINE_MAX_AGE)
                        .and_then(|_| s.system["swap_in_pages_sec"].as_f64()),
                    entry.and_then(|e| e.stall_rate),
                    s.representatives.get(path).copied(),
                    {
                        // Full membership at request time (bounded): continuity is
                        // judged on every member, not only the representative.
                        let mut f: Vec<(u32, u64)> = s
                            .pids
                            .iter()
                            .filter(|(_, (_, p, _))| p == path)
                            .map(|(pid, (start, _, _))| (*pid, *start))
                            .take(MAX_FINGERPRINT + 1)
                            .collect();
                        f.sort_unstable();
                        (f.len() <= MAX_FINGERPRINT && !f.is_empty()).then_some(f)
                    },
                )
            })
            .unwrap_or((None, None, "snapshot_busy", None, None, None, None));
    let advice =
        advice.filter(|_| cfg.behavior.mode == mgd_common::settings::BehaviorMode::Observe);
    let before = advice.and_then(|_| outcomes::memory(path));
    let (wrote, result) = write();
    if let Some(t) = ticket {
        writes::finish(t);
    }
    // A request stopped before its first write is not a reclaim.
    let advice = advice.filter(|_| wrote);
    let ledger_id =
        advice.and_then(|a| outcomes::record(path, a, bytes, (before, outcomes::memory(path))));
    // The window clock starts with the request, so write latency is inside every
    // rate's denominator (baseline age + elapsed covers baseline -> final sample).
    let enqueued = started;
    // Freshness is measured at request start; write latency is reported apart.
    let baseline_age = baseline
        .as_ref()
        .map(|b| started.saturating_duration_since(b.at));
    match baseline_age {
        Some(age) => {
            super::diag::add(&super::diag::BASE_FRESH, 1);
            super::diag::add(&super::diag::BASE_AGE_MS, age.as_millis() as u64);
        }
        None => super::diag::add(&super::diag::BASE_MISSING, 1),
    }
    let kernel_result = match &result {
        Ok(_) => "accepted",
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => "eagain",
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => "denied",
        Err(_) => "failed",
    };
    let record = Record {
        target: pre_ino,
        application,
        attribution_reason,
        attribution_confidence: "unknown",
        requested: bytes,
        before: baseline
            .as_ref()
            .and_then(|s| s.fields.get("bytes").copied()),
        baseline_swap_in_rate: swap,
        baseline_local_stall_rate: stall,
        baseline_age_ms: baseline_age.map(|a| a.as_millis()),
        overlapping: ticket.is_some_and(|t| t.prior_open),
        operation: match &result {
            Ok(_) => "accepted".into(),
            Err(e) => format!("{:?}", e.kind()),
        },
        kernel_result,
        accepted_requests: u64::from(kernel_result == "accepted"),
        eagain_requests: u64::from(kernel_result == "eagain"),
        reason: if matches!(&result, Err(e) if e.kind() != std::io::ErrorKind::WouldBlock) {
            "kernel_request_failed"
        } else {
            "missing_fresh_baseline"
        },
        source,
        assist: advice.into_iter().collect(),
        ledger_ids: ledger_id.into_iter().collect(),
        request_count: 1,
        timestamp: mgd_common::util::unix_timestamp_secs(),
        ..Default::default()
    };
    if tx
        .try_send(Task {
            representative,
            fingerprint,
            ticket,
            membership: None,
            discontinuity: false,
            generation,
            enqueued,
            path: path.to_owned(),
            baseline,
            record,
        })
        .is_err()
    {
        super::dropped()
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    fn classify(
        points: &[Point],
        requested: u64,
        baseline_swap_in_rate: Option<f64>,
        baseline_local_stall_rate: Option<f64>,
    ) -> Outcome {
        let mut r = Record {
            points: points.to_vec(),
            requested,
            baseline_swap_in_rate,
            baseline_local_stall_rate,
            ..Default::default()
        };
        assess(&mut r);
        r.outcome
    }
    #[test]
    fn attribution_requires_continuity_and_no_unknown_helpers() {
        let check = |members: Vec<_>| same_owner("editor", Some((7, 100)), members.into_iter());
        let first = Some((7, 100, "editor".into()));
        assert!(check(vec![first.clone(), Some((8, 102, "editor".into()))]));
        assert!(!check(vec![first.clone(), None]));
        assert!(!check(vec![first, Some((8, 102, "other".into()))]));
        assert!(!check(vec![Some((7, 101, "editor".into()))]));
        assert!(!check(vec![]));
    }
    fn points() -> [Point; 2] {
        [500, 2000].map(|elapsed_ms| Point {
            elapsed_ms,
            reduction: Some(1000),
            direct_pages: Some(0),
            background_pages: Some(0),
            proactive_pages: Some(2),
            refaults: Some(0),
            anon_refaults: Some(0),
            file_refaults: Some(0),
            swap_change: Some(4096),
            swap_out: Some(4),
            swap_in: Some(0),
            full_us: Some(0),
            some_us: Some(0),
            ..Default::default()
        })
    }
    #[test]
    fn workstation_shared_window_counts_cumulative_counters_once() {
        let make = |requested| Task {
            representative: None,
            fingerprint: None,
            ticket: None,
            membership: None,
            discontinuity: false,
            path: "/fixture".into(),
            generation: 1,
            enqueued: Instant::now(),
            baseline: None,
            record: Record {
                requested,
                request_count: 1,
                accepted_requests: 1,
                baseline_swap_in_rate: Some(3.5847),
                baseline_local_stall_rate: Some(0.),
                ..Default::default()
            },
        };
        let mut t = make(47_902_720);
        t.merge(make(17_733_632));
        let mut points = points();
        for (p, (swap, reduction)) in points.iter_mut().zip([(2, 66_519_040), (7, 65_994_752)]) {
            p.swap_in = Some(swap);
            p.swap_out = Some(0);
            p.reduction = Some(reduction);
            p.proactive_pages = Some(16073);
        }
        let r = &mut t.record;
        r.points = points.to_vec();
        assess(r);
        assert_eq!(r.requested, 65_636_352);
        assert_eq!(r.request_count, 2);
        assert_eq!(r.reason, "overlapping_interventions");
        assert_eq!(r.retained_bytes, Some(65_994_752));
        assert_eq!(r.sustained_relief, Some(true));
        assert_eq!(r.application_benefit, None);
        r.overlapping = false;
        assess(r);
        assert_eq!(r.outcome, Outcome::Sustained);
        r.points[1].direct_pages = None;
        assess(r);
        assert_eq!(r.reason, "missing_counters");
    }
    #[test]
    fn shared_browser_relief_exceeds_single_request() {
        let mut r = Record {
            requested: 22_295_552,
            points: points().to_vec(),
            baseline_swap_in_rate: Some(878.36),
            baseline_local_stall_rate: Some(13.93),
            ..Default::default()
        };
        for p in &mut r.points {
            p.proactive_pages = Some(25907);
            p.swap_out = Some(0);
            p.reduction = Some(105_324_544);
        }
        let last = &mut r.points[1];
        last.swap_in = Some(121);
        last.swap_change = Some(-430080);
        last.anon_refaults = Some(107);
        last.file_refaults = Some(2293);
        last.refaults = Some(2400);
        last.reduction = Some(117_989_376);
        assess(&mut r);
        assert_eq!(r.sustained_relief, Some(true));
        assert_eq!(r.reason, "disproportionate_proactive_reclaim");
        assert_eq!(r.application, None);
    }
    #[test]
    fn retained_and_confounded() {
        let mut points = points();
        assert_eq!(classify(&[], 1000, None, None), Outcome::Inconclusive);
        assert_eq!(
            classify(&points, 1000, Some(0.), Some(0.)),
            Outcome::Sustained
        );
        points[1].reduction = Some(0);
        assert_eq!(
            classify(&points, 1000, Some(0.), Some(0.)),
            Outcome::Temporary
        );
        for p in &mut points {
            p.reduction = Some(0)
        }
        assert_eq!(
            classify(&points, 1000, Some(0.), Some(0.)),
            Outcome::Ineffective
        );
        points[1].direct_pages = Some(1);
        assert_eq!(
            classify(&points, 1000, Some(0.), Some(0.)),
            Outcome::ConcurrentReclaim
        );
    }
    #[test]
    fn swap_out_is_not_adverse_and_only_attributable_reuse_counts() {
        let mut p = points();
        assert_eq!(classify(&p, 1000, Some(0.), Some(0.)), Outcome::Sustained);
        p[1].file_refaults = Some(7);
        p[1].refaults = Some(7);
        assert_eq!(classify(&p, 1000, Some(0.), Some(0.)), Outcome::Sustained);
        p[1].anon_refaults = Some(1);
        assert_eq!(classify(&p, 1000, Some(0.), Some(0.)), Outcome::Adverse);
        p[1].anon_refaults = Some(0);
        p[1].swap_in = Some(20);
        assert_eq!(
            classify(&p, 1000, Some(0.), Some(0.)),
            Outcome::Inconclusive
        );
        p[1].swap_change = Some(-4096);
        assert_eq!(classify(&p, 1000, Some(0.), Some(0.)), Outcome::Adverse);
        assert_eq!(classify(&p, 1000, Some(20.), Some(0.)), Outcome::Sustained);
        for point in &mut p {
            point.proactive_pages = Some(0);
            point.reduction = Some(0);
            point.swap_out = Some(0);
            point.anon_refaults = Some(1);
        }
        assert_eq!(classify(&p, 1000, Some(0.), Some(0.)), Outcome::Ineffective);
    }
    #[test]
    fn inconclusive_and_concurrent_preserve_adverse_history() {
        let (_, prior) = super::super::backoff(Outcome::Adverse, 2);
        for outcome in [
            Outcome::Inconclusive,
            Outcome::ConcurrentReclaim,
            Outcome::Disappeared,
        ] {
            assert_eq!(super::super::backoff(outcome, prior).1, prior);
        }
    }

    #[test]
    fn eagain_is_measured_and_classified_independently() {
        let run = |mutate: &dyn Fn(&mut Vec<Point>)| {
            let mut r = Record {
                kernel_result: "eagain",
                requested: 8 << 20,
                points: points().to_vec(),
                baseline_swap_in_rate: Some(0.),
                baseline_local_stall_rate: Some(0.),
                ..Default::default()
            };
            mutate(&mut r.points);
            assess(&mut r);
            r
        };
        // Pages really left the cgroup via proactive reclaim: confirmed partial.
        let r = run(&|p| {
            for x in p.iter_mut() {
                x.reduction = Some(4 << 20);
                x.proactive_pages = Some(1024);
            }
        });
        assert_eq!(r.partial_reclaim, Some("confirmed"));
        assert_eq!(r.proactive_bytes, Some(4 << 20));
        assert_eq!(r.observed_reduction, Some(4 << 20));
        // EAGAIN with no proactive evidence and no reduction: nothing observed.
        let r = run(&|p| {
            for x in p.iter_mut() {
                x.reduction = Some(0);
                x.proactive_pages = Some(0);
            }
        });
        assert_eq!(r.partial_reclaim, Some("none_observed"));
        // Kernel background reclaim running: do not attribute either way.
        let r = run(&|p| p[1].background_pages = Some(10));
        assert_eq!(r.partial_reclaim, Some("unattributed_concurrent"));
        // Accepted requests never grow a partial verdict.
        let mut r = Record {
            kernel_result: "accepted",
            points: points().to_vec(),
            ..Default::default()
        };
        assess(&mut r);
        assert_eq!(r.partial_reclaim, None);
    }
    fn eagain_record(mutate: &dyn Fn(&mut Record)) -> Record {
        let mut r = Record {
            kernel_result: "eagain",
            eagain_requests: 1,
            request_count: 1,
            requested: 8 << 20,
            points: points().to_vec(),
            baseline_swap_in_rate: Some(0.),
            baseline_local_stall_rate: Some(0.),
            ..Default::default()
        };
        for p in &mut r.points {
            p.reduction = Some(4 << 20);
            p.proactive_pages = Some(1024);
        }
        mutate(&mut r);
        assess(&mut r);
        r
    }
    /// B5: reclaim that really happened is `confirmed` even when the relief was
    /// fully given back (full rebound) — retention is a separate dimension.
    #[test]
    fn progress_is_independent_of_retention() {
        let r = eagain_record(&|r| {
            for p in &mut r.points {
                p.reduction = Some(0);
            }
        });
        assert_eq!(r.partial_reclaim, Some("confirmed"));
        assert_ne!(r.outcome, Outcome::Sustained);
    }
    /// B5: concurrent allocation / kernel reclaim is never attributed either way.
    #[test]
    fn concurrent_activity_is_unattributed() {
        let r = eagain_record(&|r| r.points[1].direct_pages = Some(3));
        assert_eq!(r.partial_reclaim, Some("unattributed_concurrent"));
    }
    /// B5: proactive reclaim far beyond the request is someone else's work.
    #[test]
    fn disproportionate_reclaim_is_neutral() {
        let r = eagain_record(&|r| {
            for p in &mut r.points {
                p.proactive_pages = Some(1 << 20);
            }
        });
        assert_eq!(r.partial_reclaim, Some("unattributed_disproportionate"));
    }
    /// B5: one page of proactive reclaim cannot account for a large reduction.
    #[test]
    fn one_page_does_not_explain_a_large_release() {
        let r = eagain_record(&|r| {
            for p in &mut r.points {
                p.proactive_pages = Some(1);
                p.reduction = Some(64 << 20);
            }
        });
        assert_eq!(r.outcome, Outcome::Inconclusive);
        assert_eq!(r.reason, "small_proactive_unrelated_reduction");
    }
    /// B5: heavy stalls without a stall baseline cannot convict the request.
    #[test]
    fn stalls_need_a_baseline_to_be_adverse() {
        let heavy = |r: &mut Record| {
            r.points[1].some_us = Some(900_000);
        };
        let without = eagain_record(&|r| {
            r.baseline_local_stall_rate = None;
            heavy(r)
        });
        assert_eq!(without.outcome, Outcome::Inconclusive);
        assert_eq!(without.reason, "stalls_without_baseline");
        let with = eagain_record(&heavy);
        assert_eq!(with.outcome, Outcome::Adverse);
    }
    /// S3 follow-up: a baseline older than 2s still proves proactive progress, but
    /// can neither credit nor blame the write.
    #[test]
    fn aged_baseline_withholds_credit_and_blame() {
        let r = eagain_record(&|r| {
            r.baseline_age_ms = Some(4500);
            r.points[1].some_us = Some(900_000); // would be Adverse with a fresh baseline
        });
        assert_eq!(r.outcome, Outcome::Inconclusive);
        assert_eq!(r.reason, "aged_baseline");
        assert_eq!(r.partial_reclaim, Some("confirmed"));
        assert_ne!(r.local_harm, Some(true));
        let fresh = eagain_record(&|r| r.baseline_age_ms = Some(800));
        assert_ne!(fresh.reason, "aged_baseline");
    }
    /// B6: per-result counters survive a merge in either order; mixed results are
    /// reported as mixed, never as the first request's result.
    #[test]
    fn merged_windows_keep_each_requests_result() {
        let make = |result: &'static str| Task {
            representative: None,
            fingerprint: None,
            ticket: None,
            membership: None,
            discontinuity: false,
            path: "/fixture".into(),
            generation: 1,
            enqueued: Instant::now(),
            baseline: None,
            record: Record {
                kernel_result: result,
                requested: 1 << 20,
                request_count: 1,
                accepted_requests: u64::from(result == "accepted"),
                eagain_requests: u64::from(result == "eagain"),
                ..Default::default()
            },
        };
        for order in [["accepted", "eagain"], ["eagain", "accepted"]] {
            let mut t = make(order[0]);
            t.merge(make(order[1]));
            assert_eq!(t.record.kernel_result, "mixed", "{order:?}");
            assert_eq!(
                (t.record.accepted_requests, t.record.eagain_requests),
                (1, 1)
            );
            assert_eq!(t.record.request_count, 2);
        }
        let mut t = make("eagain");
        t.merge(make("eagain"));
        assert_eq!(t.record.kernel_result, "eagain");
        assert_eq!(t.record.eagain_requests, 2);
    }
    /// B7/C3: a later write — even one with no feedback task — contaminates the
    /// earlier window; a write to a different (replacement) cgroup does not.
    #[test]
    fn later_write_without_a_task_contaminates_the_window() {
        let ino = 9_400_001;
        writes::clear_for_test(ino);
        let a = writes::register(ino, Instant::now());
        writes::finish(a);
        assert!(!writes::later_write(&a, Instant::now()));
        let b = writes::register(ino, Instant::now());
        writes::finish(b);
        assert!(writes::later_write(&a, Instant::now()));
        let other = writes::register(9_400_002, Instant::now());
        assert!(!other.prior_open);
        writes::clear_for_test(ino);
        writes::clear_for_test(9_400_002);
    }
    /// F6: membership continuity is judged on every member, not just one.
    #[test]
    fn membership_continuity_covers_every_member() {
        let before = [(1, 10), (2, 20), (3, 30)];
        assert_eq!(continuity(Some(&before), &before), Continuity::Stable);
        let grown = [(1, 10), (2, 20), (3, 30), (4, 40)];
        assert_eq!(continuity(Some(&before), &grown), Continuity::Grew);
        // A non-representative member replaced (same pid, new start time).
        let replaced = [(1, 10), (2, 21), (3, 30)];
        assert_eq!(continuity(Some(&before), &replaced), Continuity::Lost);
        assert_eq!(
            continuity(Some(&before), &[(1, 10), (3, 30)]),
            Continuity::Lost
        );
        assert_eq!(continuity(None, &before), Continuity::Unknown);
    }
    #[test]
    #[ignore = "read-only cgroup and feedback sampling overhead measurement"]
    fn telemetry_feedback_read_cost() {
        let mut limits = super::super::telemetry::Limits::new();
        let first = match read("/", Some(&mut limits)) {
            Ok(sample) => sample,
            Err(error) => {
                eprintln!("root cgroup telemetry unavailable: {error}");
                return;
            }
        };
        let started = Instant::now();
        let mut last = first.clone();
        for _ in 0..100 {
            if let Ok(sample) = read("/", Some(&mut limits)) {
                last = sample;
            }
        }
        let telemetry_elapsed = started.elapsed();
        let started = Instant::now();
        for _ in 0..100_000 {
            std::hint::black_box(Point::from(&first, &last));
        }
        println!(
            "100 read-only root-cgroup telemetry samples: {:?}; 100000 feedback point calculations: {:?}",
            telemetry_elapsed,
            started.elapsed()
        );
    }
}
