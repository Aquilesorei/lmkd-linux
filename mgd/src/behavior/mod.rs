//! A bounded consumer of the existing scanner. No lifecycle or resource actuator.
pub(crate) mod denied;
pub(crate) mod diag;
mod feedback;
mod history;
mod outcomes;
mod profiler;
mod telemetry;
mod writes;

use crate::monitor::{process::Process, psi::MemoryPressure};
pub use feedback::track;
use feedback::{Outcome, Record};
use mgd_common::{
    settings::{Behavior, BehaviorMode, valid_id},
    types::Pid,
};
pub use outcomes::Advice;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        LazyLock, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, SyncSender},
    },
    time::{Duration, Instant},
};
use telemetry::Sample;
struct Member {
    name: String,
    app: String,
    pid: u32,
    start: u64,
    path: String,
    foreground: bool,
    rss: u64,
    cpu: f64,
}
type Exclusions = HashMap<u32, (&'static str, Option<u64>)>;
struct Batch {
    ticks: Option<u64>,
    excluded: Exclusions,
    unknown: HashSet<String>,
    overflow: usize,
    foreground: &'static str,
    generation: u64,
    at: Instant,
    members: Vec<Member>,
    system: Sample,
    pressure: bool,
    cfg: Behavior,
    /// Cgroups about to be reclaimed; sampled first from a reserved slice of the budget.
    imminent: Vec<String>,
}
#[derive(Clone)]
struct Entry {
    stall_rate: Option<f64>,
    sample: Sample,
    assessment: Option<profiler::Assessment>,
    app: Option<String>,
}
/// Assist-only request-size memory per cgroup, learned from EAGAIN outcomes.
struct Sizing {
    ceiling: Option<u64>,
    streak: u32,
    /// Last VALID learning outcome (progress or measured no-progress). Neutral
    /// outcomes never refresh it, so evidence cannot be kept alive by noise.
    at: Instant,
}
/// Assist-only enforcement state. Lives apart from `STATE` so a cooldown is
/// enforced even while the collection mutex is held, or the profile is stale.
/// Lock order: `STATE` before `LIMITS`; `LIMITS` is never held while taking `STATE`.
#[derive(Default)]
struct Limits {
    cooldown: HashMap<u64, (Instant, u32)>,
    sizing: HashMap<u64, Sizing>,
}
static LIMITS: LazyLock<Mutex<Limits>> = LazyLock::new(Default::default);
const MAX_TRACKED: usize = 512;
const SIZING_TTL_SECS: u64 = 3600;
/// A ceiling below MIN_REQUEST is a "do not ask" verdict only this long; after it
/// the group is probed at MIN_REQUEST so a transient condition cannot disable
/// reclaim for the whole TTL.
const PROBE_AFTER_SECS: u64 = 600;
/// Operational hold after a neutral (unmeasured/unattributable) EAGAIN: stops an
/// immediate re-request without recording a failure or changing the learned size.
const NEUTRAL_HOLD: Duration = Duration::from_secs(15);
const MIN_REQUEST: u64 = 4 << 20;
const MIN_RECLAIMABLE: u64 = 16 << 20;
#[derive(Default)]
struct State {
    owners: HashMap<String, Option<String>>,
    representatives: HashMap<String, (u32, u64)>,
    excluded: Exclusions,
    failed: HashSet<String>,
    protected: HashSet<u32>,
    coverage: Value,
    foreground: &'static str,
    groups: HashMap<String, Entry>,
    pids: HashMap<u32, (u64, String, String)>,
    system: Value,
    system_at: Option<Instant>,
    feedback: VecDeque<Record>,
    usage: history::HistoryTracker,
}
static STATE: LazyLock<Mutex<State>> = LazyLock::new(Default::default);
static GENERATION: AtomicU64 = AtomicU64::new(0);
static USAGE_GENERATION: AtomicU64 = AtomicU64::new(0);
/// Serialises writes; holds the revision of the newest snapshot on disk so an older
/// snapshot (worker vs shutdown flush) can never overwrite a newer one.
static PERSIST: LazyLock<Mutex<u64>> = LazyLock::new(|| Mutex::new(0));
/// `Ok(true)` = written, `Ok(false)` = superseded (reset or newer snapshot).
fn persist_usage(
    data: &mgd_common::usage::History,
    generation: u64,
    rev: u64,
) -> std::io::Result<bool> {
    persist_usage_with(data, generation, rev, || {
        history::HistoryTracker::save(data)
    })
}
fn persist_usage_with(
    _data: &mgd_common::usage::History,
    generation: u64,
    rev: u64,
    save: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<bool> {
    let mut newest = PERSIST.lock().unwrap();
    if generation != USAGE_GENERATION.load(Ordering::Acquire) || rev < *newest {
        return Ok(false);
    }
    save()?;
    *newest = rev;
    Ok(true)
}
/// Write a snapshot; mark it saved only if it really reached the disk.
fn save_usage(data: mgd_common::usage::History, rev: u64, generation: u64) {
    match persist_usage(&data, generation, rev) {
        Ok(true) => {
            let mut s = STATE.lock().unwrap();
            if generation == USAGE_GENERATION.load(Ordering::Acquire) {
                s.usage.mark_saved(rev);
            }
        }
        Ok(false) => {}
        Err(e) => eprintln!("mgd: usage save failed ({e}); will retry"),
    }
}
pub fn invalidate() {
    GENERATION.fetch_add(1, Ordering::Relaxed);
    if CHANNEL.get().is_some() {
        let mut s = STATE.lock().unwrap();
        s.groups.clear();
        s.pids.clear();
        s.owners.clear();
        s.representatives.clear();
        s.excluded.clear();
        s.failed.clear();
        s.protected.clear();
        s.coverage = Value::Null;
        s.foreground = "awaiting_sample";
        s.system = Value::Null;
        s.system_at = None;
        s.feedback.clear();
        *LIMITS.lock().unwrap() = Limits::default();
        *SHADOW.lock().unwrap() = Limits::default();
    }
}
pub fn flush() {
    // A worker that never started (spawn failure) leaves `Some(None)`: nothing to save.
    if matches!(CHANNEL.get(), Some(Some(_))) {
        // Let a batch the worker already holds finish first, so the last observed
        // interval is part of the shutdown save. Bounded: a stuck worker must not
        // hold shutdown.
        let deadline = Instant::now() + Duration::from_secs(2);
        while (QUEUED.load(Ordering::Acquire) > 0 || BUSY.load(Ordering::Acquire))
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        let generation = USAGE_GENERATION.load(Ordering::Acquire);
        let snapshot = {
            let mut s = STATE.lock().unwrap();
            s.usage
                .should_save(Instant::now(), true)
                .then(|| (s.usage.data.clone(), s.usage.rev))
        };
        if let Some((data, rev)) = snapshot {
            save_usage(data, rev, generation);
        }
        outcomes::save(true);
    }
}
static BUSY: AtomicBool = AtomicBool::new(false);
struct Busy;
impl Busy {
    fn new() -> Self {
        BUSY.store(true, Ordering::Release);
        Busy
    }
}
impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}
/// Hint a group this many seconds before its reclaim becomes due, so a baseline
/// exists when the write happens (two evictor cycles).
pub const HINT_LOOKAHEAD_SECS: u64 = 10;
/// Batches queued but not yet taken by the worker. Checked BEFORE any telemetry is
/// prepared, so a saturated worker costs the caller one atomic load.
static QUEUED: AtomicUsize = AtomicUsize::new(0);
const QUEUE_DEPTH: usize = 2;
/// Cheap pre-check for callers: false when a `submit` would only be dropped, so
/// the caller can skip building hints (and any other per-batch input) too.
pub fn ready() -> bool {
    QUEUED.load(Ordering::Acquire) < QUEUE_DEPTH
}
/// Rotating start offset when there are more processes than the 4096 admitted.
static ADMIT_OFFSET: AtomicUsize = AtomicUsize::new(0);
const MAX_PROFILES: usize = 512;
static DROPPED: AtomicU64 = AtomicU64::new(0);
fn dropped() {
    DROPPED.fetch_add(1, Ordering::Relaxed);
}
use mgd_common::settings::shared_runtime;
static CHANNEL: OnceLock<Option<SyncSender<Batch>>> = OnceLock::new();
fn worker() -> Option<SyncSender<Batch>> {
    let initial_generation = USAGE_GENERATION.load(Ordering::Acquire);
    feedback::init();
    let (tx, rx) = mpsc::sync_channel::<Batch>(QUEUE_DEPTH);
    std::thread::Builder::new()
        .name("mgd-behavior".into())
        .spawn(move || {
            let mut profiles = HashMap::new();
            let mut rotation = Rotation::default();
            let mut prev = None;
            let mut generation = 0;
            {
                let history = history::HistoryTracker::init();
                let mut s = STATE.lock().unwrap();
                if initial_generation == USAGE_GENERATION.load(Ordering::Acquire) {
                    s.usage = history;
                }
            }
            while let Ok(b) = rx.recv() {
                // BUSY before QUEUED drops: a flush never sees "idle" mid-handoff.
                let _busy = Busy::new();
                QUEUED.fetch_sub(1, Ordering::AcqRel);
                if b.generation != GENERATION.load(Ordering::Relaxed)
                    || b.at.elapsed().as_secs() > 6
                    || crate::config::get().behavior.mode == BehaviorMode::Off
                {
                    dropped();
                    continue;
                }
                if generation != b.generation {
                    generation = b.generation;
                    profiles.clear();
                    prev = None
                }
                let pressure = b.pressure;
                let watch = update(b, &mut profiles, &mut prev, &mut rotation);
                // Two extra snapshots of only the largest pressured groups.
                if pressure {
                    for _ in 0..2 {
                        std::thread::sleep(Duration::from_millis(500));
                        if generation != GENERATION.load(Ordering::Relaxed)
                            || crate::config::get().behavior.mode == BehaviorMode::Off
                        {
                            break;
                        }
                        let mut limits = telemetry::Limits::new();
                        for (path, fg) in &watch {
                            if let Some(profile) = profiles.get_mut(path)
                                && let Ok(sample) = telemetry::read(path, Some(&mut limits))
                            {
                                let stall_rate = profile.stall_rate(&sample);
                                let assessment = profile.push(sample.clone(), *fg);
                                if let Some(entry) = STATE.lock().unwrap().groups.get_mut(path) {
                                    if entry.sample.ino != sample.ino {
                                        entry.app = None;
                                    }
                                    entry.stall_rate = stall_rate;
                                    entry.sample = sample;
                                    entry.assessment = assessment;
                                }
                            }
                        }
                    }
                }
            }
        })
        .ok()?;
    Some(tx)
}
/// The system-wide readings a cycle already holds, lent to the worker batch.
pub struct SystemView<'a> {
    pub pressure: &'a MemoryPressure,
    pub vm: &'a str,
    pub mem: &'a crate::monitor::meminfo::MemInfo,
}
pub fn submit(
    cfg: Behavior,
    procs: &[Process],
    fg: Option<Pid>,
    pressure: bool,
    sys: SystemView<'_>,
    imminent: Vec<String>,
) {
    if cfg.mode == BehaviorMode::Off {
        return;
    }
    let Some(tx) = CHANNEL.get_or_init(worker) else {
        return;
    };
    if QUEUED.load(Ordering::Acquire) >= QUEUE_DEPTH {
        dropped();
        return;
    }
    let mut excluded = Exclusions::new();
    let mut unknown = HashSet::new();
    let mut members = Vec::with_capacity(procs.len().min(4096));
    let mut foreground = if fg.is_some() {
        "unmapped_pid"
    } else {
        crate::plugin_server::foreground_status()
    };
    // Fair admission: with more than 4096 processes a fixed prefix would starve the
    // tail forever, so the window rotates each cycle (overflow marks owners as
    // ambiguous, so a partial view never claims single-executable ownership).
    let offset = if procs.len() > 4096 {
        ADMIT_OFFSET.fetch_add(4096, Ordering::Relaxed) % procs.len()
    } else {
        0
    };
    for proc in procs
        .iter()
        .cycle()
        .skip(offset)
        .take(procs.len().min(4096))
    {
        let Some(path) = proc.cgroup_path.as_ref().filter(|p| {
            p.starts_with('/') && p.len() > 1 && p.len() <= 1024 && !p.split('/').any(|s| s == "..")
        }) else {
            excluded.insert(proc.pid.0, ("unsupported_target", proc.start));
            continue;
        };
        let Some((app, start)) = proc
            .exe_basename
            .as_deref()
            .filter(|s| valid_id(s) && !shared_runtime(s))
            .zip(proc.start)
        else {
            unknown.insert(path.clone());
            excluded.insert(proc.pid.0, ("unmapped_identity", proc.start));
            continue;
        };
        let focused =
            Some(proc.pid) == fg && crate::plugin_server::foreground_matches(proc.pid, start);
        if focused {
            foreground = "mapped";
        }
        members.push(Member {
            name: proc.name.clone(),
            pid: proc.pid.0,
            start,
            app: app.into(),
            path: path.clone(),
            foreground: focused,
            rss: proc.rss_kb.0,
            cpu: proc.cpu_pct as f64,
        });
    }
    // A scope name alone cannot prove ownership of a different executable.
    QUEUED.fetch_add(1, Ordering::AcqRel);
    if tx
        .try_send(Batch {
            ticks: history::boot_ticks(),
            excluded,
            unknown,
            foreground,
            // An unverifiable scan is handled like a truncated one: ownership stays
            // ambiguous and no launch/absence is inferred (see `HistoryTracker`).
            overflow: procs.len().saturating_sub(4096)
                + usize::from(!crate::monitor::process::last_scan_complete()),
            generation: GENERATION.load(Ordering::Relaxed),
            at: Instant::now(),
            members,
            system: telemetry::system(sys.vm, sys.pressure, sys.mem),
            pressure,
            cfg,
            imminent,
        })
        .is_err()
    {
        QUEUED.fetch_sub(1, Ordering::AcqRel);
        dropped()
    }
}
fn groups(members: &[Member]) -> HashMap<&str, (Option<&str>, bool, u64)> {
    let mut map = HashMap::new();
    for m in members {
        let g = map
            .entry(m.path.as_str())
            .or_insert((Some(m.app.as_str()), false, 0u64));
        if g.0 != Some(&m.app) {
            g.0 = None
        }
        g.1 |= m.foreground;
        g.2 = g.2.saturating_add(m.rss);
    }
    map
}
// Keep the largest/foreground groups hot. Rotate the remaining slots in
// stable path order, retaining three observations per cohort for profiling.
#[derive(Default)]
struct Rotation {
    last: String,
    round: u8,
}
type Ranked<'a> = (&'a str, (Option<&'a str>, bool, u64));
impl Rotation {
    fn select(&mut self, ranked: &mut [Ranked<'_>], limit: usize) {
        ranked.sort_unstable_by_key(|(path, (_, fg, rss))| std::cmp::Reverse((*fg, *rss, *path)));
        if ranked.len() <= limit {
            return;
        }
        let hot = limit * 3 / 4;
        let rest = &mut ranked[hot..];
        rest.sort_unstable_by_key(|v| v.0);
        let first = rest.partition_point(|v| v.0 <= self.last.as_str());
        rest.rotate_left(first);
        self.round = (self.round + 1) % 3;
        if self.round == 0 {
            self.last = rest[limit - hot - 1].0.into();
        }
    }
}

/// Rotation-selected groups first, then reserved imminent targets, then fill.
/// Imminent groups are read first so their baselines are the freshest.
fn pick<'a>(
    ranked: &[Ranked<'a>],
    imminent: &[&str],
    limit: usize,
    reserve: usize,
) -> Vec<Ranked<'a>> {
    let base = limit.saturating_sub(reserve).min(ranked.len());
    let mut out: Vec<Ranked<'a>> = ranked[..base].to_vec();
    for want in imminent {
        if out.len() >= limit {
            break;
        }
        if out.iter().all(|r| r.0 != *want)
            && let Some(r) = ranked[base..].iter().find(|r| r.0 == *want)
        {
            out.push(*r);
        }
    }
    for r in &ranked[base..] {
        if out.len() >= limit {
            break;
        }
        if out.iter().all(|x| x.0 != r.0) {
            out.push(*r);
        }
    }
    out.sort_by_key(|r| !imminent.contains(&r.0));
    out
}

fn record_votes(data: &mut mgd_common::usage::History, entries: &HashMap<String, Entry>) {
    let mut votes = HashMap::new();
    for e in entries.values() {
        if let (Some(a), Some(id)) = (&e.assessment, &e.app) {
            let v = votes.entry(id).or_insert((false, false));
            v.0 |= a.protect();
            v.1 |= a.forecast_bytes_sec > 0.;
        }
    }
    for (id, (protect, growing)) in votes {
        if let Some(u) = data.get_mut(id) {
            u.assessed_samples = u.assessed_samples.saturating_add(1);
            u.growing_samples = u.growing_samples.saturating_add(u64::from(growing));
            u.protection_votes = u.protection_votes.saturating_add(u64::from(protect));
            u.protected_samples = u.protected_samples.saturating_add(u64::from(protect));
        }
    }
}

fn update(
    b: Batch,
    profiles: &mut HashMap<String, profiler::Profile>,
    prev: &mut Option<Sample>,
    rotation: &mut Rotation,
) -> Vec<(String, bool)> {
    let cfg = crate::config::get();
    let protected: HashSet<_> = b
        .members
        .iter()
        .filter(|m| {
            cfg.protects(&m.name, Some(&m.app)) || cfg.priority_for(&m.name, Some(&m.app)) < 20
        })
        .map(|m| m.pid)
        .collect();
    let mut grouped = groups(&b.members);
    for (path, (owner, _, _)) in &mut grouped {
        if b.overflow > 0 || b.unknown.contains(*path) {
            *owner = None;
        }
    }
    let owners: HashMap<_, _> = grouped
        .iter()
        .map(|(p, (app, _, _))| (p.to_string(), app.map(str::to_owned)))
        .collect();
    let mut representatives = HashMap::with_capacity(owners.len());
    for m in &b.members {
        if owners.get(&m.path).is_some_and(Option::is_some) {
            let key = (m.start, m.pid);
            if representatives
                .get(&m.path)
                .is_none_or(|&(pid, start)| key < (start, pid))
            {
                representatives.insert(m.path.clone(), (m.pid, m.start));
            }
        }
    }
    let mut ranked: Vec<_> = grouped.into_iter().collect();
    let limit = if b.pressure { 64 } else { 16 };
    // Reserve at most a quarter of the budget; the rest keeps its fair rotation.
    let hinted: Vec<&str> = b
        .imminent
        .iter()
        .map(String::as_str)
        .filter(|p| owners.contains_key(*p))
        .collect();
    let reserve = hinted.len().min(limit / 4);
    rotation.select(&mut ranked, limit - reserve);
    let mut failed = HashSet::new();
    let watch = ranked
        .iter()
        .take(8)
        .map(|(k, (_, fg, _))| (k.to_string(), *fg))
        .collect();
    let mut entries = HashMap::new();
    let mut limits = telemetry::Limits::new();
    diag::add(&diag::IMMINENT_HINTED, hinted.len() as u64);
    for (path, (app, fg, _)) in pick(&ranked, &hinted, limit, reserve) {
        let started = Instant::now();
        let read = telemetry::read(path, Some(&mut limits));
        if hinted.contains(&path) && read.is_ok() {
            diag::add(&diag::IMMINENT_SAMPLED, 1);
            diag::add(
                &diag::IMMINENT_SAMPLE_US,
                started.elapsed().as_micros() as u64,
            );
        }
        if let Ok(sample) = read {
            let profile = profiles.entry(path.into()).or_default();
            let stall_rate = profile.stall_rate(&sample);
            let assessment = profile.push(sample.clone(), fg);
            let entry = Entry {
                stall_rate,
                sample,
                assessment,
                app: app.map(String::from),
            };
            // Hinted groups are published at once: the reclaim that follows this
            // batch must find its baseline whether or not the rest of the batch
            // finishes in time.
            if hinted.contains(&path)
                && let Ok(mut s) = STATE.try_lock()
                && b.generation == GENERATION.load(Ordering::Relaxed)
            {
                s.groups.insert(path.to_owned(), entry.clone());
            }
            entries.insert(path.to_owned(), entry);
        } else {
            failed.insert(path.to_owned());
        }
    }
    // Profiles survive the rotation: a group outside this cycle's budget keeps its
    // partial history (stale ones restart themselves after 15s). Only vanished
    // groups are dropped, bounded by MAX_PROFILES.
    profiles.retain(|k, _| owners.contains_key(k));
    if profiles.len() > MAX_PROFILES {
        let drop: Vec<_> = profiles
            .keys()
            .filter(|k| !entries.contains_key(*k))
            .take(profiles.len() - MAX_PROFILES)
            .cloned()
            .collect();
        for k in drop {
            profiles.remove(&k);
        }
    }
    let mut s = STATE.lock().unwrap();
    if b.generation != GENERATION.load(Ordering::Relaxed) {
        return vec![];
    }
    let deltas = prev.as_ref().map(|p| telemetry::deltas(p, &b.system));
    let rate = |k: &str| {
        let t = b.system.elapsed(prev.as_ref()?);
        if t <= 0. {
            return None;
        }
        Some(*deltas.as_ref()?.get(k)? as f64 / t)
    };
    s.system = json!({"counters":b.system.fields,"deltas":deltas,"swap_in_pages_sec":rate("pswpin"),"swap_out_pages_sec":rate("pswpout"),"memory_some_us_sec":rate("memory_some_us")});
    s.system_at = Some(b.system.at);
    *prev = Some(b.system);
    s.usage.observe_at(
        &b.members,
        b.at,
        mgd_common::util::unix_timestamp_secs(),
        mgd_common::util::boottime_secs(),
        b.cfg,
        if b.overflow == 0 { b.ticks } else { None },
    );
    record_votes(&mut s.usage.data, &entries);
    let sampled = b
        .members
        .iter()
        .filter(|m| entries.contains_key(&m.path))
        .count();
    let unreadable = b
        .members
        .iter()
        .filter(|m| failed.contains(&m.path))
        .count();
    let unsupported = b
        .excluded
        .values()
        .filter(|(why, _)| *why == "unsupported_target")
        .count();
    s.coverage = json!({"tracked_processes":b.members.len(),"applications":b.members.iter().map(|m|&m.app).collect::<HashSet<_>>().len(),
        "unmapped_processes":b.excluded.len()-unsupported,"unsupported_targets":unsupported,"process_limit_excluded":b.overflow,
        "eligible_groups":owners.len(),"sample_budget":limit,"sampled_groups":entries.len(),"read_failed_groups":failed.len(),
        "budget_excluded_groups":owners.len()-entries.len()-failed.len(),"policy_protected_processes":protected.len(),
        "sampled_processes":sampled,"read_failed_processes":unreadable,"budget_excluded_processes":b.members.len()-sampled-unreadable,
        "ambiguous_groups":owners.values().filter(|a|a.is_none()).count()});
    s.foreground = b.foreground;
    s.excluded = b.excluded;
    s.failed = failed;
    s.owners = owners;
    s.representatives = representatives;
    s.protected = protected;
    s.groups = entries;
    s.pids = b
        .members
        .into_iter()
        .map(|m| (m.pid, (m.start, m.path, m.app)))
        .collect();
    let save = s
        .usage
        .should_save(b.at, false)
        .then(|| (s.usage.data.clone(), s.usage.rev));
    let usage_generation = USAGE_GENERATION.load(Ordering::Acquire);
    drop(s);
    // A failed write is retried later (see `should_save`); it never blocks saving.
    if let Some((data, rev)) = save {
        save_usage(data, rev, usage_generation);
    }
    watch
}
fn backoff(outcome: Outcome, failures: u32) -> (u64, u32) {
    if matches!(
        outcome,
        Outcome::Inconclusive | Outcome::ConcurrentReclaim | Outcome::Disappeared
    ) {
        return (0, failures);
    }
    let failures = if matches!(
        outcome,
        Outcome::Adverse | Outcome::Ineffective | Outcome::Temporary
    ) {
        (failures + 1).min(5)
    } else {
        0
    };
    (10 << failures, failures)
}
impl Limits {
    /// The single capped way to write a cooldown. `extend_only` keeps a longer
    /// existing deadline (neutral holds must never shorten a real backoff).
    /// Returns false when the table is full and `id` is new.
    fn put_cooldown(&mut self, id: u64, until: Instant, failures: u32, extend_only: bool) -> bool {
        let room = self.cooldown.len() < MAX_TRACKED;
        match self.cooldown.get_mut(&id) {
            Some(c) => {
                if !extend_only || c.0 < until {
                    c.0 = until;
                }
                c.1 = failures;
                true
            }
            None if room => {
                self.cooldown.insert(id, (until, failures));
                true
            }
            None => false,
        }
    }
    fn failures(&self, id: u64) -> u32 {
        self.cooldown.get(&id).map_or(0, |c| c.1)
    }
    fn prune(&mut self, now: Instant) {
        self.sizing
            .retain(|_, z| now.saturating_duration_since(z.at).as_secs() < SIZING_TTL_SECS);
        self.cooldown
            .retain(|_, (t, _)| now.saturating_duration_since(*t).as_secs() < 600);
    }
    /// The ceiling that applies at `now`: expired entries impose nothing, and a
    /// below-minimum "stop asking" ceiling relaxes to a probe after PROBE_AFTER_SECS.
    fn ceiling(&self, id: u64, now: Instant) -> Option<u64> {
        let z = self.sizing.get(&id)?;
        let age = now.saturating_duration_since(z.at).as_secs();
        if age >= SIZING_TTL_SECS {
            return None;
        }
        match z.ceiling {
            Some(c) if c < MIN_REQUEST && age >= PROBE_AFTER_SECS => Some(MIN_REQUEST),
            c => c,
        }
    }
    fn cooling(&self, id: u64, now: Instant) -> bool {
        self.cooldown.get(&id).is_some_and(|(t, _)| *t > now)
    }
    /// ONE transition per intervention: sizing and cooldown are decided together
    /// and written once, so a single outcome can never compound itself.
    fn learn(&mut self, id: u64, r: &Record, now: Instant) {
        self.prune(now);
        let prior = self.failures(id);
        let eagain =
            r.kernel_result == "eagain" || (r.kernel_result == "mixed" && r.eagain_requests > 0);
        if r.kernel_result == "accepted" && r.outcome == Outcome::Sustained {
            self.sizing.remove(&id);
        }
        if eagain {
            let per_request = (r.requested / r.request_count.max(1)).max(1);
            match r.partial_reclaim {
                // Measured, attributable progress: the kernel proved this much.
                Some("confirmed") => {
                    // Per-request share of what the kernel really reclaimed; never
                    // rounded UP to the minimum (a one-page result stays one page).
                    let proven = floor_page(
                        r.proactive_bytes.unwrap_or(0).min(r.requested) / r.request_count.max(1),
                    );
                    let harmed = r.local_harm == Some(true);
                    if self.sizing.len() < MAX_TRACKED || self.sizing.contains_key(&id) {
                        let z = self.sizing.entry(id).or_insert(Sizing {
                            ceiling: None,
                            streak: 0,
                            at: now,
                        });
                        z.at = now;
                        z.ceiling = Some(match (z.ceiling, harmed) {
                            // Local harm never raises a limit.
                            (Some(old), true) => old.min(proven),
                            _ => proven,
                        });
                        if !harmed {
                            z.streak = 0;
                        }
                    }
                    let (secs, n) = backoff(r.outcome, prior);
                    if secs > 0 {
                        self.put_cooldown(id, now + Duration::from_secs(secs), n, false);
                    }
                }
                // Measured, attributable, nothing reclaimed: halve ONE step from the
                // request that failed (not from a shared base) and back off harder.
                Some("none_observed") => {
                    let mut streak = prior.saturating_add(1).min(5);
                    if self.sizing.len() < MAX_TRACKED || self.sizing.contains_key(&id) {
                        let z = self.sizing.entry(id).or_insert(Sizing {
                            ceiling: None,
                            streak: 0,
                            at: now,
                        });
                        z.at = now;
                        z.streak = (z.streak + 1).min(5);
                        streak = streak.max(z.streak);
                        z.ceiling = Some((per_request / 2).max(MIN_REQUEST));
                    }
                    let (secs, n) = backoff(r.outcome, prior);
                    let learned = (120u64 << streak).min(3600);
                    self.put_cooldown(
                        id,
                        now + Duration::from_secs(secs.max(learned)),
                        n.max(streak),
                        false,
                    );
                }
                // Unmeasured / concurrent / disproportionate / unknown: no verdict.
                // Ceiling, streak and failure count stay; only a short non-escalating hold.
                _ => {
                    self.put_cooldown(id, now + NEUTRAL_HOLD, prior, true);
                }
            }
            return;
        }
        let (secs, n) = backoff(r.outcome, prior);
        if secs > 0 {
            self.put_cooldown(id, now + Duration::from_secs(secs), n, false);
        }
    }
}
fn floor_page(n: u64) -> u64 {
    n / 4096 * 4096
}
/// Apply a learned ceiling to a request; 0 = too small to be worth asking.
fn limited(requested: u64, ceiling: Option<u64>) -> u64 {
    // No learned limit and no profile: the caller's own request stands.
    let Some(c) = ceiling else { return requested };
    let n = floor_page(requested.min(c));
    if n < MIN_REQUEST { 0 } else { n }
}
/// Assist would have made none of these requests, so it could not have learned from
/// them. Learning anyway would renew its cooldown for as long as reclaims go on.
fn avoided(r: &Record) -> bool {
    !r.assist.is_empty()
        && r.assist
            .iter()
            .all(|a| a.decision == outcomes::Decision::Skip)
}
fn finish(r: Record, generation: u64) {
    outcomes::result(&r.ledger_ids, r.outcome);
    if crate::config::try_get().is_some_and(|c| c.behavior.mode == BehaviorMode::Off) {
        return;
    }
    let mut s = STATE.lock().unwrap();
    if generation != GENERATION.load(Ordering::Relaxed) {
        return;
    }
    if r.eagain_requests > 0 {
        let n = r.eagain_requests;
        diag::add(&diag::EAGAIN_TOTAL, n);
        diag::add(
            match r.partial_reclaim {
                Some("confirmed") => &diag::EAGAIN_CONFIRMED,
                Some("none_observed") => &diag::EAGAIN_NONE,
                Some("unattributed_concurrent") => &diag::EAGAIN_CONCURRENT,
                _ => &diag::EAGAIN_UNMEASURED,
            },
            n,
        );
    }
    if let Some(id) = r.target {
        // Assist-only learning: observe mode keeps statistics but no limits.
        // Observe learns into the SHADOW store so its counterfactual is informed but
        // can never leak into live (Assist) decisions.
        match crate::config::try_get().map(|c| c.behavior.mode) {
            Some(BehaviorMode::Assist) => LIMITS.lock().unwrap().learn(id, &r, Instant::now()),
            Some(BehaviorMode::Observe) if !avoided(&r) => {
                SHADOW.lock().unwrap().learn(id, &r, Instant::now())
            }
            _ => {}
        }
        if r.application
            .as_ref()
            .is_some_and(|app| s.usage.data.contains_key(app))
        {
            s.usage.rev += 1;
        }
        if let Some(app) = &r.application
            && let Some(u) = s.usage.data.get_mut(app)
        {
            u.reclaim_requests = u.reclaim_requests.saturating_add(r.request_count);
            u.accepted_requests = u.accepted_requests.saturating_add(r.accepted_requests);
            u.sustained = u
                .sustained
                .saturating_add(u64::from(r.outcome == Outcome::Sustained));
            u.adverse = u
                .adverse
                .saturating_add(u64::from(r.outcome == Outcome::Adverse));
            if !r.overlapping
                && !matches!(
                    r.outcome,
                    Outcome::ConcurrentReclaim | Outcome::Inconclusive | Outcome::Disappeared
                )
                && let Some(n) = r.points.last().and_then(|p| p.refaults)
            {
                u.post_refaults = Some(u.post_refaults.unwrap_or(0).saturating_add(n))
            }
        }
    }
    if s.feedback.len() >= 128 {
        s.feedback.pop_front();
    }
    s.feedback.push_back(r);
}
/// Assist-only sizing: never more than the reclaimable estimate, never more
/// than the kernel recently proved available (`ceiling`), and never a request
/// too small to be worth measuring. Returns 0 to skip the group.
fn size_request(
    a: &profiler::Assessment,
    swap_headroom: u64,
    ceiling: Option<u64>,
    requested: u64,
) -> u64 {
    let eligible = !a.reuse && !a.thrashing && !a.constrained && a.contention == "quiet";
    // Anonymous pages can only go where this cgroup may swap them: bounded by its
    // own hierarchical memory.swap.max (0 = none) as well as the system headroom.
    // An unmeasured local limit is treated as "no anonymous evidence".
    let local = a.local_swap_room.unwrap_or(0);
    let anon_full = if eligible {
        a.inactive_anon_bytes
            .min(swap_headroom.saturating_sub(a.cold_bytes))
            .min(local)
    } else {
        0
    };
    let reclaimable = a.cold_bytes.saturating_add(anon_full);
    if reclaimable < MIN_RECLAIMABLE {
        diag::add(&diag::SIZING_SMALL_GROUP, 1);
        return 0;
    }
    let mut amount = requested
        .min(a.cold_bytes / 16 + anon_full / 32)
        .min(reclaimable);
    if let Some(c) = ceiling
        && amount > c
    {
        amount = c;
        diag::add(&diag::SIZING_CAPPED, 1);
    }
    let amount = amount / 4096 * 4096;
    if amount < MIN_REQUEST {
        diag::add(&diag::SIZING_SMALL_GROUP, 1);
        return 0;
    }
    amount
}
/// Learned limits an Observe-mode run WOULD have had. Strictly separate from
/// `LIMITS`: nothing a live decision reads is ever written here, and switching to
/// Assist starts from `LIMITS` alone.
static SHADOW: LazyLock<Mutex<Limits>> = LazyLock::new(Default::default);
/// The size to request (0 = skip) and, in Observe mode, what Assist would have
/// answered: for the record only.
pub fn budget<'a>(
    mode: BehaviorMode,
    path: &'a str,
    requested: u64,
    targeted: &mut std::collections::HashSet<&'a str>,
) -> (u64, Option<Advice>) {
    match mode {
        BehaviorMode::Assist => (evaluate(&LIMITS, path, requested, targeted).0, None),
        BehaviorMode::Observe => {
            // Counterfactual only: private scratch set, shadow limits, and the live
            // answer is always the caller's own request.
            let mut scratch = targeted.clone();
            let (would, reason) = evaluate(&SHADOW, path, requested, &mut scratch);
            diag::add(&diag::CF_REQUESTED_KB, requested / 1024);
            diag::add(&diag::CF_BUDGET_KB, would / 1024);
            diag::add(
                if would == 0 {
                    &diag::CF_SKIPPED
                } else if would < requested {
                    &diag::CF_REDUCED
                } else {
                    &diag::CF_ALLOWED
                },
                1,
            );
            (requested, Some(Advice::new(requested, would, reason)))
        }
        BehaviorMode::Off => (requested, None),
    }
}
fn evaluate<'a>(
    limits: &Mutex<Limits>,
    path: &'a str,
    requested: u64,
    targeted: &mut std::collections::HashSet<&'a str>,
) -> (u64, &'static str) {
    let now = Instant::now();
    // Cooldowns and learned ceilings are enforced from their own store, BEFORE the
    // collection state is consulted: a busy mutex, a missing profile or a stale
    // sample must never lift a limit that was learned from a real outcome.
    let target = telemetry::inode(path);
    let ceiling = {
        let l = limits.lock().unwrap();
        if target.is_some_and(|id| l.cooling(id, now)) {
            return (0, "cooldown");
        }
        target.and_then(|id| l.ceiling(id, now))
    };
    match STATE.try_lock() {
        Ok(s) => judge(Some(&s), path, target, ceiling, requested, targeted),
        Err(_) => judge(None, path, target, ceiling, requested, targeted),
    }
}
/// The answer once no cooldown applies. `state`: `None` while it is being updated.
fn judge<'a>(
    state: Option<&State>,
    path: &'a str,
    target: Option<u64>,
    ceiling: Option<u64>,
    requested: u64,
    targeted: &mut std::collections::HashSet<&'a str>,
) -> (u64, &'static str) {
    // Without a usable profile only a learned limit can change the request.
    let unprofiled = || {
        let n = limited(requested, ceiling);
        (n, if n < requested { "size" } else { "no_profile" })
    };
    let Some(s) = state else {
        return unprofiled();
    };
    let Some(e) = s.groups.get(path) else {
        return unprofiled();
    };
    let Some(a) = &e.assessment else {
        return unprofiled();
    };
    if e.sample.at.elapsed() > Duration::from_secs(7) || target != Some(e.sample.ino) {
        return unprofiled();
    }
    if a.protect() {
        return (0, "protected");
    }
    if e.app.is_none() {
        return (0, "unknown_owner");
    }
    if targeted.contains(path) {
        return (0, "already_targeted");
    }
    let swap_free = s.system["counters"]["swap_free_kb"]
        .as_u64()
        .unwrap_or(0)
        .saturating_mul(1024);
    let swap_total = s.system["counters"]["swap_total_kb"]
        .as_u64()
        .unwrap_or(0)
        .saturating_mul(1024);
    // Keep at least 25% of configured swap unused after this estimate.
    let swap_headroom = swap_free.saturating_sub(swap_total / 4);
    let amount = size_request(a, swap_headroom, ceiling, requested);
    if amount == 0 {
        return (0, "size");
    }
    targeted.insert(path);
    (amount, if amount < requested { "size" } else { "fits" })
}
pub fn query(arg: &str) -> Result<String, String> {
    let mode = crate::config::get().behavior.mode;
    if arg == "usage" && CHANNEL.get().is_none() {
        return Ok(json!(mgd_common::usage::load().map_err(|e| e.to_string())?).to_string());
    }
    if arg == "reset-confirmed" {
        // Persist FIRST: if the empty file cannot be written, memory is left intact
        // and the caller is told, instead of memory and disk silently disagreeing.
        // Bumping the generation first stops any in-flight older snapshot.
        let generation = USAGE_GENERATION.fetch_add(1, Ordering::AcqRel) + 1;
        {
            let mut newest = PERSIST.lock().unwrap();
            if generation != USAGE_GENERATION.load(Ordering::Acquire) {
                return Err("usage reset superseded by a concurrent reset".into());
            }
            history::HistoryTracker::save(&Default::default()).map_err(|e| e.to_string())?;
            *newest = 0;
        }
        let mut s = STATE.lock().unwrap();
        if generation != USAGE_GENERATION.load(Ordering::Acquire) {
            return Err("usage reset superseded by a concurrent reset".into());
        }
        s.usage = history::HistoryTracker::empty();
        let rev = s.usage.rev;
        s.usage.mark_saved(rev);
        s.feedback.clear();
        GENERATION.fetch_add(1, Ordering::Relaxed);
        return Ok(json!({"reset": true}).to_string());
    }
    if !matches!(arg, "usage" | "history" | "stats" | "list") {
        if mode == BehaviorMode::Off {
            return Err("behavior disabled".into());
        }
        let pid = arg.parse::<u32>().map_err(|_| "expected PID")?;
        let current_start = mgd_common::process::stat_identity(pid)
            .2
            .ok_or("process disappeared")?;
        let (
            start,
            path,
            app,
            sample,
            assessment,
            identified,
            cooldown,
            policy_protected,
            foreground,
        ) = {
            let s = STATE.lock().unwrap();
            if let Some((reason, Some(t))) = s.excluded.get(&pid)
                && *t == current_start
            {
                return Ok(
                    json!({"pid":pid,"target":null,"target_reason":reason,"assessment":null})
                        .to_string(),
                );
            }
            let (start, path, app) = s.pids.get(&pid).ok_or("not observed")?;
            if *start != current_start {
                return Err("process changed".into());
            }
            let Some(entry) = s.groups.get(path) else {
                return Ok(json!({"pid":pid,"application":app,"target":null,"assessment":null,"policy_protected":s.protected.contains(&pid),"target_reason":if s.failed.contains(path){"read_failed"}else{"sample_budget"}}).to_string());
            };
            (
                *start,
                path.clone(),
                app.clone(),
                entry.sample.clone(),
                entry.assessment.clone(),
                entry.app.is_some(),
                LIMITS
                    .lock()
                    .unwrap()
                    .cooldown
                    .get(&entry.sample.ino)
                    .map(|(t, _)| t.saturating_duration_since(Instant::now()).as_secs()),
                s.protected.contains(&pid),
                s.foreground,
            )
        };
        if Some(start) != mgd_common::process::stat_identity(pid).2
            || mgd_common::util::read_process_cgroup_path(pid).as_ref() != Some(&path)
        {
            return Err("process changed".into());
        }
        if telemetry::inode(&path) != Some(sample.ino) {
            return Err("cgroup changed".into());
        }
        let age = sample.at.elapsed().as_millis();
        return Ok(json!({
            "pid":pid,"application":app,"target":sample.ino,"age_ms":age,
            "policy_protected":policy_protected,"foreground_status":foreground,"attribution":if identified{"single_executable"}else{"ambiguous"},
            "protection_reasons":assessment.as_ref().map(|a|{let mut reasons=a.reasons();if !identified{reasons.push("ambiguous_membership")}reasons}),
            "evidence_scope":"cgroup","behavior_affects_decisions":mode==BehaviorMode::Assist && age<=7000 && assessment.is_some(),"target_reason":"sampled",
            "fields":sample.fields,"assessment":assessment,"mode":mode,
            "protect":assessment.as_ref().map(|a|a.protect()||!identified),
            "cooldown_seconds":cooldown,"expired":age>7000
        })
        .to_string());
    }
    let providers = crate::plugin_server::connected();
    let s = STATE.lock().unwrap();
    if mode == BehaviorMode::Off && !matches!(arg, "usage" | "stats" | "reset-confirmed") {
        return Err("behavior disabled".into());
    }
    let result = match arg {
        "usage" => json!(s.usage.data),
        "history" => json!(s.feedback),
        "stats" => {
            let mut by_target = std::collections::BTreeMap::new();
            for r in &s.feedback {
                if let Some(id) = r.target {
                    let group=by_target.entry(id).or_insert_with(||json!({"requests":0,"accepted":0,"windows":0,"unattributed":0,"requested_bytes":0}));
                    for (key, amount) in [
                        ("requests", r.request_count),
                        ("accepted", r.accepted_requests),
                        ("windows", 1),
                        (
                            "unattributed",
                            if r.application.is_none() {
                                r.request_count
                            } else {
                                0
                            },
                        ),
                        ("requested_bytes", r.requested),
                    ] {
                        group[key] = json!(group[key].as_u64().unwrap_or(0).saturating_add(amount));
                    }
                }
            }
            json!({"group_history":by_target,
                "mode": mode, "system": s.system, "groups": s.groups.len(),
                "dropped": DROPPED.load(Ordering::Relaxed), "storage_error": s.usage.error,
                "coverage":s.coverage,"foreground_status":if mode==BehaviorMode::Off{"disabled"}else if s.foreground.is_empty(){"awaiting_sample"}else if s.foreground=="awaiting_event" && !providers.iter().any(|p|p=="mgd-kde"){"no_provider"}else{s.foreground},
                "snapshot_age_ms":s.system_at.map(|t|t.elapsed().as_millis()),
                "plugins":providers,"history_windows":s.feedback.len(),"history_requests":s.feedback.iter().map(|r|r.request_count).sum::<u64>(),
                "telemetry_missing": telemetry_missing(&s.groups),
                "reclaim_diagnostics": diag::snapshot(),
                "assist_outcomes": outcomes::snapshot()
            })
        }
        "list" => {
            let mut rows: Vec<_> = s.pids.iter().map(|(pid,(_,path,app))| {
                json!({"pid":pid,"application":app,"target":s.groups.get(path).map(|e|e.sample.ino),"policy_protected":s.protected.contains(pid),"target_reason":if s.failed.contains(path){"read_failed"}else if s.groups.contains_key(path){"sampled"}else{"sample_budget"}})
            }).collect();
            rows.extend(s.excluded.iter().map(|(pid,(why,_))|json!({"pid":pid,"application":null,"target":null,"target_reason":why})));
            Value::Array(rows)
        }
        _ => unreachable!("PID queries return before taking the state snapshot"),
    };
    Ok(result.to_string())
}
fn telemetry_missing(groups: &HashMap<String, Entry>) -> Value {
    const REQUIRED: &[&str] = &[
        "bytes",
        "swap_bytes",
        "inactive_file",
        "inactive_anon",
        "workingset_refault_file",
        "workingset_refault_anon",
        "local_pgsteal_proactive",
        "local_pgsteal_direct",
        "local_pgsteal_kswapd",
        "local_pgmajfault",
        "workingset_activate_file",
        "workingset_activate_anon",
        "usage_usec",
        "high",
        "max",
        "hierarchy_memory.min",
        "hierarchy_memory.low",
        "file",
        "file_mapped",
        "file_writeback",
        "file_dirty",
        "shmem",
        "unevictable",
        "memory_some_us",
        "memory_full_us",
        "cpu_some_us",
        "io_some_us",
        "hierarchy_memory.max",
        "hierarchy_memory.high",
    ];
    let mut missing = serde_json::Map::new();
    for key in REQUIRED {
        let n = groups
            .values()
            .filter(|e| !e.sample.fields.contains_key(*key))
            .count();
        if n > 0 {
            missing.insert((*key).into(), json!(n));
        }
    }
    json!({"sampled_groups": groups.len(), "missing_by_key": missing})
}
#[cfg(test)]
#[test]
fn missing_telemetry_is_reported_per_key() {
    let report = telemetry_missing(&HashMap::new());
    assert_eq!(report["sampled_groups"], 0);
    assert!(report["missing_by_key"].as_object().unwrap().is_empty());
}
#[cfg(test)]
#[test]
fn slow_usage_persistence_does_not_hold_shared_behavior_state() {
    let snapshot = mgd_common::usage::History::new();
    let generation = USAGE_GENERATION.load(Ordering::Acquire);
    persist_usage_with(&snapshot, generation, 1, || {
        std::thread::sleep(Duration::from_millis(25));
        assert!(STATE.try_lock().is_ok());
        Ok(())
    })
    .unwrap();
}
#[cfg(test)]
mod tests;
