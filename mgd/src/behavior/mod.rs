//! A bounded consumer of the existing scanner. No lifecycle or resource actuator.
pub(crate) mod denied;
pub(crate) mod diag;
mod feedback;
mod history;
mod profiler;
mod telemetry;

use crate::monitor::{process::Process, psi::MemoryPressure};
pub use feedback::track;
use feedback::{Outcome, Record};
use mgd_common::{
    settings::{Behavior, BehaviorMode, valid_id},
    types::Pid,
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        LazyLock, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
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
    at: Instant,
}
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
    cooldown: HashMap<u64, (Instant, u32)>,
    sizing: HashMap<u64, Sizing>,
    usage: history::HistoryTracker,
}
static STATE: LazyLock<Mutex<State>> = LazyLock::new(Default::default);
static GENERATION: AtomicU64 = AtomicU64::new(0);
static USAGE_GENERATION: AtomicU64 = AtomicU64::new(0);
static PERSIST: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
fn persist_usage(data: &mgd_common::usage::History, generation: u64) -> std::io::Result<()> {
    persist_usage_with(data, generation, || history::HistoryTracker::save(data))
}
fn persist_usage_with(
    _data: &mgd_common::usage::History,
    generation: u64,
    save: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    let _guard = PERSIST.lock().unwrap();
    if generation != USAGE_GENERATION.load(Ordering::Acquire) {
        return Ok(());
    }
    save()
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
        s.cooldown.clear();
        s.sizing.clear();
        s.feedback.clear();
    }
}
pub fn flush() {
    if CHANNEL.get().is_some() {
        let generation = USAGE_GENERATION.load(Ordering::Acquire);
        let snapshot = {
            let mut s = STATE.lock().unwrap();
            s.usage
                .should_save(Instant::now(), true)
                .then(|| s.usage.data.clone())
        };
        if snapshot.is_some_and(|data| persist_usage(&data, generation).is_err()) {
            eprintln!("mgd: usage flush failed")
        }
    }
}
static DROPPED: AtomicU64 = AtomicU64::new(0);
fn dropped() {
    DROPPED.fetch_add(1, Ordering::Relaxed);
}
use mgd_common::settings::shared_runtime;
static CHANNEL: OnceLock<Option<SyncSender<Batch>>> = OnceLock::new();
fn worker() -> Option<SyncSender<Batch>> {
    let initial_generation = USAGE_GENERATION.load(Ordering::Acquire);
    feedback::init();
    let (tx, rx) = mpsc::sync_channel::<Batch>(2);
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
pub fn submit(
    cfg: Behavior,
    procs: &[Process],
    fg: Option<Pid>,
    pressure: bool,
    p: &MemoryPressure,
    vm: &str,
    mem: &crate::monitor::meminfo::MemInfo,
    imminent: Vec<String>,
) {
    if cfg.mode == BehaviorMode::Off {
        return;
    }
    let Some(tx) = CHANNEL.get_or_init(worker) else {
        return;
    };
    let mut excluded = Exclusions::new();
    let mut unknown = HashSet::new();
    let mut members = Vec::with_capacity(procs.len().min(4096));
    let mut foreground = if fg.is_some() {
        "unmapped_pid"
    } else {
        crate::plugin_server::foreground_status()
    };
    for proc in procs.iter().take(4096) {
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
    if tx
        .try_send(Batch {
            ticks: history::boot_ticks(),
            excluded,
            unknown,
            foreground,
            overflow: procs.len().saturating_sub(4096),
            generation: GENERATION.load(Ordering::Relaxed),
            at: Instant::now(),
            members,
            system: telemetry::system(vm, p, mem),
            pressure,
            cfg,
            imminent,
        })
        .is_err()
    {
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
            entries.insert(
                path.to_owned(),
                Entry {
                    stall_rate,
                    sample,
                    assessment,
                    app: app.map(String::from),
                },
            );
        } else {
            failed.insert(path.to_owned());
        }
    }
    profiles.retain(|k, _| entries.contains_key(k));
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
        .then(|| s.usage.data.clone());
    let usage_generation = USAGE_GENERATION.load(Ordering::Acquire);
    drop(s);
    if save.is_some_and(|data| persist_usage(&data, usage_generation).is_err()) {
        STATE.lock().unwrap().usage.error = true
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
fn learn_size(s: &mut State, id: u64, r: &Record, now: Instant) {
    s.sizing
        .retain(|_, z| now.saturating_duration_since(z.at).as_secs() < 3600);
    if r.kernel_result == "accepted" && r.outcome == Outcome::Sustained {
        s.sizing.remove(&id);
        return;
    }
    if r.kernel_result != "eagain" || (s.sizing.len() >= 512 && !s.sizing.contains_key(&id)) {
        return;
    }
    let z = s.sizing.entry(id).or_insert(Sizing {
        ceiling: None,
        streak: 0,
        at: now,
    });
    z.at = now;
    match r.partial_reclaim {
        // The kernel proved this much is available; do not ask for more.
        Some("confirmed") => {
            z.streak = 0;
            z.ceiling = Some(r.proactive_bytes.unwrap_or(0).max(MIN_REQUEST));
        }
        // No evidence of progress (or unmeasured): shrink and back off.
        Some("none_observed") | Some("unmeasured") => {
            z.streak = (z.streak + 1).min(5);
            z.ceiling = Some((r.requested >> z.streak).max(MIN_REQUEST));
            let secs = 120u64 << z.streak;
            let until = now + Duration::from_secs(secs.min(3600));
            let n = z.streak;
            s.cooldown
                .entry(id)
                .and_modify(|c| {
                    if c.0 < until {
                        *c = (until, n)
                    }
                })
                .or_insert((until, n));
        }
        // Concurrent kernel activity: neither credit nor blame this request.
        _ => {}
    }
}
fn finish(r: Record, generation: u64) {
    if crate::config::try_get().is_some_and(|c| c.behavior.mode == BehaviorMode::Off) {
        return;
    }
    let mut s = STATE.lock().unwrap();
    if generation != GENERATION.load(Ordering::Relaxed) {
        return;
    }
    if r.kernel_result == "eagain" {
        diag::add(&diag::EAGAIN_TOTAL, 1);
        diag::add(
            match r.partial_reclaim {
                Some("confirmed") => &diag::EAGAIN_CONFIRMED,
                Some("none_observed") => &diag::EAGAIN_NONE,
                Some("unattributed_concurrent") => &diag::EAGAIN_CONCURRENT,
                _ => &diag::EAGAIN_UNMEASURED,
            },
            1,
        );
    }
    if let Some(id) = r.target {
        let now = Instant::now();
        s.cooldown
            .retain(|_, (t, _)| now.saturating_duration_since(*t).as_secs() < 600);
        learn_size(&mut s, id, &r, now);
        let previous = s.cooldown.get(&id).map_or((now, 0), |v| *v);
        let (secs, n) = backoff(r.outcome, previous.1);
        if secs > 0 && (s.cooldown.len() < 512 || s.cooldown.contains_key(&id)) {
            s.cooldown.insert(id, (now + Duration::from_secs(secs), n));
        }
        if let Some(app) = &r.application
            && let Some(u) = s.usage.data.get_mut(app)
        {
            u.reclaim_requests = u.reclaim_requests.saturating_add(r.request_count);
            if r.operation == "accepted" {
                u.accepted_requests = u.accepted_requests.saturating_add(r.request_count);
            }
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
    let anon_full = if eligible {
        a.inactive_anon_bytes
            .min(swap_headroom.saturating_sub(a.cold_bytes))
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
pub fn budget<'a>(
    mode: BehaviorMode,
    path: &'a str,
    requested: u64,
    targeted: &mut std::collections::HashSet<&'a str>,
) -> u64 {
    if mode != BehaviorMode::Assist {
        return requested;
    }
    let Ok(s) = STATE.try_lock() else {
        return requested;
    };
    let Some(e) = s.groups.get(path) else {
        return requested;
    };
    let Some(a) = &e.assessment else {
        return requested;
    };
    if e.sample.at.elapsed() > Duration::from_secs(7)
        || telemetry::inode(path) != Some(e.sample.ino)
    {
        return requested;
    }
    if e.app.is_none()
        || a.protect()
        || targeted.contains(path)
        || s.cooldown
            .get(&e.sample.ino)
            .is_some_and(|(t, _)| *t > Instant::now())
    {
        return 0;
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
    let amount = size_request(
        a,
        swap_headroom,
        s.sizing.get(&e.sample.ino).and_then(|z| z.ceiling),
        requested,
    );
    if amount == 0 {
        return 0;
    }
    targeted.insert(path);
    amount
}
pub fn query(arg: &str) -> Result<String, String> {
    let mode = crate::config::get().behavior.mode;
    if arg == "usage" && CHANNEL.get().is_none() {
        return Ok(json!(mgd_common::usage::load().map_err(|e| e.to_string())?).to_string());
    }
    if arg == "reset-confirmed" {
        let generation = {
            let mut s = STATE.lock().unwrap();
            s.usage = history::HistoryTracker::default();
            s.feedback.clear();
            GENERATION.fetch_add(1, Ordering::Relaxed);
            USAGE_GENERATION.fetch_add(1, Ordering::AcqRel) + 1
        };
        let _guard = PERSIST.lock().unwrap();
        history::HistoryTracker::save(&Default::default()).map_err(|e| e.to_string())?;
        if generation != USAGE_GENERATION.load(Ordering::Acquire) {
            return Err("usage reset superseded by a concurrent reset".into());
        }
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
                s.cooldown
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
                        (
                            "accepted",
                            if r.operation == "accepted" {
                                r.request_count
                            } else {
                                0
                            },
                        ),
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
                "reclaim_diagnostics": diag::snapshot()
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
    persist_usage_with(&snapshot, generation, || {
        std::thread::sleep(Duration::from_millis(25));
        assert!(STATE.try_lock().is_ok());
        Ok(())
    })
    .unwrap();
}
#[cfg(test)]
mod tests;
