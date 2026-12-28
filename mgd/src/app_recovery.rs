//! Application-aware foreground recovery (MGD 2.1).
//!
//! One authoritative foreground state (`State`) answers three questions for every
//! intervention path: *who is in front* (verified window + application group),
//! *who may be resumed* (only stops MGD itself owns) and *how fast* (one shared
//! pacer for every automatic resume).
//!
//! Safety invariants (each has a test):
//! * only processes MGD froze are resumed, by exact `(pid, start, stop_id)` claim,
//!   never a cgroup or a tree; a stale queue entry cannot touch a newer stop;
//! * manual freezes are never resumed automatically (the shutdown rescue sweep is
//!   the single documented exception);
//! * the verified window and its verified group are protected below Critical
//!   pressure; at Critical and above nothing is immune;
//! * every automatic resume except the focused window itself passes the memory
//!   gate; the window is resumed at once (one process, pre-existing behaviour) but
//!   is charged to the same pacer;
//! * focus change, provider loss, configuration disable and shutdown cancel
//!   unclaimed work before the next signal (epoch check);
//! * nothing here does I/O or signals while holding the state lock.
//!
//! Telemetry derives from outcomes (delivered / gone / replaced / failed / skipped
//! stay apart). `*_signal_ms` is SIGCONT acceptance; running/progress are
//! process-level observations of the same generation; application responsiveness
//! is NOT measured.

use crate::appgroup::{self, GroupKey, ProcFs};
use crate::executor::Signaled;
use crate::executor::registry::{FreezeMeta, FrozenRegistry, Owner, RecState};
use crate::monitor::process::Process;
use crate::monitor::psi::PressureLevel;
use crate::notify::{self, App, Event};
use mgd_common::settings::AppRecovery;
use mgd_common::types::Pid;
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_MEMBERS: usize = 256;
const MAX_RESOLVES: usize = 512;
const MAX_VICTIMS: usize = 2048;
const VERDICT_TTL: Duration = Duration::from_secs(5);
const VERDICT_CAP: usize = 1024;
const MAX_GRACE: usize = 2048;
const MAX_GROUP_GRACE: usize = 8;
const MAX_CONFIRMS: usize = 32;
const MAX_REASONS: usize = 8;
const MAX_STASH: usize = 4;
const MAX_BACKOFF: usize = 512;
const MAX_DELIVERED: usize = 1024;
/// Charged when a member's freeze-time RSS is unknown (conservative, both owners).
const UNKNOWN_EST_KB: u64 = 262_144;
const MIN_EST_KB: u64 = 4_096;
const OSCILLATION_WINDOW: Duration = Duration::from_secs(120);
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(3);
const SESSION_MAX_SECS: u64 = 300;
const LATE_FLAG: u64 = 1 << 62;
const REASSESS_FLAG: u64 = 1 << 63;

// ── telemetry ────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize)]
pub struct SessionRecord {
    pub seq: u64,
    /// "focus", "late" (members found after the focus event) or "reassess".
    pub kind: &'static str,
    pub started_unix: u64,
    pub window_pid: u32,
    pub confidence: &'static str,
    /// Window group resolution at focus time (the plugin thread's synchronous cost).
    pub resolve_us: u64,
    pub group_procs: usize,
    pub requested: usize,
    pub attempted: usize,
    pub delivered: usize,
    /// Process was already gone, or a different generation held the PID.
    pub gone: usize,
    pub failed: usize,
    /// Refused before any signal (stale claim, already delivered, cancelled).
    pub skipped: usize,
    pub deferred_steps: u32,
    pub deferred_members: usize,
    pub est_total_kb: u64,
    pub defer_reasons: Vec<(String, u32)>,
    pub starvation_overrides: u32,
    /// "delivered" | "gone" | "replaced" | "failed" for the focused window itself.
    pub window_outcome: Option<&'static str>,
    pub window_signal_ms: Option<u64>,
    pub first_signal_ms: Option<u64>,
    pub first_running_ms: Option<u64>,
    pub first_progress_ms: Option<u64>,
    pub complete_ms: Option<u64>,
    /// "restored" | "nothing-owned" | "pending"
    pub cpu_restore: Option<&'static str>,
    pub cpu_restore_us: Option<u64>,
    pub some_avg10_before: Option<f64>,
    pub some_avg10_after: Option<f64>,
    /// The two deltas below are system-wide over the session, not per application.
    pub vm_scope: &'static str,
    pub swapin_pages: Option<u64>,
    pub refaults: Option<u64>,
    /// Interventions actually vetoed by foreground protection during the session.
    pub vetoes: u32,
    pub last_failure: Option<String>,
    /// "running" | "complete" | "partial" | "failed" | "incomplete" | "empty" |
    /// "window-only" | "cancelled" | "expired" | "disabled"
    pub outcome: &'static str,
    /// Always "not measured": SIGCONT / CPU progress do not prove responsiveness.
    pub responsiveness: &'static str,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Counters {
    pub focus_events: u64,
    pub duplicate_focus: u64,
    pub provider_losses: u64,
    pub sessions: u64,
    pub cancelled_sessions: u64,
    pub window_resumes: u64,
    pub resume_delivered: u64,
    pub resume_gone: u64,
    pub resume_failed: u64,
    pub resume_skipped: u64,
    pub victims_delivered: u64,
    pub deferred_hard: u64,
    pub deferred_soft: u64,
    pub starvation_overrides: u64,
    pub vetoes: u64,
    pub oscillations: u64,
    pub cpu_restored: u64,
    pub cpu_nothing_owned: u64,
    pub cpu_pending: u64,
    pub reassessments: u64,
    pub truncated: u64,
}

enum Ev {
    Window { outcome: &'static str, ms: u64 },
    Cpu { what: &'static str, us: u64 },
    Running(u64),
    Progress(u64),
}

fn apply_ev(rec: &mut SessionRecord, ev: &Ev) {
    match ev {
        Ev::Window { outcome, ms } => {
            rec.window_outcome = Some(outcome);
            if *outcome == "delivered" {
                rec.window_signal_ms.get_or_insert(*ms);
            }
            if rec.outcome == "empty" && *outcome == "delivered" {
                rec.outcome = "window-only";
            }
        }
        Ev::Cpu { what, us } => {
            rec.cpu_restore = Some(what);
            rec.cpu_restore_us = Some(*us);
        }
        Ev::Running(ms) => {
            rec.first_running_ms.get_or_insert(*ms);
        }
        Ev::Progress(ms) => {
            rec.first_progress_ms.get_or_insert(*ms);
        }
    }
}

// ── state ────────────────────────────────────────────────────────────────────

#[derive(Clone)]
struct Focus {
    pid: Pid,
    start: Option<u64>,
    at: Instant,
    unix: u64,
    seq: u64,
    resolve_us: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct Member {
    pub pid: Pid,
    pub start: u64,
    pub name: String,
    pub est_kb: u64,
    /// A Spike Mode victim (completed through the spike tracker) rather than a
    /// ledger entry.
    pub victim: bool,
    /// The stop this entry was read from (0 = unknown/legacy).
    pub stop_id: u64,
}

struct Confirm {
    pid: Pid,
    start: u64,
    at: Instant,
    ticks: u64,
    seq: u64,
    focus_at: Instant,
}

#[derive(Clone, Copy, Debug, Default)]
struct Vm {
    pswpin: u64,
    refaults: u64,
}

/// One shared pacing/starvation budget for EVERY automatic resume, across focus
/// changes and sessions.
#[derive(Default)]
struct Pacer {
    next_release_at: Option<Instant>,
    /// Since when SOFT limits (alone) have been deferring recovery. Hard limits do
    /// not accrue here, so a long hard block cannot buy an immediate override.
    soft_since: Option<Instant>,
    last_vm: Option<(Instant, Vm)>,
}

fn is_soft(reason: &str) -> bool {
    matches!(reason, "stall-high" | "swap-in-storm")
}

impl Pacer {
    fn due(&self, now: Instant) -> bool {
        self.next_release_at.is_none_or(|t| now >= t)
    }

    fn released(&mut self, now: Instant, cfg: &AppRecovery) {
        self.next_release_at = Some(now + Duration::from_millis(cfg.pace_ms));
    }

    fn decide(
        &mut self,
        now: Instant,
        i: &mut GateInputs,
        cfg: &AppRecovery,
        est_kb: &[u64],
    ) -> Verdict {
        i.soft_wait = self
            .soft_since
            .map(|t| now.duration_since(t))
            .unwrap_or_default();
        let v = gate(i, cfg, est_kb);
        match &v {
            Verdict::Defer(r) if is_soft(r) => {
                self.soft_since.get_or_insert(now);
            }
            _ => self.soft_since = None,
        }
        v
    }
}

struct Session {
    epoch: u64,
    /// None for reassessment (independent of any focus identity).
    focus_seq: Option<u64>,
    t0: Instant,
    focus_at: Instant,
    queue: VecDeque<Member>,
    next_retry: Instant,
    truncated: bool,
    vm0: Option<Vm>,
    rec: SessionRecord,
}

#[derive(Default)]
struct State {
    /// Bumped whenever outstanding work must be abandoned (focus change, provider
    /// loss, disable). Checked before every signal.
    epoch: u64,
    seq: u64,
    handled_seq: u64,
    reassess_seq: u64,
    focus: Option<Focus>,
    key: Option<GroupKey>,
    key_conf: &'static str,
    protect: bool,
    members: HashMap<u32, u64>,
    /// Focus `seq` for which `members` was last fully published (0 = pending).
    members_seq: u64,
    fg_cgroups: HashSet<String>,
    verdicts: HashMap<(u32, u64), (String, Option<GroupKey>, Instant)>,
    grace: HashMap<(u32, u64), Instant>,
    group_grace: HashMap<GroupKey, Instant>,
    resumed_at: HashMap<(u32, u64), Instant>,
    victims: Vec<(Pid, u64, String)>,
    victim_rss: HashMap<(u32, u64), u64>,
    delivered: HashSet<(u32, u64)>,
    rescan: bool,
    session: Option<Session>,
    history: VecDeque<SessionRecord>,
    stash: Vec<(u64, Ev)>,
    confirms: Vec<Confirm>,
    counters: Counters,
    pacer: Pacer,
    last_reassess: Option<Instant>,
    backoff: HashMap<(u32, u64), Instant>,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(Default::default);
static WAKE: OnceLock<Arc<(Mutex<bool>, Condvar)>> = OnceLock::new();
static RELEASE: OnceLock<Arc<Mutex<Vec<Pid>>>> = OnceLock::new();

fn lock() -> std::sync::MutexGuard<'static, State> {
    // A poisoned lock only means a thread panicked mid-update of plain bookkeeping;
    // recovery must keep working.
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn bump(reasons: &mut Vec<(String, u32)>, reason: &str) {
    if let Some(r) = reasons.iter_mut().find(|r| r.0 == reason) {
        r.1 = r.1.saturating_add(1);
    } else if reasons.len() < MAX_REASONS {
        reasons.push((reason.to_owned(), 1));
    }
}

/// Insert with a hard cap: drop expired entries first, then the soonest-to-expire.
fn bounded_insert<K: Hash + Eq + Clone>(
    map: &mut HashMap<K, Instant>,
    cap: usize,
    now: Instant,
    k: K,
    deadline: Instant,
) {
    if map.len() >= cap && !map.contains_key(&k) {
        map.retain(|_, d| *d > now);
        if map.len() >= cap
            && let Some(oldest) = map.iter().min_by_key(|(_, d)| **d).map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
    map.insert(k, deadline);
}

impl State {
    fn push_history(&mut self, rec: SessionRecord, cap: usize) {
        while self.history.len() >= cap.max(1) {
            self.history.pop_front();
        }
        self.history.push_back(rec);
    }

    fn prune(&mut self, now: Instant) {
        self.grace.retain(|_, d| *d > now);
        self.group_grace.retain(|_, d| *d > now);
        self.backoff.retain(|_, d| *d > now);
        self.resumed_at
            .retain(|_, t| now.duration_since(*t) < OSCILLATION_WINDOW);
        self.verdicts
            .retain(|_, v| now.duration_since(v.2) < VERDICT_TTL);
        if self.verdicts.len() > VERDICT_CAP {
            self.verdicts.clear();
        }
        if self.delivered.len() > MAX_DELIVERED {
            self.delivered.clear();
        }
    }

    /// Route an observation to its record: the live session, else history, else
    /// hold it briefly until the record exists.
    fn patch(&mut self, seq: u64, ev: Ev) {
        if let Some(s) = self.session.as_mut()
            && s.rec.seq == seq
        {
            apply_ev(&mut s.rec, &ev);
            return;
        }
        if let Some(r) = self.history.iter_mut().rev().find(|r| r.seq == seq) {
            apply_ev(r, &ev);
            return;
        }
        if matches!(ev, Ev::Window { .. } | Ev::Cpu { .. }) {
            if self.stash.len() >= MAX_STASH {
                self.stash.remove(0);
            }
            self.stash.push((seq, ev));
        }
    }

    fn take_stash(&mut self, seq: u64) -> Vec<Ev> {
        let mut out = Vec::new();
        let mut keep = Vec::new();
        for (s, ev) in std::mem::take(&mut self.stash) {
            if s == seq {
                out.push(ev);
            } else if s > seq {
                keep.push((s, ev));
            }
        }
        self.stash = keep;
        out
    }

    /// Abandon the live session (its unclaimed members simply stay frozen under the
    /// normal rules) and invalidate any batch already in flight.
    fn cancel_session(&mut self, outcome: &'static str, now: Instant, cap: usize) {
        self.epoch += 1;
        if let Some(mut s) = self.session.take() {
            s.rec.outcome = outcome;
            s.rec.deferred_members = s.queue.len();
            s.rec.complete_ms = Some(ms(now.duration_since(s.t0)));
            self.counters.sessions += 1;
            self.counters.cancelled_sessions += 1;
            self.push_history(s.rec, cap);
        }
    }

    /// Normal completion of the live session.
    fn finish_session(&mut self, label: Option<&'static str>, now: Instant, cap: usize) {
        let Some(mut s) = self.session.take() else {
            return;
        };
        s.rec.deferred_members = s.queue.len();
        s.rec.complete_ms = Some(ms(now.duration_since(s.t0)));
        s.rec.outcome = label.unwrap_or_else(|| final_outcome(&s.rec));
        if s.truncated && s.focus_seq.is_some() {
            self.rescan = true; // continue with the members left out of this pass
        }
        self.counters.sessions += 1;
        self.push_history(s.rec, cap);
    }

    /// The focus moved (or vanished). Returns the new focus sequence number.
    #[allow(clippy::too_many_arguments)]
    fn focus_changed(
        &mut self,
        pid: Option<Pid>,
        start: Option<u64>,
        now: Instant,
        unix: u64,
        cfg: &AppRecovery,
        resolve_us: u64,
        key: Option<(GroupKey, &'static str)>,
        cgroup: Option<String>,
    ) -> u64 {
        self.counters.focus_events += 1;
        self.seq += 1;
        let seq = self.seq;
        self.protect = cfg.protect_group;
        if cfg.protect_group && cfg.grace_sec > 0 {
            let until = now + Duration::from_secs(cfg.grace_sec);
            // The application that just lost focus stays covered for the grace
            // period, so a quick switch back does not meet a freshly frozen app.
            if let Some(old) = self.key.take() {
                bounded_insert(&mut self.group_grace, MAX_GROUP_GRACE, now, old, until);
            }
            for (p, s) in std::mem::take(&mut self.members) {
                bounded_insert(&mut self.grace, MAX_GRACE, now, (p, s), until);
            }
        }
        self.members.clear();
        self.fg_cgroups.clear();
        self.cancel_session("cancelled", now, cfg.history_len);
        self.focus = pid.map(|p| Focus {
            pid: p,
            start,
            at: now,
            unix,
            seq,
            resolve_us,
        });
        let (k, conf) = match key {
            Some((k, c)) => (Some(k), c),
            None => (None, "none"),
        };
        self.key = k;
        self.key_conf = conf;
        if let (Some(p), Some(s)) = (pid, start) {
            self.members.insert(p.0, s);
        }
        if let Some(c) = cgroup {
            self.fg_cgroups.insert(c);
        }
        if let Some(k) = &self.key {
            self.fg_cgroups.insert(k.cgroup.clone());
        }
        self.members_seq = 0;
        self.rescan = false;
        seq
    }

    /// The provider is gone: nothing is "in front" any more and nothing keeps a
    /// shield (grace included).
    fn clear_foreground(&mut self, now: Instant, cap: usize) {
        self.seq += 1;
        self.handled_seq = self.seq;
        self.focus = None;
        self.key = None;
        self.key_conf = "none";
        self.members.clear();
        self.fg_cgroups.clear();
        self.grace.clear();
        self.group_grace.clear();
        self.members_seq = self.seq;
        self.rescan = false;
        self.cancel_session("cancelled", now, cap);
    }

    fn is_same_focus(&self, pid: Option<Pid>, start: Option<u64>) -> bool {
        match (&self.focus, pid) {
            (Some(f), Some(p)) => f.pid == p && f.start == start,
            (None, None) => true,
            _ => false,
        }
    }

    fn is_fg_member(&self, pid: Pid, start: Option<u64>, now: Instant) -> bool {
        let Some(s) = start else {
            return false;
        };
        self.protect
            && (self.members.get(&pid.0) == Some(&s)
                || self.grace.get(&(pid.0, s)).is_some_and(|d| *d > now))
    }

    /// Group protection ends at Critical: an emergency may still intervene.
    fn protects(&self, pid: Pid, start: Option<u64>, level: PressureLevel, now: Instant) -> bool {
        level < PressureLevel::Critical && self.is_fg_member(pid, start, now)
    }

    fn on_resumed(&mut self, pid: Pid, start: u64, now: Instant, cfg: &AppRecovery) {
        if cfg.protect_group && cfg.grace_sec > 0 {
            bounded_insert(
                &mut self.grace,
                MAX_GRACE,
                now,
                (pid.0, start),
                now + Duration::from_secs(cfg.grace_sec),
            );
        }
        bounded_insert(
            &mut self.resumed_at,
            MAX_GRACE,
            now,
            (pid.0, start),
            now + OSCILLATION_WINDOW,
        );
    }

    fn mark_delivered(&mut self, pid: Pid, start: u64) {
        if self.delivered.len() >= MAX_DELIVERED {
            self.delivered.clear();
        }
        self.delivered.insert((pid.0, start));
    }
}

// ── pure scheduling ──────────────────────────────────────────────────────────

/// Expected refault cost of resuming a member: a fraction of its freeze-time RSS.
/// Unknown size is charged conservatively (same rule for every owner).
pub(crate) fn estimate_kb(rss_kb: u64, working_set_pct: u64) -> u64 {
    if rss_kb == 0 {
        return UNKNOWN_EST_KB;
    }
    (rss_kb.saturating_mul(working_set_pct) / 100).max(MIN_EST_KB)
}

/// Deterministic order: cheapest first, then PID.
pub(crate) fn order(members: &mut [Member]) {
    members.sort_by(|a, b| a.est_kb.cmp(&b.est_kb).then(a.pid.0.cmp(&b.pid.0)));
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct GateInputs {
    /// The more severe of the responder's published level and raw PSI.
    pub level: PressureLevel,
    pub avail_kb: u64,
    pub total_kb: u64,
    pub swap_used_pct: f64,
    /// False when PSI could not be read: unknown pressure is not calm.
    pub psi_ok: bool,
    pub full_avg10: f64,
    /// None = unknown (no previous sample, reset counters, interval too short).
    pub swapin_mb_s: Option<f64>,
    pub soft_wait: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Allow(usize),
    /// One member, released although a SOFT limit still holds (starvation guard).
    AllowStarved,
    Defer(&'static str),
}

/// May the next batch (`est_kb` = expected cost of each queued member, in order)
/// be resumed now?
pub(crate) fn gate(i: &GateInputs, cfg: &AppRecovery, est_kb: &[u64]) -> Verdict {
    let Some(&first) = est_kb.first() else {
        return Verdict::Allow(0);
    };
    // Hard limits: never overridden.
    if i.level >= PressureLevel::Critical {
        return Verdict::Defer("critical-pressure");
    }
    if !i.psi_ok {
        return Verdict::Defer("psi-unavailable");
    }
    if i.total_kb == 0 {
        return Verdict::Defer("memory-unknown");
    }
    if i.swap_used_pct >= 95.0 {
        return Verdict::Defer("swap-exhausted");
    }
    let floor = (i.total_kb as f64 * cfg.headroom_pct / 100.0) as u64;
    if i.avail_kb < floor.saturating_add(first) {
        return Verdict::Defer("no-headroom");
    }
    // Soft limits: delay, but cannot starve the application forever.
    let soft = if i.full_avg10 >= cfg.max_full_pct {
        Some("stall-high")
    } else if i
        .swapin_mb_s
        .is_some_and(|r| r > cfg.max_swapin_mb_s as f64)
    {
        Some("swap-in-storm")
    } else {
        None
    };
    if let Some(reason) = soft {
        return if i.soft_wait >= Duration::from_secs(cfg.starvation_sec) {
            Verdict::AllowStarved
        } else {
            Verdict::Defer(reason)
        };
    }
    let mut n = cfg.batch_size.max(1);
    if i.level >= PressureLevel::High {
        n = (n / 2).max(1);
    }
    let busy = i
        .swapin_mb_s
        .is_none_or(|r| r > cfg.max_swapin_mb_s as f64 / 2.0);
    if busy || i.full_avg10 > cfg.max_full_pct / 2.0 {
        n = 1;
    }
    let mut used = 0u64;
    let mut take = 0usize;
    for e in est_kb.iter().take(n) {
        if i.avail_kb >= floor.saturating_add(used).saturating_add(*e) {
            used = used.saturating_add(*e);
            take += 1;
        } else {
            break;
        }
    }
    Verdict::Allow(take.max(1))
}

/// Swap-in rate (MB/s) between two samples, or None when it cannot be known.
fn swapin_rate(
    prev: Option<(Instant, Vm)>,
    now: Instant,
    cur: Option<Vm>,
    page_bytes: u64,
) -> Option<f64> {
    let (t, old) = prev?;
    let new = cur?;
    let dt = now.checked_duration_since(t)?.as_secs_f64();
    if dt < 0.05 || new.pswpin < old.pswpin {
        return None;
    }
    Some((new.pswpin - old.pswpin) as f64 * page_bytes as f64 / 1_048_576.0 / dt)
}

fn page_bytes() -> u64 {
    static P: OnceLock<u64> = OnceLock::new();
    *P.get_or_init(|| {
        // SAFETY: sysconf takes a plain integer and has no memory effects.
        let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        u64::try_from(p).ok().filter(|p| *p > 0).unwrap_or(4096)
    })
}

#[derive(Clone, Debug)]
enum ResumeResult {
    Delivered,
    Gone,
    Replaced,
    Failed(String),
    Skipped(&'static str),
}

struct Done {
    result: ResumeResult,
    since_focus_ms: u64,
}

/// Fold finished attempts into a record.
fn tally(rec: &mut SessionRecord, done: &[Done]) {
    for d in done {
        match &d.result {
            ResumeResult::Delivered => {
                rec.attempted += 1;
                rec.delivered += 1;
                rec.first_signal_ms.get_or_insert(d.since_focus_ms);
            }
            ResumeResult::Gone | ResumeResult::Replaced => {
                rec.attempted += 1;
                rec.gone += 1;
            }
            ResumeResult::Failed(e) => {
                rec.attempted += 1;
                rec.failed += 1;
                rec.last_failure = Some(e.chars().take(120).collect());
            }
            ResumeResult::Skipped(why) => {
                rec.skipped += 1;
                rec.last_failure.get_or_insert_with(|| (*why).to_owned());
            }
        }
    }
}

fn final_outcome(rec: &SessionRecord) -> &'static str {
    let done = rec.delivered + rec.gone;
    if rec.requested == 0 {
        return if rec.window_outcome == Some("delivered") {
            "window-only"
        } else {
            "empty"
        };
    }
    if done >= rec.requested {
        "complete"
    } else if done > 0 {
        "partial"
    } else if rec.failed > 0 {
        "failed"
    } else {
        "incomplete"
    }
}

// ── inputs from the system (read outside any lock) ───────────────────────────

fn parse_vm(text: &str) -> Vm {
    let mut vm = Vm::default();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(k), Some(v)) = (it.next(), it.next()) else {
            continue;
        };
        let Ok(v) = v.parse::<u64>() else {
            continue;
        };
        match k {
            "pswpin" => vm.pswpin = v,
            "workingset_refault" | "workingset_refault_anon" | "workingset_refault_file" => {
                vm.refaults = vm.refaults.saturating_add(v)
            }
            _ => {}
        }
    }
    vm
}

fn read_vm() -> Option<Vm> {
    Some(parse_vm(&std::fs::read_to_string("/proc/vmstat").ok()?))
}

/// `(start_time, state char, utime + stime ticks)` of a process in ONE sample, so
/// state and progress can never be attributed to a different generation.
fn probe(pid: u32) -> Option<(u64, char, u64)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = text.rsplit_once(") ")?;
    let f: Vec<&str> = rest.split_whitespace().collect();
    let state = f.first()?.chars().next()?;
    let ut: u64 = f.get(11)?.parse().ok()?;
    let st: u64 = f.get(12)?.parse().ok()?;
    let start: u64 = f.get(19)?.parse().ok()?;
    Some((start, state, ut.saturating_add(st)))
}

enum Obs {
    Gone,
    Pending,
    Running,
    Progress,
}

fn observe(c: &Confirm, p: Option<(u64, char, u64)>) -> Obs {
    let Some((start, state, ticks)) = p else {
        return Obs::Gone;
    };
    // A replacement (or a zombie) supplies no evidence about the resumed process.
    if start != c.start || matches!(state, 'Z' | 'X') {
        return Obs::Gone;
    }
    if ticks > c.ticks {
        Obs::Progress
    } else if !matches!(state, 'T' | 't') {
        Obs::Running
    } else {
        Obs::Pending
    }
}

fn gather(
    cfg: &crate::config::CompiledConfig,
    prev_vm: Option<(Instant, Vm)>,
    now: Instant,
) -> (GateInputs, Option<Vm>, Option<f64>) {
    let mem = crate::monitor::meminfo::try_read_meminfo();
    let pressure = crate::monitor::psi::read_pressure().ok();
    let vm = read_vm();
    let published = crate::pressure_state::level();
    let raw = pressure
        .as_ref()
        .map(|p| crate::monitor::psi::pressure_level_with(p, &cfg.psi))
        .unwrap_or(PressureLevel::Normal);
    let inputs = GateInputs {
        level: published.max(raw),
        // Unknown memory state fails closed (no headroom).
        avail_kb: mem.as_ref().map(|m| m.available_kb.0).unwrap_or(0),
        total_kb: mem.as_ref().map(|m| m.total_kb.0).unwrap_or(0),
        swap_used_pct: mem.as_ref().map(|m| m.swap_used_pct()).unwrap_or(100.0),
        psi_ok: pressure.is_some(),
        full_avg10: pressure.as_ref().map(|p| p.full_avg10).unwrap_or(0.0),
        swapin_mb_s: swapin_rate(prev_vm, now, vm, page_bytes()),
        soft_wait: Duration::ZERO,
    };
    (inputs, vm, pressure.map(|p| p.some_avg10))
}

// ── public API: registration and scheduling hints ───────────────────────────

/// Called once from `main` so focus events can wake the recovery thread and
/// completed Spike Mode victims can be handed back to the spike tracker.
pub fn register(wake: Arc<(Mutex<bool>, Condvar)>, release: Arc<Mutex<Vec<Pid>>>) {
    let _ = WAKE.set(wake);
    let _ = RELEASE.set(release);
}

fn wake() {
    if let Some(w) = WAKE.get() {
        *w.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
        w.1.notify_one();
    }
}

fn push_release(pid: Pid) {
    if let Some(q) = RELEASE.get() {
        let mut q = q.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() < MAX_VICTIMS && !q.contains(&pid) {
            q.push(pid);
        }
    }
}

/// Is there foreground work for the recovery thread? (Not a reason to skip the
/// generic passes: those always run.)
pub fn wants_attention() -> bool {
    let ar = crate::config::get().app_recovery;
    if !ar.enabled || crate::policy::observing() {
        return false;
    }
    let st = lock();
    st.session.is_some()
        || !st.confirms.is_empty()
        || st.rescan
        || st.focus.as_ref().is_some_and(|f| f.seq != st.handled_seq)
}

/// How long the recovery thread should nap: short while foreground work is live.
pub fn next_nap() -> Duration {
    if wants_attention() {
        Duration::from_millis(crate::config::get().app_recovery.pace_ms.clamp(100, 10_000))
    } else {
        Duration::from_secs(3)
    }
}

/// Members of the live session (so generic recovery does not release them early).
pub fn queued_pids() -> HashSet<u32> {
    lock()
        .session
        .as_ref()
        .map(|s| s.queue.iter().map(|m| m.pid.0).collect())
        .unwrap_or_default()
}

/// Shared memory/pacing admission for the GENERIC recovery pass. Hard and soft
/// limits are strict here (no starvation override: the generic path only runs at
/// Normal pressure). While a foreground session is active the pacer is shared, so
/// the two paths alternate instead of one monopolising or bypassing the other.
pub fn generic_admit(est_kb: u64) -> bool {
    let cfg = crate::config::get();
    let ar = cfg.app_recovery;
    let now = Instant::now();
    let (prev, paced) = {
        let st = lock();
        (st.pacer.last_vm, st.session.is_some())
    };
    let (inputs, vm, _) = gather(&cfg, prev, now);
    let mut st = lock();
    if let Some(v) = vm {
        st.pacer.last_vm = Some((now, v));
    }
    if paced && !st.pacer.due(now) {
        return false;
    }
    let ok = matches!(
        gate(&inputs, &ar, &[est_kb.max(MIN_EST_KB)]),
        Verdict::Allow(n) if n > 0
    );
    if ok && paced {
        st.pacer.released(now, &ar);
    }
    ok
}

// ── public API: focus handling ──────────────────────────────────────────────

/// The foreground window changed (called by the plugin handler; must stay fast).
/// Publishes the verified window and its group synchronously, so protection is in
/// force before the next intervention decision.
pub fn on_focus(pid: Option<Pid>) {
    let t_recv = Instant::now(); // monotonic: taken before any identity read
    if crate::lifecycle::should_shutdown() {
        return;
    }
    let ar = crate::config::get().app_recovery;
    let start = pid.and_then(|p| mgd_common::process::stat_identity(p.0).2);
    let pid = pid.filter(|_| start.is_some());
    if let (Some(p), Some(s)) = (pid, start) {
        note_window(p, s);
    }
    // The same window reported again (providers repeat) is not a new focus:
    // cancelling and rebuilding would reset legitimate progress.
    {
        let mut st = lock();
        if st.is_same_focus(pid, start) {
            st.counters.duplicate_focus += 1;
            return;
        }
    }
    let unix = mgd_common::util::unix_timestamp_secs();
    let cgroup = pid.and_then(|p| mgd_common::util::read_process_cgroup_path(p.0));
    let t_res = Instant::now();
    let key = pid
        .zip(start)
        .and_then(|(p, s)| appgroup::resolve(&ProcFs, p.0, Some(s)))
        .map(|(k, c)| (k, c.as_str()));
    let resolve_us = u64::try_from(t_res.elapsed().as_micros()).unwrap_or(u64::MAX);
    let seq = lock().focus_changed(
        pid,
        start,
        t_recv,
        unix,
        &ar,
        resolve_us,
        key,
        cgroup.clone(),
    );
    if let (Some(p), Some(s)) = (pid, start)
        && ar.enabled
        && !crate::policy::observing()
    {
        restore_focus_cpu(cgroup.as_deref(), seq, t_recv);
        resume_window_victim(p, s, seq, t_recv, &ar);
    }
    wake();
}

/// Processes that owned the active window at some point. The desktop only reports
/// the active one, so a window never focused since startup is unknown.
static WINDOWS: LazyLock<Mutex<HashSet<(Pid, u64)>>> = LazyLock::new(Default::default);

pub(crate) fn note_window(pid: Pid, start: u64) {
    let mut seen = WINDOWS.lock().unwrap_or_else(|e| e.into_inner());
    if seen.len() >= 256 {
        seen.retain(|(p, s)| crate::executor::read_start_time(*p) == Some(*s));
    }
    seen.insert((pid, start));
}

pub fn had_window(pid: Pid, start: u64) -> bool {
    WINDOWS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&(pid, start))
}

/// The desktop provider is gone: drop every foreground assumption.
pub fn provider_lost() {
    let ar = crate::config::get().app_recovery;
    let mut st = lock();
    st.counters.provider_losses += 1;
    st.clear_foreground(Instant::now(), ar.history_len);
}

/// D7: give the focused application's cgroup its CPU controls back right now.
/// Only values MGD itself wrote are restored (existing ownership ledger); a
/// no-op is reported as such, never as a restore.
fn restore_focus_cpu(cgroup: Option<&str>, seq: u64, t0: Instant) {
    let Some(cgroup) = cgroup else {
        return;
    };
    let r = crate::throttle::restore_cpu_status(cgroup);
    let us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    let what = match r {
        crate::throttle::CpuRestore::Restored => "restored",
        crate::throttle::CpuRestore::NothingOwned => "nothing-owned",
        crate::throttle::CpuRestore::Pending => "pending",
    };
    let mut st = lock();
    match r {
        crate::throttle::CpuRestore::Restored => st.counters.cpu_restored += 1,
        crate::throttle::CpuRestore::NothingOwned => st.counters.cpu_nothing_owned += 1,
        crate::throttle::CpuRestore::Pending => st.counters.cpu_pending += 1,
    }
    st.patch(seq, Ev::Cpu { what, us });
}

/// The window process may be a Spike Mode victim (they are not in the ledger).
fn resume_window_victim(pid: Pid, start: u64, seq: u64, t0: Instant, ar: &AppRecovery) {
    let is_victim = lock()
        .victims
        .iter()
        .any(|(p, s, _)| *p == pid && *s == start);
    if !is_victim {
        return;
    }
    let r = crate::executor::freezer::unfreeze_typed(pid, start);
    let outcome = window_outcome(&r);
    if r.is_ok() {
        push_release(pid);
    }
    if matches!(r, Ok(Signaled::Delivered)) {
        lock().mark_delivered(pid, start);
        notify::post(Event::Resumed(App::read(pid, "window")));
    }
    note_window_outcome(pid, start, seq, t0, outcome, ar);
}

/// Label for a typed resume result of the focused window.
pub fn window_outcome(r: &Result<Signaled, String>) -> &'static str {
    match r {
        Ok(Signaled::Delivered) => "delivered",
        Ok(Signaled::Gone) => "gone",
        Ok(Signaled::Replaced) => "replaced",
        Err(_) => "failed",
    }
}

/// The plugin handler resumed (or tried to resume) the ledger-owned window process.
pub fn note_window_resumed(pid: Pid, start: u64, outcome: &'static str) {
    let ar = crate::config::get().app_recovery;
    let (seq, t0) = {
        let st = lock();
        match st.focus.as_ref() {
            Some(f) if f.pid == pid && f.start == Some(start) => (f.seq, f.at),
            _ => (0, Instant::now()),
        }
    };
    note_window_outcome(pid, start, seq, t0, outcome, &ar);
}

fn note_window_outcome(
    pid: Pid,
    start: u64,
    seq: u64,
    t0: Instant,
    outcome: &'static str,
    ar: &AppRecovery,
) {
    let now = Instant::now();
    let mut st = lock();
    match outcome {
        "delivered" => {
            st.counters.window_resumes += 1;
            st.counters.resume_delivered += 1;
            st.on_resumed(pid, start, now, ar);
            // The window is exempt from the memory gate but not from pacing.
            st.pacer.released(now, ar);
        }
        "failed" => st.counters.resume_failed += 1,
        _ => st.counters.resume_gone += 1,
    }
    if seq != 0 {
        st.patch(
            seq,
            Ev::Window {
                outcome,
                ms: ms(now.duration_since(t0)),
            },
        );
    }
    drop(st);
    if outcome == "delivered" {
        crate::pressure_state::note_intervention();
    }
}

// ── public API: protection (D1) ─────────────────────────────────────────────

pub fn is_fg_member(pid: Pid, start: Option<u64>) -> bool {
    lock().is_fg_member(pid, start, Instant::now())
}

/// Should an automatic intervention at `level` spare this process because it is
/// the verified focused window, belongs to the focused application, or was just
/// resumed? While the group snapshot is still pending after a focus change, the
/// candidate is checked on demand (bounded, same-cgroup first) instead of being
/// treated as unprotected.
pub fn protects_at(pid: Pid, start: Option<u64>, level: PressureLevel) -> bool {
    if level >= PressureLevel::Critical {
        return false;
    }
    // Members are not refreshed at Critical and above, so the list may be stale.
    let stale = crate::pressure_state::level() >= PressureLevel::Critical;
    let pending = {
        let st = lock();
        if st.protects(pid, start, level, Instant::now()) {
            return true;
        }
        match (&st.key, start) {
            (Some(k), Some(s)) if st.protect && (stale || st.members_seq != st.seq) => {
                let window = st.focus.as_ref().and_then(|f| Some((f.pid.0, f.start?)));
                Some((k.clone(), window, s, st.seq))
            }
            _ => None,
        }
    };
    let Some((key, window, s, seq)) = pending else {
        return false;
    };
    let hit = in_window_app(&ProcFs, &key, window, pid.0, s);
    if hit {
        let mut st = lock();
        if st.seq == seq {
            st.members.insert(pid.0, s);
        }
    }
    hit
}

/// The foreground application is never frozen, whatever the level. From Critical on
/// it stays killable ([`protects_at`]), or the largest consumer (a build started
/// from the focused window) would be untouchable.
pub fn never_freeze(pid: Pid, start: Option<u64>) -> bool {
    protects_at(pid, start, PressureLevel::High)
}

/// Same as [`protects_at`], at the responder's published level (for paths that only act when calm).
pub fn protects(pid: Pid, start: Option<u64>) -> bool {
    protects_at(pid, start, crate::pressure_state::level())
}

/// CPU controls spare the focused application's cgroup (and a group in grace) at
/// every pressure level: throttling relieves CPU contention, it frees no memory.
pub fn fg_cgroup(path: &str) -> bool {
    let st = lock();
    if !st.protect {
        return false;
    }
    let now = Instant::now();
    st.fg_cgroups.contains(path)
        || st
            .group_grace
            .iter()
            .any(|(k, d)| *d > now && k.cgroup == path)
}

/// A protection decision actually vetoed an automatic intervention.
pub fn note_veto() {
    let mut st = lock();
    st.counters.vetoes += 1;
    if let Some(s) = st.session.as_mut() {
        s.rec.vetoes += 1;
    }
}

/// Refresh the live member set from the caller's process snapshot (the evictor's,
/// once per cycle). Skipped while pressure is Critical or worse: protection is off
/// there, and emergency paths must not pay for `/proc` walks.
pub fn refresh_members(procs: &[Process]) {
    let ar = crate::config::get().app_recovery;
    if crate::pressure_state::level() >= PressureLevel::Critical {
        return;
    }
    let now = Instant::now();
    // Phase 1 — snapshot what is protected (lock held briefly).
    let (seq0, key, graced, window) = {
        let mut st = lock();
        st.protect = ar.protect_group;
        st.prune(now);
        if !st.protect {
            st.members.clear();
            st.fg_cgroups.clear();
            return;
        }
        (
            st.seq,
            st.key.clone(),
            st.group_grace
                .iter()
                .map(|(k, d)| (k.clone(), *d))
                .collect::<Vec<_>>(),
            st.focus.as_ref().and_then(|f| f.start.map(|s| (f.pid, s))),
        )
    };
    // The window itself no longer exists: nothing is in front any more.
    if let Some((wp, ws)) = window
        && mgd_common::process::stat_identity(wp.0).2 != Some(ws)
    {
        let mut st = lock();
        if st.seq == seq0 {
            let unix = mgd_common::util::unix_timestamp_secs();
            st.focus_changed(None, None, now, unix, &ar, 0, None, None);
            st.handled_seq = st.seq;
            st.members_seq = st.seq;
        }
        return;
    }
    if key.is_none() && graced.is_empty() {
        let mut st = lock();
        if st.seq == seq0 {
            st.members_seq = seq0;
        }
        return;
    }
    // Phase 2 — candidates and verdicts, outside the lock.
    let mut targets: Vec<(GroupKey, Option<Instant>)> = Vec::new();
    if let Some(k) = &key {
        targets.push((k.clone(), None));
    }
    targets.extend(graced.into_iter().map(|(k, d)| (k, Some(d))));
    let cgroups: HashSet<&str> = targets.iter().map(|(k, _)| k.cgroup.as_str()).collect();
    let exes: HashSet<&str> = targets
        .iter()
        .map(|(k, _)| k.exe.rsplit('/').next().unwrap_or(""))
        .collect();
    let candidates: Vec<(u32, u64, &str)> = procs
        .iter()
        .filter_map(|p| {
            let cg = p.cgroup_path.as_deref()?;
            let s = p.start?;
            if !cgroups.contains(cg) {
                return None;
            }
            // Distinct helper executables only count inside a dedicated unit.
            let ok = appgroup::is_dedicated(cg)
                || p.exe_basename.as_deref().is_some_and(|e| exes.contains(e));
            ok.then_some((p.pid.0, s, cg))
        })
        .collect();
    let mut verdicts: Vec<((u32, u64), Option<GroupKey>)> = Vec::with_capacity(candidates.len());
    let mut misses: Vec<(u32, u64, &str)> = Vec::new();
    {
        let st = lock();
        for c in &candidates {
            match st.verdicts.get(&(c.0, c.1)) {
                // Cached evidence is only as good as the cgroup it was read in.
                Some((cg, v, at)) if cg == c.2 && now.duration_since(*at) < VERDICT_TTL => {
                    verdicts.push(((c.0, c.1), v.clone()))
                }
                _ => misses.push(*c),
            }
        }
    }
    let mut complete = true;
    let mut fresh: Vec<((u32, u64), String, Option<GroupKey>)> = Vec::new();
    for (i, c) in misses.iter().enumerate() {
        if i >= MAX_RESOLVES {
            complete = false; // the rest is covered by the on-demand path
            break;
        }
        let v = appgroup::resolve(&ProcFs, c.0, Some(c.1)).map(|(k, _)| k);
        fresh.push(((c.0, c.1), c.2.to_owned(), v));
    }
    let stats = appgroup::CachedStat::default();
    let in_front: Vec<(u32, u64, Option<&str>)> = match (&key, window) {
        (Some(k), Some((wp, ws))) => procs
            .iter()
            .filter_map(|p| Some((p.pid.0, p.start?, p.cgroup_path.as_deref())))
            .filter(|&(pid, start, cg)| {
                appgroup::belongs_to_window(&stats, k, (wp.0, ws), pid, start, cg)
            })
            .collect(),
        _ => Vec::new(),
    };
    // Phase 3 — publish, only if no newer focus arrived meanwhile.
    let mut st = lock();
    if st.seq != seq0 || st.key != key {
        return;
    }
    for (c, cg, v) in &fresh {
        st.verdicts.insert(*c, (cg.clone(), v.clone(), now));
    }
    verdicts.extend(fresh.into_iter().map(|(c, _, v)| (c, v)));
    let mut members: HashMap<u32, u64> = HashMap::new();
    let mut cgs: HashSet<String> = HashSet::new();
    if let Some((wp, ws)) = window {
        members.insert(wp.0, ws);
    }
    for (c, v) in verdicts {
        let Some(group) = v else {
            continue;
        };
        for (k, until) in &targets {
            if &group != k {
                continue;
            }
            match until {
                None => {
                    members.insert(c.0, c.1);
                    cgs.insert(group.cgroup.clone());
                }
                Some(d) => {
                    bounded_insert(&mut st.grace, MAX_GRACE, now, c, *d);
                }
            }
        }
    }
    for (pid, start, cg) in in_front {
        members.insert(pid, start);
        if let Some(cg) = cg.filter(|c| appgroup::is_dedicated(c)) {
            cgs.insert(cg.to_owned());
        }
    }
    if let Some(k) = &key {
        cgs.insert(k.cgroup.clone());
    }
    // Keep the window's own cgroup even when no candidate resolved.
    cgs.extend(st.fg_cgroups.iter().cloned());
    st.members = members;
    st.fg_cgroups = cgs;
    if complete {
        st.members_seq = seq0;
    }
}

/// Spike Mode victims, published by the evictor each cycle (pid, generation, name).
/// A victim that appeared after the focus event triggers a late pass for it.
pub fn publish_victims<I: IntoIterator<Item = (Pid, u64, String)>>(victims: I) {
    let new: Vec<_> = victims.into_iter().take(MAX_VICTIMS).collect();
    let mut st = lock();
    let known: HashSet<(u32, u64)> = st.victims.iter().map(|(p, s, _)| (p.0, *s)).collect();
    let fresh = new.iter().any(|(p, s, _)| !known.contains(&(p.0, *s)));
    let live: HashSet<(u32, u64)> = new.iter().map(|(p, s, _)| (p.0, *s)).collect();
    st.victim_rss.retain(|k, _| live.contains(k));
    st.delivered.retain(|k| live.contains(k));
    st.victims = new;
    if fresh && st.key.is_some() {
        st.rescan = true;
        drop(st);
        wake();
    }
}

/// Freeze-time RSS of a Spike victim (its refault estimate; the tracker keeps none).
pub fn note_victim_rss(pid: Pid, start: u64, rss_kb: u64) {
    let mut st = lock();
    if st.victim_rss.len() >= MAX_VICTIMS {
        st.victim_rss.clear();
    }
    st.victim_rss.insert((pid.0, start), rss_kb);
}

pub fn is_victim(pid: Pid) -> bool {
    lock().victims.iter().any(|(p, _, _)| *p == pid)
}

/// Did foreground recovery already deliver SIGCONT to this victim? Consumes the
/// mark: the spike tracker then completes the record (cooldown, persistence)
/// without sending a second signal.
pub fn take_delivered(pid: Pid, start: u64) -> bool {
    lock().delivered.remove(&(pid.0, start))
}

/// A Spike victim was released elsewhere: retire it from the foreground view.
pub fn victim_released(pid: Pid, start: u64) {
    let mut st = lock();
    st.victims.retain(|(p, s, _)| !(*p == pid && *s == start));
    st.delivered.remove(&(pid.0, start));
}

/// A process was just frozen: detect freeze/resume oscillation.
pub fn note_freeze(pid: Pid, start: u64) {
    let mut st = lock();
    if st
        .resumed_at
        .get(&(pid.0, start))
        .is_some_and(|t| t.elapsed() < OSCILLATION_WINDOW)
    {
        st.counters.oscillations += 1;
    }
}

// ── freeze registration (one commit per stop) ───────────────────────────────

/// Group/cgroup evidence gathered BEFORE the stop signal, outside every lock, so
/// ownership can be committed in a single durable write afterwards.
#[derive(Default)]
pub struct Evidence {
    cgroup: Option<String>,
    group: Option<GroupKey>,
    parent: Option<(u32, u64)>,
}

pub fn evidence(pid: Pid, start: u64) -> Evidence {
    use appgroup::ProcSource;
    let parent = ProcFs
        .stat(pid.0)
        .filter(|&(ppid, seen)| seen == start && ppid > 1)
        .and_then(|(ppid, _)| Some((ppid, ProcFs.stat(ppid)?.1)));
    Evidence {
        parent,
        cgroup: mgd_common::util::read_process_cgroup_path(pid.0),
        group: appgroup::resolve(&ProcFs, pid.0, Some(start)).map(|(k, _)| k),
    }
}

/// Commit identity, owner and evidence of a stop together. The error is the
/// persistence failure; the entry stays registered in memory either way.
#[allow(clippy::too_many_arguments)]
pub fn register_freeze(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    pid: Pid,
    name: &str,
    start: u64,
    owner: Owner,
    reason: &str,
    rss_kb: u64,
    ev: Evidence,
) -> std::io::Result<u64> {
    note_freeze(pid, start);
    frozen.lock().unwrap_or_else(|e| e.into_inner()).add_owned(
        pid,
        name,
        start,
        FreezeMeta {
            owner,
            reason: reason.chars().take(120).collect(),
            cgroup: ev.cgroup,
            group: ev.group,
            parent: ev.parent,
            rss_kb,
            attempts: 0,
            state: RecState::Frozen,
            stop_id: 0,
        },
    )
}

// ── recovery thread entry points ────────────────────────────────────────────

/// One recovery-thread tick: reconcile configuration, resolve a pending focus,
/// advance the live session by at most one gated batch, confirm earlier resumes
/// and reassess prolonged automatic freezes.
pub fn step(frozen: &Arc<Mutex<FrozenRegistry>>, log: &mgd_common::logger::Logger) {
    let cfg = crate::config::get();
    let ar = cfg.app_recovery;
    let act = ar.enabled && !crate::policy::observing();
    reconcile(&ar, act);
    if crate::lifecycle::should_shutdown() {
        lock().cancel_session("cancelled", Instant::now(), ar.history_len);
        return;
    }
    drain_confirms();
    if !act {
        return;
    }
    begin_pending(frozen, &ar);
    run_session(frozen, log, &cfg, &ar);
    reassess(frozen, &ar);
}

/// Configuration reloads take effect at the next tick: obsolete work is cancelled
/// instead of being left to expire.
fn reconcile(ar: &AppRecovery, act: bool) {
    let mut st = lock();
    st.protect = ar.protect_group;
    if !ar.protect_group {
        st.grace.clear();
        st.group_grace.clear();
        st.members.clear();
        st.fg_cgroups.clear();
    }
    if !act {
        if st.session.is_some() {
            st.cancel_session("disabled", Instant::now(), ar.history_len);
        }
        let seq = st.focus.as_ref().map(|f| f.seq);
        if let Some(seq) = seq {
            st.handled_seq = seq;
        }
        st.rescan = false;
    }
}

/// Live check: is this process part of the application in front? `key` is the
/// group of the focused `window`; the same test decides protection and resume.
fn in_window_app(
    src: &dyn appgroup::ProcSource,
    key: &GroupKey,
    window: Option<(u32, u64)>,
    pid: u32,
    start: u64,
) -> bool {
    let cgroup = src.cgroup(pid);
    window.is_some_and(|w| appgroup::belongs_to_window(src, key, w, pid, start, cgroup.as_deref()))
        || (cgroup.as_deref() == Some(key.cgroup.as_str())
            && appgroup::resolve(src, pid, Some(start)).is_some_and(|(k, _)| &k == key))
}

fn collect_members(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    key: &GroupKey,
    window: Pid,
    window_start: Option<u64>,
    ar: &AppRecovery,
) -> (Vec<Member>, bool) {
    let entries = frozen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entries(usize::MAX);
    let (victims, delivered, rss) = {
        let st = lock();
        (
            st.victims.clone(),
            st.delivered.clone(),
            st.victim_rss.clone(),
        )
    };
    let mut out: Vec<Member> = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    let mut resolves = 0usize;
    let mut truncated = false;
    let stats = appgroup::CachedStat::default();
    let win = window_start.map(|s| (window.0, s));
    for e in entries {
        if e.pid == window || !e.meta.owner.resumable() || e.meta.state == RecState::Failed {
            continue;
        }
        if resolves >= MAX_RESOLVES {
            truncated = true;
            break;
        }
        resolves += 1;
        // Always live evidence: a recorded freeze-time group can be stale.
        if in_window_app(&stats, key, win, e.pid.0, e.start) && seen.insert(e.pid.0) {
            out.push(Member {
                pid: e.pid,
                start: e.start,
                name: e.name,
                est_kb: estimate_kb(e.meta.rss_kb, ar.working_set_pct),
                victim: false,
                stop_id: e.meta.stop_id,
            });
        }
    }
    for (pid, start, name) in victims {
        if pid == window || seen.contains(&pid.0) || delivered.contains(&(pid.0, start)) {
            continue;
        }
        if resolves >= MAX_RESOLVES {
            truncated = true;
            break;
        }
        resolves += 1;
        if in_window_app(&stats, key, win, pid.0, start) {
            seen.insert(pid.0);
            let r = rss.get(&(pid.0, start)).copied().unwrap_or(0);
            out.push(Member {
                pid,
                start,
                name,
                est_kb: estimate_kb(r, ar.working_set_pct),
                victim: true,
                stop_id: 0,
            });
        }
    }
    order(&mut out);
    if out.len() > MAX_MEMBERS {
        out.truncate(MAX_MEMBERS);
        truncated = true;
    }
    (out, truncated)
}

fn begin_pending(frozen: &Arc<Mutex<FrozenRegistry>>, ar: &AppRecovery) {
    let (focus, key, conf, late, epoch) = {
        let mut st = lock();
        let Some(f) = st.focus.clone() else {
            st.rescan = false;
            return;
        };
        let late = st.handled_seq == f.seq;
        if late && !st.rescan {
            return;
        }
        st.handled_seq = f.seq;
        st.rescan = false;
        (f, st.key.clone(), st.key_conf, late, st.epoch)
    };
    let (members, truncated) = match &key {
        Some(k) => collect_members(frozen, k, focus.pid, focus.start, ar),
        None => (Vec::new(), false),
    };
    let before = if late {
        None
    } else {
        crate::monitor::psi::read_pressure()
            .ok()
            .map(|p| p.some_avg10)
    };
    let now = Instant::now();
    let mut st = lock();
    if st.epoch != epoch || st.focus.as_ref().map(|f| f.seq) != Some(focus.seq) {
        return; // superseded while resolving
    }
    if truncated {
        st.counters.truncated += 1;
    }
    if late {
        if members.is_empty() {
            return;
        }
        // Merge into the live session, or start a continuation.
        if let Some(s) = st.session.as_mut()
            && s.focus_seq == Some(focus.seq)
        {
            for m in members {
                if !s.queue.iter().any(|q| q.pid == m.pid && q.start == m.start) {
                    s.queue.push_back(m);
                }
            }
            let mut v: Vec<Member> = s.queue.drain(..).collect();
            order(&mut v);
            v.truncate(MAX_MEMBERS);
            s.queue = v.into();
            s.rec.requested = s.rec.requested.max(s.queue.len());
            return;
        }
    }
    let seq = if late {
        focus.seq | LATE_FLAG
    } else {
        focus.seq
    };
    let mut rec = SessionRecord {
        seq,
        kind: if late { "late" } else { "focus" },
        started_unix: focus.unix,
        window_pid: focus.pid.0,
        confidence: conf,
        resolve_us: focus.resolve_us,
        requested: members.len(),
        est_total_kb: members.iter().map(|m| m.est_kb).sum(),
        some_avg10_before: before,
        vm_scope: "system-wide over the session, not per application",
        outcome: "running",
        responsiveness: "not measured",
        ..SessionRecord::default()
    };
    for ev in st.take_stash(focus.seq) {
        apply_ev(&mut rec, &ev);
    }
    rec.group_procs = st.members.len();
    if members.is_empty() {
        rec.outcome = "empty";
        if rec.window_outcome == Some("delivered") {
            rec.outcome = "window-only";
        }
        rec.complete_ms = Some(ms(now.duration_since(focus.at)));
        st.counters.sessions += 1;
        st.push_history(rec, ar.history_len);
        return;
    }
    let epoch = st.epoch;
    st.session = Some(Session {
        epoch,
        focus_seq: Some(focus.seq),
        t0: focus.at,
        focus_at: focus.at,
        queue: members.into(),
        next_retry: now,
        truncated,
        vm0: None,
        rec,
    });
}

/// Resume exactly one member. Nothing here removes or signals anything it does
/// not hold an exact claim on.
fn do_resume(m: &Member, frozen: &Arc<Mutex<FrozenRegistry>>) -> ResumeResult {
    if m.victim {
        {
            let st = lock();
            if st.delivered.contains(&(m.pid.0, m.start)) {
                return ResumeResult::Skipped("already delivered");
            }
            if !st
                .victims
                .iter()
                .any(|(p, s, _)| *p == m.pid && *s == m.start)
            {
                return ResumeResult::Skipped("released elsewhere");
            }
        }
        return match crate::executor::freezer::unfreeze_typed(m.pid, m.start) {
            Ok(Signaled::Delivered) => {
                lock().mark_delivered(m.pid, m.start);
                push_release(m.pid);
                ResumeResult::Delivered
            }
            Ok(Signaled::Gone) => {
                push_release(m.pid);
                ResumeResult::Gone
            }
            Ok(Signaled::Replaced) => {
                push_release(m.pid);
                ResumeResult::Replaced
            }
            Err(e) => ResumeResult::Failed(e),
        };
    }
    let claim = frozen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .begin_resume(m.pid, m.start, Some(m.stop_id), false);
    let Some(claim) = claim else {
        return ResumeResult::Skipped("claim refused (stop changed, manual or in flight)");
    };
    let r = crate::executor::freezer::unfreeze_typed(m.pid, m.start);
    frozen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .finish_resume(&claim, r.is_ok());
    match r {
        Ok(Signaled::Delivered) => ResumeResult::Delivered,
        Ok(Signaled::Gone) => ResumeResult::Gone,
        Ok(Signaled::Replaced) => ResumeResult::Replaced,
        Err(e) => ResumeResult::Failed(e),
    }
}

fn run_session(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    log: &mgd_common::logger::Logger,
    cfg: &crate::config::CompiledConfig,
    ar: &AppRecovery,
) {
    let now = Instant::now();
    // Phase 1 — is a batch due? (state only)
    let (epoch, ests, prev_vm) = {
        let mut st = lock();
        let (t0, empty, retry, epoch, ests) = match st.session.as_ref() {
            Some(s) => (
                s.t0,
                s.queue.is_empty(),
                s.next_retry,
                s.epoch,
                s.queue
                    .iter()
                    .take(ar.batch_size.max(1))
                    .map(|m| m.est_kb)
                    .collect::<Vec<_>>(),
            ),
            None => return,
        };
        let max = Duration::from_secs(SESSION_MAX_SECS.max(ar.starvation_sec.saturating_mul(2)));
        if now.duration_since(t0) > max {
            st.finish_session(Some("expired"), now, ar.history_len);
            return;
        }
        if empty {
            st.finish_session(None, now, ar.history_len);
            return;
        }
        if now < retry || !st.pacer.due(now) {
            return;
        }
        (epoch, ests, st.pacer.last_vm)
    };
    // Phase 2 — read the system, outside the lock.
    let (mut inputs, vm_now, _) = gather(cfg, prev_vm, now);
    // Phase 3 — decide and claim a batch.
    let (batch, focus_at, rec_seq) = {
        let mut st = lock();
        if st.epoch != epoch || st.session.is_none() {
            return;
        }
        if let Some(v) = vm_now {
            st.pacer.last_vm = Some((now, v));
        }
        let verdict = st.pacer.decide(now, &mut inputs, ar, &ests);
        let pace = Duration::from_millis(ar.pace_ms);
        let n = match verdict {
            Verdict::Defer(reason) => {
                if is_soft(reason) {
                    st.counters.deferred_soft += 1;
                } else {
                    st.counters.deferred_hard += 1;
                }
                if let Some(s) = st.session.as_mut() {
                    s.next_retry = now + pace;
                    s.rec.deferred_steps += 1;
                    s.rec.deferred_members = s.queue.len();
                    bump(&mut s.rec.defer_reasons, reason);
                    if s.vm0.is_none() {
                        s.vm0 = vm_now;
                    }
                }
                return;
            }
            Verdict::AllowStarved => {
                st.counters.starvation_overrides += 1;
                if let Some(s) = st.session.as_mut() {
                    s.rec.starvation_overrides += 1;
                }
                1
            }
            Verdict::Allow(n) => n.max(1),
        };
        let Some(s) = st.session.as_mut() else {
            return;
        };
        if s.vm0.is_none() {
            s.vm0 = vm_now;
        }
        s.next_retry = now + pace;
        let batch: Vec<Member> = (0..n).filter_map(|_| s.queue.pop_front()).collect();
        (batch, s.focus_at, s.rec.seq)
    };
    // Phase 4 — signal one member at a time, re-checking cancellation before each.
    let mut done: Vec<(Member, Done)> = Vec::new();
    let mut unprocessed: Vec<Member> = Vec::new();
    let mut confirms: Vec<Confirm> = Vec::new();
    for (i, m) in batch.into_iter().enumerate() {
        let stop = crate::lifecycle::should_shutdown()
            || lock().epoch != epoch
            || !crate::config::get().app_recovery.enabled
            || (i > 0 && crate::pressure_state::level() >= PressureLevel::Critical);
        if stop {
            unprocessed.push(m);
            continue;
        }
        let result = do_resume(&m, frozen);
        let at = Instant::now();
        if matches!(result, ResumeResult::Delivered)
            && let Some((start, _, ticks)) = probe(m.pid.0)
            && start == m.start
        {
            confirms.push(Confirm {
                pid: m.pid,
                start: m.start,
                at,
                ticks,
                seq: rec_seq,
                focus_at,
            });
        }
        let d = Done {
            result,
            since_focus_ms: ms(at.duration_since(focus_at)),
        };
        done.push((m, d));
    }
    // Phase 5 — publish the outcomes.
    let last = Instant::now();
    let finishing = unprocessed.is_empty()
        && lock()
            .session
            .as_ref()
            .is_some_and(|s| s.epoch == epoch && s.queue.is_empty());
    let (after, vm_end) = if finishing {
        (
            crate::monitor::psi::read_pressure()
                .ok()
                .map(|p| p.some_avg10),
            read_vm(),
        )
    } else {
        (None, None)
    };
    let any_delivered = done
        .iter()
        .any(|(_, d)| matches!(d.result, ResumeResult::Delivered));
    for (m, d) in &done {
        match &d.result {
            ResumeResult::Delivered => {
                mgd_common::sync_print!(
                    "[recovery] Resumed {} (PID {}) for the foreground application",
                    m.name,
                    m.pid
                );
                log.log(
                    mgd_common::logger::LogAction::Unfreeze,
                    m.pid,
                    &m.name,
                    0.0,
                    if m.victim {
                        "foreground application recovery (spike victim)"
                    } else {
                        "foreground application recovery"
                    },
                );
                notify::post(Event::Resumed(App::read(m.pid, &m.name)));
            }
            ResumeResult::Failed(e) => mgd_common::sync_print!(
                "[recovery] Could not resume {} (PID {}): {e}; entry kept",
                m.name,
                m.pid
            ),
            _ => {}
        }
    }
    let mut st = lock();
    for (m, d) in &done {
        match &d.result {
            ResumeResult::Delivered => {
                st.counters.resume_delivered += 1;
                if m.victim {
                    st.counters.victims_delivered += 1;
                }
                st.on_resumed(m.pid, m.start, last, ar);
            }
            ResumeResult::Gone | ResumeResult::Replaced => st.counters.resume_gone += 1,
            ResumeResult::Failed(_) => {
                st.counters.resume_failed += 1;
                // A member that keeps failing is retried later, not hammered.
                bounded_insert(
                    &mut st.backoff,
                    MAX_BACKOFF,
                    last,
                    (m.pid.0, m.start),
                    last + Duration::from_secs(ar.reassess_sec),
                );
            }
            ResumeResult::Skipped(_) => st.counters.resume_skipped += 1,
        }
    }
    if any_delivered {
        st.pacer.released(last, ar);
    }
    for c in confirms {
        if st.confirms.len() < MAX_CONFIRMS {
            st.confirms.push(c);
        }
    }
    let just: Vec<Done> = done.into_iter().map(|(_, d)| d).collect();
    let live = st.epoch == epoch && st.session.as_ref().is_some_and(|s| s.rec.seq == rec_seq);
    if live {
        if let Some(s) = st.session.as_mut() {
            tally(&mut s.rec, &just);
            for m in unprocessed.into_iter().rev() {
                s.queue.push_front(m);
            }
            if finishing {
                s.rec.some_avg10_after = after;
                if let (Some(v0), Some(v1)) = (s.vm0, vm_end) {
                    s.rec.swapin_pages = Some(v1.pswpin.saturating_sub(v0.pswpin));
                    s.rec.refaults = Some(v1.refaults.saturating_sub(v0.refaults));
                }
            }
        }
        if finishing {
            st.finish_session(None, last, ar.history_len);
        }
    } else if let Some(r) = st.history.iter_mut().rev().find(|r| r.seq == rec_seq) {
        // Cancelled mid-batch: the attempts that did happen still belong to it.
        tally(r, &just);
    }
    drop(st);
    if any_delivered {
        crate::pressure_state::note_intervention();
    }
}

/// Process-level confirmation that resumed members run and make progress.
fn drain_confirms() {
    let mut cs = std::mem::take(&mut lock().confirms);
    if cs.is_empty() {
        return;
    }
    let now = Instant::now();
    let mut evs: Vec<(u64, Ev)> = Vec::new();
    cs.retain(|c| match observe(c, probe(c.pid.0)) {
        Obs::Gone => false,
        Obs::Progress => {
            let t = ms(now.duration_since(c.focus_at));
            evs.push((c.seq, Ev::Running(t)));
            evs.push((c.seq, Ev::Progress(t)));
            false
        }
        Obs::Running => {
            evs.push((c.seq, Ev::Running(ms(now.duration_since(c.focus_at)))));
            now.duration_since(c.at) <= CONFIRM_TIMEOUT
        }
        Obs::Pending => now.duration_since(c.at) <= CONFIRM_TIMEOUT,
    });
    let mut st = lock();
    for (seq, ev) in evs {
        st.patch(seq, ev);
    }
    for c in cs {
        if st.confirms.len() < MAX_CONFIRMS {
            st.confirms.push(c);
        }
    }
}

/// Prolonged automatic freezes under persistent (non-critical) pressure are not
/// left to wait for Normal forever. An independent job (no focus identity, works
/// without any provider): one eligible entry per `reassess_sec`, rotating past
/// entries that cannot fit, through the same memory gate and pacer.
fn reassess(frozen: &Arc<Mutex<FrozenRegistry>>, ar: &AppRecovery) {
    let level = crate::pressure_state::level();
    // Normal pressure: the generic recovery pass owns it. Critical+: never.
    if level == PressureLevel::Normal || level >= PressureLevel::Critical {
        return;
    }
    let now = Instant::now();
    {
        let mut st = lock();
        if st.session.is_some() {
            return;
        }
        if st
            .last_reassess
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(ar.reassess_sec))
        {
            return;
        }
        st.last_reassess = Some(now);
    }
    let now_unix = mgd_common::util::unix_timestamp_secs();
    let mut entries: Vec<_> = frozen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entries(usize::MAX)
        .into_iter()
        .filter(|e| {
            e.meta.owner.resumable() && now_unix.saturating_sub(e.frozen_at) >= ar.reassess_sec
        })
        .collect();
    entries.sort_by_key(|e| (e.frozen_at, e.pid.0));
    // Headroom pre-check so an oversized oldest entry does not monopolise the job.
    let mem = crate::monitor::meminfo::try_read_meminfo();
    let floor = mem
        .as_ref()
        .map(|m| (m.total_kb.0 as f64 * ar.headroom_pct / 100.0) as u64)
        .unwrap_or(u64::MAX);
    let avail = mem.as_ref().map(|m| m.available_kb.0).unwrap_or(0);
    let mut st = lock();
    if st.session.is_some() {
        return;
    }
    let mut pick: Option<Member> = None;
    for e in entries {
        let k = (e.pid.0, e.start);
        if st.backoff.get(&k).is_some_and(|d| *d > now) {
            continue;
        }
        let est = estimate_kb(e.meta.rss_kb, ar.working_set_pct);
        if avail < floor.saturating_add(est) {
            // Cannot fit now: rotate past it.
            bounded_insert(
                &mut st.backoff,
                MAX_BACKOFF,
                now,
                k,
                now + Duration::from_secs(ar.reassess_sec),
            );
            continue;
        }
        pick = Some(Member {
            pid: e.pid,
            start: e.start,
            name: e.name,
            est_kb: est,
            victim: false,
            stop_id: e.meta.stop_id,
        });
        break;
    }
    let Some(member) = pick else {
        return;
    };
    st.counters.reassessments += 1;
    st.reassess_seq += 1;
    let seq = REASSESS_FLAG | st.reassess_seq;
    let epoch = st.epoch;
    let rec = SessionRecord {
        seq,
        kind: "reassess",
        started_unix: now_unix,
        confidence: "none",
        requested: 1,
        est_total_kb: member.est_kb,
        vm_scope: "system-wide over the session, not per application",
        outcome: "running",
        responsiveness: "not measured",
        ..SessionRecord::default()
    };
    st.session = Some(Session {
        epoch,
        focus_seq: None,
        t0: now,
        focus_at: now,
        queue: VecDeque::from([member]),
        next_retry: now,
        truncated: false,
        vm0: None,
        rec,
    });
}

// ── diagnostics (IPC) ───────────────────────────────────────────────────────

pub fn stats_json() -> String {
    let (counters, active, fgm, grace, gg, kept, victims, focus_age) = {
        let st = lock();
        (
            st.counters,
            st.session.as_ref().map(|s| s.rec.clone()),
            st.members.len(),
            st.grace.len(),
            st.group_grace.len(),
            st.history.len(),
            st.victims.len(),
            st.focus.as_ref().map(|f| f.at.elapsed().as_secs()),
        )
    };
    serde_json::json!({
        "counters": counters,
        "active_session": active,
        "foreground_members": fgm,
        "grace_entries": grace,
        "protected_groups_in_grace": gg,
        "sessions_kept": kept,
        "spike_victims_known": victims,
        "focus_age_s": focus_age,
        "latency_note": "*_signal_ms is SIGCONT acceptance only; running/progress are same-generation process observations; application responsiveness is not measured",
    })
    .to_string()
}

pub fn history_json(limit: usize) -> String {
    // Copy under the lock, serialise outside it.
    let recent: Vec<SessionRecord> = {
        let st = lock();
        st.history
            .iter()
            .rev()
            .take(limit.clamp(1, 1024))
            .cloned()
            .collect()
    };
    serde_json::to_string(&recent).unwrap_or_else(|_| "[]".into())
}

/// Per-process explanation: group, protection, grace and freeze ownership.
/// Contains no command line, window title or document data.
pub fn inspect_json(pid: u32, frozen: &Arc<Mutex<FrozenRegistry>>) -> String {
    use crate::appgroup::ProcSource;
    let Some((_, start)) = ProcFs.stat(pid) else {
        return serde_json::json!({"pid": pid, "alive": false}).to_string();
    };
    let resolved = appgroup::resolve(&ProcFs, pid, Some(start));
    // Only the entry for THIS generation describes this process.
    let entry = frozen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(Pid(pid))
        .filter(|e| e.start == start);
    let now = Instant::now();
    let st = lock();
    let grace_left = st
        .grace
        .get(&(pid, start))
        .map(|d| d.saturating_duration_since(now).as_secs());
    let victim = st.victims.iter().any(|(p, s, _)| p.0 == pid && *s == start);
    serde_json::json!({
        "pid": pid,
        "alive": true,
        "start": start,
        "group": resolved.as_ref().map(|(k, c)| serde_json::json!({
            "root_pid": k.root_pid,
            "root_start": k.root_start,
            "exe": k.exe,
            "cgroup": k.cgroup,
            "confidence": c.as_str(),
        })),
        "foreground_member": st.is_fg_member(Pid(pid), Some(start), now),
        "grace_remaining_s": grace_left,
        "spike_victim": victim,
        "frozen_by_mgd": entry.is_some(),
        "freeze": entry.map(|e| serde_json::json!({
            "owner": e.meta.owner.as_str(),
            "reason": e.meta.reason,
            "frozen_at": e.frozen_at,
            "stop_id": e.meta.stop_id,
            "resume_attempts": e.meta.attempts,
            "state": format!("{:?}", e.meta.state),
        })),
    })
    .to_string()
}

/// Tests touching the process-wide foreground state serialise on this.
#[cfg(test)]
pub(crate) fn test_guard() -> std::sync::MutexGuard<'static, ()> {
    static G: Mutex<()> = Mutex::new(());
    G.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub(crate) fn protect_for_test(pid: Pid, start: u64, cgroup: &str) {
    let mut st = lock();
    st.protect = true;
    st.members.insert(pid.0, start);
    st.fg_cgroups.insert(cgroup.to_owned());
    st.members_seq = st.seq;
}

#[cfg(test)]
pub(crate) fn reset_for_test() {
    *lock() = State::default();
}

// ── tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> AppRecovery {
        AppRecovery::default()
    }

    fn inputs() -> GateInputs {
        GateInputs {
            level: PressureLevel::Normal,
            avail_kb: 8_000_000,
            total_kb: 16_000_000,
            swap_used_pct: 20.0,
            psi_ok: true,
            full_avg10: 0.0,
            swapin_mb_s: Some(0.0),
            soft_wait: Duration::ZERO,
        }
    }

    fn member(pid: u32, est_kb: u64) -> Member {
        Member {
            pid: Pid(pid),
            start: u64::from(pid) * 10,
            name: format!("m{pid}"),
            est_kb,
            victim: false,
            stop_id: 1,
        }
    }

    fn key(root: u32) -> GroupKey {
        GroupKey {
            cgroup: "/app.scope".into(),
            exe: "/opt/app/bin".into(),
            root_pid: root,
            root_start: u64::from(root),
        }
    }

    fn st_protecting() -> State {
        State {
            protect: true,
            ..State::default()
        }
    }

    fn focus(st: &mut State, pid: u32, start: u64, now: Instant, k: Option<GroupKey>) -> u64 {
        st.focus_changed(
            Some(Pid(pid)),
            Some(start),
            now,
            0,
            &cfg(),
            0,
            k.map(|k| (k, "high")),
            Some("/app.scope".into()),
        )
    }

    fn session(members: Vec<Member>, now: Instant, epoch: u64) -> Session {
        Session {
            epoch,
            focus_seq: Some(1),
            t0: now,
            focus_at: now,
            queue: members.into(),
            next_retry: now,
            truncated: false,
            vm0: None,
            rec: SessionRecord {
                seq: 1,
                ..SessionRecord::default()
            },
        }
    }

    // ── estimates and ordering ──

    #[test]
    fn estimates_are_a_fraction_of_rss_with_conservative_floors() {
        assert_eq!(estimate_kb(400_000, 25), 100_000);
        assert_eq!(estimate_kb(0, 25), UNKNOWN_EST_KB);
        assert_eq!(estimate_kb(100, 25), MIN_EST_KB);
    }

    #[test]
    fn a_large_victim_is_not_ordered_before_a_small_regular_member() {
        // Same rule for both owners: 2 GiB victim vs 256 MiB regular process.
        let mut v = vec![
            Member {
                victim: true,
                est_kb: estimate_kb(2 * 1024 * 1024, 25),
                ..member(10, 0)
            },
            Member {
                est_kb: estimate_kb(256 * 1024, 25),
                ..member(20, 0)
            },
            Member {
                est_kb: estimate_kb(0, 25), // unknown: conservative
                ..member(30, 0)
            },
        ];
        order(&mut v);
        let pids: Vec<u32> = v.iter().map(|m| m.pid.0).collect();
        assert_eq!(pids, vec![20, 30, 10]);
    }

    #[test]
    fn recovery_order_is_deterministic() {
        let mut v = vec![member(30, 500), member(10, 900), member(20, 500)];
        order(&mut v);
        let pids: Vec<u32> = v.iter().map(|m| m.pid.0).collect();
        assert_eq!(pids, vec![20, 30, 10]);
    }

    // ── gate ──

    #[test]
    fn calm_system_releases_a_bounded_batch() {
        assert_eq!(gate(&inputs(), &cfg(), &[10_000; 3]), Verdict::Allow(2));
    }

    #[test]
    fn hard_limits_are_never_overridden_even_after_starvation() {
        let mut i = inputs();
        i.soft_wait = Duration::from_secs(100_000);
        i.level = PressureLevel::Critical;
        assert_eq!(gate(&i, &cfg(), &[1]), Verdict::Defer("critical-pressure"));
        i.level = PressureLevel::Emergency;
        assert_eq!(gate(&i, &cfg(), &[1]), Verdict::Defer("critical-pressure"));
        i.level = PressureLevel::Normal;
        i.swap_used_pct = 95.0; // exactly at the limit
        assert_eq!(gate(&i, &cfg(), &[1]), Verdict::Defer("swap-exhausted"));
        i.swap_used_pct = 10.0;
        i.avail_kb = 1;
        assert_eq!(gate(&i, &cfg(), &[1]), Verdict::Defer("no-headroom"));
        i.avail_kb = 8_000_000;
        i.psi_ok = false; // missing PSI is not calm
        assert_eq!(gate(&i, &cfg(), &[1]), Verdict::Defer("psi-unavailable"));
        i.psi_ok = true;
        i.total_kb = 0; // missing meminfo fails closed
        assert_eq!(gate(&i, &cfg(), &[1]), Verdict::Defer("memory-unknown"));
    }

    #[test]
    fn soft_limits_delay_then_release_exactly_one() {
        let mut i = inputs();
        i.full_avg10 = 50.0;
        assert_eq!(gate(&i, &cfg(), &[1, 1]), Verdict::Defer("stall-high"));
        i.soft_wait = Duration::from_secs(cfg().starvation_sec);
        assert_eq!(gate(&i, &cfg(), &[1, 1]), Verdict::AllowStarved);
        i.full_avg10 = 0.0;
        i.swapin_mb_s = Some(500.0);
        i.soft_wait = Duration::ZERO;
        assert_eq!(gate(&i, &cfg(), &[1]), Verdict::Defer("swap-in-storm"));
    }

    #[test]
    fn unknown_swapin_rate_is_cautious_not_zero() {
        let mut i = inputs();
        i.swapin_mb_s = None;
        assert_eq!(gate(&i, &cfg(), &[1, 1, 1]), Verdict::Allow(1));
    }

    #[test]
    fn batches_shrink_under_load_and_never_exceed_headroom() {
        let mut i = inputs();
        i.level = PressureLevel::High;
        assert_eq!(gate(&i, &cfg(), &[1; 4]), Verdict::Allow(1));
        i.level = PressureLevel::Normal;
        i.swapin_mb_s = Some(15.0);
        assert_eq!(gate(&i, &cfg(), &[1; 4]), Verdict::Allow(1));
        let mut j = inputs();
        j.avail_kb = 800_000 + 15_000;
        let mut c = cfg();
        c.batch_size = 4;
        assert_eq!(gate(&j, &c, &[10_000; 3]), Verdict::Allow(1));
    }

    #[test]
    fn empty_queue_allows_nothing() {
        assert_eq!(gate(&inputs(), &cfg(), &[]), Verdict::Allow(0));
    }

    // ── pacer (shared across sessions and focus changes) ──

    #[test]
    fn starvation_releases_one_per_period_across_sessions() {
        let t0 = Instant::now();
        let mut p = Pacer::default();
        let mut i = inputs();
        i.full_avg10 = 80.0;
        let c = cfg();
        let mut released = 0;
        let mut t = t0;
        // A new "session" (focus change) every second must not reset the wait.
        while t < t0 + Duration::from_secs(25) {
            if matches!(p.decide(t, &mut i, &c, &[1]), Verdict::AllowStarved) {
                released += 1;
            }
            t += Duration::from_secs(1);
        }
        assert_eq!(released, 1, "one safe release per starvation period");
    }

    #[test]
    fn a_long_hard_wait_does_not_buy_an_immediate_soft_override() {
        let t0 = Instant::now();
        let mut p = Pacer::default();
        let c = cfg();
        let mut hard = inputs();
        hard.level = PressureLevel::Critical;
        for s in 0..60 {
            let _ = p.decide(t0 + Duration::from_secs(s), &mut hard, &c, &[1]);
        }
        assert!(p.soft_since.is_none());
        let mut soft = inputs();
        soft.full_avg10 = 80.0;
        let v = p.decide(t0 + Duration::from_secs(61), &mut soft, &c, &[1]);
        assert_eq!(v, Verdict::Defer("stall-high"));
    }

    #[test]
    fn pacing_spans_focus_changes_and_includes_the_window() {
        let now = Instant::now();
        let c = cfg();
        let mut p = Pacer::default();
        assert!(p.due(now));
        p.released(now, &c); // e.g. the focused window was resumed
        assert!(!p.due(now + Duration::from_millis(10)));
        assert!(p.due(now + Duration::from_millis(c.pace_ms)));
    }

    #[test]
    fn swapin_rate_handles_unknown_resets_and_page_size() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(1);
        let a = Vm {
            pswpin: 0,
            refaults: 0,
        };
        let b = Vm {
            pswpin: 256,
            refaults: 0,
        };
        // 256 pages/s: 1 MiB/s with 4 KiB pages, 16 MiB/s with 64 KiB pages.
        assert_eq!(swapin_rate(Some((t0, a)), t1, Some(b), 4096), Some(1.0));
        assert_eq!(swapin_rate(Some((t0, a)), t1, Some(b), 65536), Some(16.0));
        assert_eq!(swapin_rate(None, t1, Some(b), 4096), None);
        assert_eq!(swapin_rate(Some((t0, a)), t1, None, 4096), None);
        assert_eq!(
            swapin_rate(Some((t0, b)), t1, Some(a), 4096),
            None,
            "counter reset"
        );
        assert_eq!(
            swapin_rate(Some((t0, a)), t0 + Duration::from_millis(1), Some(b), 4096),
            None,
            "interval too short"
        );
    }

    // ── foreground state and protection ──

    #[test]
    fn the_verified_window_and_members_are_protected_below_critical_only() {
        let now = Instant::now();
        let mut st = st_protecting();
        focus(&mut st, 10, 100, now, Some(key(10)));
        // The window itself is a member immediately (F01/F02).
        assert!(st.protects(Pid(10), Some(100), PressureLevel::Elevated, now));
        assert!(st.protects(Pid(10), Some(100), PressureLevel::High, now));
        assert!(!st.protects(Pid(10), Some(100), PressureLevel::Critical, now));
        assert!(!st.protects(Pid(10), Some(100), PressureLevel::Emergency, now));
        assert!(
            !st.protects(Pid(10), Some(101), PressureLevel::High, now),
            "recycled PID"
        );
        assert!(!st.protects(Pid(10), None, PressureLevel::High, now));
        st.protect = false;
        assert!(!st.protects(Pid(10), Some(100), PressureLevel::High, now));
    }

    #[test]
    fn grace_after_a_resume_needs_group_protection_enabled() {
        let now = Instant::now();
        let c = cfg();
        let mut st = st_protecting();
        st.on_resumed(Pid(7), 70, now, &c);
        assert!(st.protects(Pid(7), Some(70), PressureLevel::Elevated, now));
        assert!(!st.protects(
            Pid(7),
            Some(70),
            PressureLevel::Elevated,
            now + Duration::from_secs(c.grace_sec + 1)
        ));
        st.protect = false;
        assert!(!st.protects(Pid(7), Some(70), PressureLevel::Elevated, now));
    }

    #[test]
    fn focus_change_graces_the_old_group_and_cancels_its_recovery() {
        let now = Instant::now();
        let mut st = st_protecting();
        focus(&mut st, 100, 100, now, Some(key(100)));
        st.members.insert(101, 101);
        st.session = Some(session(vec![member(5, 1)], now, st.epoch));
        let epoch = st.epoch;
        focus(&mut st, 200, 200, now, Some(key(200)));
        assert!(st.epoch > epoch, "in-flight batches are invalidated");
        assert!(st.session.is_none());
        assert_eq!(st.history.back().map(|r| r.outcome), Some("cancelled"));
        assert!(st.protects(Pid(101), Some(101), PressureLevel::High, now));
        assert!(st.group_grace.contains_key(&key(100)));
        assert!(
            !st.members.contains_key(&101),
            "old members left the live set"
        );
        assert!(st.members.contains_key(&200));
    }

    /// Regression: a cef_server frozen in the background sits in its own scope and
    /// stayed frozen when its IDE came back to the front.
    #[test]
    fn focus_collects_frozen_descendants_from_another_cgroup() {
        let _g = test_guard();
        reset_for_test();
        let helper = crate::test_support::TestChild::new();
        let start = |pid| crate::executor::read_start_time(pid).unwrap();
        let window = Pid(std::process::id());
        // Not a descendant of the window: the process that launched the tests.
        let outsider = Pid(std::os::unix::process::parent_id());
        let frozen = Arc::new(Mutex::new(FrozenRegistry::new()));
        for pid in [helper.pid(), outsider] {
            let meta = FreezeMeta {
                owner: Owner::Reactive,
                cgroup: Some("/app-org.chromium.Chromium-1.scope".into()),
                ..FreezeMeta::default()
            };
            let mut reg = frozen.lock().unwrap();
            reg.add_owned(pid, "x", start(pid), meta).unwrap();
        }
        let collect = |exe: &str, window_start| {
            let key = GroupKey {
                cgroup: "/app-ide@1.service".into(),
                exe: exe.into(),
                root_pid: window.0,
                root_start: start(window),
            };
            let (m, _) = collect_members(&frozen, &key, window, window_start, &cfg());
            m.iter().map(|m| m.pid).collect::<Vec<_>>()
        };
        assert_eq!(collect("/opt/ide", Some(start(window))), vec![helper.pid()]);
        assert!(collect("/opt/ide", Some(1)).is_empty(), "replaced window");
        assert!(
            collect("/usr/bin/plasmashell", Some(start(window))).is_empty(),
            "the desktop does not adopt what it launched"
        );
    }

    #[test]
    fn identical_focus_reports_are_coalesced() {
        let now = Instant::now();
        let mut st = st_protecting();
        focus(&mut st, 10, 100, now, None);
        assert!(st.is_same_focus(Some(Pid(10)), Some(100)));
        assert!(
            !st.is_same_focus(Some(Pid(10)), Some(101)),
            "replacement is a new focus"
        );
        assert!(!st.is_same_focus(None, None));
        assert!(State::default().is_same_focus(None, None));
    }

    #[test]
    fn provider_loss_revokes_every_shield_and_cancels_work() {
        let now = Instant::now();
        let mut st = st_protecting();
        focus(&mut st, 10, 100, now, Some(key(10)));
        focus(&mut st, 20, 200, now, Some(key(20)));
        st.session = Some(session(vec![member(5, 1)], now, st.epoch));
        let epoch = st.epoch;
        st.clear_foreground(now, 64);
        assert!(st.epoch > epoch && st.session.is_none());
        assert!(st.focus.is_none() && st.key.is_none());
        assert!(st.members.is_empty() && st.grace.is_empty() && st.group_grace.is_empty());
        assert!(!st.protects(Pid(20), Some(200), PressureLevel::High, now));
        assert!(!st.protects(Pid(10), Some(100), PressureLevel::High, now));
        assert_eq!(st.handled_seq, st.seq, "no stale focus left pending");
    }

    #[test]
    fn disabling_recovery_cancels_the_session() {
        let now = Instant::now();
        let mut st = st_protecting();
        st.session = Some(session(vec![member(5, 1)], now, st.epoch));
        st.cancel_session("disabled", now, 64);
        assert!(st.session.is_none());
        assert_eq!(st.history.back().map(|r| r.outcome), Some("disabled"));
        assert_eq!(st.history.back().map(|r| r.deferred_members), Some(1));
    }

    #[test]
    fn rapid_focus_switching_stays_bounded() {
        let now = Instant::now();
        let mut st = st_protecting();
        let mut last = 0;
        for i in 1..=1_000u32 {
            last = focus(&mut st, i, u64::from(i), now, Some(key(i)));
        }
        assert_eq!(last, 1_000);
        assert!(st.group_grace.len() <= MAX_GROUP_GRACE);
        assert!(st.grace.len() <= MAX_GRACE);
        assert_eq!(st.members.len(), 1);
    }

    #[test]
    fn bounded_insert_evicts_instead_of_clearing_everything() {
        let now = Instant::now();
        let mut m: HashMap<u32, Instant> = HashMap::new();
        for i in 0..10u32 {
            bounded_insert(
                &mut m,
                4,
                now,
                i,
                now + Duration::from_secs(u64::from(i) + 1),
            );
        }
        assert_eq!(m.len(), 4);
        assert!(m.contains_key(&9), "newest kept");
        assert!(!m.contains_key(&0), "soonest-to-expire evicted");
    }

    #[test]
    fn history_ring_never_exceeds_its_capacity() {
        let mut st = State::default();
        for i in 0..500 {
            st.push_history(
                SessionRecord {
                    seq: i,
                    ..SessionRecord::default()
                },
                10,
            );
        }
        assert_eq!(st.history.len(), 10);
        assert_eq!(st.history.back().map(|r| r.seq), Some(499));
    }

    #[test]
    fn prune_discards_expired_entries() {
        let now = Instant::now();
        let mut st = State::default();
        st.grace.insert((1, 1), now - Duration::from_secs(1));
        st.grace.insert((2, 2), now + Duration::from_secs(60));
        st.group_grace.insert(key(1), now - Duration::from_secs(1));
        st.prune(now);
        assert_eq!(st.grace.len(), 1);
        assert!(st.group_grace.is_empty());
    }

    // ── telemetry from outcomes ──

    fn done(result: ResumeResult, ms: u64) -> Done {
        Done {
            result,
            since_focus_ms: ms,
        }
    }

    #[test]
    fn tally_keeps_delivered_gone_failed_and_skipped_apart() {
        let mut rec = SessionRecord {
            requested: 4,
            ..SessionRecord::default()
        };
        tally(
            &mut rec,
            &[
                done(ResumeResult::Delivered, 30),
                done(ResumeResult::Gone, 31),
                done(ResumeResult::Replaced, 32),
                done(ResumeResult::Failed("EPERM".into()), 33),
                done(ResumeResult::Skipped("claim refused"), 34),
            ],
        );
        assert_eq!((rec.attempted, rec.delivered, rec.gone), (4, 1, 2));
        assert_eq!((rec.failed, rec.skipped), (1, 1));
        assert_eq!(
            rec.first_signal_ms,
            Some(30),
            "only a delivery starts the timing"
        );
        assert_eq!(rec.last_failure.as_deref(), Some("EPERM"));
    }

    #[test]
    fn a_gone_or_failed_attempt_never_fabricates_signal_timing() {
        let mut rec = SessionRecord::default();
        tally(
            &mut rec,
            &[
                done(ResumeResult::Gone, 5),
                done(ResumeResult::Failed("x".into()), 6),
            ],
        );
        assert_eq!(rec.first_signal_ms, None);
    }

    #[test]
    fn final_outcome_distinguishes_every_case() {
        let mk = |req, delivered, gone, failed, win: Option<&'static str>| {
            final_outcome(&SessionRecord {
                requested: req,
                delivered,
                gone,
                failed,
                window_outcome: win,
                ..SessionRecord::default()
            })
        };
        assert_eq!(mk(0, 0, 0, 0, None), "empty");
        assert_eq!(mk(0, 0, 0, 0, Some("delivered")), "window-only");
        assert_eq!(mk(3, 2, 1, 0, None), "complete");
        assert_eq!(mk(3, 1, 0, 2, None), "partial");
        assert_eq!(mk(3, 0, 0, 3, None), "failed");
        assert_eq!(mk(3, 0, 0, 0, None), "incomplete");
    }

    #[test]
    fn window_and_cpu_events_patch_whichever_record_exists() {
        let mut st = State::default();
        // Before the record exists: held, then consumed at creation.
        st.patch(
            1,
            Ev::Window {
                outcome: "delivered",
                ms: 12,
            },
        );
        st.patch(
            1,
            Ev::Cpu {
                what: "restored",
                us: 40,
            },
        );
        let mut rec = SessionRecord {
            seq: 1,
            outcome: "empty",
            ..SessionRecord::default()
        };
        for ev in st.take_stash(1) {
            apply_ev(&mut rec, &ev);
        }
        assert_eq!(rec.window_signal_ms, Some(12));
        assert_eq!(rec.cpu_restore, Some("restored"));
        assert_eq!(rec.outcome, "window-only");
        // After it was archived: patched in place.
        st.push_history(
            SessionRecord {
                seq: 2,
                outcome: "empty",
                ..SessionRecord::default()
            },
            8,
        );
        st.patch(
            2,
            Ev::Window {
                outcome: "delivered",
                ms: 7,
            },
        );
        assert_eq!(st.history.back().map(|r| r.outcome), Some("window-only"));
        // A failed window attempt records an outcome but no signal timing.
        st.patch(
            2,
            Ev::Window {
                outcome: "failed",
                ms: 9,
            },
        );
        assert_eq!(st.history.back().and_then(|r| r.window_signal_ms), Some(7));
    }

    #[test]
    fn stash_is_bounded() {
        let mut st = State::default();
        for i in 0..50 {
            st.patch(
                1000 + i,
                Ev::Cpu {
                    what: "restored",
                    us: 1,
                },
            );
        }
        assert!(st.stash.len() <= MAX_STASH);
    }

    // ── confirmation observes the same generation ──

    fn confirm(start: u64, ticks: u64) -> Confirm {
        let now = Instant::now();
        Confirm {
            pid: Pid(1),
            start,
            at: now,
            ticks,
            seq: 1,
            focus_at: now,
        }
    }

    #[test]
    fn confirmation_ignores_replacements_and_zombies() {
        let c = confirm(10, 100);
        assert!(
            matches!(observe(&c, Some((11, 'R', 999))), Obs::Gone),
            "replacement"
        );
        assert!(
            matches!(observe(&c, Some((10, 'Z', 999))), Obs::Gone),
            "zombie"
        );
        assert!(matches!(observe(&c, None), Obs::Gone));
        assert!(
            matches!(observe(&c, Some((10, 'T', 100))), Obs::Pending),
            "still stopped"
        );
        assert!(matches!(observe(&c, Some((10, 'S', 100))), Obs::Running));
        assert!(matches!(observe(&c, Some((10, 'R', 101))), Obs::Progress));
    }

    #[test]
    fn vmstat_counters_are_parsed_defensively() {
        let vm = parse_vm(
            "pswpin 42\nworkingset_refault_anon 5\nworkingset_refault_file 7\nbogus x\npswpout 9\n",
        );
        assert_eq!((vm.pswpin, vm.refaults), (42, 12));
        let empty = parse_vm("");
        assert_eq!((empty.pswpin, empty.refaults), (0, 0));
    }

    // ── claims, observe mode, ownership ──

    #[test]
    fn observe_mode_never_actuates_and_keeps_the_entry() {
        // The unit-test configuration is the built-in observation mode.
        assert!(crate::policy::observing());
        let frozen = Arc::new(Mutex::new(FrozenRegistry::new()));
        frozen.lock().unwrap().add_verified(Pid(4242), "x", 7);
        let m = Member {
            pid: Pid(4242),
            start: 7,
            stop_id: 0,
            ..member(4242, 1)
        };
        assert!(matches!(do_resume(&m, &frozen), ResumeResult::Failed(_)));
        assert!(frozen.lock().unwrap().is_frozen(Pid(4242)));
        assert!(
            !frozen.lock().unwrap().is_resuming(Pid(4242)),
            "claim released"
        );
    }

    #[test]
    fn a_stale_queue_entry_cannot_resume_a_newer_stop() {
        let frozen = Arc::new(Mutex::new(FrozenRegistry::new()));
        let id = frozen
            .lock()
            .unwrap()
            .add_owned(
                Pid(5),
                "x",
                50,
                FreezeMeta {
                    owner: Owner::Idle,
                    ..FreezeMeta::default()
                },
            )
            .unwrap();
        let queued = Member {
            pid: Pid(5),
            start: 50,
            stop_id: id,
            ..member(5, 1)
        };
        // The process is unfrozen and frozen again (new stop, same generation).
        frozen.lock().unwrap().remove(Pid(5));
        frozen
            .lock()
            .unwrap()
            .add_owned(
                Pid(5),
                "x",
                50,
                FreezeMeta {
                    owner: Owner::Manual,
                    ..FreezeMeta::default()
                },
            )
            .unwrap();
        assert!(matches!(
            do_resume(&queued, &frozen),
            ResumeResult::Skipped(_)
        ));
        assert!(
            frozen.lock().unwrap().is_frozen(Pid(5)),
            "manual stop untouched"
        );
    }

    #[test]
    fn delivered_victims_are_completed_once() {
        let _g = test_guard();
        reset_for_test();
        lock().mark_delivered(Pid(9), 90);
        assert!(take_delivered(Pid(9), 90));
        assert!(!take_delivered(Pid(9), 90), "the mark is consumed");
        let m = Member {
            victim: true,
            ..member(9, 1)
        };
        lock().mark_delivered(m.pid, m.start);
        let frozen = Arc::new(Mutex::new(FrozenRegistry::new()));
        assert!(
            matches!(do_resume(&m, &frozen), ResumeResult::Skipped(_)),
            "no second SIGCONT"
        );
        reset_for_test();
    }

    // ── F17: working-set estimator properties ──

    #[test]
    fn estimator_is_monotonic_bounded_and_overflow_safe() {
        let mut prev = 0;
        for rss in [0u64, 1, 4_095, 100_000, 1_000_000, 64 * 1024 * 1024] {
            let e = estimate_kb(rss, 25);
            if rss > 0 {
                assert!(e >= MIN_EST_KB && e >= prev, "monotonic above the floor");
                assert!(
                    e <= rss.max(MIN_EST_KB),
                    "never exceeds the footprint at 25 %"
                );
                prev = e;
            }
        }
        assert_eq!(
            estimate_kb(0, 25),
            UNKNOWN_EST_KB,
            "unknown is conservative"
        );
        assert!(estimate_kb(u64::MAX, 100) > 0, "saturating, no wrap");
        // A zero-percent configuration still charges the floor, never nothing.
        assert_eq!(estimate_kb(500_000, 0), MIN_EST_KB);
    }

    #[test]
    fn the_estimate_drives_the_gate_headroom() {
        let mut i = inputs();
        let c = cfg();
        let floor = (i.total_kb as f64 * c.headroom_pct / 100.0) as u64;
        let est = estimate_kb(4 * 1024 * 1024, c.working_set_pct);
        i.avail_kb = floor + est - 1;
        assert_eq!(gate(&i, &c, &[est]), Verdict::Defer("no-headroom"));
        i.avail_kb = floor + est;
        assert!(matches!(gate(&i, &c, &[est]), Verdict::Allow(n) if n >= 1));
    }

    // ── integrated: one foreground state, every mechanism ──

    #[test]
    fn one_foreground_state_governs_every_intervention_path() {
        let _g = test_guard();
        reset_for_test();
        protect_for_test(Pid(500), 5, "/app/fg.scope");
        // reactive plan / idle freeze / leak / idle-kill paths
        assert!(protects_at(Pid(500), Some(5), PressureLevel::Elevated));
        assert!(protects_at(Pid(500), Some(5), PressureLevel::High));
        assert!(!protects_at(Pid(500), Some(5), PressureLevel::Critical));
        assert!(
            !protects_at(Pid(500), Some(6), PressureLevel::High),
            "recycled"
        );
        // cgroup-wide paths (throttle, memcap, reclaim, spike throttle)
        assert!(fg_cgroup("/app/fg.scope"));
        assert!(!fg_cgroup("/app/other.scope"));
        // provider loss revokes all of it at once
        provider_lost();
        assert!(!protects_at(Pid(500), Some(5), PressureLevel::High));
        assert!(!fg_cgroup("/app/fg.scope"));
        reset_for_test();
    }

    #[test]
    fn overhead_counters_distinguish_vetoes() {
        let _g = test_guard();
        reset_for_test();
        note_veto();
        note_veto();
        assert_eq!(lock().counters.vetoes, 2);
        reset_for_test();
    }

    // ── F23: synthetic overhead harness (run explicitly, optimised) ──
    //
    //   cargo test --release -p mgd overhead_harness -- --ignored --nocapture
    //
    // Pure in-process, synthetic populations; no /proc, no signals, no host load.

    #[test]
    #[ignore = "measurement harness: run explicitly in --release"]
    fn overhead_harness() {
        use crate::appgroup::fake::Fake;
        use std::time::Instant as I;
        let _g = test_guard();
        reset_for_test();
        let scope = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-x.scope";
        let time = |label: &str, iters: u32, mut f: Box<dyn FnMut()>| {
            let t = I::now();
            for _ in 0..iters {
                f();
            }
            let per = t.elapsed().as_nanos() as f64 / f64::from(iters);
            println!("HARNESS {label:<44} {per:>12.0} ns/op ({iters} iters)");
            per
        };
        // 1. group resolution, depth 32 chain
        let mut fake = Fake::default();
        for i in 0..32u32 {
            fake.add(100 + i, 99 + i, u64::from(i) + 1, scope, "/opt/app/bin");
        }
        time(
            "appgroup::resolve depth=32",
            20_000,
            Box::new(move || {
                std::hint::black_box(appgroup::resolve(&fake, 131, None));
            }),
        );
        // 2. focus event state transitions (no /proc)
        let now = Instant::now();
        let mut st = st_protecting();
        let mut n = 0u32;
        time(
            "State::focus_changed (switching)",
            50_000,
            Box::new(move || {
                n += 1;
                std::hint::black_box(focus(&mut st, n, u64::from(n), now, Some(key(n))));
            }),
        );
        // 3. registry operations with a large population
        let mut reg = FrozenRegistry::new();
        for pid in 1..=5_000u32 {
            // in-memory only: avoid persistence in the measurement
            reg.add_unpersisted_for_bench(Pid(pid), "p", u64::from(pid));
        }
        let t = I::now();
        let e = reg.entries(usize::MAX);
        println!(
            "HARNESS {:<44} {:>12.0} ns total (n={})",
            "FrozenRegistry::entries 5000",
            t.elapsed().as_nanos() as f64,
            e.len()
        );
        // 4. gate + ordering over large queues
        let mut members: Vec<Member> = (0..256)
            .map(|i| member(i + 1, u64::from(i) * 7 % 1000))
            .collect();
        time(
            "order() 256 members",
            20_000,
            Box::new(move || {
                order(&mut members);
                std::hint::black_box(&members);
            }),
        );
        let i = inputs();
        let c = cfg();
        time(
            "gate() batch=2",
            200_000,
            Box::new(move || {
                std::hint::black_box(gate(&i, &c, &[10_000, 20_000, 30_000]));
            }),
        );
        // 5. protection lookup under contention (4 readers)
        protect_for_test(Pid(1), 1, "/a");
        let t = I::now();
        let hs: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..200_000 {
                        std::hint::black_box(protects_at(Pid(1), Some(1), PressureLevel::High));
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        println!(
            "HARNESS {:<44} {:>12.0} ns/op (4 threads x 200k)",
            "protects_at contended",
            t.elapsed().as_nanos() as f64 / 800_000.0
        );
        // 6. bounded memory: history + grace never exceed caps
        let mut st = State::default();
        for i in 0..100_000u64 {
            st.push_history(
                SessionRecord {
                    seq: i,
                    ..SessionRecord::default()
                },
                64,
            );
        }
        assert!(st.history.len() <= 64);
        println!(
            "HARNESS history retained={} (cap 64), SessionRecord={} B",
            st.history.len(),
            std::mem::size_of::<SessionRecord>()
        );
        reset_for_test();
    }

    #[test]
    fn a_victim_released_elsewhere_is_never_signalled_again_by_recovery() {
        let _g = test_guard();
        reset_for_test();
        publish_victims([(Pid(77), 770, "v".to_string())]);
        victim_released(Pid(77), 770);
        let m = Member {
            pid: Pid(77),
            start: 770,
            victim: true,
            ..member(77, 1)
        };
        let frozen = Arc::new(Mutex::new(FrozenRegistry::new()));
        assert!(matches!(
            do_resume(&m, &frozen),
            ResumeResult::Skipped("released elsewhere")
        ));
        reset_for_test();
    }

    #[test]
    fn confidence_labels_are_stable() {
        use crate::appgroup::Confidence;
        assert_eq!(Confidence::High.as_str(), "high");
        assert_eq!(Confidence::Medium.as_str(), "medium");
    }
}
