//! Observe mode only: what Assist would have done with each reclaim, next to what
//! the reclaim really achieved. Nothing here is read by a decision.
//!
//! The memory of a cgroup is its RAM plus the RAM its swapped pages still occupy
//! once compressed in zram. What one reclaim freed is held until that memory grows
//! again; the growth is taken from the most recent reclaim first, because a later
//! pass digs into warmer pages. Memory the application releases by itself is never
//! credited, so the sum over several reclaims cannot exceed what they freed.
use super::feedback::Outcome;
use mgd_common::{usage, util};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    os::unix::fs::MetadataExt,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

/// The two ages at which a reclaim is measured, in seconds (suspend included).
const CHECKS: [(&str, u64); 2] = [("2m", 120), ("10m", 600)];
/// A check this late (suspend) says nothing about its nominal age.
const LATE: u64 = 30;
const MAX_ENTRIES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Reduce,
    Skip,
}
impl Decision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Reduce => "reduce",
            Self::Skip => "skip",
        }
    }
}
/// What Assist would have answered to one request, and why.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Advice {
    pub decision: Decision,
    pub reason: &'static str,
    pub would_request: u64,
}
impl Advice {
    pub fn new(requested: u64, would_request: u64, reason: &'static str) -> Self {
        Self {
            decision: match would_request {
                0 => Decision::Skip,
                n if n < requested => Decision::Reduce,
                _ => Decision::Allow,
            },
            reason,
            would_request,
        }
    }
    /// Spike and post-freeze reclaims never ask Assist: it would change nothing.
    pub fn not_consulted(requested: u64) -> Self {
        Self::new(requested, requested, "not_consulted")
    }
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
struct Kept {
    measured: u64,
    /// Cgroup gone, unreadable, or checked too late.
    unmeasured: u64,
    freed_kb: u64,
    kept_kb: u64,
    /// The same, had Assist been obeyed.
    kept_without_avoided_kb: u64,
    useful: u64,
}
#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
struct Row {
    reclaims: u64,
    requested_kb: u64,
    would_request_kb: u64,
    reasons: BTreeMap<String, u64>,
    results: BTreeMap<String, u64>,
    after_2m: Kept,
    after_10m: Kept,
}
impl Row {
    fn kept(&mut self, check: usize) -> &mut Kept {
        [&mut self.after_2m, &mut self.after_10m][check]
    }
}
#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
struct Totals {
    since: u64,
    decisions: BTreeMap<String, Row>,
}

#[derive(Clone, Copy, Debug)]
pub struct Memory {
    ino: u64,
    ram: u64,
    swap: u64,
}
pub fn memory(path: &str) -> Option<Memory> {
    let file = |f: &str| crate::throttle::cgroup_sysfs_path(path, f);
    let bytes =
        |f: &str| -> Option<u64> { std::fs::read_to_string(file(f)).ok()?.trim().parse().ok() };
    Some(Memory {
        ino: std::fs::metadata(file("")).ok()?.ino(),
        ram: bytes("memory.current")?,
        swap: bytes("memory.swap.current").unwrap_or(0),
    })
}
/// RAM used per swapped byte. 0 without zram: disk swap costs no RAM.
fn swap_cost() -> f64 {
    use crate::monitor::zram::{zram_orig_mb_total, zram_used_mb_total};
    match (zram_used_mb_total(), zram_orig_mb_total()) {
        (Some(used), Some(orig)) if orig > 0 => (used as f64 / orig as f64).min(1.),
        _ => 0.,
    }
}

struct Entry {
    id: u64,
    advice: Advice,
    requested: u64,
    /// `None`: the memory around the write could not be read.
    freed: Option<u64>,
    held: u64,
    at: u64,
    check: usize,
    result: Option<Outcome>,
}
struct Group {
    path: String,
    /// Fixed for the group's life: a change of the global ratio is not a change of
    /// this group's memory.
    swap_cost: f64,
    level: u64,
    entries: Vec<Entry>,
}
impl Group {
    fn cost(&self, m: &Memory) -> u64 {
        m.ram
            .saturating_add((m.swap as f64 * self.swap_cost) as u64)
    }
    /// Memory came back: take the growth from the newest reclaims first.
    fn observe(&mut self, now: u64) {
        let mut growth = now.saturating_sub(self.level);
        self.level = self.level.max(now);
        for e in self.entries.iter_mut().rev() {
            let back = growth.min(e.held);
            e.held -= back;
            growth -= back;
        }
    }
}

#[derive(Default)]
struct Ledger {
    totals: Totals,
    groups: HashMap<u64, Group>,
    next_id: u64,
    dirty: bool,
    tried: Option<Instant>,
    /// Only a ledger whose file was read (or does not exist yet) may replace it.
    loaded: bool,
    error: bool,
}
impl Ledger {
    fn load() -> Self {
        if cfg!(test) {
            return Self::default(); // never the user's own file
        }
        let read = usage::read_private::<Totals>(&path());
        let (loaded, error) = (read.is_ok(), read.is_err());
        let mut totals = read.unwrap_or_default();
        if totals.since == 0 {
            totals.since = util::unix_timestamp_secs();
        }
        Self {
            totals,
            loaded,
            error,
            ..Default::default()
        }
    }
    fn row(&mut self, d: Decision) -> &mut Row {
        self.dirty = true;
        self.totals.decisions.entry(d.as_str().into()).or_default()
    }
    fn record(
        &mut self,
        path: &str,
        advice: Advice,
        requested: u64,
        around: (Option<Memory>, Option<Memory>),
        swap_cost: impl Fn() -> f64,
        now: u64,
    ) -> Option<u64> {
        let row = self.row(advice.decision);
        row.reclaims += 1;
        row.requested_kb += requested / 1024;
        row.would_request_kb += advice.would_request / 1024;
        *row.reasons.entry(advice.reason.into()).or_default() += 1;
        if self.groups.values().map(|g| g.entries.len()).sum::<usize>() >= MAX_ENTRIES {
            let row = self.row(advice.decision);
            *row.results.entry("unobserved".into()).or_default() += 1;
            row.after_2m.unmeasured += 1;
            row.after_10m.unmeasured += 1;
            return None;
        }
        self.next_id += 1;
        let id = self.next_id;
        let same = around.0.zip(around.1).filter(|(a, b)| a.ino == b.ino);
        let ino = around.0.or(around.1).map_or(0, |m| m.ino);
        let g = self.groups.entry(ino).or_insert_with(|| Group {
            path: path.to_owned(),
            swap_cost: swap_cost(),
            level: u64::MAX, // nothing held yet
            entries: Vec::new(),
        });
        let freed = same.map(|(before, after)| {
            let (before, after) = (g.cost(&before), g.cost(&after));
            g.observe(before);
            g.level = after;
            before.saturating_sub(after)
        });
        g.entries.push(Entry {
            id,
            advice,
            requested,
            freed,
            held: freed.unwrap_or(0),
            at: now,
            check: 0,
            result: None,
        });
        Some(id)
    }
    fn result(&mut self, id: u64, outcome: Outcome) {
        let entry = self
            .groups
            .values_mut()
            .flat_map(|g| &mut g.entries)
            .find(|e| e.id == id && e.result.is_none());
        if let Some(e) = entry {
            e.result = Some(outcome);
            let d = e.advice.decision;
            *self
                .row(d)
                .results
                .entry(outcome.as_str().into())
                .or_default() += 1;
        }
    }
    fn next_due(&self) -> Option<u64> {
        self.groups
            .values()
            .flat_map(|g| &g.entries)
            .map(|e| e.at + CHECKS[e.check].1)
            .min()
    }
    fn check(&mut self, now: u64, read: impl Fn(&str) -> Option<Memory>) {
        if self.next_due().is_none_or(|t| t > now) {
            return;
        }
        let mut groups = std::mem::take(&mut self.groups);
        for (ino, g) in &mut groups {
            if !g.entries.iter().any(|e| e.at + CHECKS[e.check].1 <= now) {
                continue;
            }
            let memory = read(&g.path).filter(|m| m.ino == *ino);
            if let Some(m) = &memory {
                g.observe(g.cost(m));
            }
            for e in &mut g.entries {
                while e.check < CHECKS.len() && e.at + CHECKS[e.check].1 <= now {
                    let row = self.row(e.advice.decision);
                    // Its feedback was dropped (queue full, configuration reloaded).
                    if e.check == 0 && e.result.is_none() {
                        *row.results.entry("unobserved".into()).or_default() += 1;
                    }
                    let k = row.kept(e.check);
                    let on_time = now <= e.at + CHECKS[e.check].1 + LATE;
                    match e.freed.filter(|_| on_time && memory.is_some()) {
                        Some(freed) => {
                            k.measured += 1;
                            k.freed_kb += freed / 1024;
                            k.kept_kb += e.held / 1024;
                            k.kept_without_avoided_kb += e.held.min(e.advice.would_request) / 1024;
                            k.useful += u64::from(
                                e.held > 0
                                    && e.held >= e.requested.div_ceil(10)
                                    && e.result != Some(Outcome::Adverse),
                            );
                        }
                        None => k.unmeasured += 1,
                    }
                    e.check += 1;
                }
            }
            g.entries.retain(|e| e.check < CHECKS.len());
        }
        groups.retain(|_, g| !g.entries.is_empty());
        self.groups = groups;
    }
    fn snapshot(&self) -> Value {
        let mut after = serde_json::Map::new();
        for (i, (label, _)) in CHECKS.iter().enumerate() {
            let mut sum = Kept::default();
            let mut blocked = 0;
            for (decision, row) in &self.totals.decisions {
                let k = row.clone().kept(i).clone();
                sum.measured += k.measured;
                sum.unmeasured += k.unmeasured;
                sum.freed_kb += k.freed_kb;
                sum.kept_kb += k.kept_kb;
                sum.kept_without_avoided_kb += k.kept_without_avoided_kb;
                sum.useful += k.useful;
                if decision == Decision::Skip.as_str() {
                    blocked = k.useful;
                }
            }
            let mut v = json!(sum);
            v["useful_blocked"] = json!(blocked);
            v["useful_blocked_pct"] =
                json!((sum.useful > 0).then(|| 100. * blocked as f64 / sum.useful as f64));
            after.insert((*label).into(), v);
        }
        json!({
            "since": self.totals.since,
            "storage_error": self.error,
            "in_progress": self.groups.values().map(|g| g.entries.len()).sum::<usize>(),
            "decisions": self.totals.decisions,
            "after": after,
        })
    }
}

static LEDGER: LazyLock<Mutex<Ledger>> = LazyLock::new(|| Mutex::new(Ledger::load()));
/// Held for a whole save, so that an older copy never replaces a newer one.
static SAVE: Mutex<()> = Mutex::new(());

fn path() -> std::path::PathBuf {
    util::home_dir().join(".local/share/mgd/assist_outcomes.json")
}
pub fn record(
    path: &str,
    advice: Advice,
    requested: u64,
    around: (Option<Memory>, Option<Memory>),
) -> Option<u64> {
    let now = util::boottime_secs();
    LEDGER
        .lock()
        .unwrap()
        .record(path, advice, requested, around, swap_cost, now)
}
pub fn result(ids: &[u64], outcome: Outcome) {
    if !ids.is_empty() {
        let mut l = LEDGER.lock().unwrap();
        ids.iter().for_each(|id| l.result(*id, outcome));
    }
}
/// How long the feedback thread may sleep before the next check.
pub fn wait() -> Duration {
    let due = LEDGER.lock().unwrap().next_due();
    let secs = due.map_or(60, |t| t.saturating_sub(util::boottime_secs()).min(60));
    Duration::from_secs(secs)
}
pub fn tick() {
    LEDGER.lock().unwrap().check(util::boottime_secs(), memory);
    save(false);
}
/// At most once a minute, unless forced (shutdown).
pub fn save(force: bool) {
    let _one = SAVE.lock().unwrap();
    let totals = {
        let mut l = LEDGER.lock().unwrap();
        let recent = l.tried.is_some_and(|t| t.elapsed().as_secs() < 60);
        if !l.loaded || !l.dirty || (recent && !force) {
            return;
        }
        l.tried = Some(Instant::now());
        l.dirty = false;
        l.totals.clone()
    };
    if let Err(e) = usage::write_private(&path(), &totals) {
        eprintln!("mgd: assist outcomes not saved ({e}); will retry");
        LEDGER.lock().unwrap().dirty = true;
    }
}
pub fn snapshot() -> Value {
    LEDGER.lock().unwrap().snapshot()
}

#[cfg(test)]
mod tests {
    use super::*;
    const MB: u64 = 1 << 20;

    fn mem(ram: u64, swap: u64) -> Option<Memory> {
        Some(Memory {
            ino: 7,
            ram: ram * MB,
            swap: swap * MB,
        })
    }
    fn advice(requested: u64, would: u64, reason: &'static str) -> Advice {
        Advice::new(requested * MB, would * MB, reason)
    }
    /// 100 MB asked, all of it moved to a zram that compresses to a quarter.
    fn reclaim(l: &mut Ledger, a: Advice, from: u64, now: u64) -> u64 {
        let around = (mem(from, 0), mem(from - 100, 100));
        l.record("/a", a, 100 * MB, around, || 0.25, now).unwrap()
    }

    #[test]
    fn decisions_come_from_the_answer() {
        let d = |would| advice(100, would, "x").decision;
        assert_eq!(
            [d(100), d(40), d(0)],
            [Decision::Allow, Decision::Reduce, Decision::Skip]
        );
        assert_eq!(Advice::not_consulted(5).decision, Decision::Allow);
    }

    #[test]
    fn kept_memory_with_and_without_the_avoided_reclaims() {
        let mut l = Ledger::default();
        for (ino, a, outcome) in [
            (1, advice(100, 100, "no_profile"), Outcome::Sustained),
            (2, advice(100, 40, "size"), Outcome::Inconclusive),
            (3, advice(100, 0, "cooldown"), Outcome::Sustained),
            (4, advice(100, 0, "protected"), Outcome::Adverse),
        ] {
            let at = |m: Option<Memory>| m.map(|m| Memory { ino, ..m });
            let around = (at(mem(500, 0)), at(mem(400, 100)));
            let path = format!("/{ino}");
            let id = l.record(&path, a, 100 * MB, around, || 0.25, 0).unwrap();
            l.result(id, outcome);
        }
        // 15 MB have come back by the first check, 70 in all by the second.
        let read = |grown| {
            move |p: &str| {
                let grown: u64 = grown;
                let ino = p[1..].parse().unwrap();
                mem(400 + grown, 100).map(|m| Memory { ino, ..m })
            }
        };
        l.check(119, |_| panic!("nothing is due"));
        l.check(120, read(15));
        l.check(600, read(70));
        let s = l.snapshot();
        assert_eq!(s["in_progress"], 0);
        // Freed: 100 MB of RAM minus the 25 MB they occupy in zram.
        let two = &s["after"]["2m"];
        assert_eq!(two["freed_kb"], 4 * 75 * 1024);
        assert_eq!(two["kept_kb"], 4 * 60 * 1024);
        assert_eq!(two["kept_without_avoided_kb"], (60 + 40) * 1024);
        // The adverse one keeps its memory but is not useful.
        assert_eq!(
            (&two["useful"], &two["useful_blocked"]),
            (&json!(3), &json!(1))
        );
        let ten = &s["after"]["10m"];
        assert_eq!(ten["kept_kb"], 4 * 5 * 1024);
        assert_eq!(ten["useful"], 0, "5 of 100 MB is below a tenth");
        assert!(ten["useful_blocked_pct"].is_null());
        let skip = &s["decisions"]["skip"];
        assert_eq!(skip["results"], json!({"sustained": 1, "adverse": 1}));
        assert_eq!(skip["reasons"], json!({"cooldown": 1, "protected": 1}));
    }

    #[test]
    fn repeated_reclaims_never_share_the_same_memory() {
        let mut l = Ledger::default();
        let allow = advice(100, 100, "fits");
        reclaim(&mut l, allow, 500, 0);
        // The application released 20 MB by itself, and is reclaimed again.
        let around = (mem(380, 100), mem(280, 200));
        l.record("/a", allow, 100 * MB, around, || 0.9, 60);
        // 90 MB come back: 75 from the second reclaim, 15 from the first.
        l.check(130, |_| mem(370, 200));
        let two = &l.snapshot()["after"]["2m"];
        assert_eq!(
            (&two["measured"], &two["kept_kb"]),
            (&json!(1), &json!(60 * 1024))
        );
        l.check(180, |_| mem(300, 200));
        let two = &l.snapshot()["after"]["2m"];
        assert_eq!(
            (&two["measured"], &two["kept_kb"]),
            (&json!(2), &json!(60 * 1024))
        );
    }

    #[test]
    fn a_missing_measure_is_counted_not_invented() {
        let mut l = Ledger::default();
        let a = advice(100, 0, "cooldown");
        reclaim(&mut l, a, 500, 0);
        l.check(120, |_| None); // the cgroup is gone
        l.check(600 + LATE + 1, |_| mem(400, 100)); // suspended over the second check
        l.record("/b", a, 100 * MB, (None, None), || 0., 1000);
        l.check(1120, |_| mem(400, 100));
        let s = l.snapshot();
        for (check, unmeasured) in [("2m", 2), ("10m", 1)] {
            let after = &s["after"][check];
            assert_eq!(
                (&after["measured"], &after["kept_kb"]),
                (&json!(0), &json!(0))
            );
            assert_eq!(after["unmeasured"], unmeasured);
        }
        assert_eq!(s["decisions"]["skip"]["results"]["unobserved"], 2);
        // Another cgroup under the same path is not the one reclaimed.
        reclaim(&mut l, a, 500, 2000);
        l.check(2120, |_| mem(1, 0).map(|m| Memory { ino: 8, ..m }));
        assert_eq!(l.snapshot()["after"]["2m"]["measured"], 0);
    }

    #[test]
    fn the_ledger_is_bounded() {
        let mut l = Ledger::default();
        for _ in 0..MAX_ENTRIES {
            reclaim(&mut l, advice(100, 0, "cooldown"), 500, 0);
        }
        let more = l.record("/a", advice(1, 0, "size"), MB, (None, None), || 0., 0);
        assert!(more.is_none());
        assert_eq!(l.snapshot()["decisions"]["skip"]["reclaims"], 513);
    }

    #[test]
    fn totals_survive_a_restart() {
        let dir = crate::test_support::TestDir::new();
        let file = dir.0.join("data/assist_outcomes.json");
        assert!(
            usage::read_private::<Totals>(&file)
                .unwrap()
                .decisions
                .is_empty()
        );
        let mut l = Ledger::default();
        reclaim(&mut l, advice(100, 0, "cooldown"), 500, 0);
        l.check(120, |_| mem(400, 100));
        usage::write_private(&file, &l.totals).unwrap();
        let mut next = Ledger {
            totals: usage::read_private(&file).unwrap(),
            ..Default::default()
        };
        assert_eq!(next.snapshot()["after"], l.snapshot()["after"]);
        reclaim(&mut next, advice(100, 0, "cooldown"), 500, 0);
        assert_eq!(next.snapshot()["decisions"]["skip"]["reclaims"], 2);
        // A damaged file is an error, never an empty history to be written over it.
        std::fs::write(&file, "{").unwrap();
        assert!(usage::read_private::<Totals>(&file).is_err());
    }
}
