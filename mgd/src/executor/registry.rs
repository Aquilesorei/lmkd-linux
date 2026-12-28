use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use mgd_common::types::{Kb, Pid};

fn state_dir() -> PathBuf {
    mgd_common::util::home_dir().join(".local/share/mgd/state")
}

#[cfg(test)]
thread_local! {
    /// Test hook: make this thread's durable writes fail.
    pub(crate) static FAIL_PERSIST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Durable (fsync + rename) write. Failures are returned so callers that guard a
/// destructive step can refuse to proceed; best-effort callers log them.
fn persist_json<T: serde::Serialize>(filename: &str, data: &T) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_PERSIST.with(|f| f.get()) {
        return Err(std::io::Error::other("injected persistence failure"));
    }
    // Unit tests exercise registry mutations with fixture data; they must never
    // clobber the real daemon's state files under ~/.local/share/mgd/state.
    if cfg!(test) || crate::policy::observing() {
        return Ok(());
    }
    let path = state_dir().join(filename);
    let json = serde_json::to_string(data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    mgd_common::util::write_file_atomic(&path, &json)
}

fn log_persist_failure(filename: &str, result: std::io::Result<()>) {
    if let Err(e) = result {
        mgd_common::sync_eprint!("[registry] cannot persist {filename}: {e}");
    }
}

/// Parse a state file. A file that exists but cannot be parsed is moved aside
/// (never silently treated as "empty") so the evidence survives for manual recovery.
fn load_json<T: serde::de::DeserializeOwned>(filename: &str) -> Option<T> {
    if cfg!(test) {
        return None; // unit tests never read the real daemon's state
    }
    load_json_from(&state_dir().join(filename), !crate::policy::observing())
}

fn load_json_from<T: serde::de::DeserializeOwned>(
    path: &std::path::Path,
    quarantine: bool,
) -> Option<T> {
    let data = std::fs::read_to_string(path).ok()?;
    match serde_json::from_str(&data) {
        Ok(v) => Some(v),
        Err(e) => {
            if quarantine {
                let aside = path.with_extension(format!(
                    "corrupt-{}",
                    mgd_common::util::unix_timestamp_secs()
                ));
                let moved = std::fs::rename(path, &aside);
                mgd_common::sync_eprint!(
                    "[registry] {path:?} is unreadable ({e}); preserved as {aside:?} ({moved:?})"
                );
            }
            None
        }
    }
}

/// Tracks processes that have been frozen by the daemon
/// so they can be unfrozen when pressure drops
#[derive(Serialize, Deserialize)]
pub struct FrozenRegistry {
    /// pid -> (name, frozen_at_timestamp, start_time from /proc/pid/stat)
    frozen: HashMap<Pid, (String, u64, u64)>,
    /// Why/how each freeze happened. Optional per entry and absent from files
    /// written by older versions (those entries read as `Owner::Legacy`).
    /// Empty metadata is not written, so a registry of legacy entries stays
    /// byte-identical on disk (and readable by older daemons).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    meta: HashMap<Pid, FreezeMeta>,
    /// Resumes in flight (exactly one claimant per stop). Never persisted.
    #[serde(skip)]
    resuming: HashSet<Pid>,
}

/// Which mechanism froze a process. Only the automatic ones may be resumed by
/// application-aware foreground recovery.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Owner {
    /// Entry written before ownership was recorded: resumable exactly as before
    /// (generic recovery, direct focus), never by group-wide recovery.
    #[default]
    Legacy,
    Reactive,
    Idle,
    /// Explicit user request (`mgctl freeze`): never resumed automatically on focus.
    Manual,
}

impl Owner {
    /// May automatic recovery resume it? Everything except an explicit user freeze
    /// (pre-2.1 entries cannot be told apart and were always auto-resumed).
    pub fn resumable(self) -> bool {
        !matches!(self, Owner::Manual)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Owner::Legacy => "legacy",
            Owner::Reactive => "reactive",
            Owner::Idle => "idle",
            Owner::Manual => "manual",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecState {
    #[default]
    Frozen,
    /// A resume was attempted and failed; retried a bounded number of times.
    Failed,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FreezeMeta {
    pub owner: Owner,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub cgroup: Option<String>,
    #[serde(default)]
    pub group: Option<crate::appgroup::GroupKey>,
    /// `(pid, start)` of the parent at freeze time; None for legacy entries.
    #[serde(default)]
    pub parent: Option<(u32, u64)>,
    #[serde(default)]
    pub rss_kb: u64,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub state: RecState,
    /// Identity of this particular stop (0 = unknown/legacy). A stale claim whose
    /// generation differs belongs to an earlier freeze and must not touch this one.
    #[serde(default)]
    pub stop_id: u64,
}

fn next_stop_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static G: std::sync::LazyLock<AtomicU64> = std::sync::LazyLock::new(|| {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1);
        AtomicU64::new(n.max(1))
    });
    G.fetch_add(1, Ordering::Relaxed)
}

/// Exclusive right to resume one specific stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResumeClaim {
    pub pid: Pid,
    pub start: u64,
    pub stop_id: u64,
}

/// Owned snapshot of one entry (so callers never hold the registry lock while
/// they probe `/proc` or send signals).
#[derive(Clone, Debug)]
pub struct FrozenEntry {
    pub pid: Pid,
    pub name: String,
    pub frozen_at: u64,
    pub start: u64,
    pub meta: FreezeMeta,
}

/// Resume attempts after which an entry is left to the generic recovery path.
pub const MAX_RESUME_ATTEMPTS: u32 = 3;

impl FrozenRegistry {
    pub fn new() -> Self {
        FrozenRegistry {
            frozen: HashMap::new(),
            meta: HashMap::new(),
            resuming: HashSet::new(),
        }
    }

    /// A different generation under the same PID invalidates the old metadata.
    fn reset_meta_if_replaced(&mut self, pid: Pid, start_time: u64) {
        if self.frozen.get(&pid).map(|e| e.2) != Some(start_time) {
            self.meta.remove(&pid);
        }
    }

    /// Attach ownership metadata to an existing entry. An explicit manual freeze
    /// is never relabelled as automatic.
    #[cfg(test)]
    pub fn annotate(&mut self, pid: Pid, meta: FreezeMeta) {
        if !self.frozen.contains_key(&pid) {
            return;
        }
        if let Some(old) = self.meta.get(&pid)
            && old.owner == Owner::Manual
            && meta.owner != Owner::Manual
        {
            return;
        }
        self.meta.insert(pid, meta);
        self.save();
    }

    #[cfg(test)]
    pub fn meta(&self, pid: Pid) -> Option<&FreezeMeta> {
        self.meta.get(&pid)
    }

    pub fn owner(&self, pid: Pid) -> Owner {
        self.meta.get(&pid).map(|m| m.owner).unwrap_or_default()
    }

    /// Record the outcome of a resume attempt made by foreground recovery.
    pub fn note_resume_failure(&mut self, pid: Pid) {
        if let Some(m) = self.meta.get_mut(&pid) {
            m.attempts = m.attempts.saturating_add(1);
            if m.attempts >= MAX_RESUME_ATTEMPTS {
                m.state = RecState::Failed;
            }
            self.save();
        }
    }

    /// Bounded owned copy of the entries (at most `limit`).
    pub fn entries(&self, limit: usize) -> Vec<FrozenEntry> {
        self.frozen
            .iter()
            .take(limit)
            .map(|(pid, (name, ts, start))| FrozenEntry {
                pid: *pid,
                name: name.clone(),
                frozen_at: *ts,
                start: *start,
                meta: self.meta.get(pid).cloned().unwrap_or_default(),
            })
            .collect()
    }

    pub fn entry(&self, pid: Pid) -> Option<FrozenEntry> {
        let (name, ts, start) = self.frozen.get(&pid)?;
        Some(FrozenEntry {
            pid,
            name: name.clone(),
            frozen_at: *ts,
            start: *start,
            meta: self.meta.get(&pid).cloned().unwrap_or_default(),
        })
    }

    pub fn load() -> Self {
        load_json("frozen.json").unwrap_or_else(Self::new)
    }

    /// Commit a freeze and its ownership in ONE durable write. A same-generation
    /// manual record is never relabelled as automatic. The entry stays in memory
    /// even when the write fails; the error tells the caller to react.
    pub fn add_owned(
        &mut self,
        pid: Pid,
        name: &str,
        start_time: u64,
        mut meta: FreezeMeta,
    ) -> std::io::Result<u64> {
        let same_gen = self.frozen.get(&pid).map(|e| e.2) == Some(start_time);
        if same_gen && let Some(old) = self.meta.get(&pid) {
            if old.owner == Owner::Manual && meta.owner != Owner::Manual {
                return Ok(old.stop_id);
            }
            meta.stop_id = old.stop_id;
        }
        if meta.stop_id == 0 {
            meta.stop_id = next_stop_id();
        }
        let stop_id = meta.stop_id;
        let now = mgd_common::util::unix_timestamp_secs();
        if !same_gen {
            self.meta.remove(&pid);
        }
        let ts = if same_gen {
            self.frozen.get(&pid).map(|e| e.1).unwrap_or(now)
        } else {
            now
        };
        self.frozen.insert(pid, (name.to_string(), ts, start_time));
        self.meta.insert(pid, meta);
        persist_json("frozen.json", self).map(|_| stop_id)
    }

    /// Claim the exclusive right to resume `pid`'s current stop. Refused when the
    /// entry is not that generation, was replaced since `expect_id` was read,
    /// is manual (unless `allow_manual`) or is already being resumed.
    pub fn begin_resume(
        &mut self,
        pid: Pid,
        start: u64,
        expect_id: Option<u64>,
        allow_manual: bool,
    ) -> Option<ResumeClaim> {
        if self.frozen.get(&pid).map(|e| e.2) != Some(start) {
            return None;
        }
        let stop_id = self.meta.get(&pid).map(|m| m.stop_id).unwrap_or(0);
        if expect_id.is_some_and(|g| g != stop_id) {
            return None;
        }
        if self.owner(pid) == Owner::Manual && !allow_manual {
            return None;
        }
        if !self.resuming.insert(pid) {
            return None;
        }
        Some(ResumeClaim {
            pid,
            start,
            stop_id,
        })
    }

    /// Settle a claim. `done` = the process is verifiably running or gone. Only an
    /// entry that is still the claimed stop is removed (or charged a failure).
    /// Returns true when the entry was removed.
    pub fn finish_resume(&mut self, c: &ResumeClaim, done: bool) -> bool {
        self.resuming.remove(&c.pid);
        let same = self.frozen.get(&c.pid).map(|e| e.2) == Some(c.start)
            && self.meta.get(&c.pid).map(|m| m.stop_id).unwrap_or(0) == c.stop_id;
        if !same {
            return false;
        }
        if done {
            self.remove(c.pid);
            true
        } else {
            self.note_resume_failure(c.pid);
            false
        }
    }

    #[cfg(test)]
    pub fn is_resuming(&self, pid: Pid) -> bool {
        self.resuming.contains(&pid)
    }

    pub fn save(&self) {
        log_persist_failure("frozen.json", persist_json("frozen.json", self));
    }

    /// Record a process as frozen, capturing its start_time for PID-recycle detection.
    /// Returns false if start_time can't be read (process vanished) — caller should unfreeze.
    pub fn add(&mut self, pid: Pid, name: &str) -> bool {
        let Some(start_time) = super::read_start_time(pid) else {
            return false;
        };
        let now = mgd_common::util::unix_timestamp_secs();
        self.reset_meta_if_replaced(pid, start_time);
        self.frozen.insert(pid, (name.to_string(), now, start_time));
        self.save();
        true
    }

    /// Record a freeze for the exact process generation that was signalled.
    #[cfg(test)]
    pub fn add_verified(&mut self, pid: Pid, name: &str, start_time: u64) {
        let now = mgd_common::util::unix_timestamp_secs();
        self.reset_meta_if_replaced(pid, start_time);
        self.frozen.insert(pid, (name.to_string(), now, start_time));
        self.save();
    }

    pub fn remove(&mut self, pid: Pid) {
        let had = self.frozen.remove(&pid).is_some();
        let had_meta = self.meta.remove(&pid).is_some();
        if had || had_meta {
            self.save();
        }
    }

    pub fn frozen_pids(&self) -> Vec<Pid> {
        self.frozen.keys().cloned().collect()
    }

    /// Unix timestamp when pid was frozen (0 if not found)
    #[cfg(test)]
    pub fn frozen_at(&self, pid: Pid) -> u64 {
        self.frozen.get(&pid).map(|(_, ts, _)| *ts).unwrap_or(0)
    }

    /// Process name recorded at freeze
    pub fn name(&self, pid: Pid) -> &str {
        self.frozen
            .get(&pid)
            .map(|(n, _, _)| n.as_str())
            .unwrap_or("")
    }

    /// Start time recorded at freeze (for PID recycle check)
    pub fn start_time(&self, pid: Pid) -> u64 {
        self.frozen.get(&pid).map(|(_, _, st)| *st).unwrap_or(0)
    }

    /// Is this exact stop (generation + id) still the registered one?
    pub fn has_stop(&self, pid: Pid, start: u64, stop_id: u64) -> bool {
        self.frozen.get(&pid).map(|e| e.2) == Some(start)
            && self.meta.get(&pid).map(|m| m.stop_id).unwrap_or(0) == stop_id
    }

    /// Population builder for the overhead harness (no persistence).
    #[cfg(test)]
    pub fn add_unpersisted_for_bench(&mut self, pid: Pid, name: &str, start: u64) {
        self.frozen.insert(pid, (name.to_string(), 0, start));
    }

    /// Drop the entries whose process is verifiably dead (exited, zombie, or the PID
    /// now belongs to another generation), with ONE durable write. Each item is the
    /// exact stop `(pid, start, stop_id)`: a newer record, or one being resumed, stays.
    pub fn forget_dead(&mut self, dead: &[(Pid, u64, u64)]) -> usize {
        let before = self.frozen.len();
        for &(pid, start, stop_id) in dead {
            if self.has_stop(pid, start, stop_id) && !self.resuming.contains(&pid) {
                self.frozen.remove(&pid);
                self.meta.remove(&pid);
            }
        }
        let gone = before - self.frozen.len();
        if gone > 0 {
            self.save();
        }
        gone
    }

    /// Undo an intent record whose stop never happened. Only the exact stop
    /// (`start` + `stop_id`) is removed; a newer record for the PID is untouched.
    pub fn rollback_stop(&mut self, pid: Pid, start: u64, stop_id: u64) -> bool {
        let same = self.frozen.get(&pid).map(|e| e.2) == Some(start)
            && self.meta.get(&pid).map(|m| m.stop_id).unwrap_or(0) == stop_id
            && !self.resuming.contains(&pid);
        if same {
            self.remove(pid);
        }
        same
    }

    pub fn is_frozen(&self, pid: Pid) -> bool {
        self.frozen.contains_key(&pid)
    }

    pub fn count(&self) -> usize {
        self.frozen.len()
    }

    pub fn list(&self) -> Vec<(Pid, String, u64)> {
        self.frozen
            .iter()
            .map(|(pid, (name, ts, _))| (*pid, name.clone(), *ts))
            .collect()
    }
}

/// Tracks processes that were checkpointed (state saved to disk, then killed)
/// so they can be restored when pressure drops.
///
/// Lock ordering (workspace-wide): never hold the `FrozenRegistry` and the
/// `CheckpointRegistry` mutex at once unless `FrozenRegistry` is taken first, and
/// never run a helper, signal or other blocking operation while holding either.
/// The only I/O performed under this lock is its own atomic persistence.
#[derive(Serialize, Deserialize)]
pub struct CheckpointRegistry {
    /// pid -> (name, snapshot_dir, rss at checkpoint time, restore attempts)
    checkpointed: HashMap<Pid, (String, PathBuf, Kb, u32)>,
    /// Entries that are being checkpointed (source still alive) or restored.
    /// Nothing else may restore them. Transient: never persisted.
    #[serde(skip)]
    restoring: HashSet<Pid>,
}

impl CheckpointRegistry {
    pub fn new() -> Self {
        CheckpointRegistry {
            checkpointed: HashMap::new(),
            restoring: HashSet::new(),
        }
    }

    /// Loads the persisted registry. Restore attempts are reset: attempts burned
    /// by an earlier run (e.g. a temporarily missing helper) must not permanently
    /// strand a snapshot.
    pub fn load() -> Self {
        let mut reg: Self = load_json("checkpoint.json").unwrap_or_else(Self::new);
        for entry in reg.checkpointed.values_mut() {
            entry.3 = 0;
        }
        reg
    }

    pub fn save(&self) {
        log_persist_failure("checkpoint.json", persist_json("checkpoint.json", self));
    }

    #[cfg(test)]
    pub fn add(&mut self, pid: Pid, name: &str, snapshot_dir: PathBuf, rss: Kb) {
        self.checkpointed
            .insert(pid, (name.to_string(), snapshot_dir, rss, 0));
        self.save();
    }

    /// True while an unresolved snapshot is recorded for this PID. A new
    /// checkpoint for the same numeric PID must wait until it is resolved.
    pub fn contains(&self, pid: Pid) -> bool {
        self.checkpointed.contains_key(&pid)
    }

    /// Durably record a checkpoint BEFORE its source process is terminated.
    /// On any persistence failure the in-memory entry is rolled back and the
    /// caller must keep the source alive.
    pub fn register_durable(
        &mut self,
        pid: Pid,
        name: &str,
        snapshot_dir: PathBuf,
        rss: Kb,
    ) -> std::io::Result<()> {
        if self.checkpointed.contains_key(&pid) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "an unresolved checkpoint already exists for this PID",
            ));
        }
        self.checkpointed
            .insert(pid, (name.to_string(), snapshot_dir, rss, 0));
        // In flight: the source is still alive until the caller terminates it, so
        // the recovery manager must not restore this entry yet.
        self.restoring.insert(pid);
        let saved = persist_json("checkpoint.json", self);
        if saved.is_err() {
            self.checkpointed.remove(&pid);
            self.restoring.remove(&pid);
        }
        saved
    }

    /// The checkpoint completed (source terminated): the entry becomes restorable.
    pub fn finish_checkpoint(&mut self, pid: Pid) {
        self.restoring.remove(&pid);
    }

    /// Give a reservation back without counting an attempt (blocked, interrupted).
    pub fn release_restore(&mut self, pid: Pid) {
        self.restoring.remove(&pid);
    }

    /// The recorded source turned out to be alive (the checkpoint was never
    /// completed). Drop the record; the images stay on disk for manual recovery.
    pub fn abandon(&mut self, pid: Pid) {
        self.remove(pid);
    }

    /// Reserve an entry for restoration. Returns None when it does not exist or
    /// another restore already owns it.
    pub fn reserve_restore(&mut self, pid: Pid) -> Option<(String, PathBuf, Kb, u32)> {
        let entry = self.checkpointed.get(&pid)?.clone();
        self.restoring.insert(pid).then_some(entry)
    }

    /// Finish a reserved restore: success removes the entry, failure counts an
    /// attempt. The snapshot is never deleted here on failure.
    pub fn finish_restore(&mut self, pid: Pid, restored: bool) {
        self.restoring.remove(&pid);
        if restored {
            self.remove(pid);
        } else {
            self.increment_attempts(pid);
        }
    }

    pub fn is_restoring(&self, pid: Pid) -> bool {
        self.restoring.contains(&pid)
    }

    pub fn remove(&mut self, pid: Pid) {
        self.restoring.remove(&pid);
        if self.checkpointed.remove(&pid).is_some() {
            self.save();
        }
    }

    pub fn increment_attempts(&mut self, pid: Pid) {
        if let Some(entry) = self.checkpointed.get_mut(&pid) {
            entry.3 += 1;
            self.save();
        }
    }

    /// Returns entries sorted by RSS ascending (lightest first).
    pub fn entries_lightest_first(&self) -> Vec<(Pid, String, PathBuf, Kb, u32)> {
        let mut v: Vec<_> = self
            .checkpointed
            .iter()
            .map(|(pid, (name, dir, rss, attempts))| {
                (*pid, name.clone(), dir.clone(), *rss, *attempts)
            })
            .collect();
        v.sort_by_key(|(_, _, _, rss, _)| *rss);
        v
    }

    pub fn count(&self) -> usize {
        self.checkpointed.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pre-newtype on-disk formats must load unchanged and re-serialize
    /// byte-identically — `#[serde(transparent)]` on Pid/Kb guarantees no
    /// migration of ~/.local/share/mgd/state/ is needed.
    #[test]
    fn frozen_state_file_format_round_trips_unchanged() {
        let fixture = r#"{"frozen":{"1234":["firefox",1751700000,54321]}}"#;
        let reg: FrozenRegistry = serde_json::from_str(fixture).unwrap();
        assert!(reg.is_frozen(Pid(1234)));
        assert_eq!(reg.name(Pid(1234)), "firefox");
        assert_eq!(reg.frozen_at(Pid(1234)), 1_751_700_000);
        assert_eq!(reg.start_time(Pid(1234)), 54_321);
        assert_eq!(serde_json::to_string(&reg).unwrap(), fixture);
    }

    fn meta(owner: Owner) -> FreezeMeta {
        FreezeMeta {
            owner,
            reason: "test".into(),
            ..FreezeMeta::default()
        }
    }

    #[test]
    fn a_claim_is_exclusive_and_bound_to_one_stop() {
        let mut reg = FrozenRegistry::new();
        let id = reg.add_owned(Pid(5), "x", 50, meta(Owner::Idle)).unwrap();
        assert_ne!(id, 0);
        let c = reg.begin_resume(Pid(5), 50, Some(id), false).unwrap();
        assert!(reg.is_resuming(Pid(5)));
        assert!(
            reg.begin_resume(Pid(5), 50, None, false).is_none(),
            "second claimant refused"
        );
        assert!(reg.finish_resume(&c, true));
        assert!(!reg.is_frozen(Pid(5)) && !reg.is_resuming(Pid(5)));
    }

    #[test]
    fn stale_or_recycled_claims_are_refused() {
        let mut reg = FrozenRegistry::new();
        let id = reg.add_owned(Pid(5), "x", 50, meta(Owner::Idle)).unwrap();
        assert!(reg.begin_resume(Pid(5), 51, Some(id), false).is_none());
        assert!(reg.begin_resume(Pid(5), 50, Some(id + 1), false).is_none());
        assert!(!reg.is_resuming(Pid(5)));
    }

    #[test]
    fn manual_stops_need_an_explicit_override_to_claim() {
        let mut reg = FrozenRegistry::new();
        reg.add_owned(Pid(6), "x", 60, meta(Owner::Manual)).unwrap();
        assert!(reg.begin_resume(Pid(6), 60, None, false).is_none());
        let c = reg.begin_resume(Pid(6), 60, None, true).unwrap();
        reg.finish_resume(&c, false);
        assert!(reg.is_frozen(Pid(6)), "failed resume keeps the entry");
    }

    #[test]
    fn a_settled_claim_cannot_remove_a_newer_stop() {
        let mut reg = FrozenRegistry::new();
        let id = reg.add_owned(Pid(8), "x", 80, meta(Owner::Idle)).unwrap();
        let c = reg.begin_resume(Pid(8), 80, Some(id), false).unwrap();
        // While the signal is in flight the PID is re-registered as a new stop.
        reg.remove(Pid(8));
        reg.add_owned(Pid(8), "x", 80, meta(Owner::Manual)).unwrap();
        assert!(!reg.finish_resume(&c, true));
        assert!(reg.is_frozen(Pid(8)), "newer stop survives the stale claim");
        assert!(!reg.is_resuming(Pid(8)));
    }

    #[test]
    fn add_owned_never_downgrades_a_manual_stop_and_keeps_its_id() {
        let mut reg = FrozenRegistry::new();
        let id = reg.add_owned(Pid(9), "x", 90, meta(Owner::Manual)).unwrap();
        let again = reg
            .add_owned(Pid(9), "x", 90, meta(Owner::Reactive))
            .unwrap();
        assert_eq!(id, again);
        assert_eq!(reg.owner(Pid(9)), Owner::Manual);
    }

    #[test]
    fn legacy_entries_read_as_legacy_owner_and_stay_byte_identical() {
        let fixture = r#"{"frozen":{"7":["x",1,2]}}"#;
        let reg: FrozenRegistry = serde_json::from_str(fixture).unwrap();
        assert_eq!(reg.owner(Pid(7)), Owner::Legacy);
        assert!(reg.meta(Pid(7)).is_none());
        assert_eq!(serde_json::to_string(&reg).unwrap(), fixture);
    }

    #[test]
    fn metadata_round_trips_and_old_readers_can_ignore_it() {
        let mut reg = FrozenRegistry::new();
        reg.add_verified(Pid(7), "x", 2);
        reg.annotate(Pid(7), meta(Owner::Reactive));
        let json = serde_json::to_string(&reg).unwrap();
        let back: FrozenRegistry = serde_json::from_str(&json).unwrap();
        assert_eq!(back.owner(Pid(7)), Owner::Reactive);
        // An older daemon only knows "frozen": the extra key must be ignorable.
        #[derive(serde::Deserialize)]
        struct OldShape {
            frozen: HashMap<Pid, (String, u64, u64)>,
        }
        let old: OldShape = serde_json::from_str(&json).unwrap();
        assert!(old.frozen.contains_key(&Pid(7)));
    }

    #[test]
    fn manual_ownership_is_never_downgraded_to_automatic() {
        let mut reg = FrozenRegistry::new();
        reg.add_verified(Pid(7), "x", 2);
        reg.annotate(Pid(7), meta(Owner::Manual));
        reg.annotate(Pid(7), meta(Owner::Reactive));
        assert_eq!(reg.owner(Pid(7)), Owner::Manual);
    }

    #[test]
    fn a_replaced_generation_does_not_inherit_old_ownership() {
        let mut reg = FrozenRegistry::new();
        reg.add_verified(Pid(7), "x", 2);
        reg.annotate(Pid(7), meta(Owner::Manual));
        reg.add_verified(Pid(7), "y", 3); // PID reused by another process
        assert_eq!(reg.owner(Pid(7)), Owner::Legacy);
        // The same generation re-added keeps its record (no duplicate ownership).
        reg.annotate(Pid(7), meta(Owner::Idle));
        reg.add_verified(Pid(7), "y", 3);
        assert_eq!(reg.owner(Pid(7)), Owner::Idle);
    }

    #[test]
    fn remove_drops_metadata_and_failures_are_bounded() {
        let mut reg = FrozenRegistry::new();
        reg.add_verified(Pid(7), "x", 2);
        reg.annotate(Pid(7), meta(Owner::Idle));
        for _ in 0..MAX_RESUME_ATTEMPTS {
            reg.note_resume_failure(Pid(7));
        }
        let e = reg.entry(Pid(7)).unwrap();
        assert_eq!(e.meta.attempts, MAX_RESUME_ATTEMPTS);
        assert_eq!(e.meta.state, RecState::Failed);
        reg.remove(Pid(7));
        assert!(reg.meta(Pid(7)).is_none() && !reg.is_frozen(Pid(7)));
        // Annotating something that is not frozen creates nothing.
        reg.annotate(Pid(9), meta(Owner::Idle));
        assert!(reg.meta(Pid(9)).is_none());
    }

    #[test]
    fn concurrent_updates_keep_the_registry_consistent() {
        use std::sync::{Arc, Mutex};
        let reg = Arc::new(Mutex::new(FrozenRegistry::new()));
        let handles: Vec<_> = (0..8u32)
            .map(|t| {
                let reg = Arc::clone(&reg);
                std::thread::spawn(move || {
                    for i in 0..50u32 {
                        let pid = Pid(1000 + t * 100 + i);
                        let mut r = reg.lock().unwrap();
                        r.add_verified(pid, "w", 5);
                        r.annotate(pid, meta(Owner::Reactive));
                        if i % 2 == 0 {
                            r.remove(pid);
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let r = reg.lock().unwrap();
        assert_eq!(r.count(), 8 * 25);
        assert_eq!(r.entries(usize::MAX).len(), 8 * 25);
        assert!(
            r.entries(usize::MAX)
                .iter()
                .all(|e| e.meta.owner == Owner::Reactive)
        );
    }

    #[test]
    fn checkpoint_state_file_format_round_trips_unchanged() {
        let fixture = r#"{"checkpointed":{"999":["idea","/home/u/.local/share/mgd/snapshots/999_idea",2048000,1]}}"#;
        let reg: CheckpointRegistry = serde_json::from_str(fixture).unwrap();
        let entries = reg.entries_lightest_first();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, Pid(999));
        assert_eq!(entries[0].3, Kb(2_048_000));
        assert_eq!(entries[0].4, 1);
        assert_eq!(serde_json::to_string(&reg).unwrap(), fixture);
    }

    fn tmp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mgd-reg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// D1: an unparseable registry is evidence — it is moved aside, never read
    /// as "empty and therefore safe to clean up around".
    #[test]
    fn corrupt_registry_is_preserved_not_treated_as_empty() {
        let dir = tmp("corrupt");
        let path = dir.join("checkpoint.json");
        std::fs::write(&path, "{ truncated").unwrap();
        let loaded: Option<CheckpointRegistry> = load_json_from(&path, true);
        assert!(loaded.is_none());
        assert!(!path.exists(), "corrupt file must be moved aside");
        let kept: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            kept.iter().any(|n| n.starts_with("checkpoint.corrupt-")),
            "{kept:?}"
        );
        // Observation mode (quarantine=false) leaves the file untouched.
        std::fs::write(&path, "{ truncated").unwrap();
        let _: Option<CheckpointRegistry> = load_json_from(&path, false);
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// D1: a PID with an unresolved snapshot cannot be registered over.
    #[test]
    fn durable_registration_refuses_to_overwrite_an_unresolved_snapshot() {
        let mut reg = CheckpointRegistry::new();
        reg.register_durable(Pid(7), "idea", PathBuf::from("/s/7_a"), Kb(1))
            .unwrap();
        let err = reg
            .register_durable(Pid(7), "other", PathBuf::from("/s/7_b"), Kb(2))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(reg.entries_lightest_first()[0].2, PathBuf::from("/s/7_a"));
    }

    /// D7: one restore owns a snapshot at a time; a failed restore keeps it.
    #[test]
    fn restore_reservation_is_exclusive_and_failure_never_drops_the_entry() {
        let mut reg = CheckpointRegistry::new();
        reg.add(Pid(9), "idea", PathBuf::from("/s/9"), Kb(1));
        assert!(reg.reserve_restore(Pid(9)).is_some());
        assert!(
            reg.reserve_restore(Pid(9)).is_none(),
            "second owner refused"
        );
        assert!(reg.is_restoring(Pid(9)));
        reg.finish_restore(Pid(9), false);
        assert!(!reg.is_restoring(Pid(9)));
        assert_eq!(reg.count(), 1, "failed restore keeps the snapshot record");
        assert_eq!(reg.entries_lightest_first()[0].4, 1);
        assert!(reg.reserve_restore(Pid(9)).is_some());
        reg.finish_restore(Pid(9), true);
        assert_eq!(reg.count(), 0);
        assert!(reg.reserve_restore(Pid(404)).is_none());
    }

    /// Item 6: an entry whose checkpoint is still in flight (source alive) cannot
    /// be picked up by a restore until the checkpoint completes.
    #[test]
    fn in_flight_checkpoint_is_not_restorable_until_finished() {
        let mut reg = CheckpointRegistry::new();
        reg.register_durable(Pid(21), "idea", PathBuf::from("/s/21"), Kb(1))
            .unwrap();
        assert!(reg.is_restoring(Pid(21)));
        assert!(reg.reserve_restore(Pid(21)).is_none());
        reg.finish_checkpoint(Pid(21));
        assert!(reg.reserve_restore(Pid(21)).is_some());
    }

    /// Item 6: rollback and abandonment drop the record and any reservation.
    #[test]
    fn rollback_and_abandon_clear_the_record_and_reservation() {
        let mut reg = CheckpointRegistry::new();
        reg.register_durable(Pid(22), "idea", PathBuf::from("/s/22"), Kb(1))
            .unwrap();
        reg.remove(Pid(22)); // ledger Rollback
        assert!(!reg.contains(Pid(22)) && !reg.is_restoring(Pid(22)));
        reg.add(Pid(23), "idea", PathBuf::from("/s/23"), Kb(1));
        assert!(reg.reserve_restore(Pid(23)).is_some());
        reg.abandon(Pid(23));
        assert!(!reg.contains(Pid(23)) && !reg.is_restoring(Pid(23)));
    }

    /// A deferred restore gives its reservation back without burning an attempt.
    #[test]
    fn released_reservation_keeps_attempts_unchanged() {
        let mut reg = CheckpointRegistry::new();
        reg.add(Pid(24), "idea", PathBuf::from("/s/24"), Kb(1));
        reg.reserve_restore(Pid(24)).unwrap();
        reg.release_restore(Pid(24));
        assert!(!reg.is_restoring(Pid(24)));
        assert_eq!(reg.entries_lightest_first()[0].4, 0);
    }

    /// Item 8: the persisted format is unchanged — `restoring` never serializes,
    /// so an in-flight reservation cannot leak into checkpoint.json.
    #[test]
    fn reservations_are_never_serialized() {
        let mut reg = CheckpointRegistry::new();
        reg.register_durable(Pid(25), "idea", PathBuf::from("/s/25"), Kb(1))
            .unwrap();
        let json = serde_json::to_string(&reg).unwrap();
        assert_eq!(json, r#"{"checkpointed":{"25":["idea","/s/25",1,0]}}"#);
    }
}
