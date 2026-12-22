use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use mgd_common::types::{Kb, Pid};

fn state_dir() -> PathBuf {
    mgd_common::util::home_dir().join(".local/share/mgd/state")
}

/// Durable (fsync + rename) write. Failures are returned so callers that guard a
/// destructive step can refuse to proceed; best-effort callers log them.
fn persist_json<T: serde::Serialize>(filename: &str, data: &T) -> std::io::Result<()> {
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
}

impl FrozenRegistry {
    pub fn new() -> Self {
        FrozenRegistry {
            frozen: HashMap::new(),
        }
    }

    pub fn load() -> Self {
        load_json("frozen.json").unwrap_or_else(Self::new)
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
        self.frozen.insert(pid, (name.to_string(), now, start_time));
        self.save();
        true
    }

    /// Record a freeze for the exact process generation that was signalled.
    pub fn add_verified(&mut self, pid: Pid, name: &str, start_time: u64) {
        let now = mgd_common::util::unix_timestamp_secs();
        self.frozen.insert(pid, (name.to_string(), now, start_time));
        self.save();
    }

    pub fn remove(&mut self, pid: Pid) {
        if self.frozen.remove(&pid).is_some() {
            self.save();
        }
    }

    pub fn frozen_pids(&self) -> Vec<Pid> {
        self.frozen.keys().cloned().collect()
    }

    /// Unix timestamp when pid was frozen (0 if not found)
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
