//! A durable undo record survives interruption between rename and daemon acknowledgement.
use super::management::{Result, confirm};
use mgd_common::settings::{atomic, digest, validate};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
pub const BUILTIN: &str = include_str!("../../config/priorities.toml");
pub fn read(p: &Path) -> Result<String> {
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    if !f.metadata()?.is_file() {
        return Err("expected regular file".into());
    }
    let mut s = String::new();
    f.take(4_194_305).read_to_string(&mut s)?;
    if s.len() > 4_194_304 {
        return Err("file exceeds 4 MiB".into());
    }
    Ok(s)
}
#[derive(Serialize, Deserialize)]
struct Journal {
    backup: String,
    candidate: String,
    previous: String,
    had_file: bool,
}
/// Provenance stored beside every backup (`<id>.meta`): without it a rollback can
/// only restore BYTES, which turns an inherited system/built-in configuration into
/// a user file that then shadows every later system upgrade.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    /// A user file existed when the backup was taken.
    pub had_file: bool,
    /// Where the configuration came from: "user", "system" or "builtin".
    pub source: String,
    /// Digest of the configuration that WOULD be inherited without a user file.
    pub inherited_digest: String,
}
pub struct Store {
    pub path: PathBuf,
    dir: PathBuf,
    /// Overridable so tests can model a system configuration without root.
    system: PathBuf,
}
impl Store {
    pub fn new(home: &Path) -> Self {
        Self {
            path: home.join(".config/mgd/priorities.toml"),
            dir: home.join(".config/mgd/backups"),
            system: PathBuf::from("/etc/mgd/priorities.toml"),
        }
    }
    /// What would be inherited with no user file, and its origin.
    pub fn inherited(&self) -> Result<(String, &'static str)> {
        if self.system.try_exists()? {
            Ok((read(&self.system)?, "system"))
        } else {
            Ok((BUILTIN.into(), "builtin"))
        }
    }
    pub fn current(&self) -> Result<String> {
        if self.path.is_symlink() {
            return Err("refusing symlink configuration".into());
        }
        if self.path.try_exists()? {
            return read(&self.path);
        }
        Ok(self.inherited()?.0)
    }
    fn provenance(&self) -> Result<Meta> {
        let had_file = self.path.try_exists()?;
        let (inherited, kind) = self.inherited()?;
        Ok(Meta {
            had_file,
            source: if had_file { "user" } else { kind }.into(),
            inherited_digest: digest(&inherited),
        })
    }
    pub fn meta(&self, id: &str) -> Option<Meta> {
        if !valid(id) {
            return None;
        }
        serde_json::from_str(&read(&self.dir.join(format!("{id}.meta"))).ok()?).ok()
    }
    /// For a rollback: the inherited configuration to fall back to by REMOVING the
    /// user file, when the backup was taken without one and the inherited source is
    /// still exactly what it was. Otherwise None (restore the bytes as a user file).
    pub fn inherits(&self, id: &str) -> Result<Option<String>> {
        let Some(meta) = self.meta(id) else {
            return Ok(None);
        };
        let (inherited, _) = self.inherited()?;
        Ok((!meta.had_file && meta.inherited_digest == digest(&inherited)).then_some(inherited))
    }
    fn lock(&self) -> Result<File> {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&self.dir)?;
        let meta = self.dir.symlink_metadata()?;
        if !meta.is_dir()
            || meta.uid() != mgd_common::util::current_uid()
            || meta.mode() & 0o077 != 0
        {
            return Err("backup directory must be private (0700)".into());
        }
        let f = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.dir.join("lock"))?;
        f.try_lock()?;
        Ok(f)
    }
    pub fn ids(&self) -> Result<Vec<String>> {
        if !self.dir.try_exists()? {
            return Ok(vec![]);
        }
        let mut ids: Vec<_> = fs::read_dir(&self.dir)?
            .flatten()
            .filter_map(|e| Some(e.file_name().to_str()?.strip_suffix(".toml")?.to_string()))
            .filter(|s| valid(s))
            .collect();
        ids.sort_unstable_by(|a, b| b.cmp(a));
        Ok(ids)
    }
    pub fn load(&self, id: &str) -> Result<String> {
        if !valid(id) {
            return Err("invalid backup ID".into());
        }
        let s = read(&self.dir.join(format!("{id}.toml")))?;
        if digest(&s) != id[21..] {
            return Err("backup integrity check failed".into());
        }
        Ok(s)
    }
    fn snapshot(&self, s: &str, meta: &Meta) -> Result<String> {
        let id = format!(
            "{:020}-{}",
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
            digest(s)
        );
        let p = self.dir.join(format!("{id}.toml"));
        if p.try_exists()? {
            return Err("duplicate backup ID".into());
        }
        // Provenance first: a backup without it would silently lose inheritance.
        atomic(
            &self.dir.join(format!("{id}.meta")),
            &serde_json::to_vec(meta)?,
        )?;
        atomic(&p, s.as_bytes())?;
        if self.load(&id)? != s || self.meta(&id).as_ref() != Some(meta) {
            return Err("backup verification failed".into());
        }
        Ok(id)
    }
    fn prune(&self, n: usize) -> Result<()> {
        for id in self.ids()?.into_iter().skip(n) {
            let _ = fs::remove_file(self.dir.join(format!("{id}.meta")));
            fs::remove_file(self.dir.join(format!("{id}.toml")))?
        }
        Ok(())
    }
    pub fn backup(&self) -> Result<String> {
        let _guard = self.lock()?;
        self.clean()?;
        let s = self.current()?;
        let id = self.snapshot(&s, &self.provenance()?)?;
        self.prune(validate(&s).map_or(20, |r| r.backup_retention))?;
        Ok(id)
    }
    fn journal(&self) -> PathBuf {
        self.dir.join("pending.json")
    }
    fn clean(&self) -> Result<()> {
        if self.journal().try_exists()? {
            return Err("interrupted transaction, run mgctl recover".into());
        }
        Ok(())
    }
    fn clear(&self) -> Result<()> {
        fs::remove_file(self.journal())?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
    pub fn recover(&self, activate: impl Fn(&str) -> Result<()>) -> Result<()> {
        let _guard = self.lock()?;
        let j: Journal = serde_json::from_str(&read(&self.journal())?)?;
        let old = self.load(&j.backup)?;
        let now = self.current()?;
        if digest(&old) != j.previous || !(digest(&now) == j.candidate || now == old) {
            return Err("conflicting edit, recovery refused".into());
        }
        diff(&now, &old);
        confirm("Restore interrupted transaction")?;
        if self.current()? != now {
            return Err("configuration changed".into());
        }
        self.restore(&j, &activate)
    }
    fn restore(&self, j: &Journal, activate: &impl Fn(&str) -> Result<()>) -> Result<()> {
        let old = self.load(&j.backup)?;
        let now = digest(&self.current()?);
        if now != j.candidate && now != j.previous {
            return Err("external edit detected, journal retained".into());
        }
        if j.had_file {
            atomic(&self.path, old.as_bytes())?
        } else if self.path.try_exists()? {
            if now != j.candidate {
                return Err("new user configuration conflicts with recovery".into());
            }
            // Removing the candidate only restores the previous configuration if the
            // inherited source still IS that configuration. Verify BEFORE removing;
            // otherwise keep the exact previous bytes as a user file (loudly), which
            // is correct but pins the configuration.
            if digest(&self.inherited()?.0) == j.previous {
                fs::remove_file(&self.path)?;
                File::open(self.path.parent().unwrap())?.sync_all()?;
            } else {
                eprintln!(
                    "warning: the inherited configuration changed during the transaction; \
                     restoring the previous configuration as a user file"
                );
                atomic(&self.path, old.as_bytes())?
            }
        }
        if digest(&self.current()?) != j.previous {
            return Err("restored bytes differ; journal retained".into());
        }
        activate(&j.previous)?;
        if digest(&self.current()?) != j.previous {
            return Err("edit during restoration; journal retained".into());
        }
        self.clear()
    }
    pub fn commit(
        &self,
        old: &str,
        next: &str,
        activate: impl Fn(&str) -> Result<()>,
    ) -> Result<()> {
        self.commit_with(old, next, false, activate)
    }
    /// `remove_user`: realise `next` (the inherited configuration) by deleting the
    /// user file instead of writing a copy of it, so later system upgrades stay
    /// visible. Only valid when `next` is exactly what would be inherited.
    pub fn commit_with(
        &self,
        old: &str,
        next: &str,
        remove_user: bool,
        activate: impl Fn(&str) -> Result<()>,
    ) -> Result<()> {
        let had_file = self.path.try_exists()?;
        if remove_user && (!had_file || self.inherited()?.0 != next) {
            return Err("inherited configuration changed; use a normal rollback".into());
        }
        let compacted = if remove_user {
            None
        } else if !had_file && old == BUILTIN {
            mgd_common::settings::generated_overlay(old, next)?
        } else if mgd_common::settings::is_generated_overlay(old) && next == BUILTIN {
            Some("# MGD generated application rules; built-in defaults follow daemon upgrades.\n[generated]\n".into())
        } else {
            None
        };
        let next = compacted.as_deref().unwrap_or(next);
        let cfg = validate(next)?;
        if next.len() > 4_194_304 || validate(old)?.policy.mode != cfg.policy.mode {
            return Err("oversize config or policy mode change requires manual migration".into());
        }
        let _guard = self.lock()?;
        self.clean()?;
        if self.current()? != old {
            return Err("configuration changed during review".into());
        }
        let j = Journal {
            had_file,
            backup: self.snapshot(old, &self.provenance()?)?,
            // After a removal the effective content is the inherited one, which is
            // `next` by construction.
            candidate: digest(next),
            previous: digest(old),
        };
        atomic(&self.journal(), &serde_json::to_vec(&j)?)?;
        if self.current()? != old {
            self.clear()?;
            return Err("concurrent edit".into());
        }
        if remove_user {
            fs::remove_file(&self.path)?;
            File::open(self.path.parent().unwrap())?.sync_all()?;
        } else {
            atomic(&self.path, next.as_bytes())?;
        }
        if let Err(e) = activate(&j.candidate) {
            self.restore(&j, &activate).map_err(|failure| {
                format!(
                    "activation failed ({e}), recovery incomplete ({failure}); \
                     the journal is kept: run `mgctl recover` (safe to repeat, \
                     including after a restart, until the daemon accepts it)"
                )
            })?;
            return Err(format!("activation failed ({e}), previous configuration restored").into());
        }
        if self.current()? != next {
            return Err("edit during activation; journal retained".into());
        }
        self.clear()?;
        // The configuration is ACTIVE and the journal is gone: housekeeping trouble
        // must not be reported as a failed transaction.
        if let Err(e) = self.prune(cfg.backup_retention) {
            eprintln!("warning: configuration activated, but old backups could not be pruned: {e}");
        }
        Ok(())
    }
}
fn valid(id: &str) -> bool {
    id.len() == 85
        && id.as_bytes()[20] == b'-'
        && id.bytes().take(20).all(|c| c.is_ascii_digit())
        && id.bytes().skip(21).all(|c| c.is_ascii_hexdigit())
}
pub fn activate(hash: &str) -> Result<()> {
    let result = crate::query_socket(&format!("reload-verified {hash}"), 10)?;
    if result != hash {
        return Err("missing activation acknowledgement".into());
    }
    Ok(())
}
pub fn diff(a: &str, b: &str) {
    print!("{}", render_diff(a, b));
}
pub fn render_diff(a: &str, b: &str) -> String {
    let (old, new): (Vec<_>, Vec<_>) = (a.lines().collect(), b.lines().collect());
    let start = old.iter().zip(&new).take_while(|(x, y)| x == y).count();
    let end = old[start..]
        .iter()
        .rev()
        .zip(new[start..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let mut output = format!("--- current\n+++ proposed\n@@ line {} @@\n", start + 1);
    for (sign, lines) in [('-', old), ('+', new)] {
        for line in &lines[start..lines.len() - end] {
            output.push(sign);
            for c in line.chars() {
                if c.is_control() {
                    output.extend(c.escape_default());
                } else {
                    output.push(c);
                }
            }
            output.push('\n');
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    const OLD: &str = "# keep\n[defaults]\npriority=50\n";
    const NEW: &str = "# keep\n[defaults]\npriority=50\n[generated]\neditor=40\n";
    #[test]
    fn activation_and_rollback() -> Result<()> {
        let d = tempfile::tempdir()?;
        let s = Store::new(d.path());
        fs::create_dir_all(s.path.parent().unwrap())?;
        fs::write(&s.path, OLD)?;
        s.commit(OLD, NEW, |h| {
            assert_eq!(digest(&s.current()?), h);
            Ok(())
        })?;
        let id = s.ids()?.remove(0);
        let backup = s.load(&id)?;
        assert_eq!(backup, OLD);
        s.commit(NEW, &backup, |_| Ok(()))?;
        assert_eq!(s.current()?, OLD);
        assert_eq!(s.ids()?.len(), 2);
        assert_eq!(s.path.metadata()?.mode() & 0o777, 0o600);
        fs::write(s.dir.join(format!("{id}.toml")), "corrupt")?;
        assert!(s.load(&id).is_err());
        assert!(s.load("../../secret").is_err());
        Ok(())
    }
    #[test]
    fn failure_conflict_and_recovery() -> Result<()> {
        let d = tempfile::tempdir()?;
        let s = Store::new(d.path());
        fs::create_dir_all(s.path.parent().unwrap())?;
        fs::write(&s.path, OLD)?;
        let lock = s.lock()?;
        assert!(s.commit(OLD, NEW, |_| Ok(())).is_err());
        drop(lock);
        assert!(s.commit("changed", NEW, |_| Ok(())).is_err());
        assert!(
            s.commit(OLD, NEW, |h| if h == digest(NEW) {
                Err("mock failure".into())
            } else {
                Ok(())
            })
            .is_err()
        );
        assert_eq!(s.current()?, OLD);
        assert!(!s.journal().exists());
        assert!(s.commit(OLD, NEW, |_| Err("offline".into())).is_err());
        assert_eq!(s.current()?, OLD);
        assert!(s.journal().exists());
        assert!(s.backup().is_err());
        let j: Journal = serde_json::from_str(&read(&s.journal())?)?;
        assert!(
            s.restore(&j, &|_| Err("daemon unavailable".into()))
                .is_err()
        );
        assert!(
            s.journal().exists(),
            "recovery journal must survive failed daemon reconciliation"
        );
        assert!(
            s.load(&j.backup).is_ok(),
            "verified backup must remain available"
        );
        s.restore(&j, &|_| Ok(()))?;
        assert!(!s.journal().exists());
        Ok(())
    }
    /// H4: a change the running daemon refuses (for example one that needs a restart)
    /// is rolled back by the SAME transaction and leaves nothing pending.
    #[test]
    fn daemon_refusal_rolls_back_and_leaves_no_journal() -> Result<()> {
        let d = tempfile::tempdir()?;
        let s = Store::new(d.path());
        fs::create_dir_all(s.path.parent().unwrap())?;
        fs::write(&s.path, OLD)?;
        let calls = std::cell::RefCell::new(Vec::new());
        let err = s
            .commit(OLD, NEW, |h| {
                calls.borrow_mut().push(h.to_owned());
                if h == digest(NEW) {
                    Err("defaults.log_keep requires restart; configuration retained".into())
                } else {
                    Ok(())
                }
            })
            .unwrap_err()
            .to_string();
        assert!(err.contains("previous configuration restored"), "{err}");
        assert!(err.contains("requires restart"), "{err}");
        assert_eq!(s.current()?, OLD);
        assert!(!s.journal().exists());
        // The daemon was asked to confirm the candidate, then the restored original.
        assert_eq!(*calls.borrow(), vec![digest(NEW), digest(OLD)]);
        Ok(())
    }
    /// H3: a change applied on top of a SYSTEM configuration, then rolled back, must
    /// leave no user file, so later system upgrades stay visible.
    #[test]
    fn rollback_of_an_inherited_configuration_removes_the_user_file() -> Result<()> {
        let d = tempfile::tempdir()?;
        let mut s = Store::new(d.path());
        s.system = d.path().join("system.toml");
        fs::write(&s.system, OLD)?;
        fs::create_dir_all(s.path.parent().unwrap())?;
        assert!(!s.path.exists());
        s.commit(OLD, NEW, |_| Ok(()))?;
        assert!(s.path.exists(), "the change itself lives in a user file");
        let id = s.ids()?.remove(0);
        let meta = s.meta(&id).expect("provenance saved with every backup");
        assert!(!meta.had_file);
        assert_eq!(meta.source, "system");
        let inherited = s.inherits(&id)?.expect("inherited source unchanged");
        assert_eq!(inherited, OLD);
        s.commit_with(NEW, &inherited, true, |_| Ok(()))?;
        assert!(!s.path.exists());
        // A later system upgrade is visible again.
        fs::write(&s.system, "[defaults]\npriority=45\n")?;
        assert_eq!(s.current()?, "[defaults]\npriority=45\n");
        Ok(())
    }
    /// H3: if the inherited source changed since the backup, the rollback is NOT
    /// treated as inheritance (it restores bytes instead).
    #[test]
    fn inheritance_is_not_assumed_when_the_source_changed() -> Result<()> {
        let d = tempfile::tempdir()?;
        let mut s = Store::new(d.path());
        s.system = d.path().join("system.toml");
        fs::write(&s.system, OLD)?;
        fs::create_dir_all(s.path.parent().unwrap())?;
        s.commit(OLD, NEW, |_| Ok(()))?;
        let id = s.ids()?.remove(0);
        fs::write(&s.system, "[defaults]\npriority=45\n")?;
        assert!(s.inherits(&id)?.is_none());
        // Built-in vs a system file with identical bytes are distinguished by source.
        fs::write(&s.system, BUILTIN)?;
        assert_eq!(s.inherited()?.1, "system");
        fs::remove_file(&s.system)?;
        assert_eq!(s.inherited()?.1, "builtin");
        Ok(())
    }
    /// H3/H4: interrupted recovery of a no-user-file transaction never removes the
    /// candidate unless the inherited source still equals the previous configuration.
    #[test]
    fn recovery_checks_the_inherited_source_before_removing_the_candidate() -> Result<()> {
        let d = tempfile::tempdir()?;
        let mut s = Store::new(d.path());
        s.system = d.path().join("system.toml");
        fs::write(&s.system, OLD)?;
        fs::create_dir_all(s.path.parent().unwrap())?;
        fs::create_dir_all(&s.dir)?;
        // A crash after the candidate was written leaves exactly this state.
        let j = Journal {
            had_file: false,
            backup: s.snapshot(OLD, &s.provenance()?)?,
            candidate: digest(NEW),
            previous: digest(OLD),
        };
        atomic(&s.journal(), &serde_json::to_vec(&j)?)?;
        atomic(&s.path, NEW.as_bytes())?;
        // The system file changes while the journal is pending.
        fs::write(&s.system, "[defaults]\npriority=45\n")?;
        s.restore(&j, &|_| Ok(()))?;
        assert_eq!(s.current()?, OLD, "previous configuration restored exactly");
        assert!(
            s.path.exists(),
            "kept as a user file, loudly, not silently dropped"
        );
        Ok(())
    }
    #[test]
    fn generated_rules_do_not_freeze_embedded_defaults() -> Result<()> {
        let d = tempfile::tempdir()?;
        let s = Store::new(d.path());
        let next = format!("{BUILTIN}\n[generated]\neditor = 35\n");
        s.commit(BUILTIN, &next, |_| Ok(()))?;
        let overlay = s.current()?;
        assert!(mgd_common::settings::is_generated_overlay(&overlay));
        assert!(overlay.contains("editor = 35"));
        let effective = mgd_common::settings::effective_config(&overlay, BUILTIN)?;
        assert!(effective.contains("mode = \"observe\""));
        assert!(effective.contains("editor = 35"));
        s.commit(&overlay, BUILTIN, |_| Ok(()))?;
        assert!(mgd_common::settings::is_generated_overlay(&s.current()?));
        Ok(())
    }
}
