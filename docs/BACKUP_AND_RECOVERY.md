# Configuration backup and recovery

```sh
mgctl validate
mgctl validate proposed.toml
mgctl diff proposed.toml
mgctl backup
mgctl backups
mgctl rollback
mgctl rollback BACKUP_ID
mgctl recover
```

The active source is the per-user ~/.config/mgd/priorities.toml, then the
system file, then the built-in template. Imports write only the user file.
Validation checks TOML, shared configuration types, rule regexes, PSI ordering,
priority bounds and selected resource limits. Unrelated sections are allowed.
Diff compares a complete TOML file. For JSON use import-profile --dry-run.

Set `backup_retention = 20` before the first TOML table to change the number
retained (1–200). The private ~/.config/mgd/backups directory contains complete
TOML snapshots. IDs combine a nanosecond timestamp and the SHA-256 of the exact
bytes. Backup integrity detects corruption. It does not authenticate a backup
against someone who controls the directory. Never put credentials in TOML.
Provider credentials and usage history are stored separately.

After review and explicit confirmation, the client checks for verified reload
support, takes an exclusive file lock, compares the reviewed source bytes,
creates and rereads a private backup, writes a durable pending journal and
rechecks the source. It syncs a same-directory temporary file and renames it
atomically. The daemon must activate the requested digest and acknowledge it.
Failure triggers restoration and another verified reload. External editors
do not share the advisory lock. Conflicting bytes stop recovery.

Rollback defaults to the newest backup. It restores the complete file,
including manual settings, only after showing the diff and receiving consent.
It creates a verified backup of the current file first. Policy mode changes
require a separate manual migration and daemon restart. Use a 2.0 daemon for
verified reload. A malformed current file may require manual repair first.

If interrupted, the pending journal blocks new writes. With MGD reachable,
run `mgctl recover` and review the proposed restoration. It accepts only the
recorded old or proposed bytes and a verified backup. If a conflicting edit
or damaged backup is reported, preserve both files and reconcile manually
before proceeding. Never remove a pending journal to bypass verification.

When the first generated application rules are saved and no user config exists,
mgctl stores only the `[generated]` overlay. MGD resolves it over the current
embedded defaults at startup, so later releases can update built-in policy
without rewriting that generated overlay. Full user configuration files remain
complete configurations.

## Legacy changes

Run `mgctl config migrate --dry-run` and inspect the full diff. The confirmed
command uses the same verified transaction and recovery journal as import.
See [migration rules and restart requirements](CONFIGURATION.md).

## Provenance, activation isolation and recovery

* Every backup `<id>.toml` has a `<id>.meta` sidecar recording whether a user
  file existed, where the configuration came from (`user`, `system`, `builtin`)
  and the digest of the inheritable configuration. `mgctl rollback` of a backup
  taken without a user file **removes** the user file when the inherited source
  is unchanged, so later system upgrades stay visible; otherwise it restores the
  bytes and says so.
* Applying a change (including AI recommendations) requires a fresh daemon
  snapshot immediately before the commit. The running configuration must still
  be the on-disk one and the effective calibration unchanged, otherwise nothing
  is written (a reload would also activate unrelated pending edits).
* A transaction left pending by a crash or an unreachable daemon is resumable:
  `mgctl recover` may be repeated, including after a restart, until the daemon
  accepts the restored configuration. Backup pruning after a successful
  activation only warns; it never reports a failed transaction.
* Reloads are serialised in the daemon; a snapshot taken before an acknowledged
  reload cannot authorise a new intervention.
