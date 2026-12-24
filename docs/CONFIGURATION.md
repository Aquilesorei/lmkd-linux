# Effective configuration and upgrades

## Read-only checks

```sh
mgctl validate
mgctl validate --strict [FILE] [--json]
mgctl config effective [--diff] [--json]
mgctl config explain psi.full_critical_pct [--json]
mgctl config explain-app WebExtensions [--json]
mgctl config explain-app 1234 [--json]
mgctl config migrate --dry-run [--json]
```

Ordinary validation checks loader compatibility. Strict mode adds diagnostics
for unknown, unsupported, deprecated, conflicting and inactive settings.
Each finding has an ID, severity, section, optional one-based line, explanation
and correction. ERROR fails validation. WARNING and INFO require review.
Identical patterns or exhaustive coverage of a simple anchored list prove
priority shadowing. A shared literal proves overlap for that name only.
Truncation risks are conditional. Complex regex intersections are not inferred.

JSON schema version 1 labels live snapshots and offline estimates. A missing or
older daemon yields `offline_estimate`. Check `disk_changed` separately from
`next_load`. The former compares priority file bytes with the loaded digest.
A new calibration file may change the next load without changing those bytes.
`--diff` focuses on deviations from schema defaults, applied calibration and
next-load differences. Rule collections and sensitive arrays are summarized
by count. A matching count alone cannot rule out changed contents.
A null value indicates an absent setting or unavailable evidence. Plugin
connections indicate availability, without proving that a sample was received.

## Resolution order

1. MGD selects the first existing file from `~/.config/mgd/priorities.toml`
   and `/etc/mgd/priorities.toml`, then the embedded template. A full file
   replaces lower layers. Missing fields use Rust schema defaults. A file
   containing only `[generated]` overlays the embedded template across upgrades.
2. Missing `policy.mode` means `observe`, which blocks interventions. Only
   `apply` permits them. Missing `behavior.mode` means `off`. Behavioral
   `observe` records evidence without changing decisions. Only `assist` can
   constrain discretionary reclaim. It never rewrites application priorities.
3. Under `[calibration]`, the default `mode = "prefer_manual"` takes valid
   passive suggestions for omitted `psi.elevated_pct` and
   `psi.full_critical_pct` only. `manual` ignores passive suggestions and
   calibrated RAM targets (see `sweep_target` below). `auto` lets valid PSI suggestions override explicit
   values. Suggestions are read from `~/.local/share/mgd/calibration_suggestion.toml`
   on load. For example, a configured 11% and suggested 7% yield 11% by
   default and 7% in auto. The schema default is 20%. An explicit
   `thresholds.target_available_pct` wins in every mode, followed by a
   calibrated target from `~/.config/mgd/calibration.toml` (5–50%) only when
   `[calibration] sweep_target = true` (default false; `mode = "manual"` still
   vetoes it), then RAM scaling. `mgctl config explain
   thresholds.target_available_pct` lists an ignored calibrated value as
   available, not applied. PSI tiers inform maintenance, status and recovery.
   The eviction loop uses composite pressure and separate swap safeguards.
4. Historical first-word matches precede full Linux comm matches. For a
   15-byte comm matching the executable prefix, MGD also checks the full
   basename unless it is a shared runtime. Within each pass the first
   matching manual rule wins. Explicit protections apply across identities.
   Idle termination retains the legacy name check. Deleted executable suffixes
   are stripped. PID inspection checks ownership and start time. Flatpak,
   AppImage and helper identities use the observed executable when available.
   Package names, launcher paths and parent identities are not assumed to
   identify helpers. A supplied name simulates the expected comm. Prefer a PID.
5. Without a manual rule, desktop category precedes default priority.
   Exact generated IDs may lower that number within 20–59 while preserving
   critical priorities and explicit protection. Foreground pressure ranking
   subtracts 25 with a floor of 20 for noncritical applications. Priorities
   below 20 stay critical. Other safety gates still apply. Explanation pairs
   contain one-based rule number and priority. Discovery retains its original
   zero-based indices. Foreground and behavioral observations can expire.

## Plugins and reload

KDE reads both watcher switches and their thresholds on connection and reload.
GPU leak monitoring requires GPU telemetry. Discover checks idle CPU and RSS
in normal pressure. Intel and AMD observers have no separate TOML controls.
GNOME and COSMIC watchers are unavailable. The legacy Firefox table has no
active watcher. Regular browser rules remain effective. Do not send signals
to simulate a Firefox garbage collector.

Use `mgctl reload` for supported changes. The PSI wake trigger is rearmed
on the next responder cycle when elevated pressure changes. Policy mode and
`defaults.log_keep` require restarting the user service. Changes to either
reject the whole reload. Invalid reloads keep the prior snapshot. Startup
failure to load the selected file logs a fallback to embedded observation.

## Install and migrate

Build the matching client and daemon together. Standard installation uses
`./install.sh`. Use `--privileged` for privileged helpers, `--ai` for the
optional client (ai-bridge `v0.1.0` is fetched from GitHub at build time), or `--full` for both.
The installer runs strict checks before stopping the service, preserves
existing files and warns about the changed calibration default. Plan downtime
for installation. Review existing policy and complete recovery before changing
a running apply policy to observe.

```sh
cargo build --locked --workspace
./target/debug/mgctl validate --strict
./target/debug/mgctl config migrate --dry-run
./install.sh --full
mgctl config effective --diff
mgctl config migrate --dry-run
```

Migration is optional. It appends missing policy and calibration tables
with observe and legacy auto respectively. Existing sections, comments,
manual priorities, disabled legacy watchers and ambiguous rules remain intact.
Generated-only overlays stay compact. To retain the new preference for
explicit PSI values, skip the legacy migration or use the following pair when
the calibration table is absent.

```sh
mgctl config migrate --dry-run --calibration prefer_manual
mgctl config migrate --calibration prefer_manual
```

The mode option accepts `manual`, `prefer_manual` or `auto`. Existing calibration
tables are never overwritten. A null restart requirement means no
compatible snapshot was available.

Run `mgctl config migrate` only after reviewing the proposed values. It needs
a matching live daemon, a user file and explicit confirmation. Under the
existing lock the client checks for edits, verifies a private SHA-256 backup,
journals the transaction, atomically replaces the file and requests verified
activation. Failed activation restores the old file and requests reactivation.
If recovery is interrupted, inspect `mgctl backups` and use `mgctl recover`.
See [backup and rollback](BACKUP_AND_RECOVERY.md). Recheck `mgctl status`,
`mgctl behavior stats` and `mgctl config effective --diff` after changes.
