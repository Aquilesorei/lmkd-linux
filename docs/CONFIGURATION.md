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
   Idle termination uses the same identities. Deleted executable suffixes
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

## Cleanup of forgotten memory

MGD can stop idle programs and delete forgotten files. It only considers programs
named by a rule with `auto_kill_idle_after`, and files under a `[[clean_paths]]`
root. Without a rule, no program is ever stopped.

```toml
[cleanup]
mode = "auto"
min_gain_mb = 200
cooldown_sec = 0
```

| `mode` | Cleans by itself | `mgctl clean` |
| --- | --- | --- |
| `auto` (default, even when nothing is written) | yes | yes, with confirmation |
| `manual-only` | no | yes, with confirmation |
| `observe` | no | lists only |

- `min_gain_mb`: a target holding less (RAM and swap) is left alone.
- `cooldown_sec`: least time between two actions of the same rule. With several
  matching programs, one is stopped per period. A confirmed request is never held
  back, but starts the period again. A daemon restart forgets it.

A rule can set its own `cleanup_mode`, `min_gain_mb` and `cooldown_sec`, which win
over `[cleanup]`. `policy.mode = "observe"` blocks everything, whatever the mode.
Automatic actions only happen at Normal pressure, and are announced by a
[notification](#desktop-notifications) with the target, the memory freed and the
reason.

The former mode `manual` is now `manual-only`.

`mgctl validate` lists the processes each rule matches at that moment. Check it
before relying on a new pattern. `mgctl reload` applies changes.

### Programs

`auto_kill_idle_after` is a delay in seconds, at least 60. An entry with this field
may omit `priority`, and then never affects priority selection.

```toml
# Closed after one hour, whatever it holds.
[[apps]]
name = "screenshot"
pattern = "^(spectacle|flameshot)$"
priority = 58
auto_kill_idle_after = 3600
min_gain_mb = 0

# At most one every four hours.
[[apps]]
name = "language-server"
pattern = "^rust-analyzer$"
auto_kill_idle_after = 7200
cooldown_sec = 14400
ignore_foreground = true

# Only when asked.
[[apps]]
name = "mail"
pattern = "^thunderbird$"
priority = 45
auto_kill_idle_after = 14400
cleanup_mode = "manual-only"
```

A program is idle while it and all its children use almost no CPU and no I/O. Being
focused, frozen or stopped restarts the count, as does playing or recording sound.
Everything is checked again just before it receives SIGTERM, never SIGKILL.
`[[protect]]` always wins.

- A program started from a terminal or an editor belongs to that application, so it
  counts as focused along with it. `ignore_foreground = true` lifts this for one
  rule: only its own CPU, I/O, children and sound then count as use. It is meant for
  helpers, and is refused, with a log line, while the pattern matches the process
  owning the active window: the usual foreground check then applies to the whole
  rule. The active window must still be known.
- `pactl` is required: when sound use cannot be determined, nothing is stopped.
- Automatic stops need a desktop plugin reporting the active window. Without one,
  only `mgctl clean` can stop a program.
- Unsaved work cannot be detected: an unsaved screenshot, for example, is lost.

Patterns matching unrelated names (`.*`, a single letter) are refused, as are those
matching a name in `cleanup.never_match`. The built-in list holds shells, terminals,
editors, databases, session services and shared runtimes. Writing your own replaces
it entirely:

```toml
[cleanup]
never_match = ["bash", "konsole", "code"]
```

### Files

```toml
[[clean_paths]]
root = "/tmp"
kind = "cargo-build"     # or min_size_mb = 100
idle_after = 7200        # seconds, at least 3600
action = "delete"        # or "report"
cleanup_mode = "auto"    # optional, for "delete", like min_gain_mb and cooldown_sec
```

Without any `clean_paths`, two rules apply: Cargo builds in `/tmp` after 2 hours
(`delete`, so automatic by default), and other top-level entries of at least 100 MB
after 24 hours (`report`). They are inactive where `/tmp` is not a tmpfs. Writing one
rule replaces both, and `clean_paths = []` at the top of the file disables them.

- The root must be on a tmpfs. `/`, `/home`, `/run` and what they contain are refused.
  An existing directory that is not on a tmpfs invalidates the configuration.
- `delete` is only accepted for `cargo-build`. A build is recognized by its content
  (`CACHEDIR.TAG` written by Cargo and `.rustc_info.json`), whatever its name. Other
  files are only ever reported.
- `[[protect]]` wins: an element bearing a protected name is ignored.
- Forgotten means, for the whole delay, no open descriptor, mapping or working
  directory, and no file read or changed. The count restarts with the daemon.
- An element that contains another user's file, a socket or a mount is left alone.
- Deletion is refused when the mount does not record every access
  (`relatime`, `noatime`). A build of which only the path is noted somewhere, in a
  script or a service, cannot be told apart from a forgotten one.
- `action = "trash"` does not exist yet and is refused.

### Judging the rules

To try a rule first, give it `cleanup_mode = "observe"`. Session logs in
`~/memlogs/` record each candidate and what became of it:

```sh
grep -h CLEAN_ ~/memlogs/*.log
```

- `CLEAN_CANDIDATE`: size, idle time, and the action that would apply.
- `CLEAN_REUSED`: used again afterwards. Cleaning it would have been a mistake.
- `CLEAN_GONE`: it exited or was deleted without MGD.
- `CLEAN_DONE`: cleaned, `automatically` or `on request`.

A daemon restart drops the pending candidates, whose outcome is then unknown.

## Desktop notifications

```toml
[notifications]
level = "important"
```

| Event | `off` | `important` (default) | `all` |
| --- | --- | --- | --- |
| Application closed by MGD: memory pressure, leak guard, plugin request, idle rule, CRIU checkpoint | no | yes | yes |
| Forgotten build deleted | no | yes | yes |
| Configuration rejected, at startup or on SIGHUP | no | yes | yes |
| Plugin stopped twice in 10 minutes, or impossible to restart | no | yes | yes |
| zram swap device that could not be turned back on | no | yes | yes |
| CRIU restore abandoned | no | yes | yes |
| plasmashell restarted by MGD | no | yes | yes |
| Window frozen for more than 10 minutes, once per freeze | no | yes | yes |
| Automatic freeze, resume or restore; end of a spike | no | no | yes |

- A closing is announced only once confirmed. Failed attempts, reclaim, throttling,
  level changes and cleanup candidates never are, nor what you request with `mgctl`.
- With `policy.mode = "observe"`, only a rejected configuration is announced. An
  invalid file at startup puts MGD in that mode, with built-in defaults: it then no
  longer protects the session. As your file cannot be read, neither can its `level`.
- A window is known only once it has had the focus since MGD started, and only with
  the KDE plugin. One you froze with `mgctl freeze` is never reported.
- Events are gathered for 5 seconds, then sent as one notification per category
  (closings, problems, freezes), updated for a minute.
- When several applications were closed, "Details" lists them. The button works for 60
  seconds. On a desktop without buttons, run `mgctl events`.

`mgctl reload` applies a new level. MGD uses `notify-send`; without it, one warning is
logged and nothing is sent.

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
