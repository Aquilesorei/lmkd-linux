# Changelog

All notable changes to mgd are recorded here.

---

## [Unreleased]

### Added

- **Automatic cleanup of forgotten memory. Read this before upgrading: with `policy.mode = "apply"`, it is on by default (`[cleanup] mode = "auto"`) and deletes Cargo build directories in `/tmp` that have been unused for 2 hours**, without asking, even if your `priorities.toml` says nothing about cleanup. Under `policy.mode = "observe"`, candidates are only listed and logged. To opt out, set `mode = "manual-only"` or `mode = "observe"` under `[cleanup]`, or put `clean_paths = []` at the top of the file to disable the file rules alone. Automatic actions wait for Normal pressure. See `docs/CONFIGURATION.md`.
  - *Forgotten builds:* only on a tmpfs, only directories recognized by their content as written by Cargo, holding at least 200 MB, with no file open, read or changed for the whole delay. Everything is checked again before deletion. Other top-level entries of `/tmp` of at least 100 MB, unused for 24 hours, are reported and never deleted.
  - *Idle applications:* only those named by an `[[apps]]` rule with `auto_kill_idle_after`. The shipped config names `rust-analyzer` (2 hours) and `spectacle`/`flameshot` (1 hour; an unsaved capture is lost). Idle now means almost no CPU or I/O from the program and its children, no focus and no sound. They receive SIGTERM, never SIGKILL. Automatic stops need a desktop plugin that reports the active window, and `pactl`.
  - *Existing `auto_kill_idle_after` rules* now follow `[cleanup]` too: a program holding less than 200 MB is left alone unless its rule sets `min_gain_mb`. A pattern that is too broad, or that matches a name in `cleanup.never_match` (shells, terminals, editors, databases, shared runtimes), makes the configuration invalid; run `mgctl validate` before upgrading.
- **Three cleanup modes:** `auto` (acts alone), `manual-only` (only through `mgctl clean`) and `observe` (lists and logs, never acts).
- **`mgctl clean [--list]`** shows each candidate with its recoverable memory, idle time and reason, then asks for a confirmation per target. `--list` only shows them.
- **Options per rule:** `cleanup_mode`, `min_gain_mb` and `cooldown_sec` override `[cleanup]` for one `[[apps]]` idle rule or one `[[clean_paths]]` rule with `action = "delete"`. `ignore_foreground`, for `[[apps]]` only, stops counting the focus of the parent application as use of its helper.
- **Desktop notifications** for the applications mgd closes and for the problems worth knowing. `[notifications] level` is `"important"` by default, `"all"` adds freezes, resumes and restores, `"off"` disables them; `mgctl reload` applies a change. The end-of-spike notification, sent until now, needs `"all"`. See `docs/CONFIGURATION.md`.
  - *Closed applications* are announced only once confirmed, with the memory freed, the reason, and the available RAM and pressure when they were chosen. Automatic cleanups are included.
  - *Problems:* rejected configuration, a plugin that keeps stopping, zram swap left off, an abandoned CRIU restore, plasmashell restarted by mgd, a window frozen for more than 10 minutes.
  - Events are gathered for 5 seconds and update one notification for a minute; the processes of one application count once. When several were closed, a "Details" button lists them.
  - They are sent with `notify-send` from a separate thread: a slow or hung desktop delays neither the evictor nor the stop of the daemon.
- **What `behavior.mode = "assist"` would have done, measured.** In `observe` mode, each reclaim is recorded with the answer `assist` would have given (allow, reduce, skip), its reason, the real result and the memory still free after 2 and 10 minutes. The totals survive a restart. `mgctl behavior stats` prints them as a table of decisions against results, with the share of useful reclaims `assist` would have blocked. Decisions are unchanged. See [BEHAVIOR.md](docs/BEHAVIOR.md#decision-against-result).
- **`mgctl events` also lists** automatic cleanups and the terminations requested by a plugin.
- **`mgctl validate` lists the processes each `[[apps]]` rule matches right now**, with the idle delay and cleanup mode of the rule and a mark on protected processes.

### Changed (default behaviour)

- **No new freeze while the cycle score is calm.** Hysteresis holds the Elevated level for up to a minute after the composite score has calmed down; the planner kept freezing 3 processes per cycle on that held level. Such cycles now start no new freeze. High and above, the swap overrides, the hysteresis itself and resumes are unchanged.
- **Session services are off-limits.** Every process under systemd's `session.slice` (compositor, portals, audio, on-screen keyboard) is treated like a `[[protect]]` entry. The shipped config also protects `kactivitymanagerd`, which runs in `background.slice`. An existing `~/.config/mgd/priorities.toml` needs that `[[protect]]` entry added by hand.
- **More session services are off-limits.** Plasma's own units in `background.slice` (`plasma-*.service`: power management, accessibility, activities, polkit agent) get the same protection. The shipped config also protects `kwalletd`, `ksecretd` and `kdeconnectd`, which run elsewhere.
- **The plugins mgd starts, and its `mgd-psi-trigger` helper, are never frozen, reclaimed, throttled or killed by it.** They are recognized by PID and start time, not by name. Until now only their small size spared them. `mgctl freeze` and `mgctl kill` still obey you.
- **Terminals and shells are never frozen or killed** by the shipped config; the programs they run stay candidates. As for any protected process, the systemd unit that holds one is no longer reclaimed as a whole.
- **An application's main process never comes before its own helpers.** When the turn of an IDE comes, its language server, embedded browser and builds go first, even if the IDE holds more memory or swap.
- **With swap at 95% or more, processes of equal rank are ordered by RAM plus swap** instead of RAM plus GPU memory.
- **The evictor destroys nothing while RAM is available and nothing stalls.** Kill, terminate and checkpoint need PSI `some avg10` of at least 1% or `MemAvailable` at 20% or less, at every level, Emergency included. The SIGKILL that follows an ignored SIGTERM is re-checked too. Idle rules, the leak guard and plugins are unaffected.
- **The whole foreground application is shielded.** Protection now covers every process of the focused window's own systemd unit and every verified descendant of the window, including embedded browsers that live in a separate scope. The desktop shell in front does not shield the applications it launched. The foreground is never frozen at any level, Spike Mode included; from Critical on it can still be terminated or killed.
- **Focus resumes the whole application.** Bringing a window to the front also resumes its frozen processes in other scopes, by the same membership test as the protection above.
- **Frozen processes resume sooner.** The resume no longer waits for a full minute of calm at Normal: it may start at Elevated after 6 consecutive calm cycles (30 s), never at High or above. It needs MemAvailable above `target_available_pct` plus 5 points, instead of 85% of a recent average. CRIU restores keep both old rules. A `target_available_pct` close to what the machine usually has available delays resumes; check it if you set it by hand.
- **No `memory.reclaim` once swap is 80% full.** Early, post-freeze and idle reclaim all stop there: they move pages into swap and were helping to fill it.
- **`mgd unfreeze <pid>` (legacy CLI)** goes through the running daemon, which owns the record; a PID the daemon did not freeze is refused. It signals by itself only when no daemon answers, and then only the recorded process generation.

### Fixed

- **Ctrl+C during `install.sh` no longer leaves mgd stopped or half-upgraded.** A second Ctrl+C killed the rollback after it had stopped the daemon, without a message; and an interruption once the new daemon answered skipped the rollback altogether. The rollback now always runs, ignores INT, TERM and HUP until it ends, and restarts a service that was active even if one of its steps failed. Every run ends with a line saying whether mgd is running, and the command to restart it.
- **The simulated `assist` of `observe` mode no longer learns from reclaims it would have skipped.** Each of them renewed its cooldown, so `would_skip` was too high.
- **`mgctl ai` no longer rejects a whole answer for a badly written evidence tag**, such as "16 confirmed launches". The schema and the prompt now state the rule, and a malformed tag is dropped with a warning. Rules that protect applications are unchanged.
- **`mgctl ai` errors are precise:** application, field, value and rule for a rejection, with the response received; connection, sign-in, quota and unreadable response are told apart.
- **`mgctl ai` shows a short summary before sending** (provider, account, number of applications, size). Type `show` for the full prompt. `ai explain` no longer prints the inventory first.
- **The evictor no longer waits for `memory.reclaim` or the page-cache drop.** One write could hold it for more than 20 s. A worker now reclaims in 64 MB steps and stops when the application gets the focus, the cgroup changes, swap reaches 80% or, after a freeze, enough RAM is available. Total sizes are unchanged. A cycle over 1 s logs a warning.
- **Dead processes stayed listed as frozen.** The recovery loop now forgets, before any pressure gate, entries whose process exited, became a zombie, or whose PID was reused. An unreadable identity keeps the entry.
- **The largest swap holders are now logged.** A `SWAP_TOP` line, at most once a minute, names the ten processes using the most swap (`*frozen` when mgd stopped them) and the share no scanned process accounts for. The process table sorts by resident memory and hid them.
- **`[calm_swap]`, off by default.** With swap at 95% or more but no stall and RAM to spare for 6 cycles, it lifts the forced Critical level and resumes frozen processes one per cycle. While disabled, `CALM_SWAP` lines in the session log tell when it would have been active and what it would have resumed.
- **Three kinds of kill left no line in the session log.** They are recorded now: the SIGKILL after an ignored SIGTERM (or why it was declined), terminations requested by a plugin, and the descendants of a checkpointed process.
- **Leftovers of a closed application stayed frozen.** When the parent or the group root of an automatically frozen process exits, the process is resumed within one recovery cycle (about 3 s) at any pressure level, so that it can exit. systemd does not do it for desktop applications (`ExitType=cgroup`, or scopes).
- **Every signal to a process is bound to its identity.** The PID-only variants of terminate, kill and unfreeze are gone, including the resume that undoes a freeze. A zombie counts as gone, so resuming one is no longer logged as `UNFREEZE`.

---

## [2.2.0] — 2026-12-24

### Added

- **`mgctl doctor`** now finds `mgd-zram-reclaim` in `/usr/local/bin` (it reported "not found" for an installed helper), warns when `[reclaim] proactive_swap_reclaim = true` but the helper is missing or lacks `cap_sys_admin`, and labels `swap_onset_mb`/`psi_recovery_secs` from a sweep that hit its 6000 MB cap as unvalidated. `mgctl config explain psi.elevated_pct` notes that it is also the kernel trigger threshold and that `mgctl reload` re-arms it.
- **`mgctl validate --strict` warns `PROTECTION_SCOPE`** for an `[[apps]]` entry with priority ≥ 60 whose plain names match `spike_mode.victim_exclude` or `throttle.exclude` but no `[[protect]]` entry: those lists protect only from Spike Mode and CPU throttling, while the planner still freezes (≥ 60) / terminates (≥ 80) the process. The three protection scopes are documented in `docs/DECISION_TREE.md`. Shipped priorities are unchanged.
- **Metrics time series (`[metrics]`, on by default).** The evictor thread appends one JSON line per sample to `~/.local/share/mgd/metrics/YYYY-MM-DD.jsonl` (UTC day, mode 0600): PSI averages and per-interval stall rates from the cumulative `total=` counters, `MemAvailable`, swap use, swap-in/out KB/s, zram use, level, PSI source, whether a foreground PID is known, frozen/checkpointed/throttled counts, actions issued since the previous sample, and `policy_mode`. Every 1 s at Elevated+, every 5 s otherwise; also recorded in observe mode. No process names, command lines or cgroup paths. Retention by age and size (`retention_days = 90`, `max_total_mb = 200`, oldest first), no compression. Disable with `[metrics] enabled = false`. Read it with `mgctl metrics export [--from DATE] [--to DATE]`. Note: at Elevated+ the evictor's 5 s cycle sleep is now five 1 s slices; the cycle period itself is unchanged.
- **CRIU failure diagnostics.** `mgd-checkpoint` now runs criu with `-v4 -o <images>/dump.log` (`restore.log` for restore). When a dump fails, the daemon copies the log (last 256 KiB, mode 0600) to `~/.local/share/mgd/checkpoint-failures/<ts>_<pid>_<comm>.log` (newest 20 kept, dir 0700) before removing the snapshot dir, and appends the last 15 log lines (single line, lines mentioning cmdline/environ/env= dropped, max 1000 chars) to the `CHECKPOINT` journal entry. A failed dump still never kills the process.
- Experiment, off by default: `[checkpoint] unprivileged = true` passes `--unprivileged` to criu dump/restore. A hypothesis only; read the new failure logs first.

### Changed (default behaviour)

- **`calibration.toml` no longer sets `target_available_pct` by default.** Until now the daemon read `~/.config/mgd/calibration.toml` directly under the default `calibration.mode = "prefer_manual"`, even though the file's header said to review and `--apply` it (`--apply` never changed anything). New opt-in `[calibration] sweep_target = false`: with false the file is ignored for the target whatever `mode` says; `true` restores the old use (explicit `[thresholds] target_available_pct` still wins; `mode = "manual"` still vetoes). `calibration.mode` itself is unchanged, because it also drives the passive `[psi]` suggestion. **Who is affected:** anyone with a `calibration.toml` and no explicit `target_available_pct`; their target falls back to RAM scaling (15% on 8 to 16 GB). `mgctl config explain thresholds.target_available_pct` shows the file's value as "available, not applied"; `mgctl doctor` warns. The file's generated header now says this. Existing files are never rewritten or deleted. Not changed here (report only): under `prefer_manual` the passive `[psi]` suggestion is still applied for omitted PSI values without an explicit opt-in.

- **Freeze budget (`[freeze_budget]`).** The planner no longer freezes every eligible candidate in one cycle. New defaults: at most 3 freezes per cycle at Elevated, 6 at High (Critical and above unchanged), and no new freeze while frozen processes already hold 25% of `MemTotal` in RSS. Kill/Terminate/Checkpoint decisions are not limited. To restore the old behaviour: `max_per_cycle = 0` and `max_total_frozen_rss_pct = 0`. Freeze still credits 0 to the deficit; the next cycle re-measures available memory, which is where a successful post-freeze reclaim shows up.

### Fixed

- **`mgctl freeze|unfreeze|restore|kill|info <name>` matched substrings.** `mgctl kill py` killed every process whose name contained `py`. A name now matches the process `comm` exactly (case-insensitive); `--match` restores substring matching; more than one match is refused with the list unless `--all` is given (a pid is always exact). `info` is exact/`--match` too but never refuses.
- **`mgd freeze <pid>` (legacy CLI)** signalled directly, so nothing owned the stop and it was never auto-resumed. It now asks the running daemon (`freeze` over IPC: durable Manual record, observe mode honoured) and refuses when no daemon runs. The unchecked `freezer::freeze` was removed.
- **A failed page-cache drop left its cooldown armed** (against the "cooldowns are not armed on failure" rule). It is now reset on error.
- **`notify-send` children were never waited on** (zombies until daemon exit). They are reaped on a short thread.
- `mgd-kde` logs one line when a priorities file exists but does not parse, instead of silently using defaults.
- **`mgctl calibrate` allocated no real memory.** The sweep used `MADV_POPULATE_READ`, which maps the shared zero page (RSS +0), so it never created pressure, reported `swap_onset_mb` = the 6000 MB cap and wrote `target_available_pct = 35`. It now write-populates (`MADV_POPULATE_WRITE`, per-page write fallback), checks after every step that `MemAvailable` fell by at least half the step (else aborts, writes nothing), writes nothing when no onset is found, reads PSI from the daemon's source (cgroup first), and refuses to run while the daemon is in `policy.mode=apply`. `mgctl doctor` warns when `calibration.toml` is applied or ignored.
- **Check your machine:** `cat ~/.config/mgd/calibration.toml` and `mgctl config explain thresholds.target_available_pct`. If the source is "automatic calibration" with a value far above the RAM-scaled default (15% on 8–16 GB), set `[thresholds] target_available_pct` explicitly or delete the file yourself. mgd never rewrites or removes an existing `calibration.toml`.

---

## [2.1.0] — 2026-12-23

### Added

- **Application-aware foreground recovery** (`[app_recovery]`, `mgctl recovery stats|history|inspect PID [--json]`) — focus resolves the window process into an application group (same cgroup, same executable, verified parent chain; no per-application rules). MGD-owned frozen members, including Spike Mode victims, are resumed in small, memory-gated, paced batches; the group is protected from automatic interventions below Critical pressure and for a grace period after resume. See `docs/APP_RECOVERY.md`.
- Freeze ownership metadata in `frozen.json` (`meta`, optional; legacy files load unchanged). Manual freezes are never resumed automatically.
- Immediate CPU-limit restoration for the focused application's cgroup; the instant window resume now emits an event.
- **Review remediation (F01–F26)** — single foreground state with synchronous window protection and provider-loss invalidation; exclusive `(pid, start, stop_id)` resume claims and one-write ownership commits; one shared memory gate/pacer for foreground, generic and reassessment resumes (ordinary recovery no longer starved, disable/focus change cancels sessions); outcome-derived telemetry; CPU-ledger fixes for external changes; cgroup-wide reclaim requires every kernel member to be known, in-cgroup and unprotected; Manual freezes are also exempt from the legacy instant window resume and the evictor focus resume (only the shutdown rescue sweep may resume them).
- **Write-ahead freeze ownership** — the ownership record (Reactive, Idle, Manual, Spike victim) is made durable before SIGSTOP: a failed save means no stop, a failed stop rolls the record back, and a crash can no longer leave an unrecorded stopped process.
- **`memory.reclaim` write-time revalidation** — the leaf is re-checked immediately before the write (directory identity, no new members, nothing protected, focused leaf excluded).
- **Single Spike victim release path** — exit, idle, timeout, orphan, manual and shutdown releases share one SIGCONT helper that honours foreground-recovery deliveries (no duplicate SIGCONT).
- Leak Guard counts protected members toward their family; they are only exempt from termination.
- Tests: `lifecycle_long` (62 s isolated daemon: IPC, reload, recovery diagnostics, graceful shutdown, state consistency), integrated foreground-protection tests, and an ignored `overhead_harness` (`cargo test --release -p mgd overhead_harness -- --ignored --nocapture`).
- Workspace version bumped to 2.1.0.

### Fixed

- **Installer: executable verification** — a daemon with file capabilities is non-dumpable, so an unprivileged `readlink /proc/PID/exe` fails with EACCES; the installer turned that into an empty string and aborted a healthy upgrade. Verification now uses `readlink -v`, retries with `sudo` in a `--privileged`/`--full` install, and distinguishes missing process, permission denied, replaced executable (`(deleted)`), genuine mismatch and other read errors; an unreadable result is never accepted. Readiness is bounded: IPC must answer, then the same daemon must stay up and keep answering for 8 s (beyond the old ~5 s lifetime bug).
- **Installer: incomplete rollback** — rollback restored files while the new daemon kept running from the replaced (now deleted) inode, and `start` on an already-running unit was a no-op. Rollback now stops the new daemon first, restores and verifies every file (content, mode/owner, capabilities), reloads systemd, restores enabled/active state, restarts the previous daemon and verifies its executable and IPC. It reports `ROLLBACK INCOMPLETE` (backups kept) instead of success when any check fails. Helpers moved to `packaging/install-lib.sh`.

## [2.0.0] — unreleased

### Added

- **Observation mode by default** (`[policy] mode = "observe"`) — every action path logs `would <action>` and does not execute. `mode = "apply"` restores interventions. The mode is fixed for the daemon's lifetime: `mgctl reload`/SIGHUP reject mode changes. See `docs/OBSERVATION_MODE.md`.
- **Behavior observer** (`[behavior]`, `mgctl behavior`, `mgctl usage`) — bounded local sampling of process behavior and usage statistics; off by default, no actuator.
- **Configuration tooling** — `mgctl validate [--strict]`, `config effective|explain|explain-app|migrate`, `diff`, `backup`/`backups`/`rollback`/`recover` with a transaction journal for interrupted changes. See `docs/CONFIGURATION.md`, `docs/BACKUP_AND_RECOVERY.md`.
- **Application discovery and profile exchange** — `mgctl discover`, `export-prompt`, `import-profile`. Optional AI-enabled client built from `mgctl-ai/` (`mgctl ai …`, `configure --ai`); the daemon has no AI dependency. `ai-bridge` is fetched from its `v0.1.0` Git tag (no sibling checkout). See `docs/APPLICATION_DISCOVERY.md`, `docs/AI_CONFIGURATION.md`.
- **Installer** — `install.sh` with `--ai`, `--privileged`, `--full`; journaled rollback on failure (including the staged unit file); upgrades refuse to replace an AI-enabled `mgctl` unless `--ai` is given.
- Single-instance guard; checkpoint durability and verified signalling (S1 stabilization).

### Fixed

- **Daemon exited ~5s after every start** — the shutdown rewrite measured join deadlines from startup instead of from the shutdown request. `main` now blocks in `lifecycle::wait_for_shutdown()` before joining with per-worker deadlines (regression test added).
- Failed CRIU dumps never trigger a fallback kill; the process is preserved.

### Changed

- Rust 1.100+ required; CI checks the minimum version.
- Shutdown: workers are joined with deadlines (evictor/recovery 3s, ipc/maintenance 5s); a worker missing its deadline is logged and state is recovered at next start.

---

## [0.2.0] — 2026-10-18

### Added

- **Process leak guard** (`[process_leak_guard]`, `mgctl leak-status`) — detects process families (grouped by exact `/proc/PID/cmdline`) whose live-instance count only ever grows and is never reaped, and terminates them. Motivated by a supervisor forking a fresh worker per request (0→120 procs / 8.4 GB in under an hour).
- **Spike mode idle demotion** — a Tracking spike idle for `idle_ticks_required` ticks (`<idle_cpu_threshold_pct` CPU, RSS growth `<idle_rss_delta_kb`) is demoted back to Observing and its victims released.
- `[spike_mode] victim_min_rss_kb` (default 25 MB rss+swap) — processes below it are never frozen as spike victims.
- `mgctl unfreeze` can release spike-mode victims (queued to the evictor thread, applied within ≤5s).

### Fixed

- **Spike victims frozen indefinitely at Normal pressure** — release/timeout/exit logic only ran inside the full evictor cycle, skipped on calm PSI timeouts. Now also runs on every calm tick.
- **Spike victim release churn** — victims were tagged with an arbitrary initiator spike and released when it exited, even while another spike still needed the headroom; the next cycle froze a fresh batch. Victims are now held while any spike is Tracking and released together.
- Spike mode froze tiny daemons (`gvfsd-fuse`, `fsnotifier`, crash reporters) that freed nothing measurable; a frozen `gvfsd-fuse` can hang any process touching `~/gvfs` in D state.
- Released victims are immune from re-freezing for 60s; the active foreground window is never frozen for headroom.

### Changed

- Built-in config: browsers, IDEs, `plasmashell`/`kwin_wayland` are excluded from spike tracking — they oscillate naturally (GC, indexing), and being tracked made them immune to the reactive evictor while dev tools were frozen on their behalf. `victim_exclude` extended with `cargo|make|ninja|gvfsd.*|fsnotifier`. `max_victim_freeze_sec` defaults to `300` (was `0` = unlimited).
- Internal: `config.rs` split into a `config/` module; `evictor.rs` split into an `evictor/` directory module; daemon startup moved to `init`/`lifecycle`/`memlock` with shared `AppState`.
- Added GPL-2.0 `LICENSE`.

---

## [0.1.0] — 2026-07-20

### Fixed

- **PSI kernel trigger broken on kernel 7.x** (`mgd-psi-trigger`, `mgd/src/monitor/psi.rs`, `mgd-common/src/psi.rs`)
  - Root cause 1: `/proc/pressure/memory` trigger writes return `EINVAL` unconditionally on kernel 7.x — the global PSI file no longer accepts trigger arming regardless of capabilities or format.
  - Root cause 2: Minimum PSI trigger window raised from 1s to 2s on kernel 7.x; window must be an exact multiple of 2s (`1000000`µs returned EINVAL).
  - Fix: `mgd-psi-trigger` now reads `/proc/self/cgroup`, walks the cgroup hierarchy upward, and arms the trigger on the highest writable `memory.pressure` file (typically `user@UID.service/app.slice/memory.pressure`). Window fixed at 2s (`2000000`µs) — valid on pre-7.x kernels (min 500ms) and 7.x+ (min 2s, must be multiple of 2s).
  - Fix: `PsiTrigger` (in-process fallback) uses the same `find_trigger_path()` logic from `mgd_common::psi` and 2s window instead of the broken global PSI file with hardcoded 1s window.
  - Fix: `mgd_common::psi::find_trigger_path()` added — shared by daemon and trigger helper, walks cgroup hierarchy leaf→root and returns the highest writable PSI file.
  - Result: `[responder] PSI kernel trigger armed via mgd-psi-trigger (zero-CPU idle).` — sub-millisecond pressure response restored.

### Changed

- `install.sh` comment for PSI trigger helper updated to reflect cgroup-based approach (kernel 7.x).
- `mgd-psi-trigger/Cargo.toml` description updated.

---

## Earlier work (pre-changelog)

See git log for history prior to this file. Key milestones:

- **v0.4.x** — GPU UMA stats (composite pressure score with GPU weight), important-tier idle reclaim, auto-kill-idle, spike mode proactive headroom manager, PSI calibration, mgd-kde active window tracking, CPU throttling (App Nap), memory.max cgroup caps.
- **v0.3.x** — CRIU checkpoint/restore via `mgd-checkpoint` wrapper, plugin IPC protocol, mgd-gpu-intel / mgd-gpu-amd fdinfo watchers.
- **v0.2.x** — zram reclaim helper (`mgd-zram-reclaim`), page-cache drop, idle cgroup reclaim, PSI subprocess trigger.
- **v0.1.x** — initial daemon: PSI monitoring, freeze/kill/terminate, priority tiers, FrozenRegistry persistence.
