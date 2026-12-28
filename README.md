# lmkd-linux

Userspace memory pressure manager for Linux desktop.

**Default mode: observation.** MGD measures pressure and logs proposed actions
without applying them. Set `[policy] mode = "apply"` and restart the daemon to
enable interventions. Existing configurations without `[policy]` also default to
observation. See [Observation mode](docs/OBSERVATION_MODE.md) for scope, migration
and validation details. The intervention descriptions and historical benchmarks
below concern the active policy.

## MGD 2.0

See [configuration precedence, upgrades and migration](docs/CONFIGURATION.md).
Use `mgctl validate --strict` before upgrades, then `mgctl config effective --diff`,
`mgctl config explain psi.full_critical_pct` and `mgctl config explain-app PID`.
Use `mgctl config migrate --dry-run` to review legacy compatibility changes.

Existing priority files keep working. Behavioral sampling defaults to off.
Start with `mgctl validate`, `mgctl backup` and `mgctl discover --unknown`.
To collect local statistics, merge the [behavior example](config/behavior-example.toml)
into your existing file and set `[behavior]` mode to `"observe"`. Validate and
use `mgctl reload` with a 2.0 daemon. Leave the separate policy mode unchanged.
No migration, API key or network access is required for ordinary operation.

KDE foreground tracking uses a PID-only KWin D-Bus callback. Building the KDE
plugin requires a C compiler for the vendored D-Bus library. Other desktop
sessions can operate without foreground data. Use `mgctl behavior stats`
to check coverage and provider state.

- [Behavior, usage commands and measurement limits](docs/BEHAVIOR.md)
- [Inventory, classification and obsolescence](docs/APPLICATION_DISCOVERY.md)
- [Manual profile exchange, optional AI builds and consent](docs/AI_CONFIGURATION.md)
- [Validation, backups, rollback and interrupted transactions](docs/BACKUP_AND_RECOVERY.md)

The standard build and release package include manual exchange. For provider
access, build `cargo build --locked --release --manifest-path mgctl-ai/Cargo.toml`
(Cargo fetches [ai-bridge](https://github.com/Aquilesorei/ai-bridge-rs) `v0.1.0` from GitHub;
no sibling checkout and network access at build time only). Only the control client changes.
The daemon has no ai-bridge dependency. The repository supports Rust 1.100 or
newer; CI checks that minimum version and builds the optional client with
locked dependencies. Normal installer upgrades refuse to replace an
AI-enabled mgctl unless `--ai` is supplied.
See `mgctl --help` for the command index.

## Background

The Linux kernel swaps processes out on memory spikes but never actively reclaims — pages sit in swap indefinitely even when RAM is available, and the OOM killer only fires once the system is already unresponsive. There is no priority system: the compositor and a background file indexer are treated identically.

`lmkd-linux` monitors PSI (Pressure Stall Information) and manages the reclaim cycle the kernel skips — freezing, checkpointing, or killing processes in priority order before stall time reaches the point of no return, then restoring them when pressure clears.

**Core features:**

- **Reactive eviction** — PSI-triggered freeze (SIGSTOP), checkpoint (CRIU), or kill in priority order; resumes frozen processes once pressure stays calm
- **Spike mode** — detects oscillating build tools (cargo, cmake, docker) and proactively frees RAM *before* the next allocation peak hits, without killing anything
- **CPU throttling (App Nap)** — writes `cpu.weight` + `cpu.max` quotas to background cgroups at elevated pressure; restores on pressure drop or foreground change
- **Memory caps** — `memory.max` on expendable background cgroups at High+ pressure; kernel reclaims from them first
- **Idle cgroup reclaim** — pushes idle background process pages to zram at Normal pressure, recovering RAM without freezing; stops above 60% swap use by default (`max_swap_occupancy_pct`), and always from 80%
- **Composite pressure score** — 55% PSI + 20% swap saturation + 15% GPU UMA residency + 10% swap I/O rate; catches fast-onset thrashing before PSI averages react
- **Priority-aware** — configurable tiers; the whole foreground application (via DE plugin) is never frozen automatically, see [Foreground protection](#foreground-protection)
- **CRIU integration** — checkpoint before kill when possible; restore on recovery
- **Proactive zram compaction** — compacts fragmented zram pools at Elevated+ pressure
- **Emergency hibernate** — sustained Emergency pressure triggers `systemctl hibernate` as a last resort (off by default)

**Note:** `mgd` does not replace the Linux kernel OOM killer or `systemd-oomd`. It operates purely as a userspace prioritization layer that preemptively freezes or deprioritizes processes under pressure, while all kernel-level memory management remains fully active as the final safety mechanism.

## How it works

Instead of reacting to raw instantaneous metrics, `lmkd-linux` operates as a **damped feedback controller** to determine the system's memory pressure:

1. **Continuous Pressure Score ($P$):** Combines weighted system signals: **55% PSI memory stall**, **20% swap saturation**, **15% UMA GPU memory residency** (crucial for Intel Iris Xe and other integrated GPUs where graphics memory competing for system RAM is otherwise invisible to tools like `free`), and **10% swap I/O rate** (catches fast-onset thrashing before the 10s PSI average smooths it).
2. **Pressure Trend ($T = dP/dt$):** Measures the velocity of pressure changes to accelerate reactions to sudden spikes while ignoring brief transient blips.
3. **Damped State Machine:** Coordinates escalation and recovery. Upward transitions require pressure to persist for at least 2 cycles (ticks) unless a rapid critical spike occurs. Downward transitions require 20 seconds to 1 minute of lower pressure, depending on the level reached, to prevent system oscillation.

Once a target pressure level is determined:
```
ELEVATED  →  zram compaction + SIGSTOP low-priority processes (3 per cycle)
HIGH      →  page-cache drop + SIGSTOP (6 per cycle) or SIGTERM expendable processes
CRITICAL  →  CRIU checkpoint, terminate or kill (by priority and swap state)
EMERGENCY →  SIGKILL by priority, until enough RAM is free
```

At every level, Emergency included:

- Processes of priority 0–19 and `[[protect]]` entries are never touched.
- Nothing is killed, terminated or checkpointed while PSI `some avg10` is below 1%
  **and** more than 20% of RAM is available. Idle rules, the leak guard and plugin
  requests are separate and do not follow this rule.

Frozen processes can resume while the level is still Elevated, after 6 calm cycles in a
row (about 30 s), if enough RAM is available. They never resume at High or above. CRIU
restores wait for Normal.

If a desktop plugin (like `mgd-kde`) is active, the daemon protects the **whole application in the foreground**, not just its window. See [Foreground protection](#foreground-protection).


## Stress test

Real memory pressure event on a 16GB system, published in May 2026 with an early version.
**The current version behaves differently**, see below.

- **t+0s** — Pressure crossed Elevated. mgd froze 27 low-priority processes
  in one cycle (browser tabs, file indexers, notifier daemons, IDE helpers).
  Compositor, audio, and foreground IDE untouched.
- **t+15s** — Pressure escalated. CRIU checkpoint attempted on a runaway
  process, fell back to kill when CRIU failed.
- **t+30–40s** — New heavy processes spawned mid-incident (cargo, cef_server)
  were caught and frozen as they appeared.
- **t+51s** — Killed the actual memory hog (a runaway node process, 580 MB).
  System recovered.
- **t+71s** — Pressure dropped to Normal. All 30 frozen processes were unfrozen in a
  single cycle. No orphans.

System stayed responsive throughout. No UI freeze, no compositor stutter, no reboot. Daemon RSS: ~6 MB.

What has changed since:

- **Freezes are limited** to 3 per cycle at Elevated and 6 at High (`[freeze_budget]
  max_per_cycle`), so 27 at once no longer happens by default.
- **A failed CRIU checkpoint no longer kills the application**: it is left running.
- **Resumes are spread out**: at most 4 per pass, only with enough RAM available.

## Benchmark

**These are old results, with one run per scenario.** They predate the current version
and its freeze limits, and do not describe how it performs. Differences between single
runs may be noise.

| Date | Workload | mgd version | System | Runs |
|---|---|---|---|---|
| 2026-06-24 | Lapce, Docker | 0.4.0 (development build) | Fedora 44, kernel 7.0 | 1 per scenario |
| 2026-12-19 | Docker | 0.4.0 (development build) | Fedora 45, kernel 7.3.9 | 1 per scenario |

The exact commits were not recorded. Hardware: i7-13700H · 16 GB UMA · zram 12 GB zstd.
The chart shows the December runs.

![mgd benchmark, 2026-12-19](docs/benchmark.svg)

### Lapce cold build, 2026-06-24 (low pressure)

368 crates, wgpu, wasmtime, openssl · system at 12 GB free · minimal competing load · debug profile.

| Scenario | Build time | Min RAM | PSI stall (some) | PSI stall (full) |
|---|---|---|---|---|
| No mgd | 123 s | 8287 MB | 185 ms | 179 ms |
| mgd reactive | 138 s | 8200 MB | 63 ms | 60 ms |
| mgd + spike mode | 139 s | 8255 MB | 78 ms | 76 ms |

With mgd, the build took 12–13% longer and PSI stall (some) was 58–66% lower.

### Docker compose build, 2026-06-24

Next.js + Prisma + pnpm · system at 7.5 GB free · Firefox + KDE + IDE running.

| Scenario | Build time | Min RAM | PSI stall (some) | PSI stall (full) |
|---|---|---|---|---|
| No mgd | 74 s | 5144 MB | 551 ms | 514 ms |
| mgd reactive | 69 s | 5455 MB | 196 ms | 175 ms |
| mgd + spike mode | 59 s | 5206 MB | 165 ms | 158 ms |

PSI stall (some) was 64–70% lower with mgd. The shorter build times were not confirmed
by the December re-run below.

### Re-run, 2026-12-19 (Docker compose build, same project)

Same command and scenarios (A = no mgd, B = mgd reactive, C = mgd + spike mode), one run each. Runs are **not** equivalent starting states, so the two blocks are not comparable to each other.

Starting at ~7.7 GB free (same condition as June):

| Scenario | Build time | Min RAM | PSI stall (some) | PSI stall (full) |
|---|---|---|---|---|
| No mgd | 71 s | 5547 MB | 185 ms | 160 ms |
| mgd reactive | 67 s | 5361 MB | 65 ms | 53 ms |
| mgd + spike mode | 67 s | 5418 MB | 88 ms | 73 ms |

Build time: −6% with mgd (reactive and spike). PSI stall: −65% / −52%. Within noise for a single run per scenario.

Starting under pre-existing pressure (4.0–5.1 GB free, swap 64–77% used):

| Scenario | Start free | Build time | Min RAM | PSI some | Max frozen |
|---|---|---|---|---|---|
| No mgd | 3971 MB | 73 s | 2199 MB | 2517 ms | 0 |
| mgd reactive | 4623 MB | 80 s | 2570 MB | 1368 ms | 39 |
| mgd + spike mode | 5125 MB | 127 s | 3172 MB | 780 ms | 39 |

mgd lowers stall time (−46% / −69%) but **lengthened the build** (+10% reactive, +74% with spike mode); both mgd runs froze up to 39 processes. Start conditions differ (3.9 / 4.6 / 5.1 GB free), so this is indicative only. An earlier spike-mode run in this block failed at `pnpm prisma generate` (no result). Spike mode's build-time cost under pressure is an open issue, not a measured benefit.

**Interactive-latency probe** (2026-12-19, 9 randomized 30 s runs, 3 per scenario, 288–310 requests each): no request exceeded 50 ms in any scenario. p95 latency: A 0.88–1.24 ms, B 0.51–1.02 ms, C 0.51–0.64 ms. PSI stall per run ranged from 3.7 ms to 1678 ms inside the same scenario (B), so run-to-run noise exceeds the scenario differences. No conclusion about mgd can be drawn from this probe at this sample size.

Not yet done: any run on the current version, repeated runs (≥5 per scenario) with confidence intervals. Note that in the default **observation mode** mgd takes no action, so benchmarks must set `[policy] mode = "apply"` and restart the daemon.

## Priority tiers

| Range | Tier | Examples |
|-------|------|---------|
| 0–19 | System/critical | kwin_wayland, pipewire, plasmashell |
| 20–49 | Protected | RustRover, WebStorm, Firefox, Claude CLI |
| 50–59 | Normal background | generic user apps |
| 60–79 | Expendable background | plasma-discover, baloo, trackers |
| 80–100 | Expendable heavy | msedge, browser tabs, AI inference |

### Foreground protection

When a desktop plugin reports the active window, protection covers the whole
application: the window's process, every process in its own systemd unit, and all
its descendants, including embedded browsers that run in a separate scope.

- **Never frozen automatically**, at any pressure level, Spike Mode included.
- **Below Critical**, not terminated, killed or reclaimed by mgd either.
- **From Critical on**, it can still be checkpointed, terminated or killed: a build
  started from the focused window may be what is filling the memory. The window's
  own process then ranks 25 points lower (never below 20), so it goes later.
- Bringing an application to the front resumes the processes mgd froze in it. Those
  you froze with `mgctl freeze` stay frozen.

A focused desktop shell does not protect the applications it launched. Only the KDE
plugin reports the active window today; without it, there is no foreground
protection. The group protection can be turned off with `[app_recovery]
protect_group = false`. See [docs/APP_RECOVERY.md](docs/APP_RECOVERY.md).

## Requirements

**Kernel:** 5.19+ for full feature support · 4.20+ minimum (core eviction only)

| Kernel | What works |
|--------|-----------|
| 4.20+ | PSI monitoring, reactive freeze/kill, priority tiers |
| 5.2+  | + per-cgroup PSI (more precise pressure, falls back to global) |
| 5.8+  | + `CAP_PERFMON` for zero-privilege PSI trigger subprocess |
| **5.19+** | **+ `memory.reclaim` idle cgroup reclaim — full feature set** |

**Distro minimum versions** (ships kernel ≥ 5.19):

| Distro | Minimum version |
|--------|----------------|
| Fedora | 37+ |
| Ubuntu | 22.10+ (kernel 5.19) — *22.04 LTS ships 5.15, idle reclaim degrades gracefully* |
| Pop!\_OS | 22.04 LTS (ships 5.19 via OEM kernel) |
| Linux Mint | 21.2+ (Ubuntu 22.04 base — see Ubuntu note) |
| Arch Linux | Rolling — always supported |
| openSUSE Tumbleweed | Rolling — always supported |
| Debian | 12 Bookworm+ (kernel 6.1) |

**Architecture:** x86\_64. ARM64 untested but no x86-specific code.

**Other requirements:** cgroup v2 unified hierarchy must be the active cgroup mode (default on all distros listed above).

## Installation

Requires CRIU for checkpoint/restore:
```bash
sudo dnf install criu      # Fedora
sudo apt install criu      # Debian/Ubuntu
```

```bash
git clone https://github.com/Aquilesorei/lmkd-linux
cd lmkd-linux
./install.sh
```

Run as a systemd user service:
```bash
cp config/mgd.service ~/.config/systemd/user/
systemctl --user enable --now mgd.service
```

### Optional privileged features (opt-in)

mgd runs fully unprivileged out of the box. A few features need a small OS
privilege; each is opt-in and granted to a file on disk (not to the daemon —
`AmbientCapabilities=` does not work for a `--user` service). The `mgd` group
gates who may use them. Full rationale: [docs/PRIVILEGE_DESIGN.md](docs/PRIVILEGE_DESIGN.md).

The easiest way to enable all of them is the installer's opt-in flag (it prompts
for `sudo` and is safe to re-run):

```bash
./install.sh --privileged
```

Installer options can be combined. `./install.sh --ai` builds the optional AI
client, `./install.sh --privileged` enables the privileged helpers, and
`./install.sh --full` enables both. Behavioral intelligence remains controlled
by the existing `[behavior] mode` setting and is not changed by installation.

This creates the `mgd` group, installs the zram-compact grant, installs and caps
the swap-reclaim helper, and caps `criu` — each step independent and skippable.
Prefer to do it by hand? The individual commands are below.

```bash
# one-time: create the group and add yourself (log out/in to take effect)
sudo groupadd -f mgd
sudo usermod -aG mgd "$USER"
```

zram compact (Fix 1 — no capability, sysfs group-write grant):
```bash
sudo install -m 0644 packaging/mgd-zram.conf /etc/tmpfiles.d/mgd-zram.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/mgd-zram.conf
```

CRIU checkpoint/restore without root (two narrow caps on the `criu` binary):
```bash
sudo setcap cap_checkpoint_restore,cap_sys_ptrace+ep "$(command -v criu)"
# optional — only if you want live TCP connections (e.g. browsers) to survive
# restore; widens the grant by one capability:
sudo setcap cap_checkpoint_restore,cap_sys_ptrace,cap_net_admin+ep "$(command -v criu)"
```

> **Caveat:** a distro package update of `criu` **resets its file capabilities**.
> Re-run the `setcap` above after upgrading criu, or checkpointing
> fails again. A failed checkpoint never triggers a kill instead; mgd logs the
> privilege failure with the exact command to re-run.

> Each step above is independent — skipping one disables only that feature; mgd
> logs it unavailable at startup and continues. The swap-reclaim helper and its
> install are documented in `docs/PRIVILEGE_DESIGN.md`.

## Usage

### Daemon
```bash
mgd          # run daemon (normally via systemd)
```

`mgctl status` reports `mode=observe` or `mode=apply`. In observation mode,
`freeze`, `unfreeze`, `restore` and `kill` requests are rejected; read commands
remain available. Proposed actions appear as `[observe]` in the journal and
`OBSERVE` events where supported. Changing modes requires a daemon restart;
`mgctl reload` and SIGHUP reject mode changes and retain the current configuration.

### mgctl — live control CLI
```bash
mgctl status                  # current pressure level + frozen/checkpointed counts
mgctl list                    # list all currently frozen processes
mgctl unfreeze firefox        # manually unfreeze by name (substring match)
mgctl unfreeze 12345          # manually unfreeze by PID
mgctl reload                  # hot-reload config without restarting daemon (SIGHUP)
mgctl doctor                  # print environment diagnostic + feature support report
mgctl calibrate [--dry-run]   # derive recommended PSI thresholds based on historic load
mgctl calibrate --apply       # apply previously generated calibration settings
mgctl calibrate --passive-apply  # apply daemon's passive [psi] suggestion (from 24h+ of background PSI sampling)
mgctl leak-status             # process-family leak guard: tracked groups + which are flagged leaking

mgctl restart                 # restart the mgd service
mgctl start | stop            # start / stop the mgd service
mgctl service                 # systemd unit state (active, PID, uptime, memory)
mgctl logs                    # last 50 daemon log lines
mgctl logs -f                 # follow daemon logs live
```

`status`, `list`, `unfreeze`, and `reload` talk to the running daemon via a Unix
domain socket at `$XDG_RUNTIME_DIR/mgd.sock` (fallback: `/tmp/mgd-<uid>.sock`).
The lifecycle commands (`restart`/`start`/`stop`/`service`/`logs`) wrap
`systemctl --user` / `journalctl --user` — they work even when the daemon is
down, which the socket commands cannot.

> `mgctl status` is the daemon's live view (pressure, frozen counts); `mgctl
> service` is the systemd unit view (active state, PID, uptime).

> Passive learning never edits the file on its own. At load time, the default
> `prefer_manual` policy fills omitted PSI values from valid suggestions. Use
> `manual` to ignore suggestions or explicitly select `auto` for legacy overrides.
> `mgctl calibrate --passive-apply` offers a confirmed, backed-up file change.

### Signals
| Signal | Effect |
|--------|--------|
| `SIGINT` / `SIGTERM` | Graceful shutdown — attempts to unfreeze registered processes in apply mode |
| `SIGHUP` | Hot-reload config on next decision cycle (same as `mgctl reload`) |

systemd sends `SIGTERM` when stopping the service. Observation mode preserves
previous frozen/checkpoint state and performs no recovery; complete recovery in
apply mode before switching. Shutdown cleanup is best effort, not crash recovery.

Logs every action to `~/memlogs/mgd_*.log`.

## Configuration

Edit `~/.config/mgd/priorities.toml` (falls back to `/etc/mgd/priorities.toml`,
then built-in defaults).

```toml
[policy]
mode = "observe" # safe default; "apply" enables interventions after restart

[defaults]
priority = 50    # default for unrecognised processes
log_keep = 10    # keep this many log files in ~/memlogs/ (0 = unlimited)

# Custom priority
[[apps]]
name    = "my-server"
pattern = "^my-server$"
priority = 25

# Force CRIU checkpoint at Critical pressure (never terminate)
[[apps]]
name       = "important-app"
pattern    = "^important-app$"
priority   = 45
checkpoint = true

# Never checkpoint this process (too fast to bother saving)
[[apps]]
name       = "quick-tool"
pattern    = "^quick-tool$"
priority   = 60
checkpoint = false

# Hard protect — mgd will never touch this process regardless of pressure
[[protect]]
name    = "my-vpn"
pattern = "^(openvpn|wg-quick)$"



[process_leak_guard]
enabled = true
```

After editing, apply without restart:
```bash
mgctl reload
# or
kill -HUP $(pgrep mgd)
```

## Cleanup of forgotten memory

mgd can close idle applications and delete Cargo builds forgotten in `/tmp`, which
occupy RAM or swap when `/tmp` is a tmpfs.

> **On by default in apply mode.** With `policy.mode = "apply"`, the default cleanup
> mode `auto` deletes Cargo builds in `/tmp` unused for 2 hours, without asking. In
> observation mode, nothing is closed or deleted.

| `mode` | Acts alone | `mgctl clean` |
|---|---|---|
| `auto` (default) | yes, at Normal pressure, with a notification | yes, with confirmation |
| `manual-only` | no | yes, with confirmation |
| `observe` | no | lists only |

An application is only closed if a rule names it:

```toml
[cleanup]
mode = "auto"
min_gain_mb = 200                 # leave smaller targets alone

[[apps]]
name = "mail"
pattern = "^thunderbird$"
priority = 45
auto_kill_idle_after = 14400      # 4 hours without CPU, I/O, focus or sound
cleanup_mode = "manual-only"      # for this rule only: ask first
```

`mgctl validate` shows which processes each rule matches now, and `mgctl clean --list`
what could be cleaned. File rules, other options and safety checks are described in
[docs/CONFIGURATION.md](docs/CONFIGURATION.md#cleanup-of-forgotten-memory).

## Notifications

mgd tells you on the desktop when it closes an application and why, and when something
needs your attention, such as a rejected configuration or a window frozen for more
than 10 minutes. Closings that happen together share one notification.

```toml
[notifications]
level = "important"               # "off", or "all" for freezes and resumes too
```

This needs `notify-send` (package `libnotify` on Fedora, `libnotify-bin` on Debian and
Ubuntu). Nothing is sent for what you do with `mgctl`, nor for the actions mgd only
simulates in observation mode. See
[docs/CONFIGURATION.md](docs/CONFIGURATION.md#desktop-notifications).

## Documentation

| Doc | What it covers |
|-----|---------------|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | End-to-end design spec — all threads, modules, data flows, and design rationale |
| [docs/DECISION_TREE.md](docs/DECISION_TREE.md) | Mermaid flowcharts — evictor loop, per-process plan(), reclaim, recovery, maintenance |
| [docs/PRIVILEGE_DESIGN.md](docs/PRIVILEGE_DESIGN.md) | Privilege split rationale — why caps live on helper binaries, not the daemon |

## Security model

mgd runs as a user service and manages only processes owned by your user
session. System daemons (snapd, fwupd, root-owned services) are skipped
by design — both because mgd lacks permission to signal them, and because
its scope is deliberately limited to your session.

Running mgd as root is not recommended and not required for normal
operation. CRIU checkpointing is expected to work unprivileged once the
`criu` binary is granted two narrow capabilities (`CAP_CHECKPOINT_RESTORE` +
`CAP_SYS_PTRACE`) — **no root** — but this is **not yet confirmed in practice**:
on the reporter's machine all 101 checkpoint attempts failed (June to December
2026, with an older binary that killed the process after a failed dump) and
the cause is unknown. Since this release CRIU's own log is kept in
`~/.local/share/mgd/checkpoint-failures/` so the cause can be found. Without
the grant checkpointing is disabled; a failed checkpoint never triggers a kill
instead. See the opt-in setup below.

## Roadmap

- [x] PSI monitoring
- [x] Priority-based decision engine
- [x] Freeze/unfreeze cycle (SIGSTOP/SIGCONT)
- [x] Kill pipeline (SIGTERM → SIGKILL)
- [x] CRIU checkpoint, no destructive fallback on failure (`mgd-checkpoint` validating wrapper — no caps on the daemon itself)
- [x] Frozen process registry
- [x] Session logging
- [x] Systemd user service
- [x] TOML config (per-app priorities without recompiling)
- [x] Unix socket IPC (`mgctl status`, `mgctl list`, `mgctl unfreeze`)
- [x] SIGTERM / SIGHUP handling (graceful shutdown + hot config reload)
- [x] Process protect list in config (`[[protect]]` entries)
- [x] Per-process `checkpoint = true/false` override in config
- [x] Log rotation (`log_keep` in config, default 10 files)
- [x] Cargo workspace + plugin architecture — `mgd-common`, `mgd`, `mgctl`, `mgd-zram`, plugin scaffolds
- [x] Plugin IPC protocol types (`PluginMessage`, `CoreMessage`)
- [x] Registry persistence across daemon restart
- [x] fdinfo GPU sweep cost reduction (pluginized decoupled architecture)
- [x] UMA GPU memory pressure wired into composite score (`resident - shared` deduplication, i915 + xe region-agnostic)
- [x] `mgctl doctor` + `mgctl calibrate` portability UX
- [x] PSI kernel trigger via `mgd-psi-trigger` capped subprocess (`cap_perfmon+ep`) with epoll fallback and auto-respawn
- [ ] GNOME plugin (`mgd-gnome`): scaffold only, does nothing yet and is not started by mgd
- [ ] COSMIC DE / Pop!_OS 24 plugin (`mgd-cosmic`): same state

## Tested on

Fedora 45 · kernel 7.3.11 · HP Spectre x360 · i7-13700H · 16GB · KDE Plasma 6.8 Wayland

## License

GPL-2.0

## Author

Caleb Zongo — [github.com/Aquilesorei](https://github.com/Aquilesorei)
