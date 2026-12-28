# mgd — Architecture & Design Spec

`mgd` (Memory Guardian Daemon, packaged as `lmkd-linux`) is a userspace memory
pressure manager for the Linux desktop. This document is the authoritative,
end-to-end description of *what* it does, *how* it is built, and *why* the design
choices were made. It is written to be read top-to-bottom by someone new to the
codebase.

**Execution mode:** `[policy] mode = "observe"` is the default, including when
the section is absent. It blocks workload interventions across the responder,
maintenance, recovery, plugins and IPC. The action descriptions below describe
`apply` mode. See [OBSERVATION_MODE.md](OBSERVATION_MODE.md) for the boundary,
diagnostics and migration procedure. A mode change requires a daemon restart.

Companion documents:
- [`PRIVILEGE_DESIGN.md`](PRIVILEGE_DESIGN.md) — how mgd gains the small amount of
  OS privilege a few features need, without running as root. Authoritative for
  anything capability-related.
- `README.md` — install/usage/quick reference.

---

## 1. The problem

On a memory-constrained Linux desktop (the reference machine: 16 GB, Intel Iris
Xe UMA, Fedora 44 / kernel 7.0, KDE Plasma 6 Wayland) three conditions combine to
make memory pressure painful in ways the stock kernel does not handle well:

1. **UMA GPU memory.** On Intel Iris Xe the GPU and CPU share one physical RAM
   pool. Every compositor buffer, browser GPU process, and desktop effect
   allocates from the same 15 GB that applications use. Standard tools
   (`free`, `/proc/meminfo`) do not attribute this to the GPU.

2. **MGLRU swap behavior.** Kernel 7.0's Multi-Gen LRU pushes pages into zram
   aggressively on a spike, but **never proactively pulls them back** once RAM
   frees up. Pages sit compressed indefinitely, so the system stays sluggish
   between pressure events.

3. **Unbounded process growth.** plasmashell leaks GPU buffers over days;
   Firefox RSS grows from ~400 MB to multiple GB over a long session. Not
   classic leaks — they retain memory they no longer need.

The kernel's own defenses are too late and too blunt: the OOM killer only fires
when the system is already unresponsive, and it has no notion of *priority* — a
compositor and a background file indexer are equal candidates.

**mgd's thesis:** monitor pressure continuously, and manage the reclaim cycle the
kernel skips — proactively reclaiming background cgroup memory, freezing, checkpointing,
or killing processes *in priority order* before stall time reaches the point of no
return, then restoring them when pressure clears.

---

## 2. Design principles

1. **Unprivileged by default.** The daemon runs as a systemd *user* service and
   manages only the user's own session processes. Every privileged feature is
   opt-in and degrades gracefully when its grant is absent. (See §9 and
   `PRIVILEGE_DESIGN.md`.)
2. **Priority before force.** Always act on the least-important process first,
   and never escalate force beyond what the current pressure level warrants.
   Hard-protect the compositor, audio, and session core.
3. **Reversible before destructive.** Prefer freeze (instant-reversible) →
   checkpoint (reversible via disk) → terminate → kill, in that order.
4. **Never free more than needed.** Stop acting the moment the RAM deficit is
   covered.
5. **Measure, don't assume.** Re-read PSI and meminfo every cycle; let the next
   cycle self-correct any over/under-estimate.
6. **Stop the bleeding cheaply first.** Before touching any process, run
   system-level reclaim (zram compaction, page-cache drop) that frees RAM with
   zero application impact.
7. **Fail safe.** A missing capability, a vanished PID, or a parse error logs
   once and continues — never a hard crash mid-cycle.

---

## 3. Process & threading model

The system is built as a Cargo workspace with a core daemon (`mgd`) and standalone plugins (`mgd-kde`, `mgd-gpu-intel`, etc.).

The core daemon (`mgd`) runs four cooperating threads ("actors"), spawned in
`main.rs` and joined on shutdown. They share three things via `Arc`:
`Arc<Mutex<FrozenRegistry>>`, `Arc<Mutex<CheckpointRegistry>>`, and an
`Arc<Logger>`.

```
                        ┌──────────────────────────────────────────┐
                        │                 main.rs                   │
                        │  spawns 4 threads, installs signal handlers│
                        └──────────────────────────────────────────┘
                                          │
        ┌──────────────────┬──────────────┴───────┬──────────────────────┐
        ▼                  ▼                       ▼                      ▼
┌───────────────┐  ┌───────────────┐     ┌─────────────────┐   ┌──────────────────┐
│ PressureRespon│  │ RecoveryManager│    │  IPC server      │   │ MaintenanceManager│
│   (evictor/)  │  │ (recovery.rs)  │    │   (ipc.rs)       │   │ (maintenance.rs)  │
│  5s poll      │  │  3s poll       │    │  unix socket     │   │  60s poll or      │
│  freeze/kill/ │  │  unfreeze/     │    │  status/list/    │   │  kill-triggered   │
│  checkpoint + │  │  restore at    │    │  unfreeze/reload │   │  reclaim          │
│  system pre-  │  │  Normal only   │    │  & plugin comms  │   │                   │
│  actions      │  │                │    │                  │   │                   │
└───────────────┘  └───────────────┘     └─────────────────┘   └──────────────────┘
        │                  │                       │                      │
        └──────────────────┴───────────────────────┴──────────────────────┘
                    shared: FrozenRegistry, CheckpointRegistry, Logger
```

### Why these specific threads

- **PressureResponder (evictor, 5 s):** the hot loop. Reads PSI, updates the
  continuous pressure controller, runs CPU throttling and idle cgroup reclaim at
  Normal pressure, executes freeze/terminate/kill/checkpoint at Elevated+, and runs
  zram compaction, the one *quick* system pre-action. Must stay responsive, so it
  only *starts* what can block: cgroup reclaim and the page-cache drop. A cycle
  over 1 s logs `WARNING: slow cycle` with its longest phase. One blocking call is
  left: a CRIU checkpoint (bounded at 120 s).
- **Reclaim worker:** the only writer of `memory.reclaim` (see below).
- **RecoveryManager (3 s):** acts **only at Normal pressure**. Unfreezes
  processes that have been frozen long enough, and restores checkpointed
  processes one at a time — both gated by a learned RAM baseline so the system
  doesn't bounce straight back into pressure.
- **IPC server:** a Unix-domain-socket request/response server for `mgctl` and **plugins**.
- **MaintenanceManager (60 s):** houses the *blocking* / slow housekeeping that
  must not stall the 5 s loop (e.g., proactive swap reclaim which blocks on `swapoff`/`swapon`).
  Acts only when the system is calm.

### The threading rule (load-bearing)

> Anything that **blocks for a long time** runs on the MaintenanceManager or on a
> thread of its own.
> Anything whose result must be **visible to the evictor's `plan()` on the same
> cycle** runs **inline in the evictor before `plan()`**.

This is why zram *compact* is an inline pre-action (its freed RAM must shrink the
deficit `plan()` computes this cycle) while swap *reclaim* is on the maintenance
thread (it blocks, and has no same-cycle ordering dependency). The page-cache *drop*
has its own thread: clean cache already counts as available, so `plan()` loses
nothing. Cgroup reclaim runs on the reclaim worker, and `plan()` is told how much is
still pending.

### Reclaim worker (`evictor/reclaim_worker.rs`)

A `memory.reclaim` write returns only when the kernel is done: usually under a
second, but over 20 s was measured. The early, idle, post-freeze and spike reclaims
below therefore queue a request (at most 8, one per cgroup, dropped after 30 s of
waiting). The worker carries them out one at a time, in 64 MB steps.

- **Before each step** it checks that the cgroup and its members are those that were
  validated, that none is in the foreground, protected or critical, and that swap is
  under 80%. Post-freeze stops once `target_available_pct` is reached. Early and idle
  stop when the pressure level they belong to ends. Post-freeze and spike stop when
  the process has been resumed.
- **Focus** resumes the application without waiting: no shared lock is held during a
  write. The step in progress ends, the following ones are cancelled.
- **Planning:** below Critical, 75% of the pending amount counts as available (the
  rest pays for the compressed copy). At Critical and above, or when no step has
  finished for 10 s, nothing is counted.
- **Shutdown:** queued requests are dropped and the step in progress has 3 s to end;
  resuming frozen processes does not wait for it.
- **Log:** one line per step (time, MB freed), then the total and the stop reason.
  A stop caused by a new member of the cgroup, common with browsers, also logs
  `stopped by a new member: N of M requests since start`.

### Shutdown

SIGINT/SIGTERM set an atomic `SHUTDOWN` flag (the handler is async-signal-safe —
just a relaxed atomic store). Each actor checks `should_shutdown()` each
iteration and returns. `main` blocks in `lifecycle::wait_for_shutdown()`, then
joins each worker with `lifecycle::join_until` (evictor/recovery 3 s, ipc/maintenance
5 s). Deadlines are measured **from the shutdown request**, never from startup. A worker that misses its deadline is
logged; its state is durable and recovered at next start. `main` then does a
final **unfreeze sweep** so no process is left stopped. systemd sends SIGTERM on
`stop`, with `TimeoutStopSec=10` to allow the sweep. Only one daemon runs per
user (single-instance guard).

---

## 4. The sense → decide → act pipeline

Every evictor cycle is a pure pipeline:

```
   monitor/                    engine/decision.rs              executor/
 ┌──────────┐   pressure   ┌────────────────────┐  Decisions ┌──────────────┐
 │ PSI read │──level──────▶│   plan() DRY RUN    │───────────▶│ freeze/kill/ │
 │ meminfo  │   +meminfo   │  (no side effects)  │            │ terminate/   │
 │ process  │──procs──────▶│                     │            │ checkpoint   │
 └──────────┘              └────────────────────┘            └──────────────┘
```

`plan()` is a **dry run**: it produces a `Vec<Decision>` and touches nothing.
`evictor/` executes those decisions. This separation makes the entire
decision policy unit-testable with no processes and no syscalls — see the tests
in `engine/decision.rs`.

---

## 5. Sensing (`src/monitor/`)

| Module | Reads | Provides |
|--------|-------|----------|
| `psi.rs` | `/sys/fs/cgroup/.../memory.pressure` (cgroup-first) or `/proc/pressure/memory` | `MemoryPressure` (some/full avg10/60/300) → `PressureLevel` |
| `meminfo.rs` | `/proc/meminfo`, `/proc/vmstat` | `MemInfo { available, total, swap_free, swap_total }`, `swap_used_pct()`; `read_vmstat_swap_counters()` → cumulative `pswpin`/`pswpout` page counters for I/O rate |
| `process.rs` | `/proc/<pid>/{status,stat,oom_score,exe,cgroup}` | `Process` list including `cpu_pct` (delta from `/proc/<pid>/stat`), `cgroup_path` |
| `zram.rs` | `/proc/swaps`, `/sys/block/zramN/mm_stat` | device list, compressed + decompressed sizes, `compact()` |
| `gpu.rs` | `/proc/<pid>/fdinfo/*` (DRM) | per-process GPU residency (UMA), plasmashell restart |
| `cache.rs` | configured dir trees | `posix_fadvise(DONTNEED)` page-cache drop |

### Pressure levels & Continuous Controller (`psi.rs`, `evictor/`)

`PressureLevel` is an ordered enum (`Normal < Elevated < High < Critical <
Emergency`), derived `PartialOrd`/`Ord` so callers can gate on
`level >= Elevated`. Instead of mapping raw PSI directly, the core daemon uses a **damped feedback controller** to determine the active level:

1. **Pressure Score ($P$):** A normalized score ($0.0$ to $1.0$) representing overall memory stress:
   $$P = 0.55 \cdot S_{\text{PSI}} + 0.20 \cdot S_{\text{swap}} + 0.15 \cdot S_{\text{GPU}} + 0.10 \cdot S_{\text{swapIO}}$$
   The sub-scores are normalized between $0.0$ and $1.0$:
   *   $S_{\text{PSI}} = \text{clamp}\left(\frac{\text{PSI}_{\text{some\_avg10}}}{100.0},\, 0.0,\, 1.0\right)$
   *   $S_{\text{swap}} = \text{clamp}\left(\frac{\text{Swap}_{\text{used\_pct}}}{100.0},\, 0.0,\, 1.0\right)$ (defaults to $0.0$ if no swap)
   *   $S_{\text{GPU}} = \text{clamp}\left(\frac{\sum(\text{resident\_kb} - \text{shared\_kb})}{\text{RAM}_{\text{total\_kb}}},\, 0.0,\, 1.0\right)$ — unique GPU RAM per process (resident minus imported dma-buf to avoid double-counting compositor pages); reported by driver plugins via `plugin_server::GPU_CACHE` (`SingleProcessGpuMemory`, 30 s TTL)
   *   $S_{\text{swapIO}} = \text{clamp}\left(\frac{(\Delta\text{pswpin} + \Delta\text{pswpout}) \cdot 4\,\text{KB/page}}{\Delta t \cdot 51200\,\text{KB/s}},\, 0.0,\, 1.0\right)$ — total swap I/O rate from `/proc/vmstat`, normalized at 50 MB/s (full-thrash signal). Catches fast-onset thrashing before the PSI 10 s moving average smooths it out.
2. **Trend ($T$):** The derivative ($dP/dt$) calculated dynamically across cycles to measure pressure velocity (change per second):
   $$T = \frac{dP}{dt} \approx \frac{P_t - P_{t-1}}{\Delta t}$$
   where $\Delta t$ is the precise time elapsed (in seconds) since the last cycle.
3. **State Machine with Hysteresis:** An internal state machine determines the target pressure tier (`Calm` -> `Warning` -> `Evicting` -> `Critical` -> `Emergency`).
   * **Escalation Delay:** To transition up the severity ladder, the target state must persist for at least **2 consecutive cycles** (ticks), preventing reactions to instantaneous spikes.
   * **Instant Escalation:** If a massive spike is detected (`Critical`/`Emergency`) with a high positive trend ($T > 0.08$), the delay is bypassed to protect the system.
   * **Recovery Cooldown:** Transitioning down the ladder requires the calmer state to persist longer (e.g., 1 minute of Calm before restoring/unfreezing).

The resulting state is mapped 1-to-1 to the `PressureLevel` enum.

**Active Foreground Protection:** If a desktop plugin reports the active window's PID via IPC (`PluginMessage::ActiveWindow`), its config priority is temporarily offset by `-25` inside `plan()`, shielding it from eviction actions unless no other candidates exist.


### Process selection (`process.rs`)

`list_processes()` walks `/proc` and keeps only processes that are
**`is_user_managed`** — owned by our euid **and** living in a `user.slice` /
`user@` cgroup. This is the scoping guarantee: mgd never targets root daemons or
other users (it couldn't signal them anyway, and it shouldn't try). It also
excludes its own PID.

`exe_basename` (from `/proc/<pid>/exe`) is captured untruncated because
`/proc/<pid>/status` `Name:` is truncated to 15 chars — the basename is what the
`.desktop` category fallback matches on.

---

## 6. Deciding (`src/engine/`)

### Priority tiers

Every process gets a 0–100 priority (higher = sacrifice sooner), resolved by
`config.priority_for(name, exe_basename)`:

1. First `[[apps]]` regex whose pattern matches the process name wins.
2. Else, the `.desktop` category index keyed by `exe_basename`.
3. Else, the default (`[defaults] priority`, 50).

| Range | Tier | Treatment |
|-------|------|-----------|
| 0–19 | CRITICAL / SYSTEM | **never touched** (hard rule) — compositor, audio, session core |
| 20–39 | HIGH | last resort only (IDEs, DBs, video calls) |
| 40–59 | NORMAL | standard apps |
| 60–79 | LOW | background services — frozen/checkpointed early |
| 80–100 | EXPENDABLE | killed first (renderer tabs, AI inference) |

### `plan()` algorithm

1. If `Normal`, return no decisions.
2. Compute the **RAM deficit** ($D$):
   $$D = \text{Target}_{\text{avail}} - \text{MemAvailable}$$
   $$\text{Target}_{\text{avail}} = 0.15 \cdot \text{RAM}_{\text{total}}$$
   If $D \le 0$, there is no deficit and no action is taken.
3. Build candidate list: processes using **> 10 MB** (RSS+swap), each tagged with
   its priority. Sort least-important first (priority desc, then RSS desc, then
   oom_score desc).
4. Walk candidates until the deficit is covered:
   - **Hard rule 1:** skip priority ≤ 19 (system/critical tier).
   - **Hard rule 2:** skip anything matched by a `[[protect]]` entry.
   - Choose an action via `decide_action(level, prio, swap_ratio, checkpoint_override)`.
   - **Deficit accounting:** a *Freeze* frees no RAM directly (SIGSTOP only stops
     further allocation; reclaim is the kernel's to do later), so it does **not**
     reduce the deficit — otherwise mgd would stop short believing memory was
     freed. Terminate/Kill/Checkpoint credit the full RSS; the next 5 s cycle
     re-measures, so any lag self-corrects.

### `decide_action` matrix

| Level \ tier | prio ≥ 80 (expendable) | prio 60–79 (low) | prio 20–59 (normal/high) |
|---|---|---|---|
| **Elevated** | Freeze | Freeze | — |
| **High** | Terminate | Freeze | — |
| **Critical** | Terminate¹ | Checkpoint (60–74) / Terminate (75–79)¹ | Checkpoint¹ |
| **Emergency** | Kill | Kill | Kill |

¹ At Critical, special cases apply in order:
- **Per-process `checkpoint` override** (config) wins: `true` → Checkpoint
  when available, otherwise no action;
  `false` → Kill if mostly-swapped else Terminate.
- Else if **`swap_ratio > 0.5` AND `prio >= 60`** (expendable + already mostly in swap)
  → Kill (checkpointing on-disk-already data is pointless). Protected processes
  (`prio < 60`) with high swap ratio fall through to Checkpoint below.
- Else if **`prio >= 75`** → Terminate.
- Else (real RAM) → Checkpoint to preserve state, or no action
  if checkpointing is unavailable. Failure or missing privileges never authorize
  a destructive replacement for a checkpoint decision.

### Actions (`Action` enum)

- **Freeze** — SIGSTOP. Instantly reversible (SIGCONT). Stops the bleeding.
- **Checkpoint** — CRIU dump to disk, then SIGKILL. Reversible via restore.
- **Terminate** — SIGTERM, 5 s grace, then SIGKILL. Not reversible.
- **Kill** — SIGKILL now. Last resort.

### Restore safety (`health.rs`)

`HealthBaseline` tracks a rolling baseline of available RAM during healthy (Normal pressure) periods using an Exponential Moving Average (EMA) with $\alpha = 0.05$:
$$B_t = \alpha \cdot \text{MemAvailable}_t + (1 - \alpha) \cdot B_{t-1}$$

To decide if it is safe to restore a checkpointed process, `safe_to_restore` verifies:
$$\text{MemAvailable} - \text{RSS}_{\text{process}} > 0.85 \cdot B_t$$

If the baseline has fewer than 10 samples, it falls back to a conservative threshold:
$$\text{MemAvailable} - \text{RSS}_{\text{process}} > 0.10 \cdot \text{RAM}_{\text{total}}$$

This prevents recovery actions from immediately re-triggering pressure.

Resuming a frozen process (SIGCONT) uses an absolute need instead: `MemAvailable` above `target_available_pct` plus 5 points of total RAM. It may start at Normal, or at exactly Elevated after 6 consecutive cycles with a calm score (`RESUME_CALM_CYCLES`), and never at High or above.

---

## 7. Acting (`src/executor/`)

| Module | Responsibility |
|--------|----------------|
| `freezer.rs` | `freeze`/`unfreeze` (SIGSTOP/SIGCONT), plus `*_checked` variants |
| `killer.rs` | `terminate` (SIGTERM → 5 s wait → SIGKILL), `kill` (SIGKILL) |
| `checkpoint.rs` | CRIU dump/restore; absolute-path criu resolution |
| `registry.rs` | `FrozenRegistry`, `CheckpointRegistry` (persisted state) |
| `mod.rs` | `OpResult`, `read_start_time()` |

### PID-recycle safety (a recurring theme)

A PID can be reused by a different process between when mgd records it and when it
acts. Every state-changing op guards against this by capturing the process
**start_time** (field 22 of `/proc/<pid>/stat`) at record time and re-checking it
before acting:

- `freeze_checked` / `unfreeze_checked` abort (or no-op) if start_time changed.
- `killer::terminate` treats a start_time change during the grace window as
  "original already exited — success".
- `FrozenRegistry.add()` captures start_time; the maintenance reaper re-checks it
  after its 60 s idle sample.

### Registries

Both are **persisted to disk** in `~/.local/share/mgd/state/*.json`. A daemon restart restores the registry state so previously frozen processes can still be unfrozen and checkpointed processes restored. `cleanup_orphaned_snapshots()` is run at startup to remove any snapshot directories on disk that are not tracked in the recovered `CheckpointRegistry`.
`CheckpointRegistry` tracks a per-entry restore-attempt count; after
`MAX_RESTORE_ATTEMPTS = 3` the snapshot is abandoned and removed.

### CRIU specifics

Checkpoint/restore is mediated by the `mgd-checkpoint` wrapper binary (see §9).
`checkpoint.rs` resolves `mgd-checkpoint` by absolute path (`/usr/local/bin/mgd-checkpoint`,
then `~/.local/bin/mgd-checkpoint`), then execs:

Dump: `mgd-checkpoint dump <pid> <images-dir>` → wrapper validates and execs
`criu dump --tree <pid> --images-dir <dir> --shell-job --leave-stopped --ext-unix-sk
--tcp-established --file-locks`. SIGKILL on success. Snapshots live in
`~/.local/share/mgd/snapshots/<pid>_<name>/`.

Restore: `mgd-checkpoint restore <images-dir>` → wrapper execs
`criu restore --images-dir <dir> --shell-job --restore-detached`.

If CRIU fails, the executor records `CHECKPOINT_FAIL`, registers no snapshot and
does not count a successful destructive action or invoke a terminate/kill fallback.
A **per-binary failure cache** (`mark_binary_failed` / `is_checkpoint_eligible`)
excludes that binary from further dumps in the same daemon session. At Critical
pressure, candidates that would have been checkpointed are skipped when checkpointing
is unavailable, including after a dump failure or a global privilege failure.
Independent termination policies (explicit `checkpoint=false`, expendable workloads,
Emergency pressure, maintenance and plugins) still exist; this change is not a global
ban on termination.

Before starting the helper, the executor records the source and observed descendants'
identities and stop states, holding pidfds for safe signalling. Failure to obtain this
rollback information aborts the attempt before CRIU. After a failed helper invocation,
it attempts to resume observed tasks left stopped, excluding tasks already stopped
before the attempt. Recovery errors are appended to the checkpoint error. The final
root SIGKILL after a successful dump also uses its pidfd.

This is best-effort recovery of the tree observed before the dump: concurrent forks,
external stop requests, and a crash of mgd itself still require the broader lifecycle
coordination and independent supervisor. It is not a transactional snapshot engine or
a guarantee that a successful CRIU dump is restorable. See §9 and
`PRIVILEGE_DESIGN.md` §3.

---

## 8. Non-destructive Reclaim (System-level & Early Process Reclaim)

These act on the *system* or specific *background processes* before `plan()`, freeing RAM or pushing memory to swap/zram without destroying application state, reducing the need for destructive evictions.

### zram compaction (`monitor/zram.rs`, inline pre-action, Elevated+)

zram's allocator fragments over time — freed slots aren't coalesced, so the pool
holds more RAM than its live data needs. Writing `1` to
`/sys/block/zramN/compact` repacks live objects and releases empty pages.
~100 ms, no process touched. Gated on `used_mb ≥ min_used_mb`. Needs the sysfs
group-write grant (see §9); `EACCES` ⇒ logged once, disabled for the session.

### page-cache drop (`monitor/cache.rs`, own thread, High+)

Under pressure the kernel often evicts app pages to swap while keeping file cache
(build artifacts, `node_modules`, browser cache) that won't be re-read until the
next build. `posix_fadvise(POSIX_FADV_DONTNEED)` on configured directory trees
drops that cache. Surgical (only listed trees, never global `drop_caches`),
unprivileged (own files), non-destructive (clean pages drop immediately; dirty
pages are written back first). Hand-rolled `~` + single-`*`-per-segment glob
(no glob dependency). Bounded: `MAX_DEPTH = 8`, a **global** `MAX_FILES = 50_000`
budget across all patterns, symlinks skipped (so the walk can't escape the tree).
Cooldown-gated so a sustained High spell doesn't re-walk every 5 s.

### early background process cgroup reclaim (`evictor/`, through the reclaim worker, Elevated)

To proactively free RAM before pressure escalates, `mgd` implements early background cgroup reclaim. When pressure is `Elevated`, it selects up to 3 background processes that:
- Have a priority $\in [50, 59]$ — the "normal background" tier only. Processes with
  priority $\ge 60$ are handled exclusively by `plan()` → `Action::Freeze` +
  post-freeze reclaim (see below), which reclaims 100% RSS after SIGSTOP with no
  re-fault risk.
- Have an RSS $> 20$ MB.
- Are not the currently active foreground process (reported by plugins).

It requests $50\%$ of their RSS; the reclaim worker writes the target bytes to their cgroup's `memory.reclaim` node (e.g., `/sys/fs/cgroup/user.slice/.../memory.reclaim`). Since the cgroup file hierarchy under the user's slice is owned by the user, this is fully unprivileged and does not require elevated privileges (`CAP_SYS_ADMIN`). A $30$ s cooldown is enforced between runs.

### post-freeze cgroup reclaim (`evictor/`, through the reclaim worker, Elevated+)

After a successful `Action::Freeze` (SIGSTOP confirmed), the evictor requests a
reclaim of 100% of the process's RSS from its cgroup (`FREEZE_RECLAIM` log event).
The process is immobile (SIGSTOP), so there is no risk of re-faulting the pushed pages.
This is strictly better than pre-freeze reclaim: pages are pushed while the process
cannot touch them. Applies to all pressure-triggered Freeze decisions (prio ≥ 60);
does **not** apply to idle-freeze (`IDLE_FREEZE`), which has its own separate path.

### idle background process cgroup reclaim (`evictor/`, Normal pressure only)

At Normal pressure, `check_idle_process_reclaim()` identifies background processes that:
- Are not the active foreground process (reported by plugins via `ActiveWindow`).
- Have priority ≥ 50 and RSS ≥ `idle_reclaim_rss_min_mb` (default 50 MB).
- Have been continuously in the background for ≥ `idle_sec` (default 180 s).

It requests a reclaim of `reclaim_pct`% of their RSS (default 20%) from their cgroup.
It stops when swap occupancy exceeds `max_swap_occupancy_pct` (default 60%), and always
from 80%, a fixed limit shared by every `memory.reclaim` request, whatever the setting:
pushing more into an already-full swap would be counterproductive. It also needs at least
1.5 GB of free swap, when swap exists. A global cooldown of
`global_cooldown_sec` (default 30 s) prevents back-to-back sweeps. Fully unprivileged.
Gated by `[idle_reclaim] enabled` (on by default).

### proactive swap reclaim (`maintenance.rs`, maintenance thread)

The headline fix for the MGLRU lazy-swap-in problem. Cycles the zram swap device
(`swapoff`/`swapon`) to pull all compressed pages back into RAM, then lets MGLRU
recompress cold pages naturally via `swapon`. Blocks, so it runs on the maintenance
thread. **Privileged** (`CAP_SYS_ADMIN`) — carried by the `mgd-zram-reclaim`
helper (see §9), **off by default**. All policy gates live in the unprivileged daemon.

**Two trigger paths:**

1. **Calm path (normal cadence):** maintenance wakes every 60 s (condvar timeout),
   checks all gates below, fires if conditions are met.

2. **Kill-triggered path:** when the evictor dispatches ≥1 Kill/Terminate/Checkpoint
   in a cycle, it signals `reclaim_wake` (condvar) immediately. The maintenance thread
   wakes early and attempts `check_proactive_reclaim` regardless of the calm gate —
   the kills just freed RAM + zram slots, creating the headroom the OOM gate needs.
   The OOM headroom gate still runs (protects against OOM); only the `calm` guard is
   bypassed for this path.

**Gates (both paths check these):**
- cooldown elapsed (`reclaim_cooldown_min`, default 10 min)
- `zram_used ≥ min_zram_used_mb` (default 2048)
- **OOM headroom gate (critical):** Restricts swap reclaim unless:
  $$\text{MemAvailable} > \text{Footprint}_{\text{decompressed}} \cdot m_{\text{headroom}}$$
  where $m_{\text{headroom}} = 1.5$ (default) and $\text{Footprint}_{\text{decompressed}}$ is the sum of `orig_data_size` (field 0 of `/sys/block/zramN/mm_stat`) across all zram devices. Because zram stores compressed pages that expand 2–3× on decompression, this gate prevents the reclaim operation itself from triggering a system OOM.

**Why this solves the mutual-exclusion problem:** the classic failure mode was
`avail > footprint × 1.5` being impossible to satisfy under pressure (the exact
moment reclaim is needed). By killing expendable processes first — which frees their
zram slots without decompressing — the gate can pass immediately after eviction.

---

## 8.5 `memory.max` cgroup caps (`throttle.rs` / `evictor/`, High+ pressure)

At High+ pressure, `MemCapManager` writes `memory.max` to expendable background cgroups (priority ≥ 60, not foreground) that have been continuously in the background for ≥ 10 s. The cap is set to `current_RSS + 512 MB` — generous enough to avoid intra-cgroup OOM while preventing unbounded further growth. The kernel then reclaims from those cgroups first under further pressure.

Caps are **restored to `max` (unlimited)** when:
- Pressure drops below High (every cycle).
- The process becomes the active foreground window.
- The daemon shuts down.

This is fully unprivileged: `memory.max` under `user.slice` is user-writable when systemd delegates the cgroup subtree. Writes that fail (EPERM) are silently skipped — the cgroup simply isn't capped that cycle.

---

## 8.6 CPU throttling / App Nap (`evictor/`, per-cycle)

Background processes that have been out of the foreground for ≥ 10 s (debounce) have their
cgroup CPU weight reduced via `cpu.weight` and `cpu.max`. `ThrottledState` is a two-tier
enum (Light / Heavy) mapped by priority tier and background duration. Hard rules:

- The active foreground cgroup (from `ACTIVE_FOREGROUND_PID`) is restored to full CPU
  weight instantly whenever the active window changes.
- Priority < 60 processes are never throttled (IDEs, DBs — low-priority but interactive).
- All throttled cgroups are restored on daemon shutdown.

This is unprivileged: `cpu.weight` and `cpu.max` under `user.slice` are user-writable.
The evictor reads the active foreground PID from `plugin_server::get_active_foreground_pid()`
(updated by DE plugins via `PluginMessage::ActiveWindow`).

---

## 8.7 Emergency hibernate (`evictor/`, opt-in)

Last-resort fallback when pressure stays at Emergency level beyond a configurable threshold. Disabled by default (`hibernate_after_sec = 0`). When enabled, a one-shot `systemctl hibernate` is triggered after N seconds of sustained Emergency. The timer resets when pressure drops below Emergency. Only fires once per daemon run.

Configure in `priorities.toml`:
```toml
[emergency]
hibernate_after_sec = 120   # 0 = disabled
```

Requires a working hibernate setup (swap space ≥ RAM). If hibernate is unreliable on the platform, leave this at 0 — the existing Emergency kill path is sufficient.

---

## 8.8 Plugins (`mgd-kde`, `mgd-gpu-intel`, etc.)

Historically, environment-specific watchers lived inside `mgd`. They are now decoupled into
standalone plugin processes. `plugin_server::init_plugins()` (called at daemon startup)
auto-detects and spawns the right binaries:
- **DE detection**: reads `$XDG_CURRENT_DESKTOP` → spawns `mgd-kde`, `mgd-gnome`, or `mgd-cosmic`.
- **GPU detection**: reads `/sys/class/drm/*/device/driver` symlinks → `i915`/`xe` spawns
  `mgd-gpu-intel`; `amdgpu` spawns `mgd-gpu-amd`.

Active plugins:
- **`mgd-kde`**: Handles restarting the KDE `plasmashell` on GPU leaks, and reaping
  `plasma-discover` on CPU idle. Reports active window PID via `ActiveWindow` by loading
  a KWin script with busctl. A PID-only D-Bus callback from the verified KWin
  owner reports initial focus and changes. On focus change the evictor immediately
  unfreezes that process if frozen, and `MemCapManager`/`ThrottleManager` restore it to full
  CPU and memory limits.
- **`mgd-gpu-intel`** / **`mgd-gpu-amd`**: Scan `/proc/<pid>/fdinfo/` every 5 s to account
  for UMA graphics memory. Parse `drm-resident-*`, `drm-shared-*`, `drm-total-*`,
  `drm-purgeable-*` fields in one pass via `mgd_common::gpu::get_process_gpu_stats()`
  (region-suffix-agnostic: works for i915 `system0` and xe `smem`/`lmem`). Send four
  `Observation` metrics per PID (`GpuResidentKb`, `GpuSharedKb`, `GpuTotalKb`,
  `GpuPurgeableKb`) via shared `send_gpu_stats()` helper. Core upserts into
  `plugin_server::GPU_CACHE` (`SingleProcessGpuMemory`, 30 s TTL). `mgd-gpu-intel`
  auto-spawned for `i915`/`xe`; `mgd-gpu-amd` for `amdgpu`.

Plugins observe the system and send `PluginMessage` to core; core routes via
`plugin_server::serve_plugin_connection()`. Core broadcasts `CoreMessage::PressureChanged`
each evictor cycle so plugins can adapt their polling rate.

---

## 8.9 Spike mode — proactive headroom manager (`spike_mode.rs`, evictor thread)

Build tools and container runtimes exhibit **oscillating memory usage**: each
compilation unit or layer operation allocs several GB, links/writes, then frees —
only for the next unit to alloc more. The pattern is `alloc 4 GB → free → alloc
5 GB → free → alloc 6 GB`, with each peak higher than the last as the build
progresses. Docker image builds, `cargo build --workspace`, `cmake && make -j`,
`gradle build` all follow this shape.

Heavy desktop apps (JetBrains IDEs, Blender, Qt Creator) are a different case:
they spike once on startup (class loading, JIT warmup, asset streaming) then
stabilise at a high-but-steady RSS plateau. They are **not** oscillators. Spike
mode's startup discrimination (the OBSERVING → TRACKING gate) keeps them in
OBSERVING indefinitely — which is the correct behaviour. The only case where
spike mode acts on an IDE is if it later exhibits genuine oscillation (e.g.,
repeated large project reindex cycles), which is uncommon.

The reactive evictor waits for PSI to rise; for build tools, by the time PSI
registers the next peak is already in flight and the system is already scrambling.

Spike mode flips this: detect oscillating-memory processes by _behaviour_, track
their peak within a 2-minute rolling window, and **proactively freeze background
processes before the next peak hits** — even when current PSI is Normal.

### Detection (behavioral, not name-based)

Every evictor cycle, `SpikeTracker::update_impl()` checks all live user processes:

1. **Growth signal**: `rss_delta > growth_threshold_kb` (default 100 MB) since
   last cycle — catches a compiler linking a large binary in one shot.
2. **Major-fault signal**: `majflt_delta > majflt_threshold` (default 500) since
   last cycle — catches demand-paging a large working set that was swapped out.

A process is **registered as a candidate** if either signal fires AND
`rss_kb ≥ min_rss_kb` (default 512 MB). Name patterns in `[spike_mode] include`
force registration regardless of size/signals; `exclude` suppresses it.

### Startup discrimination (OBSERVING → TRACKING)

IDEs spike monotonically on startup — loading class files, warming JIT — which
looks like a spike but is not an oscillation. Spike mode tracks two flags:

- **`has_peaked`**: `rss_max > initial_rss + growth_threshold_kb`. Set once the
  process has grown meaningfully above its pre-registration baseline.
- **`has_oscillated`**: `current_rss < rss_max × oscillation_drop_factor` (default
  0.90). Set once the process has dropped ≥ 10% from its peak (genuine valley).

A process only transitions from **OBSERVING** → **TRACKING** (and actions begin)
when both flags are set _and_ `≥ min_samples` (default 6, i.e. ≥ 30 s) have been
collected. Monotonic startup growth never reaches TRACKING.

### Rolling window

Each tracked process keeps a `VecDeque<RssSample>` with samples older than
`window_sec` (default 120 s) evicted every cycle. `rss_max_kb` is recomputed from
the surviving window — so a peak that happened >2 min ago no longer inflates the
required headroom.

### Decisions (returned as `Vec<SpikeDecision>`)

`update()` returns decisions; the evictor executes them **before** the Normal-pressure
`continue` guard, so spike actions fire every cycle regardless of PSI:

| Decision | Trigger | Action |
|----------|---------|--------|
| `FreezeForHeadroom { needed_kb }` | `available_kb < sum(rss_max) × headroom_factor` | Freeze background procs (prio ≥ 60) highest-priority first until `needed_kb` covered |
| `ThrottleSpike { spike_pid, cgroup_path }` | `cpu_pct ≥ cpu_threshold_pct` (default 80%) and not foreground | Write `cpu.weight = throttled_cpu_weight` (default 20) to spike process's own cgroup |
| `RestoreThrottle { spike_pid, cgroup_path }` | `cpu_pct` drops below threshold | Restore `cpu.weight = 100` |

RAM decisions execute before CPU decisions. The freeze loop is **deficit-aware** —
it stops as soon as cumulative victim RSS covers `needed_kb`, preventing over-freezing.

### Victim tracking

Spike-frozen processes go into `SpikeTracker.victims`, _not_ `FrozenRegistry`.
They are excluded from the reactive evictor's `plan()` candidates (so their RSS
isn't double-counted) and from the normal process lists seen by maintenance.

**Deferred release**: victims are unfrozen only when _all_ tracked spike processes
exit — avoids releasing headroom mid-session when `cargo` and `rustc` are
both tracked.

### Spike process protection

Tracked spike PIDs (the build tool / IDE itself) are also excluded from `plan()`
so the reactive evictor cannot freeze or kill a process mid-build. Protection
applies from the moment the process is registered (cycle 1 of detection), before
the 30 s oscillation gate is reached.

### Configuration (`[spike_mode]` in `priorities.toml`)

```toml
[spike_mode]
enabled                  = false      # off by default
include                  = []         # name regexes that force tracking
exclude                  = []         # name regexes that suppress tracking (false-positive orchestrators)
victim_exclude           = []         # name regexes that protect from victim freeze (build workers)
window_sec               = 120        # rolling RSS window
headroom_factor          = 1.25       # required free RAM = rss_max × factor
min_rss_kb               = 524288     # 512 MB pre-filter
growth_threshold_kb      = 102400     # 100 MB growth signal threshold
majflt_threshold         = 500        # major-fault delta signal threshold
oscillation_drop_factor  = 0.90       # 10% drop from peak = genuine valley
min_samples              = 6          # samples before acting (~30 s)
cpu_threshold_pct        = 80.0       # CPU % that triggers ThrottleSpike
throttled_cpu_weight     = 20         # cpu.weight applied to throttled spike
max_victim_freeze_sec    = 0          # 0 = unlimited; future safety valve
```

`exclude` and `victim_exclude` serve distinct roles:

| Field | Scope | Use case |
|---|---|---|
| `exclude` | Tracking only | Suppress false-positive orchestrators (e.g. `firefox`) |
| `victim_exclude` | Victim selection only | Protect build workers (`rustc`, `cc`, `ld`) spawned by tracked orchestrators |

A process in `victim_exclude` can still be tracked as a spike orchestrator. A process in `exclude` is invisible to spike mode entirely.

### `mgctl spike-status`

```
$ mgctl spike-status
OK spike candidates:
  pid=12345   name=cargo                 phase=tracking   rss_max=4198MB samples=14 cpu_throttled=false
frozen victims:
  pid=9876    name=firefox               frozen_for_spike=12345
```

---

## 8.10 Process leak guard — process-family fork/leak detector (`leak_guard.rs`, evictor thread)

Where spike mode tracks one PID's RSS oscillation, `leak_guard` tracks a
*process family*: a group of live processes sharing the exact same
`/proc/PID/cmdline`, grouped this way instead of by `exe_basename` because
basename alone is too coarse (every python-based daemon on the box would
collapse into one bucket). The failure mode it catches: a supervisor that
forks a fresh worker instead of reusing one persistent connection, and never
reaps the old ones — count only ever grows, never shrinks.

Every evictor cycle, before the Normal-pressure `continue` (same placement
rationale as spike mode — this must catch the leak *before* pressure ever
builds, not after): candidates are filtered to exclude priority ≤19 and
`[[protect]]`-matched processes (never candidates, same hard rule as
`plan()`), grouped by cmdline, and any group at or above `min_group_count`
gets a count sample pushed into a rolling `window_sec` window. A group is
flagged "leaking" once four things are simultaneously true: enough samples
collected (`min_samples`), the count has never decreased within the window,
it has grown by at least `growth_over_window` since the window's oldest
sample, and total group RSS clears `min_group_rss_kb`. A shrink anywhere in
the window clears the flag — this is what protects legitimately elastic
multi-process apps (browsers, IDE worker pools) that grow *and* shrink on
their own, as opposed to a leak that only ever grows.

On a leaking group, all members except the `keep_newest` highest-PID
instances (Linux allocates PIDs monotonically within a session, so highest
PID ≈ most recently spawned — this avoids a real `/proc/PID/stat` read
inside otherwise-pure decision logic, matching how spike mode's own
`update()` stays free of I/O) get `SIGTERM`'d via `killer::sigterm_verified`, and the
group enters a `cooldown_sec` cooldown so the async terminate doesn't cause
a redundant re-fire before the kill visibly lands.

### Configuration (`[process_leak_guard]` in `priorities.toml`)

```toml
[process_leak_guard]
enabled              = false     # off by default
exclude              = []        # name/exe_basename regexes — never tracked at all
window_sec           = 600       # rolling count-growth window
min_group_count      = 8         # floor before a group is even tracked
min_group_rss_kb     = 256000    # 250 MB combined — floor so tiny groups never trigger
growth_over_window   = 5         # must grow by at least this many instances within window_sec
min_samples          = 4         # observations required before a verdict
keep_newest          = 1         # spare this many most-recently-spawned instances
cooldown_sec         = 180       # wait this long after acting before re-evaluating the group
```

### `mgctl leak-status`

```
$ mgctl leak-status
OK tracked process groups:
  name=chroma-mcp             count=42   total_rss=6120MB leaking=true
```

---

## 9. Privilege model (summary)

Full treatment in [`PRIVILEGE_DESIGN.md`](PRIVILEGE_DESIGN.md). The core
constraint: mgd is a systemd **`--user`** service, so `AmbientCapabilities=`
**does not work** — the user manager has no privilege to hand out. Privilege must
therefore live **on a file on disk** (a `setcap` binary or a sysfs/device grant),
which is honored regardless of who launches the process.

| Operation | Carrier | Capability | Default |
|-----------|---------|-----------|---------|
| zram compact | none (tmpfiles sysfs grant on `compact` node) | none | on |
| swap reclaim | `mgd-zram-reclaim` (3rd binary) | `CAP_SYS_ADMIN` | **off** |
| CRIU dump/restore | `mgd-checkpoint` wrapper → execs capped `criu` | `CAP_CHECKPOINT_RESTORE` + `CAP_SYS_PTRACE` (+`CAP_NET_ADMIN` for live TCP) | on if criu present |
| PSI trigger | `mgd-psi-trigger` — arms highest writable cgroup PSI file | `cap_perfmon+ep` (compat; not needed on kernel 7.x) | on if installed |

Principles: narrowest capability never root; smallest carrier (prefer a sysfs
grant over a binary, a fixed-function binary over a flexible one); **policy stays
in the unprivileged daemon**, the carrier is dumb; group-gated execution
(`root:mgd 0750`); opt-in with graceful degradation.

### `mgd-zram-reclaim` (the one custom privileged binary)

Self-contained, libc-only, **no argv, no env, no subprocess**. It:
- validates every target is a canonical `/dev/zram<N>` device (never a disk
  partition or a `zram-`named swapfile);
- **self-enforces the OOM floor** before any `swapoff` (reads `MemAvailable` +
  decompressed footprint from world-readable nodes and refuses if RAM wouldn't
  fit the pages) — because the binary is group-executable, this safety property
  cannot rely on the daemon being the caller;
- blocks SIGINT/TERM/HUP/QUIT across each `swapoff`→`swapon` pair (with retry) so
  an interrupt can never strand the system with swap off;
- restores each device's original priority;
- uses **distinct exit codes** (0 ok / 1 transient / 2 EPERM-uncapped / 3
  refused-unsafe / 4 no-meminfo) so the daemon can tell "uncapped" (disable for
  session) from "transient" (retry).

### `mgd-checkpoint` (CRIU validating wrapper)

`criu` is already its own external binary, so caps could go directly on it (Option A).
Instead, `mgd-checkpoint` (`mgd-checkpoint/src/main.rs`) is a thin validating wrapper
(Option B) that mgd execs in place of criu directly. It:
- Accepts only `dump <pid> <images-dir>` or `restore <images-dir>` — no other argv.
- Validates caller owns the target PID (`/proc/<pid>` uid check), the process lives in
  `user.slice` (cgroup path check), and the images dir exists under the caller's home.
- Raises ambient capabilities (`CAP_CHECKPOINT_RESTORE`, `CAP_SYS_PTRACE`,
  `CAP_NET_ADMIN`) onto the inheritable set so they are inherited by the child `criu`
  process, then execs criu with `env_clear()`.
- Exit codes: 0 = ok, 1 = bad args, 2 = security validation failed, 3 = criu failed.

This keeps the caps off the `criu` binary itself and adds a security validation layer
even in the single-user desktop case.

---

## 10. Configuration (`src/config/`)

Hot-reloadable TOML behind `Arc<RwLock<CompiledConfig>>`. Load order:
`~/.config/mgd/priorities.toml` → `/etc/mgd/priorities.toml` → the built-in
`config/priorities.toml` (embedded via `include_str!`). A startup error logs a fallback to built-in observation. An invalid
reload preserves the running configuration. The shared resolver in
`mgd-common/src/settings.rs` applies calibration and builds a redacted snapshot.
The read-only `config-effective` and `config-app` IPC commands return the loaded
values and matched rules. Static conflict analysis stays in mgctl. KDE receives
the validated watcher settings on connection and after successful replacement.
See [configuration precedence and migration](CONFIGURATION.md).

Each tunable section follows the **config triple** pattern:
1. a raw `#[derive(Deserialize)]` struct with `#[serde(default = "...")]` fns,
2. public fields on `CompiledConfig` (with minutes→seconds conversion at compile
   time),
3. a default block in `config/priorities.toml`.

Sections: `[policy]` (`mode = "observe" | "apply"`), `[defaults]`, `[[apps]]` (priority regexes + per-app `checkpoint`
override), `[[protect]]` (never-touch regexes), `[category_priorities]`
(`.desktop` fallback), `[zram]`, `[reclaim]`, `[cache_drop]`, `[psi]` (pressure-tier
boundaries, validated as a set), `[idle_reclaim]` (idle background cgroup reclaim
— `enabled`, `idle_sec`, `rss_min_mb`, `reclaim_pct`, `global_cooldown_sec`,
`max_swap_occupancy_pct`), `[thresholds]` (`target_available_pct` — explicit override
above the active calibration file and RAM-scaling defaults), `[emergency]`
(`hibernate_after_sec` — seconds of sustained Emergency before triggering
`systemctl hibernate`; 0 = disabled, default).

Reload is triggered by SIGHUP or `mgctl reload`. A policy mode or log retention change rejects the entire
reload and retains the current configuration, so pending actions and plugin
approvals cannot cross a mode transition. SIGHUP is processed at the top of the
responder's next cycle. `.desktop` files are re-scanned on each load to rebuild the
`exe_basename → priority` index.

---

## 11. IPC & control (`src/ipc.rs`, `mgctl/src/main.rs`)

The daemon serves a newline-delimited request/response protocol on a Unix socket
at `$XDG_RUNTIME_DIR/mgd.sock` (fallback `/tmp/mgd-<uid>.sock`). Responses are
`OK <data>` / `ERR <msg>`. Connections are short-lived threads, capped at
`MAX_CONNECTIONS = 8`; a stale socket from a crash is detected and rebound.

`mgctl` is the client and splits cleanly into three categories:
- **socket commands** (daemon must be alive): `status` (pressure + swap + throttle counts), `list` (frozen/checkpointed processes with RSS), `freeze <pid|name>`, `restore <pid|name>`, `info <pid|name>` (process detail), `ps` (all live processes with priority + CPU%), `events` (recent daemon action history), `kill <pid|name>`, `watch` (live 2-second dashboard), `unfreeze <pid|name>`, `reload`.
- **lifecycle commands** (wrap `systemctl --user` / `journalctl --user`, work
  even when the daemon is down): `restart`, `start`, `stop`, `service` (systemd unit state), `logs [-f]`.
- **standalone utility commands**: `doctor` (environment + feature report) and `calibrate` (derive per-machine PSI thresholds).

`status` is the daemon's live view (pressure, frozen counts); `service` is the
systemd unit view (active state, PID, uptime, memory) — deliberately distinct.

---

## 12. Logging (`mgd-common/src/logger.rs`)

One session log file per run at `~/memlogs/mgd_<YYYY-MM-DD_HH-MM-SS>.log` (local
time), shared via `Arc<Logger>` (so rotation runs once, not per-thread). `LogEntry { action, pid, name, rss_mb,
result }` is the structured line format. Rotation keeps the newest `log_keep`
files (default 10; 0 = unlimited). Actions seen in logs: `FREEZE`, `UNFREEZE`,
`TERMINATE`, `KILL`, `CHECKPOINT`, `RESTORE`/`RESTORE_FAIL`/`RESTORE_ABANDON`,
`ZRAM`, `RECLAIM`, `CACHE`, `REAP`, `RESTART`, `EARLY_RECLAIM`.

---

## 13. Data sources at a glance

Everything mgd senses comes from procfs/sysfs — no kernel module, no BPF:

| Path | Used for |
|------|----------|
| `/sys/fs/cgroup/.../memory.pressure` | PSI pressure levels (read) and kernel trigger arming (write, cgroup-first; `/proc/pressure/memory` triggers broken on kernel 7.x) |
| `/proc/meminfo` | available/total RAM, swap usage |
| `/proc/<pid>/status` | name, VmRSS, VmSwap |
| `/proc/<pid>/stat` | start_time (recycle guard), utime+stime (idle) |
| `/proc/<pid>/oom_score` | tiebreak in candidate sort |
| `/proc/<pid>/exe` | untruncated basename for `.desktop` lookup |
| `/proc/<pid>/cgroup` | user-session scoping |
| `/proc/<pid>/fdinfo/*` | per-process GPU residency (DRM) |
| `/proc/vmstat` | cumulative `pswpin`/`pswpout` page counters → swap I/O rate for pressure score |
| `/proc/swaps` | zram device discovery |
| `/sys/block/zramN/mm_stat` | compressed + decompressed pool size |
| `/sys/block/zramN/compact` | trigger compaction (privileged write) |
| `/sys/fs/cgroup/.../memory.reclaim` | trigger proactive cgroup memory reclaim (user write) |
| `/sys/fs/cgroup/.../memory.max` | cap background cgroup memory growth at High+ pressure (user write) |
| `/sys/fs/cgroup/.../cpu.weight` | CPU weight throttling for background cgroups (user write) |
| `/sys/fs/cgroup/.../cpu.max` | CPU quota throttling for expendable background cgroups (user write) |

---

## 14. Failure & degradation behavior

| Situation | Behavior |
|-----------|----------|
| PSI read error | treat as "not calm"; skip the cycle |
| config parse error | log startup fallback or reject reload |
| missing capability/grant | log once, disable that feature for the session, continue |
| criu/helper missing or unprivileged | no destructive fallback: checkpointing disabled, checkpoint candidates skipped; privilege errors log the setcap command |
| checkpoint dump fails | log `CHECKPOINT_FAIL`, preserve the process, skip that binary for the rest of the session |
| restore fails 3× | abandon snapshot, remove dir, log |
| PID recycled | abort the op (or treat as success if target already gone) |
| daemon restart | registry state recovered from disk; orphaned snapshots cleaned at startup |
| shutdown (SIGTERM) | unfreeze sweep before exit |

The invariant throughout: **no single failure aborts the daemon** — it logs and
keeps managing pressure.

---

## 15. Tested platform

Fedora 45 · kernel 7.3.11 · HP Spectre x360 · i7-13700H · 16 GB · Intel Iris Xe ·
KDE Plasma 6 Wayland. Logic (decision matrix, deficit math, parsing, glob,
headroom gate, path resolution) is covered by unit tests that run without root or
real processes; privileged round-trips (swap reclaim, CRIU without root) require
the opt-in grants and are verified manually.

## MGD 2.0 data and control boundaries

The responder shares its existing process, memory, PSI and VM counter snapshots
with [behavior](BEHAVIOR.md). A bounded worker owns cgroup sampling and profiles.
The existing foreground plugin provides a hint. Spike Mode, Leak Guard, GPU
scoring, ZRAM actions, passive calibration, emergency handling and recovery
retain their own gates. Only idle and Elevated reclaim consult the optional
assist budget. All memory.reclaim callers share instrumentation. A kernel
acceptance records a request. Delayed observations determine the outcome.

Behavior IPC returns sanitized application IDs, process generations checked on
inspection, aggregate usage and a short intervention history. The daemon has no
AI dependency. The offline client and the separately resolved provider client
compile the same mgctl source. Both use the shared TOML model, desktop scanner
and [discovery](APPLICATION_DISCOVERY.md). Only the optional manifest enables
the ai-bridge client. Recommendations pass through the same local validator
and [transaction](BACKUP_AND_RECOVERY.md). The daemon acknowledges the digest
only after loader validation, compilation, calibration overlay and successful
replacement within the current policy mode.
