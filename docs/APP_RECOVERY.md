# Foreground application recovery (2.1)

Compiled, unit/integration-tested and lifecycle-tested in isolation (debug and release). Not yet run against a live desktop session.

## What it does

On a window-focus event MGD resolves the window process into an **application group** and makes one authoritative foreground state:

- The verified window (pid + start time) and its group members are **protected** from automatic freeze, kill (SIGTERM path, Discover kill approval), reclaim, idle-kill, leak termination, memory caps and CPU throttling, **below Critical pressure**. At Critical and above it can be terminated or killed, but it is never frozen.
- For the window in front, protection is wider than the group: every process of its dedicated unit, plus every verified descendant of the window in any cgroup (at most 32 levels). Resume on focus uses the same test. A desktop shell in front (`session.slice`, or a known shell executable) gets no such extension, since it is the parent of the applications it launched.
- Protection is published synchronously on the focus event. Until the member snapshot is refreshed, a candidate is verified on demand. Members are not refreshed at Critical and above, so freeze candidates are verified on demand there too.
- Group membership: same cgroup, same executable, verified parent chain. Inside a dedicated `*.scope`/`*.service` unit, distinct helper executables of the same root join. Shared scopes require exe equality at every hop. An unreadable ancestor is incomplete evidence, never a boundary. No per-application rules.
- Identical focus reports are coalesced. Provider loss clears every shield (grace included) and cancels work. A focus change cancels the previous recovery session (epoch check before every signal).
- The focused cgroup gets its CPU controls back immediately, but only values MGD wrote (ownership ledger); "nothing owned" is reported as such, not as a restore.

## Resume model

- One owner per freeze (`Owner`: Reactive / Idle / Manual / Spike victim / Legacy). Every resume takes an exclusive claim on `(pid, start, stop_id)`; a stale queue entry cannot resume a newer stop, and two threads cannot both SIGCONT the same stop.
- Manual freezes are never resumed automatically (focus, generic recovery, reassessment). The only exception is the documented shutdown rescue sweep. Legacy entries (no metadata) are resumable.
- When the application of a frozen process closes (its group root or its parent is verifiably gone), the process is resumed at once, without memory or pressure gate. Manual freezes, entries without that evidence and Spike victims (released by their own rules) are excluded.
- Spike victims resumed by foreground recovery are marked delivered; the spike tracker completes its record without a second SIGCONT (manual-release path).
- Ownership is committed with the stop in one durable write (`add_owned`); `mgctl freeze` rolls the stop back if persistence fails and refuses Spike victims.
- Spike victims left over from a previous run are adopted at startup.

## Memory gate and pacing

One shared pacer governs all automatic resumes (foreground, generic, reassessment). Hard limits are never overridden: published-or-raw pressure Critical+, unreadable PSI, unknown memory, swap >= 95 %, no headroom. Soft limits (`full avg10`, swap-in rate) defer, but one member per `starvation_sec` may resume; hard waits do not accrue starvation. Unknown swap-in rate limits the batch to 1. The focused window itself is the single exception to the gate (one process, resumed at once) but is charged to the pacer. Ordinary recovery is never skipped while a session runs; it passes the same gate (`generic_admit`). Prolonged automatic freezes are reassessed by an independent job under non-Normal, non-Critical pressure. Config reload cancels obsolete sessions: `enabled=false` stops group resumption and the CPU restore (the legacy instant window resume remains); `protect_group=false` removes protection and grace.

## Ownership across restart

`frozen.json` carries optional `meta` (owner, reason, cgroup, group, rss, attempts, state, `stop_id`). Legacy files load unchanged. Write-ahead ownership: the record is made durable BEFORE SIGSTOP (Reactive, Idle, Manual and Spike victims); a failed save means no stop, a failed stop rolls the record back, and a record consumed during the stop is undone. A crash can therefore leave a record for a running process (resuming it is a harmless SIGCONT) but never an unrecorded stopped one.

## Diagnostics

`mgctl recovery stats|history [N]|inspect PID [--json]`. Telemetry derives from outcomes (delivered / gone / replaced / failed / skipped kept apart), uses monotonic timing and a bounded history. `*_signal_ms` is SIGCONT acceptance; running/progress are same-generation `/proc` observations; application responsiveness is **not measured**. Swap-in/refault deltas are system-wide.

## Config

`[app_recovery]` in `priorities.toml` (commented template in `config/priorities.toml`): `enabled`, `protect_group`, `grace_sec`, `batch_size`, `pace_ms`, `working_set_pct`, `headroom_pct`, `max_swapin_mb_s`, `max_full_pct`, `starvation_sec`, `reassess_sec`, `history_len`.

## Known limitations

- `memory.reclaim` is re-validated at the write (directory identity, no new members, nothing protected, focused leaf excluded); a residual window of microseconds remains between that check and the write itself.
- All Spike victim release paths share one SIGCONT helper that honours foreground-recovery deliveries; a SIGCONT is idempotent, so a theoretical double delivery in a microsecond race is harmless.
- Leak Guard counts protected members; they are only exempt from termination.
- The working-set estimator (`working_set_pct` of freeze-time RSS) is a heuristic; its bounds are tested, its accuracy against real refault cost is not measured.
- Latency/overhead: `cargo test --release -p mgd overhead_harness -- --ignored --nocapture` prints synthetic costs. Real-desktop measurements are still pending.
