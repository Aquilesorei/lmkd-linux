# Behavioral intelligence

Merge this table once into `~/.config/mgd/priorities.toml`. Existing files
without it run in off mode. Use `mgctl validate` and `mgctl reload` on MGD 2.0.

```toml
[behavior]
mode = "observe"
retention_days = 90
max_apps = 512
```

| Mode | Effect |
|---|---|
| off | No behavioral worker on startup, sampling or new intervention tracking. Stored usage remains readable. |
| observe | Profile and aggregate locally. Existing decisions continue. |
| assist | Also veto or shrink discretionary idle and Elevated reclaim. |

`assist` can shrink or skip a `memory.reclaim` request (`behavior::budget`). It
never starts an action of its own.

The independent `[policy]` mode still determines whether writes may occur.
Behavior never authorizes freeze, kill, checkpoint, throttle or emergency
actions. Start in observe. Missing, reset or expired profiles leave the
existing request size in place. No additional daemon is required.

## Sampling and interpretation

The evictor submits at most 4,096 sanitized process records per scan, normally
about five seconds apart or on pressure events. A two-batch queue drops excess
work. A worker groups by cgroup path, verifies the directory inode and tracks
the foreground and largest groups, up to 16 in calm periods and 64 under
pressure. When oversubscribed, the first three quarters of slots prioritize
foreground and RSS. The last quarter rotates in path order every three
observations, giving each cohort time to build a profile. The top eight under pressure get two extra samples 500 ms apart.
Three monotonic samples bound each profile. A change of cgroup generation or
a gap over 15 seconds clears its baseline. A recommendation expires after 7 s.

System memory PSI uses MGD's session-preferred source. CPU and I/O use global
PSI. System counter deltas include directional swap pages, reclaim by source,
allocation stalls and compaction stalls where exported. Rates use pages per
second and PSI totals use microseconds. Local samples include memory.current,
swap, memory.stat, events, CPU usage, PSI and min/low/high/max/swap limits.
Hierarchy values are conservative extrema of readable ancestors. They do not
model sibling consumption. Unlimited limits appear as the maximum u64.
Missing keys and null results mean unknown.

The growth forecast uses the weakest of two adjacent slopes and 0.5 s and 4 s
exponential averages. A single allocation step counts as a burst. Recent
foreground activity, repeated CPU wakes, refaults, activations, major faults
and swap changes protect workloads. Contention is reported by resource.
Reclaim alongside reuse or swap indicates possible thrashing. Clean cache is
the minimum over three samples after subtracting dirty, writeback, mapped,
shared and unevictable bytes from inactive file memory. Overlap can reduce the
estimate to zero. Assist caps requests at one sixteenth of that estimate,
rounded down to 4 KiB. The kernel still selects pages.

## Feedback

With profiling enabled the responder takes a nonblocking snapshot from
the cgroup cache, then records the kernel result. A baseline older than six
seconds, sampled across one of MGD's own writes, or taken from a different
cgroup inode, is unavailable. Age is measured when the request starts, not after
the write returns. Every write is registered before it is issued, so a later
write to the same cgroup marks an earlier window as overlapping even when its
own feedback task was dropped. A single deadline worker handles up to 16 active
windows plus a 16-entry input queue. It samples around 500 ms and two seconds
after the write. Overflow increments the dropped count.

Idle, early, spike and post-freeze passes suppress duplicate cgroup writes
within each pass. Independent mechanisms can still act. Overlapping requests
on one target share a cumulative series and total requested bytes. The first
write anchors the series. Overlap excludes that series from outcome credit.
Reusing a baseline from a completed window also excludes credit. Only the
latest cumulative deltas count. The group totals in `behavior stats` cover
the last 128 records in memory.

`operation` reports kernel acceptance. `sustained_relief` describes a reduction
of at least 10% of requested bytes at both valid observation times. The
`outcome` also requires local proactive steal evidence for sustained credit.
`reason` explains confounding, missing counters, timing, local harm or rebound.
A conservative heuristic withholds sustained credit if proactive bytes exceed
twice the request plus 2 MiB. Such excess can reflect other activity or kernel
overshoot. System swap rates provide context. Only local evidence links
harm to a group. `application_benefit` remains null without independent progress.
CPU time alone cannot establish progress.

Application attribution requires fresh single-executable membership, a stable
representative PID and start time, matching cgroup inode and worker verification
of at most 64 members. Every member recorded at request time must still be
present with the same start time (a replaced member discards the attribution;
added members of the same executable downgrade its confidence). Unknown helpers, mixed groups and membership changes
retain group evidence without assigning an application. Usage counts requests
and accepted requests separately. A 10 s cooldown doubles for temporary,
ineffective or adverse results up to 320 s. Failure counts expire 10 minutes
after cooldown. At most 512 cooldown entries are retained.

## Commands and data

```sh
mgctl behavior
mgctl behavior stats --json
mgctl behavior list
mgctl behavior inspect 1234 --json
mgctl behavior explain 1234
mgctl behavior history
mgctl usage
mgctl usage list --json
mgctl usage show editor
mgctl usage reset
```

All support `--json`. Inspection checks PID start ticks and cgroup membership.
History lists observed writes. With policy observe there may be no writes.
Usage reset requires the daemon and explicit confirmation. It clears usage and
the visible feedback history. Continued observation starts a new history.

Aggregates in `~/.local/share/mgd/usage.json` are atomically saved with mode
0600 on the first batch, at most once per minute thereafter and on orderly
shutdown. The cap is 1–4096 apps. Retention is 1–3650 days since last
observation, applied on batches. Active applications keep lifetime summaries.
UTC days, observed starts, running time, focus transitions, return intervals,
mean and peak RSS, CPU activity, growth, protection votes and intervention
outcomes are estimates. Older `launches` totals remain intact. Use
`confirmed_launches` for observed new application sessions. The process start
must postdate the previous scan, with no live sibling, long gap or brief
absence. Startup, rediscovery and uncertain observations cannot establish
a launch. Session restoration and user intent cannot be distinguished.
A launch and exit entirely between scans can be missed.

KDE reports only the initial active PID and subsequent changes on the user
bus. The optional KDE plugin verifies the KWin sender. Other desktops can run
without a provider. Check `foreground_status` and `foreground_samples`.
Unavailable focus leaves durations and transitions unknown. A historical
returns counter of zero alone does not imply that focus was measured.
Focus changes entirely between scans can be missed. No window titles,
arguments or document paths enter the usage history.

`coverage` distinguishes unsupported targets, unmapped identities, process
limits, group budget exclusions and failed reads. Policy protections are
counted independently and do not exclude a group from observation.
`telemetry_missing` describes absent fields only in successful reads.
`behavior explain` gives group reasons, freshness and policy protection.
At most one vote per application per batch enters the counters. Compare
`protected_samples` to `assessed_samples` for new data. Older votes remain
in `protection_votes`. Neither votes nor raw launch counts enter AI prompts.

## Synthetic cost

Three runs per version on the same workstation used the optimized Cargo release
profile and the same test harness. The baseline was the repository after the
configuration updates, before these telemetry fixes. Values are medians.

| Measurement | Before | After |
|---|---:|---:|
| 1,000 batches of 512 members and 16 profiles, CPU seconds | 0.54 | 0.54 |
| Peak test-process RSS, KiB | 5,260 | 5,760 |
| One serialized usage snapshot, bytes | 179,603 | 250,259 |
| 100 read-only root cgroup samples, elapsed ms | 22.63 | 19.57 |
| 100,000 cumulative feedback point calculations, elapsed ms | 173.45 | 176.73 |

These small samples include test harness effects and ordinary host noise.
They do not measure complete daemon overhead, scheduling, ownership checks,
D-Bus traffic, real intervention effects or application responsiveness.
The CPU fixture exercises aggregation, grouping and profile updates.

```sh
cargo test -p mgd --locked --release synthetic_cost -- --ignored --nocapture
cargo test -p mgd --locked --release telemetry_feedback_read_cost -- --ignored --nocapture
dbus-run-session -- env MGD_PRIVATE_BUS_TEST=1 cargo test --locked -p mgd-kde private_bus_routes_kwin_callback -- --ignored
```

For CPU and peak RSS run the test executable directly under
`/usr/bin/time -f '%U %S %M'`. Use a private bus for the callback fixture.
The bus fixture simulates the KWin sender and exercises socket delivery.
Real compositor script execution requires deployment in a KDE session.

## Clocks and suspend/resume

Two clocks are used on purpose.

| Purpose | Clock | Across suspend |
|---|---|---|
| In-memory cooldowns and "last fired" gates (zram compact, cache drop, early/idle reclaim, proactive reclaim, published pressure state) | `CLOCK_BOOTTIME` seconds | Keeps counting: a 30 s cooldown that spans a night has expired on wake-up. Immune to wall-clock steps. |
| Behavior deadlines, sampling windows, learned-limit expiry and per-cgroup cooldowns | `Instant` (`CLOCK_MONOTONIC`) | Stops while suspended: a learned limit or cooldown lasts at least as long awake as configured, which is the conservative direction. |
| Persisted history (`last_seen`, retention) | Wall clock | A wall-clock step is detected against `CLOCK_BOOTTIME` and skips retention pruning for that observation. |

Counters keep advancing during suspend while `Instant` does not, so every
telemetry sample carries its `CLOCK_BOOTTIME` stamp. A gap between two samples
larger than the monotonic delta (plus 2 s) restarts the profile and makes a
feedback window `Inconclusive` (`clock_discontinuity`).

## Observe-mode counterfactual

In `observe` mode the reclaim budget always returns the caller's own request.
Alongside, MGD computes what `assist` would have asked for, using a **shadow**
copy of the learned limits that is never read by a live decision and never
shared with Assist state. It learns only from the reclaims `assist` would have let
through, as the real one would. `mgctl behavior stats` reports `would_allow`,
`would_reduce`, `would_skip` and the requested versus would-request kilobytes.
Switching to `assist` starts from empty Assist limits.

### Decision against result

The counters above cover every request asked for, since the daemon started. For
each reclaim the kernel really carried out, MGD also records the answer of
`assist` next to the result. `mgctl behavior history` shows it per reclaim
(`assist`), `mgctl behavior stats` as totals (`assist_outcomes`). Nothing in it is
read by a decision, and nothing is recorded in `assist` or `off` mode. Without
`--json`, `stats` prints the totals as a table after the other statistics.

| Reason | Meaning |
|---|---|
| `cooldown` | an earlier reclaim of this group went badly: skip |
| `protected` | its profile shows use, growth, contention or a limit: skip |
| `unknown_owner` | several or unknown programs share the group: skip |
| `size` | too little to reclaim (skip), or less than asked (reduce) |
| `no_profile` | no fresh profile: `assist` leaves the request as it is |
| `fits` | profile known, size accepted: allow |
| `not_consulted` | spike and post-freeze reclaims never ask `assist`: allow |

The result is the feedback `outcome` observed after 2 seconds, or `unobserved`
when that observation was lost.

The memory is measured again after 2 and 10 minutes:

- **Freed** is the drop of the cgroup's memory across the write: its RAM, plus the
  RAM its swapped pages occupy in zram, at the average compression ratio of zram.
  Pages that only moved to zram are not counted as free.
- **Kept** is what is left of it when the cgroup has grown again since. Growth is
  taken from the most recent reclaim first, so repeated reclaims of one group never
  count the same memory twice. New allocations count as growth too: kept memory is a
  low estimate. The group is only read at its reclaims and checks, so memory that
  came back and left in between is not seen.
- **Without the avoided reclaims** leaves out what `assist` would have skipped, and
  counts a reduced one for at most the size it would have asked.
- **Useful**: at least a tenth of the request is still kept and the result is not
  `adverse`. `useful_blocked_pct` is the share of these that `assist` would have
  skipped.
- A group that is gone, unreadable or checked more than 30 s late (suspend) is
  counted in `unmeasured`.

The totals hold no application name. They are kept in
`~/.local/share/mgd/assist_outcomes.json` (mode 0600), written at most once a minute
and at shutdown. Reclaims whose checks are still to come when the daemon stops are
never measured. `mgctl usage reset` does not clear them. To start again, delete the
file while the daemon is stopped.

## Baseline age

A baseline up to 6 s old is accepted so it can predate the write, but a
baseline older than 2 s can only support the kernel's own proactive-reclaim
counters. Credit, blame and retention judgements are withheld
(`aged_baseline`) because changes in the gap cannot be told apart from the
write's effect.
