/// IPC server — Unix domain socket at `$XDG_RUNTIME_DIR/mgd.sock`.
///
/// Wire protocol (newline-delimited plain text):
///   Request:  <command> [arg]\n   (e.g. "status\n", "unfreeze firefox\n")
///   Response: OK <data>\n  |  ERR <message>\n
///
/// Connections are served by short-lived threads, capped at MAX_CONNECTIONS.
use std::io::{BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::executor::registry::{CheckpointRegistry, FrozenRegistry};
use crate::monitor;
use crate::throttle::ThrottledState;
use mgd_common::types::Pid;
use std::collections::HashMap;

type ThrottleSnapshot = Arc<Mutex<HashMap<String, ThrottledState>>>;

const MAX_CONNECTIONS: usize = 32;

fn format_ts(ts: u64) -> String {
    // Simple HH:MM:SS formatting from unix epoch seconds (local time via libc)
    let t = ts as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&t, &mut tm) };
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

/// RAII guard that decrements active_conns on drop — runs even if the thread panics.
struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

// ── server ───────────────────────────────────────────────────────────────────

/// Bind to `path`, handling a stale socket from a previous crash.
/// Returns None if another mgd instance is already listening.
fn bind_socket(path: &std::path::Path) -> Option<UnixListener> {
    match UnixListener::bind(path) {
        Ok(l) => return Some(l),
        Err(e) if e.kind() != std::io::ErrorKind::AddrInUse => {
            eprintln!("[ipc] Failed to bind socket {path:?}: {e}");
            return None;
        }
        _ => {}
    }
    // EADDRINUSE — check whether it's truly stale (no one listening)
    if UnixStream::connect(path).is_ok() {
        eprintln!("[ipc] Another mgd instance is already running on {path:?}");
        return None;
    }
    // Stale socket — remove and retry
    let _ = std::fs::remove_file(path);
    match UnixListener::bind(path) {
        Ok(l) => Some(l),
        Err(e) => {
            eprintln!("[ipc] Failed to rebind socket {path:?}: {e}");
            None
        }
    }
}

pub fn run_server(
    frozen: Arc<Mutex<FrozenRegistry>>,
    checkpointed: Arc<Mutex<CheckpointRegistry>>,
    throttle_snapshot: ThrottleSnapshot,
    event_log: crate::events::EventLog,
    spike_snapshot: Arc<Mutex<crate::spike_mode::SpikeSnapshot>>,
    leak_snapshot: Arc<Mutex<crate::leak_guard::LeakSnapshot>>,
    spike_release_requests: Arc<Mutex<Vec<Pid>>>,
) {
    let path = mgd_common::socket::socket_path();

    let listener = match bind_socket(&path) {
        Some(l) => l,
        None => {
            // Without its control socket the daemon is not operable: stop the
            // whole process instead of leaving the other threads running.
            crate::lifecycle::request_shutdown();
            return;
        }
    };

    // Non-blocking accept so the thread can exit cleanly on shutdown
    listener.set_nonblocking(true).ok();

    let active_conns = Arc::new(AtomicUsize::new(0));

    while !crate::lifecycle::should_shutdown() {
        match listener.accept() {
            Ok((stream, _)) => {
                if active_conns.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                    // Drop stream — connection limit reached
                    continue;
                }
                let f = Arc::clone(&frozen);
                let c = Arc::clone(&checkpointed);
                let t = Arc::clone(&throttle_snapshot);
                let e = Arc::clone(&event_log);
                let s = Arc::clone(&spike_snapshot);
                let lk = Arc::clone(&leak_snapshot);
                let sr = Arc::clone(&spike_release_requests);
                let a = Arc::clone(&active_conns);
                a.fetch_add(1, Ordering::Relaxed);
                let slot = Arc::clone(&a);
                // A refused thread must not take the accept loop down with it.
                if thread::Builder::new()
                    .name("mgd-ipc-conn".into())
                    .spawn(move || {
                        let _guard = ConnGuard(a); // decrements on drop, even on panic
                        route_ipc_connection(stream, f, c, t, e, s, lk, sr);
                    })
                    .is_err()
                {
                    slot.fetch_sub(1, Ordering::Relaxed);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                eprintln!("[ipc] accept error: {e}");
                thread::sleep(Duration::from_millis(500));
            }
        }
    }

    let _ = std::fs::remove_file(&path);
}

// ── per-connection handler ───────────────────────────────────────────────────

/// Accepts a raw `UnixStream` and routes it based on its initial payload.
///
/// If the first line is a JSON payload (starts with `{`), the connection is treated
/// as a long-lived plugin session and handed off to `serve_plugin_connection`.
/// Otherwise, it's treated as a short-lived `mgctl` command (e.g., `status`, `reload`),
/// which is processed synchronously before the connection is dropped.
#[allow(clippy::too_many_arguments)]
fn route_ipc_connection(
    mut stream: UnixStream,
    frozen: Arc<Mutex<FrozenRegistry>>,
    checkpointed: Arc<Mutex<CheckpointRegistry>>,
    throttle_snapshot: ThrottleSnapshot,
    event_log: crate::events::EventLog,
    spike_snapshot: Arc<Mutex<crate::spike_mode::SpikeSnapshot>>,
    leak_snapshot: Arc<Mutex<crate::leak_guard::LeakSnapshot>>,
    spike_release_requests: Arc<Mutex<Vec<Pid>>>,
) {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();

    let cloned = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => {
            let _ = writeln!(stream, "ERR internal error: fd clone failed");
            return;
        }
    };
    let mut reader = BufReader::new(cloned);
    let mut line = String::new();

    if mgd_common::plugin::read_line_bounded(&mut reader, &mut line).is_err() || line.is_empty() {
        return;
    }

    if line.starts_with('{') {
        // Handoff to plugin server (which loops and takes over the connection).
        // The SAME buffered reader goes along: anything it already pulled off the
        // socket after the first line (e.g. an immediate foreground event) is kept.
        crate::plugin_server::serve_plugin_connection(
            stream,
            reader,
            line,
            frozen,
            checkpointed,
            event_log,
        );
        return;
    }

    let response = dispatch(
        line.trim(),
        &frozen,
        &checkpointed,
        &throttle_snapshot,
        &event_log,
        &spike_snapshot,
        &leak_snapshot,
        &spike_release_requests,
    );
    let _ = writeln!(stream, "{response}");
}

#[allow(clippy::too_many_arguments)]
fn dispatch(
    raw: &str,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    throttle_snapshot: &ThrottleSnapshot,
    event_log: &crate::events::EventLog,
    spike_snapshot: &Arc<Mutex<crate::spike_mode::SpikeSnapshot>>,
    leak_snapshot: &Arc<Mutex<crate::leak_guard::LeakSnapshot>>,
    spike_release_requests: &Arc<Mutex<Vec<Pid>>>,
) -> String {
    let parts: Vec<&str> = raw.splitn(2, ' ').collect();
    let cmd = parts[0];
    let arg = parts.get(1).copied().unwrap_or("").trim();

    if matches!(
        cmd,
        "freeze" | "unfreeze" | "restore" | "kill" | "clean-run"
    ) && crate::policy::observing()
    {
        let detail = crate::policy::report(raw, "explicit IPC request rejected");
        crate::events::push(
            event_log,
            mgd_common::logger::LogAction::Observe,
            Pid::NONE,
            "ipc",
            &detail,
        );
        return err(
            "policy.mode=observe: actions are blocked; set apply and restart the daemon to intervene",
        );
    }

    match cmd {
        // Config snapshot fetched per-arm, not up front — most commands don't need it.
        "status" => cmd_status(
            frozen,
            checkpointed,
            throttle_snapshot,
            spike_snapshot,
            leak_snapshot,
            &crate::config::get(),
        ),
        "list" => cmd_list(frozen, checkpointed, throttle_snapshot),
        "ps" => cmd_ps(frozen, throttle_snapshot, &crate::config::get()),
        "events" => cmd_events(event_log),
        "behavior" => crate::behavior::query(arg).map_or_else(|e| err(&e), |s| ok(&s)),
        "config-effective" => {
            let mut snapshot = crate::config::get().snapshot.clone();
            snapshot["plugins"] = serde_json::json!(crate::plugin_server::connected());
            ok(&snapshot.to_string())
        }
        "config-app" => crate::config::get()
            .explain_app(arg)
            .map_or_else(err, |v| ok(&v.to_string())),
        "config-protocol" => ok("verified-v1"),
        "reload-verified" => match crate::config::activate(arg) {
            Ok(()) => {
                crate::plugin_server::broadcast_config_reload();
                ok(arg)
            }
            Err(e) => err(&e),
        },
        "reload" => cmd_reload(),
        "unfreeze" => {
            if arg.is_empty() {
                err("usage: unfreeze <pid|name>")
            } else {
                cmd_unfreeze(arg, frozen, spike_snapshot, spike_release_requests)
            }
        }
        "freeze" => {
            if arg.is_empty() {
                err("usage: freeze <pid|name>")
            } else {
                cmd_freeze(arg, frozen, spike_snapshot)
            }
        }
        "restore" => {
            if arg.is_empty() {
                err("usage: restore <pid|name>")
            } else {
                cmd_restore(arg, checkpointed)
            }
        }
        "kill" => {
            if arg.is_empty() {
                err("usage: kill <pid|name>")
            } else {
                cmd_kill(arg, event_log)
            }
        }
        "info" => {
            if arg.is_empty() {
                err("usage: info <pid|name>")
            } else {
                cmd_info(
                    arg,
                    frozen,
                    checkpointed,
                    throttle_snapshot,
                    &crate::config::get(),
                )
            }
        }
        "clean-list" => cmd_clean_list(&crate::config::get()),
        "clean-run" => cmd_clean_run(arg, frozen, checkpointed, event_log),
        "gpu-info" => cmd_gpu_info(),
        "spike-status" => cmd_spike_status(spike_snapshot),
        "leak-status" => cmd_leak_status(leak_snapshot),
        "recovery-stats" => ok(&crate::app_recovery::stats_json()),
        "recovery-history" => {
            let n = arg.parse::<usize>().unwrap_or(20);
            ok(&crate::app_recovery::history_json(n))
        }
        "recovery-inspect" => match arg.parse::<u32>() {
            Ok(pid) => ok(&crate::app_recovery::inspect_json(pid, frozen)),
            Err(_) => err("usage: recovery-inspect <pid>"),
        },
        _ => err(&format!("unknown command: {cmd}")),
    }
}

// ── commands ─────────────────────────────────────────────────────────────────

fn cmd_status(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    throttle_snapshot: &ThrottleSnapshot,
    spike_snapshot: &Arc<Mutex<crate::spike_mode::SpikeSnapshot>>,
    leak_snapshot: &Arc<Mutex<crate::leak_guard::LeakSnapshot>>,
    cfg: &crate::config::CompiledConfig,
) -> String {
    let pressure = monitor::psi::read_pressure()
        .map(|p| {
            let level = monitor::psi::pressure_level_with(&p, &cfg.psi);
            format!("{level} (some_avg10={:.2}%)", p.some_avg10)
        })
        .unwrap_or_else(|_| "unavailable".into());

    let mem = monitor::meminfo::read_meminfo();
    let frozen_count = frozen.lock().unwrap().count();
    let cp_count = checkpointed.lock().unwrap().count();
    let throttle_count = throttle_snapshot
        .lock()
        .unwrap()
        .values()
        .filter(|s| **s != ThrottledState::None)
        .count();

    let swap_str = if mem.swap_total_kb.0 > 0 {
        format!(" | swap={:.0}%", mem.swap_used_pct())
    } else {
        " | swap=none".to_string()
    };

    let mut out = format!(
        "mode={} | pressure={pressure} | avail={:.0}MB/{:.0}MB{swap_str} | frozen={frozen_count} | checkpointed={cp_count} | throttled={throttle_count}",
        cfg.policy_mode.as_str(),
        mem.available_kb.mib(),
        mem.total_kb.mib(),
    );

    // Per-feature gate state: enabled? last fired? blocked by what?
    let gates = crate::evictor::feature_gates();
    let (last_reclaim, reclaim_disabled) = crate::maintenance::reclaim_gate();
    let (spike_tracked, spike_victims) = {
        let s = spike_snapshot.lock().unwrap();
        (s.active.len(), s.victims.len())
    };
    let (leak_tracked, leak_flagged) = {
        let l = leak_snapshot.lock().unwrap();
        (
            l.groups.len(),
            l.groups
                .iter()
                .filter(|(_, _, _, leaking)| *leaking)
                .count(),
        )
    };
    let fired = |ts: u64| {
        if ts == 0 {
            "never".to_string()
        } else {
            // `ts` is a CLOCK_BOOTTIME stamp (immune to wall-clock steps): show it
            // as the wall time it corresponds to now.
            let ago = mgd_common::util::boottime_secs().saturating_sub(ts);
            format!(
                "last={}",
                format_ts(mgd_common::util::unix_timestamp_secs().saturating_sub(ago))
            )
        }
    };

    out.push_str("\nfeatures:");
    if cfg.policy_mode == crate::policy::Mode::Observe {
        out.push_str("\n  [BLOCKED: policy.mode=observe] enabled values below are configuration only; spike/leak tracking is observational");
    }
    out.push_str(&format!(
        "\n  zram_compact       enabled={} {}{}",
        cfg.compact_zram_on_elevated,
        fired(gates.last_zram_compact),
        if gates.zram_compact_disabled {
            " [DISABLED: sysfs grant absent]"
        } else {
            ""
        },
    ));
    out.push_str(&format!(
        "\n  cache_drop         enabled={} trigger={} {}",
        cfg.cache_drop_enabled,
        cfg.cache_drop_trigger,
        fired(gates.last_cache_drop),
    ));
    out.push_str(&format!(
        "\n  early_reclaim      always-on (Elevated) {}",
        fired(gates.last_early_reclaim),
    ));
    out.push_str(&format!(
        "\n  idle_reclaim       enabled={} important={} {}",
        cfg.idle_reclaim_enabled,
        cfg.idle_reclaim_important_enabled,
        fired(gates.last_idle_reclaim),
    ));
    out.push_str(&format!(
        "\n  proactive_reclaim  enabled={} {}{}",
        cfg.proactive_swap_reclaim,
        fired(last_reclaim),
        if reclaim_disabled {
            " [DISABLED: helper absent/uncapped]"
        } else {
            ""
        },
    ));
    out.push_str(&format!(
        "\n  spike_mode         enabled={} tracked={} victims={}",
        cfg.spike_mode_enabled, spike_tracked, spike_victims,
    ));
    out.push_str(&format!(
        "\n  leak_guard         enabled={} tracked={} leaking={}",
        cfg.leak_guard_enabled, leak_tracked, leak_flagged,
    ));
    out.push_str(&format!(
        "\n  cleanup            mode={} idle_rules={} path_rules={}",
        cfg.cleanup.mode.as_str(),
        cfg.auto_kill_rules.len(),
        cfg.clean_paths.len(),
    ));
    out.push_str(&format!(
        "\n  hibernate          {}",
        if cfg.emergency_hibernate_after_sec == 0 {
            "disabled".to_string()
        } else {
            format!("after {}s Emergency", cfg.emergency_hibernate_after_sec)
        },
    ));

    ok(&out)
}

fn cmd_list(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    throttle_snapshot: &ThrottleSnapshot,
) -> String {
    // Copy what is needed under short, separate locks (frozen, then checkpointed,
    // then the snapshot — never nested), and only THEN scan /proc: a slow
    // enumeration must never hold a registry the responder needs.
    let (frozen_pids, mut frozen_entries): (std::collections::HashSet<Pid>, Vec<_>) = {
        let reg = frozen.lock().unwrap();
        (reg.frozen_pids().into_iter().collect(), reg.list())
    };
    let mut cp_entries = checkpointed.lock().unwrap().entries_lightest_first();
    let throttle = throttle_snapshot.lock().unwrap().clone();
    let procs = monitor::process::list_processes_as(monitor::process::Observer::Diagnostic);

    let mut lines: Vec<String> = Vec::new();

    // Frozen processes (from registry — may not appear in /proc if already killed)
    frozen_entries.sort_by_key(|(pid, _, _)| *pid);
    for (pid, name, ts) in &frozen_entries {
        lines.push(format!(
            "  pid={pid:<8} name={name:<24} frozen_at={ts} [FROZEN]"
        ));
    }

    // Checkpointed processes (killed after snapshot — no longer in /proc)
    cp_entries.sort_by_key(|(pid, _, _, _, _)| *pid);
    for (pid, name, _, rss, attempts) in &cp_entries {
        lines.push(format!(
            "  pid={pid:<8} name={name:<24} rss_at_cp={:.0}MB restore_attempts={attempts} [CHECKPOINTED]",
            rss.mib(),
        ));
    }

    // Running processes that are throttled
    let mut throttled: Vec<(Pid, &str, &str)> = procs
        .iter()
        .filter(|p| !frozen_pids.contains(&p.pid))
        .filter_map(|p| {
            let cgroup = p.cgroup_path.as_deref()?;
            let state = throttle.get(cgroup)?;
            let tag = match state {
                ThrottledState::WeightOnly => "[THROTTLED:light]",
                ThrottledState::Full => "[THROTTLED:heavy]",
                ThrottledState::None => return None,
            };
            Some((p.pid, p.name.as_str(), tag))
        })
        .collect();
    throttled.sort_by_key(|(pid, _, _)| *pid);
    for (pid, name, tag) in &throttled {
        lines.push(format!("  pid={pid:<8} name={name:<24} {tag}"));
    }

    if lines.is_empty() {
        return ok("(no frozen, checkpointed, or throttled processes)");
    }
    ok(&lines.join("\n"))
}

fn cmd_reload() -> String {
    match crate::config::reload() {
        Ok(()) => {
            crate::plugin_server::broadcast_config_reload();
            ok("config reloaded")
        }
        Err(e) => err(&e),
    }
}

/// Parsed `[--match] [--all] <pid|name>`. A name matches the process `comm`
/// exactly (case-insensitive); `--match` makes it a substring. More than one match
/// is refused unless `--all` (a pid is always exact).
struct Target {
    pid: Option<Pid>,
    name: String,
    substring: bool,
    all: bool,
}

fn parse_target(arg: &str) -> Target {
    let (mut substring, mut all) = (false, false);
    let mut rest = arg.split_whitespace().peekable();
    while let Some(flag) = rest.peek().copied() {
        match flag {
            "--match" => substring = true,
            "--all" => all = true,
            _ => break,
        }
        rest.next();
    }
    let name = rest.collect::<Vec<_>>().join(" ");
    Target {
        pid: name.parse::<Pid>().ok(),
        name,
        substring,
        all,
    }
}

impl Target {
    fn matches_name(&self, candidate: &str) -> bool {
        if self.substring {
            candidate.to_lowercase().contains(&self.name.to_lowercase())
        } else {
            candidate.eq_ignore_ascii_case(&self.name)
        }
    }

    /// `Some(error reply)` when several processes match and `--all` was not given.
    fn refuse_many(&self, matches: &[String]) -> Option<String> {
        (self.pid.is_none() && !self.all && matches.len() > 1).then(|| {
            err(&format!(
                "{} matches for '{}': {} — use a pid, or --all to act on all of them",
                matches.len(),
                self.name,
                matches.join(", ")
            ))
        })
    }
}

fn cmd_unfreeze(
    arg: &str,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    spike_snapshot: &Arc<Mutex<crate::spike_mode::SpikeSnapshot>>,
    spike_release_requests: &Arc<Mutex<Vec<Pid>>>,
) -> String {
    let t = parse_target(arg);
    let target_pid = t.pid;
    let arg = t.name.as_str();

    let pids_to_unfreeze: Vec<(Pid, u64)> = {
        let reg = frozen.lock().unwrap();
        reg.frozen_pids()
            .into_iter()
            .filter(|pid| {
                if let Some(tpid) = target_pid {
                    *pid == tpid
                } else {
                    t.matches_name(reg.name(*pid))
                }
            })
            .map(|pid| {
                let st = reg.start_time(pid);
                (pid, st)
            })
            .collect()
    };

    if let Some(refusal) = t.refuse_many(
        &pids_to_unfreeze
            .iter()
            .map(|(pid, ..)| format!("pid={pid} ({})", frozen.lock().unwrap().name(*pid)))
            .collect::<Vec<_>>(),
    ) {
        return refusal;
    }
    if !pids_to_unfreeze.is_empty() {
        let mut results = Vec::new();
        for (pid, start_time) in pids_to_unfreeze {
            let r = crate::executor::freezer::unfreeze_typed(pid, start_time);
            if r.is_ok() {
                frozen.lock().unwrap().remove(pid);
            }
            results.push(match r {
                Ok(crate::executor::Signaled::Delivered) => format!("✓ unfroze pid={pid}"),
                Ok(_) => format!("✗ pid={pid}: process is gone; record dropped"),
                Err(e) => format!("✗ pid={pid}: {e}"),
            });
        }
        return ok(&results.join("\n"));
    }

    // Not in FrozenRegistry — check spike-mode victims (frozen for proactive
    // headroom, tracked separately). This thread can't mutate SpikeTracker
    // directly (the evictor thread owns it), so queue the pids and let the
    // evictor release them on its next cycle (≤5s, including calm PSI ticks).
    let spike_matches: Vec<Pid> = {
        let snap = spike_snapshot.lock().unwrap();
        snap.victims
            .iter()
            .filter(|(pid, name, _)| {
                target_pid
                    .map(|t| *pid == t)
                    .unwrap_or_else(|| t.matches_name(name))
            })
            .map(|(pid, ..)| *pid)
            .collect()
    };

    if spike_matches.is_empty() {
        return err(&format!("no frozen process matching '{arg}'"));
    }

    spike_release_requests
        .lock()
        .unwrap()
        .extend(&spike_matches);
    let names: Vec<String> = spike_matches.iter().map(|p| format!("pid={p}")).collect();
    ok(&format!(
        "queued spike-victim release for {} (applies within ~5s)",
        names.join(", ")
    ))
}

fn cmd_freeze(
    arg: &str,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    spike_snapshot: &Arc<Mutex<crate::spike_mode::SpikeSnapshot>>,
) -> String {
    let t = parse_target(arg);
    let target_pid = t.pid;
    let arg = t.name.as_str();

    let procs = monitor::process::list_processes_as(monitor::process::Observer::Diagnostic);
    let candidates: Vec<_> = procs
        .iter()
        .filter(|p| {
            if let Some(tpid) = target_pid {
                p.pid == tpid
            } else {
                t.matches_name(&p.name)
            }
        })
        .collect();

    if candidates.is_empty() {
        return err(&format!("no running process matching '{arg}'"));
    }
    if let Some(refusal) = t.refuse_many(
        &candidates
            .iter()
            .map(|p| format!("pid={} ({})", p.pid, p.name))
            .collect::<Vec<_>>(),
    ) {
        return refusal;
    }

    let mut results = Vec::new();
    for p in candidates {
        if frozen.lock().unwrap().is_frozen(p.pid) {
            results.push(format!("  pid={} ({}) already frozen", p.pid, p.name));
            continue;
        }
        // One owner per stop: a Spike Mode victim is already stopped (and tracked
        // by the spike tracker); a second manual record would let either owner
        // resume the other's stop. Use `mgctl unfreeze` first to take it over.
        if crate::app_recovery::is_victim(p.pid)
            || spike_snapshot
                .lock()
                .unwrap()
                .victims
                .iter()
                .any(|(vp, _, _)| *vp == p.pid)
        {
            results.push(format!(
                "  pid={} ({}) already frozen by spike mode; unfreeze it first",
                p.pid, p.name
            ));
            continue;
        }
        // Evidence first, outside every lock; the stop and its ownership are then
        // committed together.
        let pre = p.start.map(|s| crate::app_recovery::evidence(p.pid, s));
        // Signal the generation that was scanned, never a recycled PID.
        let Some(start) = p.start else {
            results.push(format!(
                "✗ pid={} ({}): process identity unavailable",
                p.pid, p.name
            ));
            continue;
        };
        // Write-ahead ownership: durable Manual record first, then the stop. A
        // failed save means no stop (fail closed); a failed stop rolls the record back.
        let id = match crate::app_recovery::register_freeze(
            frozen,
            p.pid,
            &p.name,
            start,
            crate::executor::registry::Owner::Manual,
            "mgctl freeze",
            p.rss_kb.0,
            pre.unwrap_or_default(),
        ) {
            Ok(id) => id,
            Err(e) => {
                frozen.lock().unwrap().remove(p.pid);
                results.push(format!(
                    "✗ pid={} ({}): ownership could not be saved ({e}); not frozen",
                    p.pid, p.name
                ));
                continue;
            }
        };
        let r = crate::executor::freezer::freeze_checked(p.pid, start);
        if r.success {
            results.push(format!("✓ froze pid={} ({})", p.pid, p.name));
        } else {
            frozen.lock().unwrap().rollback_stop(p.pid, start, id);
            results.push(format!(
                "✗ pid={} ({}): {}",
                p.pid,
                p.name,
                r.error.unwrap_or_default()
            ));
        }
    }
    ok(&results.join("\n"))
}

fn cmd_restore(arg: &str, checkpointed: &Arc<Mutex<CheckpointRegistry>>) -> String {
    let t = parse_target(arg);
    let target_pid = t.pid;
    let arg = t.name.as_str();

    // Reserve each matching entry under the lock; a snapshot already owned by the
    // recovery manager (or another request) is reported, never restored twice.
    let (entries, busy): (Vec<_>, Vec<_>) = {
        let mut reg = checkpointed.lock().unwrap();
        let matching: Vec<_> = reg
            .entries_lightest_first()
            .into_iter()
            .filter(|(pid, name, _, _, _)| {
                if let Some(tpid) = target_pid {
                    *pid == tpid
                } else {
                    t.matches_name(name)
                }
            })
            .collect();
        if matching.is_empty() {
            return err(&format!("no checkpointed process matching '{arg}'"));
        }
        if let Some(refusal) = t.refuse_many(
            &matching
                .iter()
                .map(|(pid, name, ..)| format!("pid={pid} ({name})"))
                .collect::<Vec<_>>(),
        ) {
            return refusal;
        }
        let mut reserved = Vec::new();
        let mut busy = Vec::new();
        for (pid, name, ..) in matching {
            match reg.reserve_restore(pid) {
                Some((_, dir, _, _)) => reserved.push((pid, name, dir)),
                None => busy.push((pid, name)),
            }
        }
        (reserved, busy)
    };

    let mut results: Vec<String> = busy
        .into_iter()
        .map(|(pid, name)| format!("✗ pid={pid} ({name}): restore already in progress"))
        .collect();
    for (pid, name, snapshot_dir) in entries {
        match crate::executor::checkpoint::preflight_restore(&snapshot_dir) {
            crate::executor::checkpoint::Preflight::Proceed => {}
            crate::executor::checkpoint::Preflight::Abandoned(why) => {
                checkpointed.lock().unwrap().abandon(pid);
                results.push(format!(
                    "✗ pid={pid} ({name}): {why}; record dropped, images kept at {snapshot_dir:?}"
                ));
                continue;
            }
            crate::executor::checkpoint::Preflight::Blocked(why) => {
                checkpointed.lock().unwrap().release_restore(pid);
                results.push(format!("✗ pid={pid} ({name}): {why}; restore deferred"));
                continue;
            }
        }
        let r = crate::executor::checkpoint::restore(&snapshot_dir);
        checkpointed.lock().unwrap().finish_restore(pid, r.success);
        if r.success {
            let _ = std::fs::remove_dir_all(&snapshot_dir);
            results.push(format!("✓ restored pid={pid} ({name})"));
        } else {
            results.push(format!(
                "✗ pid={pid} ({name}): {}",
                r.error.unwrap_or_default()
            ));
        }
    }
    ok(&results.join("\n"))
}

fn cmd_info(
    arg: &str,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    throttle_snapshot: &ThrottleSnapshot,
    cfg: &crate::config::CompiledConfig,
) -> String {
    let t = parse_target(arg);
    let target_pid = t.pid;
    let arg = t.name.as_str();

    let procs = monitor::process::list_processes_as(monitor::process::Observer::Diagnostic);
    let live: Vec<_> = procs
        .iter()
        .filter(|p| {
            if let Some(tpid) = target_pid {
                p.pid == tpid
            } else {
                t.matches_name(&p.name)
            }
        })
        .collect();

    let frozen_reg = frozen.lock().unwrap();
    let cp_reg = checkpointed.lock().unwrap();
    let throttle = throttle_snapshot.lock().unwrap();
    let cp_entries: Vec<_> = cp_reg
        .entries_lightest_first()
        .into_iter()
        .filter(|(pid, name, _, _, _)| {
            if let Some(tpid) = target_pid {
                *pid == tpid
            } else {
                t.matches_name(name)
            }
        })
        .collect();

    if live.is_empty() && cp_entries.is_empty() {
        return err(&format!("no process matching '{arg}'"));
    }

    let mut lines = Vec::new();

    for p in live {
        let state = if frozen_reg.is_frozen(p.pid) {
            "FROZEN".to_string()
        } else {
            match p.cgroup_path.as_deref().and_then(|cg| throttle.get(cg)) {
                Some(ThrottledState::Full) => "THROTTLED:heavy".to_string(),
                Some(ThrottledState::WeightOnly) => "THROTTLED:light".to_string(),
                _ => "normal".to_string(),
            }
        };
        let priority =
            crate::engine::decision::get_priority(&p.name, p.exe_basename.as_deref(), cfg);
        lines.push(format!(
            "pid={:<8} name={:<24} state={:<16} rss={:.0}MB swap={:.0}MB oom={} priority={} cgroup={}",
            p.pid, p.name, state,
            p.rss_kb.mib(),
            p.swap_kb.mib(),
            p.oom_score, priority,
            p.cgroup_path.as_deref().unwrap_or("none"),
        ));
    }

    for (pid, name, _, rss, attempts) in cp_entries {
        lines.push(format!(
            "pid={:<8} name={:<24} state=CHECKPOINTED      rss_at_cp={:.0}MB restore_attempts={attempts}",
            pid, name, rss.mib(),
        ));
    }

    ok(&lines.join("\n"))
}

fn cmd_ps(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    throttle_snapshot: &ThrottleSnapshot,
    cfg: &crate::config::CompiledConfig,
) -> String {
    let procs = monitor::process::list_processes_as(monitor::process::Observer::Diagnostic);
    let frozen_reg = frozen.lock().unwrap();
    let throttle = throttle_snapshot.lock().unwrap();

    if procs.is_empty() {
        return ok("(no monitored processes)");
    }

    let mut lines = Vec::new();
    let mut sorted = procs;
    sorted.sort_by_key(|p| std::cmp::Reverse(p.rss_kb));

    for p in &sorted {
        let state = if frozen_reg.is_frozen(p.pid) {
            "FROZEN"
        } else {
            match p.cgroup_path.as_deref().and_then(|cg| throttle.get(cg)) {
                Some(ThrottledState::Full) => "THROTTLED:heavy",
                Some(ThrottledState::WeightOnly) => "THROTTLED:light",
                _ => "normal",
            }
        };
        let priority =
            crate::engine::decision::get_priority(&p.name, p.exe_basename.as_deref(), cfg);
        lines.push(format!(
            "  pid={:<7} name={:<22} rss={:>6.0}MB swap={:>5.0}MB cpu={:>5.1}% prio={:<3} state={}",
            p.pid,
            p.name,
            p.rss_kb.mib(),
            p.swap_kb.mib(),
            p.cpu_pct,
            priority,
            state,
        ));
    }
    ok(&lines.join("\n"))
}

fn cmd_kill(arg: &str, event_log: &crate::events::EventLog) -> String {
    let t = parse_target(arg);
    let target_pid = t.pid;
    let arg = t.name.as_str();

    let procs = monitor::process::list_processes_as(monitor::process::Observer::Diagnostic);
    let candidates: Vec<_> = procs
        .iter()
        .filter(|p| {
            if let Some(tpid) = target_pid {
                p.pid == tpid
            } else {
                t.matches_name(&p.name)
            }
        })
        .collect();

    if candidates.is_empty() {
        return err(&format!("no running process matching '{arg}'"));
    }
    if let Some(refusal) = t.refuse_many(
        &candidates
            .iter()
            .map(|p| format!("pid={} ({})", p.pid, p.name))
            .collect::<Vec<_>>(),
    ) {
        return refusal;
    }

    let mut results = Vec::new();
    for p in candidates {
        let r = match p.start {
            Some(start) => crate::executor::killer::sigkill_verified(p.pid, start),
            None => crate::executor::OpResult::fail("process identity unavailable"),
        };
        if r.success {
            crate::events::push(
                event_log,
                mgd_common::logger::LogAction::KillManual,
                p.pid,
                &p.name,
                "killed via mgctl",
            );
            results.push(format!("✓ killed pid={} ({})", p.pid, p.name));
        } else {
            results.push(format!(
                "✗ pid={} ({}): {}",
                p.pid,
                p.name,
                r.error.unwrap_or_default()
            ));
        }
    }
    ok(&results.join("\n"))
}

fn cmd_clean_list(cfg: &crate::config::CompiledConfig) -> String {
    let mut items = crate::idle_apps::candidates(cfg);
    items.extend(crate::tmp_clean::candidates(cfg));
    items.sort_by_key(|i| std::cmp::Reverse(i["total_mb"].as_u64()));
    ok(&serde_json::Value::from(items).to_string())
}

/// Clean one candidate, named by the id `clean-list` gave it.
fn cmd_clean_run(
    id: &str,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    event_log: &crate::events::EventLog,
) -> String {
    let cfg = crate::config::get();
    let Some(log) = crate::executor::killer::audit_log() else {
        return err("not ready");
    };
    let mut parts = id.split(':');
    let kind = parts.next();
    let numbers: Option<Vec<u64>> = parts.map(|n| n.parse().ok()).collect();
    let (pid, result) = match (kind, numbers.as_deref()) {
        (Some("app"), Some(&[pid, start])) if u32::try_from(pid).is_ok() => {
            let pid = Pid(pid as u32);
            let by = crate::cleanup::Trigger::Request;
            let r = crate::idle_apps::terminate_candidate(pid, start, by, frozen, &cfg, log);
            let done = r.map(|s| {
                format!(
                    "asked {} (pid {pid}) to stop, up to {} MB to be freed",
                    s.name,
                    s.ram_mb + s.swap_mb
                )
            });
            (pid, done)
        }
        // A checkpointed program may need its files back when restored.
        (Some("file"), Some(&[_])) if checkpointed.lock().unwrap().count() > 0 => {
            (Pid::NONE, Err("a checkpointed program may need it".into()))
        }
        (Some("file"), Some(&[ino])) => (
            Pid::NONE,
            crate::tmp_clean::delete_candidate(ino, crate::cleanup::Trigger::Request, &cfg, log)
                .map(|d| format!("deleted {}, {} MB freed", d.name, d.mb)),
        ),
        _ => return err("usage: clean-run <id>"),
    };
    match result {
        Ok(done) => {
            let action = mgd_common::logger::LogAction::CleanDone;
            crate::events::push(event_log, action, pid, "cleanup", &done);
            ok(&done)
        }
        Err(e) => err(&e),
    }
}

fn cmd_gpu_info() -> String {
    let (pids, total, newest_age) = crate::plugin_server::gpu_cache_snapshot();
    let age_str = newest_age
        .map(|a| format!("{a}s ago"))
        .unwrap_or_else(|| "none".to_string());
    ok(&format!(
        "gpu_pids={pids} total_kb={} newest_obs={age_str}",
        total.0
    ))
}

fn cmd_spike_status(spike_snapshot: &Arc<Mutex<crate::spike_mode::SpikeSnapshot>>) -> String {
    use crate::spike_mode::SpikePhase;
    let snap = spike_snapshot.lock().unwrap();
    if snap.active.is_empty() {
        return ok("idle (no spike candidates active)");
    }
    let observing = crate::policy::observing();
    let mut lines = vec![if observing {
        "spike candidates (mode=observe; throttle flags are recommendations, not applied):"
            .to_string()
    } else {
        "spike candidates:".to_string()
    }];
    let throttle_label = if observing {
        "would_throttle"
    } else {
        "cpu_throttled"
    };
    for (pid, name, phase, rss_max, samples, cpu_throttled) in &snap.active {
        let phase_str = if *phase == SpikePhase::Tracking {
            "tracking"
        } else {
            "observing"
        };
        lines.push(format!(
            "  pid={:<7} name={:<22} phase={:<10} rss_max={:.0}MB samples={} {throttle_label}={}",
            pid,
            name,
            phase_str,
            rss_max.mib(),
            samples,
            cpu_throttled
        ));
    }
    if !snap.victims.is_empty() {
        lines.push("frozen victims:".to_string());
        for (pid, name, for_spike) in &snap.victims {
            lines.push(format!(
                "  pid={:<7} name={:<22} frozen_for_spike={}",
                pid, name, for_spike
            ));
        }
    }
    ok(&lines.join("\n"))
}

fn cmd_leak_status(leak_snapshot: &Arc<Mutex<crate::leak_guard::LeakSnapshot>>) -> String {
    let snap = leak_snapshot.lock().unwrap();
    if snap.groups.is_empty() {
        return ok("idle (no tracked process groups)");
    }
    let mut lines: Vec<String> = vec!["tracked process groups:".to_string()];
    for (name, count, total_rss, leaking) in &snap.groups {
        lines.push(format!(
            "  name={:<22} count={:<4} total_rss={:.0}MB leaking={}",
            name,
            count,
            total_rss.mib(),
            leaking
        ));
    }
    ok(&lines.join("\n"))
}

fn cmd_events(event_log: &crate::events::EventLog) -> String {
    let q = event_log.lock().unwrap();
    if q.is_empty() {
        return ok("(no events recorded)");
    }
    let lines: Vec<String> = q
        .iter()
        .map(|e| {
            format!(
                "  {} {:<14} pid={:<7} name={:<22} {}",
                format_ts(e.timestamp),
                e.action.as_str(),
                e.pid,
                e.name,
                e.detail
            )
        })
        .collect();
    ok(&lines.join("\n"))
}

// ── helpers ───────────────────────────────────────────────────────────────────

fn ok(data: &str) -> String {
    format!("OK {data}")
}

fn err(msg: &str) -> String {
    format!("ERR {msg}")
}

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #[test]
    fn name_targets_are_exact_unless_match_is_given() {
        let t = parse_target("py");
        assert!(!t.matches_name("python3") && t.matches_name("PY"));
        let t = parse_target("--match py");
        assert!(t.matches_name("python3") && t.name == "py" && !t.all);
        let t = parse_target("--match --all Isolated Web");
        assert!(t.all && t.substring && t.name == "Isolated Web");
        assert_eq!(parse_target("4242").pid, Some(Pid(4242)));
    }

    #[test]
    fn several_matches_are_refused_without_all() {
        let two = ["pid=1 (a)".to_string(), "pid=2 (a)".to_string()];
        let reply = parse_target("a").refuse_many(&two).unwrap();
        assert!(reply.starts_with("ERR") && reply.contains("pid=1 (a), pid=2 (a)"));
        assert!(parse_target("--all a").refuse_many(&two).is_none());
        assert!(
            parse_target("1").refuse_many(&two).is_none(),
            "a pid is exact"
        );
        assert!(parse_target("a").refuse_many(&two[..1]).is_none());
    }

    use super::*;
    use crate::events;
    use crate::executor::registry::{CheckpointRegistry, FrozenRegistry};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    fn empty_frozen() -> Arc<Mutex<FrozenRegistry>> {
        Arc::new(Mutex::new(FrozenRegistry::new()))
    }

    fn empty_checkpointed() -> Arc<Mutex<CheckpointRegistry>> {
        Arc::new(Mutex::new(CheckpointRegistry::new()))
    }

    fn empty_throttle() -> Arc<Mutex<HashMap<String, ThrottledState>>> {
        Arc::new(Mutex::new(HashMap::new()))
    }

    fn empty_events() -> events::EventLog {
        events::new_log()
    }

    #[test]
    fn observation_rejects_mutating_ipc_and_leaves_read_commands_available() {
        let frozen = empty_frozen();
        let cp = empty_checkpointed();
        let throttle = empty_throttle();
        let events = empty_events();
        let spike = Arc::new(Mutex::new(crate::spike_mode::SpikeSnapshot {
            active: vec![],
            victims: vec![],
        }));
        let leak = Arc::new(Mutex::new(crate::leak_guard::LeakSnapshot {
            groups: vec![],
        }));
        let releases = Arc::new(Mutex::new(vec![]));
        let child = crate::test_support::TestChild::new();
        assert!(frozen.lock().unwrap().add(child.pid(), "fixture"));
        for command in ["freeze", "unfreeze", "restore", "kill", "clean-run"] {
            let response = dispatch(
                &format!("{command} {}", child.pid()),
                &frozen,
                &cp,
                &throttle,
                &events,
                &spike,
                &leak,
                &releases,
            );
            assert!(
                response.starts_with("ERR policy.mode=observe"),
                "{response}"
            );
        }
        assert!(releases.lock().unwrap().is_empty());
        assert_eq!(frozen.lock().unwrap().count(), 1);
        assert_eq!(cp.lock().unwrap().count(), 0);
        assert_eq!(events.lock().unwrap().len(), 5);
        for command in ["status", "list", "events", "ps", "clean-list"] {
            let response = dispatch(
                command, &frozen, &cp, &throttle, &events, &spike, &leak, &releases,
            );
            assert!(response.starts_with("OK"), "{response}");
            if command == "status" {
                assert!(response.contains("mode=observe"));
            }
        }
    }

    #[test]
    fn freeze_no_match_returns_err() {
        let r = cmd_freeze(
            "no_such_process_xyz_99999",
            &empty_frozen(),
            &Arc::new(Mutex::new(crate::spike_mode::SpikeSnapshot {
                active: vec![],
                victims: vec![],
            })),
        );
        assert!(r.starts_with("ERR"), "expected ERR, got: {r}");
    }

    #[test]
    fn restore_no_match_returns_err() {
        let r = cmd_restore("no_such_process_xyz_99999", &empty_checkpointed());
        assert!(r.starts_with("ERR"), "expected ERR, got: {r}");
    }

    #[test]
    fn info_no_match_returns_err() {
        let r = cmd_info(
            "no_such_process_xyz_99999",
            &empty_frozen(),
            &empty_checkpointed(),
            &empty_throttle(),
            &crate::config::test_config(),
        );
        assert!(r.starts_with("ERR"), "expected ERR, got: {r}");
    }

    #[test]
    fn kill_no_match_returns_err() {
        let r = cmd_kill("no_such_process_xyz_99999", &empty_events());
        assert!(r.starts_with("ERR"), "expected ERR, got: {r}");
    }

    #[test]
    fn events_empty_returns_ok() {
        let r = cmd_events(&empty_events());
        assert!(r.starts_with("OK"), "expected OK, got: {r}");
    }

    #[test]
    fn events_records_and_retrieves() {
        let log = empty_events();
        events::push(
            &log,
            mgd_common::logger::LogAction::Freeze,
            Pid(42),
            "test_proc",
            "frozen",
        );
        let r = cmd_events(&log);
        assert!(r.contains("FREEZE"), "expected FREEZE in: {r}");
        assert!(r.contains("test_proc"), "expected test_proc in: {r}");
    }

    #[test]
    fn ps_returns_ok() {
        let r = cmd_ps(
            &empty_frozen(),
            &empty_throttle(),
            &crate::config::test_config(),
        );
        assert!(r.starts_with("OK"), "expected OK, got: {r}");
    }
}
