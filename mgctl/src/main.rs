//! mgctl — control client for the mgd daemon.
//!
//! Talks to the running mgd daemon via its Unix domain socket for live
//! introspection, and shells out to `systemctl --user` for lifecycle control
//! (which can't go over the socket — start/stop/restart must work when the
//! daemon is down, or must outlive the daemon process itself).
//!
//! Usage:
//!   mgctl status              — pressure, avail RAM, swap, managed counts  (socket)
//!   mgctl list                — frozen, checkpointed, and throttled procs  (socket)
//!   mgctl ps                  — all live monitored processes with CPU/RSS   (socket)
//!   mgctl info <pid|name>     — per-process detail: RSS, swap, priority    (socket)
//!   mgctl events              — recent daemon actions (ring buffer)         (socket)
//!   mgctl watch               — live refreshing dashboard                  (socket)
//!   mgctl freeze <pid|name>   — manually freeze by PID or name             (socket)
//!   mgctl unfreeze <pid|name> — manually unfreeze by PID or name           (socket)
//!   mgctl restore <pid|name>  — restore a checkpointed process             (socket)
//!   mgctl kill <pid|name>     — manually SIGKILL by PID or name            (socket)
//!   mgctl clean [--list]      — forgotten memory, one confirmation each    (socket)
//!   mgctl reload              — hot-reload daemon config without restart    (socket)
//!   mgctl restart             — restart the mgd service                 (systemctl)
//!   mgctl start               — start the mgd service                   (systemctl)
//!   mgctl stop                — stop the mgd service                    (systemctl)
//!   mgctl service             — show systemd unit state                (systemctl)
//!   mgctl logs [-f]           — show daemon logs (-f to follow)         (journalctl)

mod ai;
mod calibrate;
mod clean;
mod diagnostics;
mod discovery;
mod doctor;
mod inspect;
mod management;
mod metrics;
mod profile;
mod transaction;
mod watch;

use std::io::{BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const SERVICE: &str = "mgd.service";

fn usage() {
    eprintln!("Usage:");
    eprintln!("  mgctl validate [FILE] | validate --strict [FILE] [--json]");
    eprintln!("  mgctl config effective [--diff] [--json]");
    eprintln!("  mgctl config explain SECTION.FIELD | explain-app NAME_OR_PID [--json]");
    eprintln!(
        "  mgctl config migrate [--dry-run [--json]] [--calibration prefer_manual|manual|auto]"
    );
    eprintln!("  mgctl behavior [list|inspect PID|explain PID|history|stats] [--json]");
    eprintln!("  mgctl usage [list|show ID|reset] [--json]");
    eprintln!("  mgctl discover [--unknown|--obsolete] [--json]");
    eprintln!("  mgctl export-prompt [--output FILE] [--exclude ID] [--only ID] [--no-usage]");
    eprintln!("  mgctl import-profile FILE [--dry-run]");
    eprintln!("  mgctl ai providers|status|login PROVIDER|logout PROVIDER|models PROVIDER");
    eprintln!("  mgctl ai analyze|suggest|explain ID|review|configure [--provider P] [--model M]");
    eprintln!("  mgctl configure --ai [--provider P] [--model M] [--dry-run]");
    eprintln!("  mgctl validate [FILE] | diff FILE | backup | backups | rollback [ID] | recover");
    eprintln!(
        "  mgctl status                  (pressure, avail RAM, swap, managed process counts)"
    );
    eprintln!(
        "  mgctl list                    (all frozen, checkpointed, and throttled processes)"
    );
    eprintln!(
        "  mgctl ps                      (all live monitored processes: RSS, swap, CPU, priority)"
    );
    eprintln!("  mgctl info <pid|name>         (per-process detail: RSS, swap, priority, state)");
    eprintln!(
        "  mgctl events                  (recent daemon actions: freeze/kill/checkpoint history)"
    );
    eprintln!("  mgctl watch                   (live refreshing dashboard: status + ps + events)");
    eprintln!("  mgctl freeze <pid|name>       (manually freeze a process)");
    eprintln!("  mgctl unfreeze <pid|name>     (manually unfreeze a frozen process)");
    eprintln!("  mgctl restore <pid|name>      (restore a checkpointed process)");
    eprintln!("  mgctl kill <pid|name>         (manually SIGKILL a process)");
    eprintln!("  mgctl reload                  (hot-reload config without restart)");
    eprintln!("  mgctl restart | start | stop");
    eprintln!("  mgctl service                 (systemd unit state)");
    eprintln!("  mgctl logs [-f]");
    eprintln!("  mgctl calibrate [--dry-run]   (derive per-machine thresholds via active sweep)");
    eprintln!("  mgctl calibrate --apply       (apply active-sweep calibration)");
    eprintln!("  mgctl calibrate --passive-apply  (apply daemon passive [psi] suggestion)");
    eprintln!("  mgctl doctor                  (environment + feature report)");
    eprintln!("  mgctl metrics export [--from D] [--to D]  (print recorded metric lines)");
    eprintln!(
        "  mgctl spike-status            (spike mode: tracked heavy processes + frozen victims)"
    );
    eprintln!("  mgctl leak-status             (leak guard: tracked process-family groups)");
    eprintln!(
        "  mgctl clean [--list]          (forgotten builds and idle programs, one confirmation each)"
    );
    eprintln!("  mgctl recovery stats|history [N]|inspect PID [--json]");
    eprintln!("                                (foreground application recovery diagnostics)");
}

/// `mgctl recovery stats|history [N]|inspect PID [--json]`. Output is the daemon's
/// bounded diagnostics; it contains no window titles or document data. SIGCONT
/// latency is signal delivery only — application responsiveness is not measured.
fn recovery(args: &[String]) -> i32 {
    let json = args.iter().any(|a| a == "--json");
    let rest: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| *a != "--json")
        .collect();
    let request = match rest.as_slice() {
        ["stats"] | [] => "recovery-stats".to_string(),
        ["history"] => "recovery-history 20".to_string(),
        ["history", n] if n.parse::<usize>().is_ok() => format!("recovery-history {n}"),
        ["inspect", pid] if pid.parse::<u32>().is_ok() => format!("recovery-inspect {pid}"),
        _ => {
            eprintln!("Usage: mgctl recovery stats | history [N] | inspect PID  [--json]");
            return 1;
        }
    };
    match query_socket(&request, 5) {
        Ok(res) => {
            let body = res.strip_prefix("OK ").unwrap_or(&res);
            match serde_json::from_str::<serde_json::Value>(body) {
                Ok(v) if json => println!("{v}"),
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default()),
                Err(_) => println!("{res}"),
            }
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.len() < 2 {
        usage();
        std::process::exit(1);
    }

    let cmd = args[1].as_str();

    // Lifecycle commands and standalone commands are handled without the socket.
    match cmd {
        "--help" | "help" => return usage(),
        "config" | "behavior" | "usage" | "discover" | "export-prompt" | "import-profile"
        | "ai" | "configure" | "validate" | "diff" | "backup" | "backups" | "rollback"
        | "recover" => {
            if let Err(e) = management::run(&args[1..]) {
                eprintln!("mgctl: {e}");
                std::process::exit(1)
            }
            return;
        }
        "restart" | "start" | "stop" => std::process::exit(run_systemctl(cmd)),
        "service" => std::process::exit(run_service_status()),
        "logs" => std::process::exit(run_logs(&args[2..])),
        "calibrate" => std::process::exit(calibrate::run(&args[2..])),
        "doctor" => std::process::exit(doctor::run()),
        "metrics" => std::process::exit(metrics::run(&args[2..])),
        "watch" => std::process::exit(watch::run()),
        "clean" => std::process::exit(clean::run(&args[2..])),
        "recovery" => std::process::exit(recovery(&args[2..])),
        _ => {}
    }

    let request = match cmd {
        "status" => "status".to_string(),
        "list" => "list".to_string(),
        "ps" => "ps".to_string(),
        "events" => "events".to_string(),
        "reload" => "reload".to_string(),
        "spike-status" => "spike-status".to_string(),
        "leak-status" => "leak-status".to_string(),
        "unfreeze" | "freeze" | "restore" | "info" | "kill" => {
            if args.len() < 3 {
                eprintln!("Usage: mgctl {cmd} [--match] [--all] <pid|name>");
                std::process::exit(1);
            }
            format!("{cmd} {}", args[2..].join(" "))
        }
        other => {
            eprintln!("mgctl: unknown command '{other}'");
            usage();
            std::process::exit(1);
        }
    };

    match query_socket(&request, 5) {
        Ok(res) => {
            println!("{res}");
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

pub(crate) fn query_socket(cmd: &str, timeout_secs: u64) -> Result<String, String> {
    let path = mgd_common::socket::socket_path();
    let mut stream = UnixStream::connect(&path).map_err(|e| {
        format!(
            "mgctl: cannot connect to mgd socket at {path:?}: {e}\n       Is mgd running? (systemctl --user status mgd)"
        )
    })?;

    stream
        .set_write_timeout(Some(Duration::from_secs(timeout_secs)))
        .ok();
    stream
        .set_read_timeout(Some(Duration::from_secs(timeout_secs)))
        .ok();

    writeln!(stream, "{cmd}").map_err(|e| format!("mgctl: write error: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut response = String::new();
    reader
        .read_to_string(&mut response)
        .map_err(|e| format!("mgctl: read error: {e}"))?;

    let response = response.trim();
    if let Some(rest) = response.strip_prefix("OK ") {
        Ok(rest.to_string())
    } else if let Some(rest) = response.strip_prefix("ERR ") {
        Err(format!("error: {rest}"))
    } else {
        Ok(response.to_string())
    }
}

/// Run `systemctl --user <verb> mgd.service`, inheriting stdio so the user sees
/// systemd's own output/errors. Returns the child's exit code (0 on success).
fn run_systemctl(verb: &str) -> i32 {
    match std::process::Command::new(mgd_common::util::system_program("systemctl"))
        .args(["--user", verb, SERVICE])
        .status()
    {
        Ok(s) => {
            if s.success() {
                // `start`/`stop` are silent on success; echo a confirmation.
                println!("mgd {verb}: ok");
                0
            } else {
                s.code().unwrap_or(1)
            }
        }
        Err(e) => {
            eprintln!("mgctl: failed to run systemctl: {e}");
            1
        }
    }
}

/// Show the systemd unit state via `systemctl --user status` (active/inactive,
/// main PID, uptime, and the last few log lines). Uses --no-pager so output
/// isn't swallowed by a pager in non-interactive use.
fn run_service_status() -> i32 {
    match std::process::Command::new(mgd_common::util::system_program("systemctl"))
        .args(["--user", "status", SERVICE, "--no-pager"])
        .status()
    {
        // systemctl status exits non-zero when the unit is inactive/failed; that
        // is informational here, not a mgctl error — pass the code through.
        Ok(s) => s.code().unwrap_or(0),
        Err(e) => {
            eprintln!("mgctl: failed to run systemctl: {e}");
            1
        }
    }
}

/// Run `journalctl --user -u mgd.service`, passing through `-f`/`--follow` if
/// given. Inherits stdio so logs stream straight to the terminal.
fn run_logs(rest: &[String]) -> i32 {
    let mut cmd = std::process::Command::new("journalctl");
    cmd.args(["--user", "-u", SERVICE]);
    match rest.first().map(String::as_str) {
        Some("-f") | Some("--follow") => {
            cmd.arg("-f");
        }
        Some(other) => {
            eprintln!("mgctl logs: unknown option '{other}' (only -f/--follow supported)");
            return 1;
        }
        None => {
            cmd.args(["-n", "50", "--no-pager"]);
        }
    }
    match cmd.status() {
        Ok(s) => s.code().unwrap_or(0),
        Err(e) => {
            eprintln!("mgctl: failed to run journalctl: {e}");
            1
        }
    }
}
