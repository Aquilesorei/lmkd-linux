//! Idle programs worth stopping: only those named by an `auto_kill_idle_after`
//! rule. Idleness is CPU and I/O actually consumed over time by the program and
//! its children, never its age. This module observes and logs; it sends nothing.
//!
//! The log is meant to judge the rules: `CLEAN_CANDIDATE` when a program would
//! have been cleaned, then `CLEAN_REUSED` (a false positive) or `CLEAN_GONE`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use mgd_common::logger::{LogAction, Logger};
use mgd_common::types::Pid;
use mgd_common::util::printable;

use crate::config::CompiledConfig;
use crate::executor::registry::FrozenRegistry;
use crate::monitor::process::{Observer, Process};
use crate::monitor::psi::PressureLevel;

/// Highest CPU share still counted as idle (event-loop wakeups).
const IDLE_CPU: f64 = 0.001;
/// Bytes per second still counted as idle.
const IDLE_IO_PER_SEC: f64 = 1024.0;
/// Shorter intervals keep the old baseline: a single tick would look like activity.
const MIN_INTERVAL: Duration = Duration::from_secs(30);

/// What a program and its descendants have consumed so far.
#[derive(Clone, Debug, PartialEq)]
struct Usage {
    ticks: u64,
    io_bytes: u64,
    /// Descendants, by generation. Any change is activity.
    children: Vec<(u32, u64)>,
}

struct Track {
    name: String,
    last_active: Instant,
    baseline: Option<(Instant, Usage)>,
    flagged: Option<Instant>,
}

type Key = (Pid, u64);
static TRACKS: LazyLock<Mutex<HashMap<Key, Track>>> = LazyLock::new(Default::default);

fn tracks() -> MutexGuard<'static, HashMap<Key, Track>> {
    TRACKS.lock().unwrap_or_else(|e| e.into_inner())
}

impl Track {
    fn new(name: &str, now: Instant) -> Self {
        Self {
            name: name.to_owned(),
            last_active: now,
            baseline: None,
            flagged: None,
        }
    }

    /// Take a new measurement. `None` (unreadable) counts as activity.
    fn observe(&mut self, now: Instant, usage: Option<Usage>, clk_tck: u64) {
        let Some(usage) = usage else {
            self.baseline = None;
            self.last_active = now;
            return;
        };
        if let Some((since, before)) = &self.baseline {
            let elapsed = now.duration_since(*since);
            if !active_between(before, &usage, elapsed, clk_tck) {
                // Too short to conclude: let the interval grow.
                if elapsed < MIN_INTERVAL {
                    return;
                }
            } else {
                self.last_active = now;
            }
        } else {
            self.last_active = now;
        }
        self.baseline = Some((now, usage));
    }
}

fn active_between(before: &Usage, after: &Usage, elapsed: Duration, clk_tck: u64) -> bool {
    // At least a minimal interval's allowance, so one tick seconds after the
    // baseline is not mistaken for work.
    let secs = elapsed.max(MIN_INTERVAL).as_secs_f64();
    before.children != after.children
        || after.ticks.saturating_sub(before.ticks) as f64 > IDLE_CPU * secs * clk_tck as f64
        || after.io_bytes.saturating_sub(before.io_bytes) as f64 > IDLE_IO_PER_SEC * secs
}

struct Stat {
    ppid: u32,
    stopped: bool,
    ticks: u64,
    start: u64,
}

fn parse_stat(stat: &str) -> Option<Stat> {
    let f: Vec<&str> = stat.rsplit_once(") ")?.1.split_whitespace().collect();
    let n = |i: usize| f.get(i)?.parse::<u64>().ok();
    Some(Stat {
        ppid: n(1)? as u32,
        stopped: matches!(f[0], "T" | "t"),
        // Own time plus that of children already waited for.
        ticks: n(11)? + n(12)? + n(13)? + n(14)?,
        start: n(19)?,
    })
}

fn process_table() -> HashMap<u32, Stat> {
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let pid: u32 = e.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(e.path().join("stat")).ok()?;
            Some((pid, parse_stat(&stat)?))
        })
        .collect()
}

fn descendants(table: &HashMap<u32, Stat>, root: u32) -> Vec<(u32, u64)> {
    let mut found = Vec::new();
    let mut seen = HashSet::from([root]);
    let mut todo = vec![root];
    while let Some(parent) = todo.pop() {
        for (&pid, s) in table.iter().filter(|(_, s)| s.ppid == parent) {
            if seen.insert(pid) {
                found.push((pid, s.start));
                todo.push(pid);
            }
        }
    }
    found.sort_unstable();
    found
}

/// Bytes moved through read and write calls, pipes and terminals included.
fn io_bytes(pid: u32) -> Option<u64> {
    let io = std::fs::read_to_string(format!("/proc/{pid}/io")).ok()?;
    let field = |name: &str| {
        io.lines()
            .find_map(|l| l.strip_prefix(name))?
            .trim()
            .parse::<u64>()
            .ok()
    };
    Some(field("rchar:")? + field("wchar:")?)
}

fn usage_of(table: &HashMap<u32, Stat>, pid: u32) -> Option<Usage> {
    let children = descendants(table, pid);
    let mut u = Usage {
        ticks: 0,
        io_bytes: 0,
        children: Vec::new(),
    };
    for p in std::iter::once(pid).chain(children.iter().map(|c| c.0)) {
        u.ticks += table.get(&p)?.ticks;
        u.io_bytes += io_bytes(p)?;
    }
    u.children = children;
    Some(u)
}

/// (RAM, swap) in kB that stopping this one process frees for certain: shared
/// pages are counted by share, and its children are not counted at all.
fn gain_kb(pid: Pid) -> Option<(u64, u64)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).ok()?;
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))?
            .trim()
            .strip_suffix("kB")?
            .trim()
            .parse::<u64>()
            .ok()
    };
    Some((field("Pss:")?, field("SwapPss:")?))
}

/// PIDs with an open playback or capture stream. `None`: unknown.
fn audio_pids() -> Option<HashSet<u32>> {
    let mut pids = HashSet::new();
    for kind in ["sink-inputs", "source-outputs"] {
        let out = std::process::Command::new("timeout")
            .args(["2", "pactl", "-f", "json", "list", kind])
            // Decimal commas of some locales make pactl print invalid JSON.
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())?;
        pids.extend(parse_audio(&out.stdout)?);
    }
    Some(pids)
}

/// A stream without an owner makes the whole answer unknown.
fn parse_audio(json: &[u8]) -> Option<Vec<u32>> {
    serde_json::from_slice::<serde_json::Value>(json)
        .ok()?
        .as_array()?
        .iter()
        .map(|s| {
            s["properties"]["application.process.id"]
                .as_str()?
                .parse()
                .ok()
        })
        .collect()
}

/// Does `audio` involve the process or one of its children? `None`: unknown.
fn plays_audio(pid: Pid, children: &[(u32, u64)]) -> Option<bool> {
    let audio = audio_pids()?;
    Some(audio.contains(&pid.0) || children.iter().any(|c| audio.contains(&c.0)))
}

/// The rule's delay, or `None` when no rule names this process or a protection
/// overrides it.
fn rule_delay(p: &Process, cfg: &CompiledConfig) -> Option<u64> {
    let exe = p.exe_basename.as_deref();
    let secs = cfg.auto_kill_idle_after_for(&p.name, exe)?;
    (!cfg.protects_proc(p) && cfg.priority_for(&p.name, exe) >= 20).then_some(secs)
}

/// One observation pass, at any pressure level.
pub fn cycle(frozen: &Arc<Mutex<FrozenRegistry>>, log: &Logger, cfg: &CompiledConfig) {
    if cfg.auto_kill_rules.is_empty() {
        tracks().clear();
        return;
    }
    let procs = crate::monitor::process::list_processes_as(Observer::Maintenance);
    let watched: Vec<_> = procs
        .iter()
        .filter_map(|p| Some((p, p.start?, rule_delay(p, cfg)?)))
        .collect();
    let mut tracks = tracks();
    let live: HashSet<Key> = watched
        .iter()
        .map(|(p, start, _)| (p.pid, *start))
        .collect();
    tracks.retain(|key, t| {
        let keep = live.contains(key);
        if let (false, Some(at)) = (keep, t.flagged) {
            let detail = format!(
                "no longer present {}s after being flagged",
                at.elapsed().as_secs()
            );
            log.log(
                LogAction::CleanGone,
                key.0,
                &printable(&t.name),
                0.0,
                &detail,
            );
        }
        keep
    });
    if watched.is_empty() {
        return;
    }

    let table = process_table();
    let clk = crate::monitor::process::clk_tck();
    for (p, start, delay) in watched {
        let now = Instant::now();
        let t = tracks
            .entry((p.pid, start))
            .or_insert_with(|| Track::new(&p.name, now));
        let idle_before = now.duration_since(t.last_active);
        // Focus is activity. Time spent stopped says nothing about idleness.
        let held = crate::app_recovery::protects_at(p.pid, p.start, PressureLevel::Normal)
            || table.get(&p.pid.0).is_none_or(|s| s.stopped)
            || frozen.lock().unwrap().is_frozen(p.pid);
        let usage = if held {
            None
        } else {
            usage_of(&table, p.pid.0)
        };
        t.observe(now, usage, clk);

        if t.last_active == now {
            if let Some(at) = t.flagged.take() {
                let detail = format!(
                    "used again after {}s idle, {}s after being flagged",
                    idle_before.as_secs(),
                    at.elapsed().as_secs()
                );
                log.log(
                    LogAction::CleanReused,
                    p.pid,
                    &printable(&p.name),
                    0.0,
                    &detail,
                );
            }
            continue;
        }
        let idle = now.duration_since(t.last_active).as_secs();
        if t.flagged.is_some() || idle < delay {
            continue;
        }
        let Some((ram, swap)) = gain_kb(p.pid) else {
            continue;
        };
        if ram + swap < cfg.cleanup.min_gain_mb.saturating_mul(1024) {
            continue;
        }
        let children = descendants(&table, p.pid.0);
        let audio = match plays_audio(p.pid, &children) {
            Some(true) => {
                t.last_active = now;
                continue;
            }
            Some(false) => "",
            None => "; audio state unknown, would be refused",
        };
        t.flagged = Some(now);
        let detail = format!(
            "kind=app ram={}MB swap={}MB idle={idle}s >= {delay}s mode={}{audio}",
            ram / 1024,
            swap / 1024,
            cfg.cleanup.apps.as_str()
        );
        mgd_common::sync_print!(
            "[cleanup] candidate {} (pid {}): {detail}",
            printable(&p.name),
            p.pid
        );
        log.log(
            LogAction::CleanCandidate,
            p.pid,
            &printable(&p.name),
            (ram + swap) as f64 / 1024.0,
            &detail,
        );
    }
}

/// What `mgctl clean` shows.
pub fn candidates(cfg: &CompiledConfig) -> Vec<serde_json::Value> {
    let blocked = cfg
        .policy_mode
        .require_apply("cleanup")
        .map_err(|e| e.to_string())
        .and_then(|_| cfg.cleanup.apps.require_manual("cleanup.apps"))
        .err();
    tracks()
        .iter()
        .filter(|(_, t)| t.flagged.is_some())
        .filter_map(|((pid, start), t)| {
            let (ram, swap) = gain_kb(*pid)?;
            Some(serde_json::json!({
                "id": format!("app:{pid}:{start}"),
                "target": format!("{} (pid {pid})", printable(&t.name)),
                "action": "stop",
                "ram_mb": ram / 1024,
                "swap_mb": swap / 1024,
                "total_mb": (ram + swap) / 1024,
                "idle_sec": t.last_active.elapsed().as_secs(),
                "reason": "named by an idle rule; no CPU, I/O or focus",
                "blocked": blocked,
            }))
        })
        .collect()
}

/// SIGTERM the candidate, on an explicit request, after checking everything
/// again. Never SIGKILL. Returns a summary.
pub fn terminate_candidate(
    pid: Pid,
    start: u64,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    cfg: &CompiledConfig,
    log: &Logger,
) -> Result<String, String> {
    cfg.policy_mode
        .require_apply("cleanup")
        .map_err(|e| e.to_string())?;
    cfg.cleanup.apps.require_manual("cleanup.apps")?;
    let mut tracks = tracks();
    let key = (pid, start);
    let track = tracks
        .get(&key)
        .filter(|t| t.flagged.is_some())
        .ok_or("no longer a candidate")?;
    let procs = crate::monitor::process::list_processes_as(Observer::Diagnostic);
    let p = procs
        .iter()
        .find(|p| p.pid == pid && p.start == Some(start))
        .ok_or("process gone or replaced")?;
    let delay = rule_delay(p, cfg).ok_or("protected, or no longer named by a rule")?;
    if crate::app_recovery::protects_at(pid, Some(start), PressureLevel::Normal) {
        return Err("in the foreground".into());
    }
    let table = process_table();
    if table.get(&pid.0).is_none_or(|s| s.stopped) || frozen.lock().unwrap().is_frozen(pid) {
        return Err("stopped or frozen".into());
    }
    let (since, before) = track.baseline.as_ref().ok_or("not measured yet")?;
    let usage = usage_of(&table, pid.0).ok_or("activity unreadable")?;
    let clk = crate::monitor::process::clk_tck();
    if active_between(before, &usage, since.elapsed(), clk)
        || track.last_active.elapsed().as_secs() < delay
    {
        return Err("active again".into());
    }
    let (ram, swap) = gain_kb(pid).ok_or("memory unreadable")?;
    if ram + swap < cfg.cleanup.min_gain_mb.saturating_mul(1024) {
        return Err("gain below cleanup.min_gain_mb".into());
    }
    match plays_audio(pid, &usage.children) {
        Some(false) => {}
        Some(true) => return Err("playing or recording sound".into()),
        None => return Err("cannot tell whether it uses sound (pactl)".into()),
    }
    match crate::executor::signal_verified(pid, start, libc::SIGTERM) {
        Ok(crate::executor::Signaled::Delivered) => {}
        Ok(_) => return Err("process gone or replaced".into()),
        Err(e) => return Err(e.to_string()),
    }
    let idle = track.last_active.elapsed().as_secs();
    tracks.remove(&key);
    let detail = format!(
        "kind=app SIGTERM on request ram={}MB swap={}MB idle={idle}s",
        ram / 1024,
        swap / 1024
    );
    let mb = (ram + swap) as f64 / 1024.0;
    log.log(LogAction::CleanDone, pid, &printable(&p.name), mb, &detail);
    Ok(format!(
        "asked {} (pid {pid}) to stop, up to {mb:.0} MB to be freed",
        printable(&p.name)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLK: u64 = 100;

    fn usage(ticks: u64, io_bytes: u64) -> Option<Usage> {
        Some(Usage {
            ticks,
            io_bytes,
            children: vec![],
        })
    }

    /// Seconds idle after feeding one measurement per minute.
    fn idle_after(samples: Vec<Option<Usage>>) -> u64 {
        let t0 = Instant::now();
        let mut t = Track::new("x", t0);
        let mut now = t0;
        for (i, s) in samples.into_iter().enumerate() {
            now = t0 + Duration::from_secs(60 * i as u64);
            t.observe(now, s, CLK);
        }
        now.duration_since(t.last_active).as_secs()
    }

    #[test]
    fn idleness_is_measured_from_consumption() {
        // Background wakeups stay idle, work does not, whatever the resource.
        assert_eq!(idle_after((0..5).map(|i| usage(i, i * 100)).collect()), 240);
        assert_eq!(idle_after(vec![usage(0, 0), usage(0, 0), usage(50, 0)]), 0);
        assert_eq!(
            idle_after(vec![usage(0, 0), usage(0, 0), usage(0, 1 << 20)]),
            0
        );
        // Work in the middle restarts the count.
        assert_eq!(
            idle_after(vec![usage(0, 0), usage(90, 0), usage(90, 0), usage(90, 0)]),
            120
        );
        // Unreadable is never idle.
        assert_eq!(idle_after(vec![usage(0, 0), usage(0, 0), None]), 0);
    }

    #[test]
    fn a_child_appearing_or_working_is_activity() {
        let with = |ticks, children: &[(u32, u64)]| {
            Some(Usage {
                ticks,
                io_bytes: 0,
                children: children.to_vec(),
            })
        };
        assert_eq!(idle_after(vec![with(0, &[]), with(0, &[(7, 1)])]), 0);
        // Same PID, another generation.
        assert_eq!(idle_after(vec![with(0, &[(7, 1)]), with(0, &[(7, 2)])]), 0);
        assert_eq!(
            idle_after(vec![with(0, &[(7, 1)]), with(900, &[(7, 1)])]),
            0
        );
        assert_eq!(idle_after(vec![with(0, &[(7, 1)]), with(0, &[(7, 1)])]), 60);
    }

    #[test]
    fn close_samples_accumulate_instead_of_hiding_activity() {
        let t0 = Instant::now();
        let mut t = Track::new("x", t0);
        t.observe(t0, usage(0, 0), CLK);
        // Below the allowance each second, clearly working over the interval.
        for s in 1..=29 {
            t.observe(t0 + Duration::from_secs(s), usage(s, 0), CLK);
        }
        assert!(t.last_active > t0);
    }

    #[test]
    fn the_whole_process_tree_is_read() {
        use std::io::Read;
        let mut sh = std::process::Command::new("sh")
            .args(["-c", "sleep 60 & echo $!; wait"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = [0u8; 16];
        let n = sh.stdout.as_mut().unwrap().read(&mut line).unwrap();
        let sleep: u32 = std::str::from_utf8(&line[..n])
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let table = process_table();
        let u = usage_of(&table, sh.id()).unwrap();
        assert_eq!(u.children.iter().map(|c| c.0).collect::<Vec<_>>(), [sleep]);
        assert!(gain_kb(Pid(sh.id())).unwrap().0 > 0);
        // SAFETY: both are children of this test.
        unsafe { libc::kill(sleep as i32, libc::SIGKILL) };
        let _ = sh.kill();
        let _ = sh.wait();
        assert!(
            usage_of(&process_table(), sh.id()).is_none(),
            "gone is unknown"
        );
    }

    #[test]
    fn a_reused_pid_or_an_active_program_is_never_signalled() {
        let mut child = crate::test_support::TestChild::new();
        let pid = child.pid();
        let start = crate::executor::read_start_time(pid).unwrap();
        let mut cfg = crate::config::test_with_idle_rule("^sleep$", 60);
        let frozen = Arc::new(Mutex::new(FrozenRegistry::new()));
        let log = Logger::null();
        let run = |start, cfg: &CompiledConfig| {
            terminate_candidate(pid, start, &frozen, cfg, &log).unwrap_err()
        };
        let Some(long_ago) = Instant::now().checked_sub(Duration::from_secs(600)) else {
            return; // machine just booted
        };
        let track = |start, ticks| {
            let mut t = Track::new("sleep", long_ago);
            let mut usage = usage_of(&process_table(), pid.0).unwrap();
            usage.ticks -= ticks;
            t.baseline = Some((Instant::now(), usage));
            t.flagged = Some(long_ago);
            tracks().insert((pid, start), t);
        };

        track(start, 0);
        assert!(run(start, &cfg).contains("policy.mode=observe"));
        cfg.policy_mode = crate::policy::Mode::Apply;
        assert!(run(start, &cfg).contains("cleanup.apps=observe"));
        cfg.cleanup.apps = mgd_common::settings::CleanMode::Manual;
        // The candidate was an earlier process bearing this PID.
        track(start - 1, 0);
        assert_eq!(run(start - 1, &cfg), "process gone or replaced");
        assert!(run(start, &cfg).contains("gain below"));
        cfg.cleanup.min_gain_mb = 0;
        assert_eq!(run(start + 1, &cfg), "no longer a candidate");
        assert!(child.0.try_wait().unwrap().is_none(), "still alive");
        // SAFETY: our own child.
        unsafe { libc::kill(pid.0 as i32, libc::SIGSTOP) };
        while !child.stopped() {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(run(start, &cfg), "stopped or frozen");
        unsafe { libc::kill(pid.0 as i32, libc::SIGCONT) };
        while child.stopped() {
            std::thread::sleep(Duration::from_millis(5));
        }
        tracks().get_mut(&(pid, start)).unwrap().last_active = Instant::now();
        assert_eq!(run(start, &cfg), "active again");
        tracks().get_mut(&(pid, start)).unwrap().last_active = long_ago;

        // With everything in order, and sound known to be off, it stops.
        if audio_pids().is_some() {
            terminate_candidate(pid, start, &frozen, &cfg, &log).unwrap();
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(child.0.wait().unwrap().signal(), Some(libc::SIGTERM));
        } else {
            assert!(run(start, &cfg).contains("sound"));
        }
    }

    #[test]
    fn audio_owner_must_be_known() {
        let owned = br#"[{"properties":{"application.process.id":"42"}}]"#;
        assert_eq!(parse_audio(owned), Some(vec![42]));
        assert_eq!(parse_audio(b"[]"), Some(vec![]));
        assert_eq!(parse_audio(br#"[{"properties":{}}]"#), None);
        assert_eq!(parse_audio(b"not json"), None);
    }
}
