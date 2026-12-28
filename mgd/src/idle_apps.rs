//! Idle programs worth stopping: only those named by an `auto_kill_idle_after`
//! rule. Idleness is CPU and I/O actually consumed over time by the program and
//! its children, never its age. A candidate is stopped with SIGTERM on request
//! (`mgctl clean`), or automatically when its rule is in mode `auto`.
//!
//! The log is meant to judge the rules: `CLEAN_CANDIDATE` when a program would
//! have been cleaned, then `CLEAN_REUSED` (a false positive) or `CLEAN_GONE`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use mgd_common::logger::{LogAction, Logger};
use mgd_common::settings::{CleanMode, matches_process};
use mgd_common::types::{Kb, Pid};
use mgd_common::util::{printable, system_program};

use crate::cleanup::{LAST_ACTIONS, Trigger};
use crate::config::{CompiledConfig, IdleRule};
use crate::executor::registry::FrozenRegistry;
use crate::monitor::process::{Observer, Process};
use crate::monitor::psi::PressureLevel;
use crate::notify::{App, Closing, Event, How};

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
    mode: CleanMode,
    /// Last reason not to stop it automatically, logged once.
    refused: Option<String>,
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
            mode: CleanMode::Observe,
            refused: None,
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
pub(crate) fn gain_kb(pid: Pid) -> Option<(u64, u64)> {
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
        let out = std::process::Command::new(system_program("timeout"))
            .arg("2")
            .arg(system_program("pactl"))
            .args(["-f", "json", "list", kind])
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

/// `None` when no rule names this process or a protection overrides it.
fn rule_for<'a>(p: &Process, cfg: &'a CompiledConfig) -> Option<&'a IdleRule> {
    let exe = p.exe_basename.as_deref();
    let rule = cfg.idle_rule_for(&p.name, exe)?;
    (!cfg.protects_proc(p) && cfg.priority_for(&p.name, exe) >= 20).then_some(rule)
}

/// The active window's own process counts even when group protection is disabled.
fn focused(pid: Pid, start: u64) -> bool {
    crate::plugin_server::foreground_matches(pid, start)
        || crate::app_recovery::protects_at(pid, Some(start), PressureLevel::Normal)
}

/// Does the rule name the process owning the active window? An owner that cannot
/// be read counts as named.
fn names_active_window(rule: &IdleRule) -> bool {
    crate::plugin_server::get_active_foreground_pid().is_some_and(|owner| {
        mgd_common::settings::identity(owner.0)
            .is_none_or(|(_, name, exe)| matches_process(&rule.re, &name, exe.as_deref()))
    })
}

const NAMES_WINDOW: &str =
    "in the foreground; ignore_foreground refused: the pattern matches the active window's process";

/// Does the foreground forbid stopping this process? `ignore_foreground` lifts that
/// for the helpers of an application, never for the application itself.
fn held_by_focus(pid: Pid, start: u64, rule: &IdleRule) -> Option<&'static str> {
    if !focused(pid, start) {
        None
    } else if !rule.ignore_foreground {
        Some("in the foreground")
    } else {
        names_active_window(rule).then_some(NAMES_WINDOW)
    }
}

/// One pass: observe, then stop what `auto` rules allow if `may_act`.
pub fn cycle(
    frozen: &Arc<Mutex<FrozenRegistry>>,
    log: &Logger,
    cfg: &CompiledConfig,
    may_act: bool,
) {
    observe(frozen, log, cfg);
    if may_act {
        stop_automatic(frozen, log, cfg);
    }
}

fn observe(frozen: &Arc<Mutex<FrozenRegistry>>, log: &Logger, cfg: &CompiledConfig) {
    if cfg.auto_kill_rules.is_empty() {
        tracks().clear();
        return;
    }
    let procs = crate::monitor::process::list_processes_as(Observer::Maintenance);
    let watched: Vec<_> = procs
        .iter()
        .filter_map(|p| Some((p, p.start?, rule_for(p, cfg)?)))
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
    for (p, start, rule) in watched {
        let delay = rule.after;
        let now = Instant::now();
        let t = tracks
            .entry((p.pid, start))
            .or_insert_with(|| Track::new(&p.name, now));
        t.mode = rule.mode;
        let idle_before = now.duration_since(t.last_active);
        // Focus is activity. Time spent stopped says nothing about idleness.
        let focus = held_by_focus(p.pid, start, rule);
        if focus == Some(NAMES_WINDOW) && t.refused.as_deref() != focus {
            mgd_common::sync_print!(
                "[cleanup] {} (pid {}): {NAMES_WINDOW}",
                printable(&p.name),
                p.pid
            );
            t.refused = focus.map(str::to_owned);
        }
        let held = focus.is_some()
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
        if ram + swap < rule.min_gain_mb.saturating_mul(1024) {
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
        t.refused = None;
        let detail = format!(
            "kind=app ram={}MB swap={}MB idle={idle}s >= {delay}s mode={}{audio}",
            ram / 1024,
            swap / 1024,
            rule.mode.as_str()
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
    let policy = cfg
        .policy_mode
        .require_apply("cleanup")
        .map_err(|e| e.to_string());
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
                "blocked": policy.clone().and_then(|_| t.mode.require_clean()).err(),
            }))
        })
        .collect()
}

/// A program that was sent SIGTERM. Sizes are what it held just before.
#[derive(Debug)]
pub struct Stopped {
    /// Safe to display.
    pub name: String,
    pub ram_mb: u64,
    pub swap_mb: u64,
    idle_sec: u64,
}

/// Stop the flagged programs whose rule is in mode `auto`, longest idle first.
fn stop_automatic(frozen: &Arc<Mutex<FrozenRegistry>>, log: &Logger, cfg: &CompiledConfig) {
    if cfg.policy_mode.require_apply("cleanup").is_err() {
        return;
    }
    let mut due: Vec<(Instant, Key)> = tracks()
        .iter()
        .filter(|(_, t)| t.flagged.is_some() && t.mode == CleanMode::Auto)
        .map(|(k, t)| (t.last_active, *k))
        .collect();
    due.sort_unstable_by_key(|d| d.0);
    for (_, (pid, start)) in due {
        let mut notice = Closing::new(App::read(pid, "program"), Kb(0), How::Closed, "");
        match terminate_candidate(pid, start, Trigger::Automatic, frozen, cfg, log) {
            Ok(stopped) => {
                notice.freed = Kb((stopped.ram_mb + stopped.swap_mb) * 1024);
                notice.reason = format!("idle for {} min", stopped.idle_sec / 60);
                if !crate::executor::spawn_signal_worker(move || {
                    report_closing(pid, start, &stopped.name, notice, 50)
                }) {
                    mgd_common::sync_eprint!("[cleanup] pid {pid}: no worker left to notify");
                }
            }
            Err(why) => {
                if let Some(t) = tracks().get_mut(&(pid, start))
                    && t.refused.as_ref() != Some(&why)
                {
                    mgd_common::sync_print!(
                        "[cleanup] {} (pid {pid}) not stopped: {why}",
                        printable(&t.name)
                    );
                    t.refused = Some(why);
                }
            }
        }
    }
}

/// Tell the user once the program is really gone. One that ignores SIGTERM is left
/// running, without any claim that it was closed.
fn report_closing(pid: Pid, start: u64, name: &str, notice: Closing, checks: u32) {
    for _ in 0..checks {
        std::thread::sleep(Duration::from_millis(200));
        if !matches!(crate::executor::probe_start_time(pid), Ok(Some(s)) if s == start) {
            let detail = format!("closed: {}", notice.reason);
            crate::events::push_global(LogAction::CleanDone, pid, name, &detail);
            crate::notify::post(Event::Closed(notice));
            return;
        }
    }
    mgd_common::sync_eprint!(
        "[cleanup] {} (pid {pid}) ignored SIGTERM, left running",
        name
    );
}

/// SIGTERM the candidate after checking everything again. Never SIGKILL.
pub fn terminate_candidate(
    pid: Pid,
    start: u64,
    trigger: Trigger,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    cfg: &CompiledConfig,
    log: &Logger,
) -> Result<Stopped, String> {
    cfg.policy_mode
        .require_apply("cleanup")
        .map_err(|e| e.to_string())?;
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
    let rule = rule_for(p, cfg).ok_or("protected, or no longer named by a rule")?;
    trigger.allowed_by(rule.mode)?;
    let rule_id = format!("app:{}", rule.re);
    if trigger == Trigger::Automatic {
        LAST_ACTIONS
            .lock()
            .unwrap()
            .ready(&rule_id, rule.cooldown_sec, Instant::now())?;
        // Nobody confirms: not knowing the active window is a reason to wait.
        if !crate::plugin_server::foreground_known() {
            return Err("active window unknown".into());
        }
    }
    if let Some(why) = held_by_focus(pid, start, rule) {
        return Err(why.into());
    }
    let table = process_table();
    if table.get(&pid.0).is_none_or(|s| s.stopped) || frozen.lock().unwrap().is_frozen(pid) {
        return Err("stopped or frozen".into());
    }
    let (since, before) = track.baseline.as_ref().ok_or("not measured yet")?;
    let usage = usage_of(&table, pid.0).ok_or("activity unreadable")?;
    let clk = crate::monitor::process::clk_tck();
    if active_between(before, &usage, since.elapsed(), clk)
        || track.last_active.elapsed().as_secs() < rule.after
    {
        return Err("active again".into());
    }
    let (ram, swap) = gain_kb(pid).ok_or("memory unreadable")?;
    if ram + swap < rule.min_gain_mb.saturating_mul(1024) {
        return Err("gain below min_gain_mb".into());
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
        "kind=app SIGTERM {} ram={}MB swap={}MB idle={idle}s",
        trigger.as_str(),
        ram / 1024,
        swap / 1024
    );
    let mb = (ram + swap) as f64 / 1024.0;
    log.log(LogAction::CleanDone, pid, &printable(&p.name), mb, &detail);
    LAST_ACTIONS.lock().unwrap().record(rule_id, Instant::now());
    Ok(Stopped {
        name: printable(&p.name),
        ram_mb: ram / 1024,
        swap_mb: swap / 1024,
        idle_sec: idle,
    })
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

    /// A real process with the given name, tracked as flagged and long idle. Every
    /// test uses its own; the shared table is only touched under `test_guard`.
    struct Probe {
        child: std::process::Child,
        /// Held open: the process waits for a line that never comes.
        _stdin: std::process::ChildStdin,
        _dir: crate::test_support::TestDir,
        pid: Pid,
        start: u64,
    }

    impl Probe {
        fn new(name: &str) -> Option<Self> {
            use std::io::Read;
            use std::os::unix::process::CommandExt;
            let dir = crate::test_support::TestDir::new();
            let exe = dir.0.join(name);
            // A link gives the process its name. Running a fresh copy fails with
            // ETXTBSY when another test forks while the copy is still being written.
            std::os::unix::fs::symlink("/bin/sh", &exe).unwrap();
            let mut child = std::process::Command::new(&exe)
                .arg0("sh")
                .args(["-c", "echo; read x"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            // Its start-up is over: measured earlier, it would count as activity.
            let mut ready = [0];
            child.stdout.take().unwrap().read_exact(&mut ready).unwrap();
            let stdin = child.stdin.take().unwrap();
            let pid = Pid(child.id());
            let start = crate::executor::read_start_time(pid).unwrap();
            let probe = Self {
                child,
                _stdin: stdin,
                _dir: dir,
                pid,
                start,
            };
            probe.track(start, CleanMode::Auto).then_some(probe)
        }
        /// False on a machine that booted too recently.
        fn track(&self, start: u64, mode: CleanMode) -> bool {
            let Some(long_ago) = Instant::now().checked_sub(Duration::from_secs(600)) else {
                return false;
            };
            let mut t = Track::new("probe", long_ago);
            let usage = usage_of(&process_table(), self.pid.0).unwrap();
            t.baseline = Some((Instant::now(), usage));
            t.flagged = Some(long_ago);
            t.mode = mode;
            tracks().insert((self.pid, start), t);
            true
        }
        fn running(&mut self) -> bool {
            self.child.try_wait().unwrap().is_none()
        }
        fn ended_by(&mut self) -> Option<i32> {
            use std::os::unix::process::ExitStatusExt;
            self.child.wait().unwrap().signal()
        }
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            tracks().retain(|k, _| k.0 != self.pid);
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn config(rules: &str) -> CompiledConfig {
        let mut cfg = crate::config::test_compile(rules);
        cfg.policy_mode = crate::policy::Mode::Apply;
        cfg
    }

    const RULES: &str = "[cleanup]\nmin_gain_mb=0\n\
        [[apps]]\nname='s'\npattern='^foo-auto$'\nauto_kill_idle_after=60\ncooldown_sec=3600\n\
        [[apps]]\nname='r'\npattern='^foo-manual$'\nauto_kill_idle_after=60\ncleanup_mode='manual-only'\n\
        [[apps]]\nname='o'\npattern='^foo-observe$'\nauto_kill_idle_after=60\ncleanup_mode='observe'";

    fn no_frozen() -> Arc<Mutex<FrozenRegistry>> {
        Arc::new(Mutex::new(FrozenRegistry::new()))
    }

    #[test]
    fn automatic_closing_obeys_the_rule_and_the_active_window() {
        // Same order as in plugin_server.
        let _p = crate::plugin_server::test_serial();
        let _g = crate::app_recovery::test_guard();
        crate::app_recovery::reset_for_test();
        let (frozen, log) = (no_frozen(), Logger::null());
        let (Some(mut auto), Some(mut manual)) = (Probe::new("foo-auto"), Probe::new("foo-manual"))
        else {
            return;
        };
        let cfg = config(RULES);
        let reason = |p: &Probe| tracks()[&(p.pid, p.start)].refused.clone();

        // Active window unknown: wait.
        crate::plugin_server::forget_foreground_for_test();
        stop_automatic(&frozen, &log, &cfg);
        assert!(auto.running());
        assert_eq!(reason(&auto).as_deref(), Some("active window unknown"));

        // It is the active window: never.
        crate::plugin_server::set_active_foreground_pid(Some(auto.pid));
        stop_automatic(&frozen, &log, &cfg);
        assert!(auto.running());
        assert_eq!(reason(&auto).as_deref(), Some("in the foreground"));

        // Same when it belongs to the focused application without being the window.
        crate::plugin_server::set_active_foreground_pid(None);
        crate::app_recovery::protect_for_test(auto.pid, auto.start, "/x");
        stop_automatic(&frozen, &log, &cfg);
        assert!(auto.running());
        crate::app_recovery::reset_for_test();

        // policy.mode=observe blocks auto too.
        let mut observing = config(RULES);
        observing.policy_mode = crate::policy::Mode::Observe;
        stop_automatic(&frozen, &log, &observing);
        assert!(auto.running());

        // Tracked as auto by mistake: the rule decides.
        stop_automatic(&frozen, &log, &cfg);
        assert!(manual.running(), "never without a confirmation");
        assert_eq!(
            reason(&manual).as_deref(),
            Some("its rule requires a confirmation")
        );
        if audio_pids().is_some() {
            assert_eq!(auto.ended_by(), Some(libc::SIGTERM));
            // A second one of the same rule waits for the cooldown, unless confirmed.
            let mut next = Probe::new("foo-auto").unwrap();
            stop_automatic(&frozen, &log, &cfg);
            assert!(next.running());
            assert!(reason(&next).unwrap().contains("cooldown"));
            let ok =
                terminate_candidate(next.pid, next.start, Trigger::Request, &frozen, &cfg, &log);
            assert!(ok.is_ok());
            assert_eq!(next.ended_by(), Some(libc::SIGTERM));
            // Observe: not even when confirmed.
            let mut observed = Probe::new("foo-observe").unwrap();
            stop_automatic(&frozen, &log, &cfg);
            let (pid, start) = (observed.pid, observed.start);
            let e = terminate_candidate(pid, start, Trigger::Request, &frozen, &cfg, &log);
            assert!(e.unwrap_err().contains("observe"));
            assert!(observed.running());
            // The same program goes once confirmed.
            let ok = terminate_candidate(
                manual.pid,
                manual.start,
                Trigger::Request,
                &frozen,
                &cfg,
                &log,
            );
            assert_eq!(ok.unwrap().name, "foo-manual");
            assert_eq!(manual.ended_by(), Some(libc::SIGTERM));
        } else {
            assert!(auto.running(), "sound unknown");
        }
        crate::plugin_server::set_active_foreground_pid(None);
    }

    #[test]
    fn ignore_foreground_spares_the_window_and_every_other_check() {
        let _p = crate::plugin_server::test_serial();
        let _g = crate::app_recovery::test_guard();
        crate::app_recovery::reset_for_test();
        let (frozen, log) = (no_frozen(), Logger::null());
        let (Some(mut window), Some(mut helper)) =
            (Probe::new("foo-window"), Probe::new("foo-helper"))
        else {
            return;
        };
        let rule = |pattern: &str, extra: &str| {
            config(&format!(
                "[cleanup]\nmin_gain_mb=0\n[[apps]]\nname='h'\npattern='{pattern}'\n\
                 auto_kill_idle_after=60\n{extra}"
            ))
        };
        let (pid, start) = (helper.pid, helper.start);
        let run = |cfg: &CompiledConfig| {
            terminate_candidate(pid, start, Trigger::Automatic, &frozen, cfg, &log)
        };
        let ignore = "ignore_foreground=true";

        // The helper belongs to the focused application, whose window is another process.
        crate::plugin_server::set_active_foreground_pid(Some(window.pid));
        crate::app_recovery::protect_for_test(pid, start, "/x");
        assert_eq!(
            run(&rule("^foo-helper$", "")).unwrap_err(),
            "in the foreground",
            "off by default"
        );
        // Refused when the pattern also names the window's process, for the helper too.
        let wide = rule("^foo-(helper|window)$", ignore);
        assert_eq!(run(&wide).unwrap_err(), NAMES_WINDOW);
        let e = terminate_candidate(
            window.pid,
            window.start,
            Trigger::Request,
            &frozen,
            &wide,
            &log,
        );
        assert_eq!(e.unwrap_err(), NAMES_WINDOW);

        // Everything else still applies.
        let cfg = rule("^foo-helper$", ignore);
        let protect = format!("{ignore}\n[[protect]]\nname='p'\npattern='^foo-helper$'");
        let e = run(&rule("^foo-helper$", &protect)).unwrap_err();
        assert!(e.contains("protected"));
        let e = run(&rule(
            "^foo-helper$",
            &format!("{ignore}\nmin_gain_mb=9999"),
        ))
        .unwrap_err();
        assert!(e.contains("min_gain_mb"));
        crate::plugin_server::forget_foreground_for_test();
        assert_eq!(run(&cfg).unwrap_err(), "active window unknown");
        crate::plugin_server::set_active_foreground_pid(Some(window.pid));
        let last = std::mem::replace(
            &mut tracks().get_mut(&(pid, start)).unwrap().last_active,
            Instant::now(),
        );
        assert_eq!(run(&cfg).unwrap_err(), "active again");
        tracks().get_mut(&(pid, start)).unwrap().last_active = last;
        assert!(helper.running() && window.running());

        if audio_pids().is_some() {
            assert_eq!(run(&cfg).unwrap().name, "foo-helper");
            assert_eq!(helper.ended_by(), Some(libc::SIGTERM));
        }
        assert!(window.running());
        crate::plugin_server::set_active_foreground_pid(None);
        crate::app_recovery::reset_for_test();
    }

    #[test]
    fn a_reused_pid_or_an_active_program_is_never_signalled() {
        // Tests of plugin_server declare an active window in this same cgroup.
        let _p = crate::plugin_server::test_serial();
        let _g = crate::app_recovery::test_guard();
        crate::app_recovery::reset_for_test();
        let Some(mut probe) = Probe::new("idle-probe") else {
            return;
        };
        let (pid, start) = (probe.pid, probe.start);
        let frozen = no_frozen();
        let run = |start, cfg: &CompiledConfig| {
            terminate_candidate(pid, start, Trigger::Request, &frozen, cfg, &Logger::null())
                .unwrap_err()
        };
        let rule = "[[apps]]\nname='t'\npattern='^idle-probe$'\nauto_kill_idle_after=60\n";
        let cfg = config(&format!("{rule}cleanup_mode='manual-only'\nmin_gain_mb=0"));

        assert!(run(start, &crate::config::test_compile(rule)).contains("policy.mode=observe"));
        let observe = config(&format!("{rule}cleanup_mode='observe'"));
        assert!(run(start, &observe).contains("cleanup mode is \"observe\""));
        let greedy = config(rule);
        let why = run(start, &greedy);
        assert!(why.contains("gain below"), "{why}");
        let protect = "[[protect]]\nname='p'\npattern='^idle-probe$'\n";
        let protected = config(&format!("{protect}{rule}"));
        assert!(run(start, &protected).contains("protected"));
        // The candidate was an earlier process bearing this PID.
        probe.track(start - 1, CleanMode::ManualOnly);
        assert_eq!(run(start - 1, &cfg), "process gone or replaced");
        assert_eq!(run(start + 1, &cfg), "no longer a candidate");

        let state = |want: bool| {
            // SAFETY: our own child.
            unsafe {
                libc::kill(
                    pid.0 as i32,
                    if want { libc::SIGSTOP } else { libc::SIGCONT },
                )
            };
            while process_table()[&pid.0].stopped != want {
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        state(true);
        assert_eq!(run(start, &cfg), "stopped or frozen");
        state(false);
        tracks().get_mut(&(pid, start)).unwrap().last_active = Instant::now();
        assert_eq!(run(start, &cfg), "active again");
        assert!(probe.running());
    }

    #[test]
    fn a_program_is_announced_only_once_gone() {
        let mut child = crate::test_support::TestChild::new();
        let pid = child.pid();
        let start = crate::executor::read_start_time(pid).unwrap();
        let notice = || Closing::new(App::named("foo-app"), Kb(1024), How::Closed, "idle");
        crate::notify::take_posted();
        report_closing(pid, start, "foo-app", notice(), 1);
        assert!(crate::notify::take_posted().is_empty(), "still running");
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        report_closing(pid, start, "foo-app", notice(), 1);
        assert!(matches!(
            crate::notify::take_posted()[..],
            [Event::Closed(_)]
        ));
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
