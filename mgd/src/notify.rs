//! Desktop notifications.
//!
//! [`post`] puts an event in a bounded queue and returns at once, so any thread may
//! call it, the evictor included. One ordinary thread groups the events and runs
//! `notify-send`: a child started by the evictor would inherit its real-time
//! priority.

use std::io::{BufRead, BufReader, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use mgd_common::settings::NotifyLevel;
use mgd_common::types::{Kb, Pid};
use mgd_common::util::printable;

use crate::monitor::process::Process;
use crate::policy::Mode;

const QUEUE_LEN: usize = 32;
/// Wait after a first event, to gather the ones that follow.
const GATHER: Duration = Duration::from_secs(5);
/// The same notification is updated for this long; a failing one is retried as long.
const WINDOW: Duration = Duration::from_secs(60);
const CLICK_WAIT: Duration = Duration::from_secs(60);
/// Longest wait for an answer of the notification server.
const SERVER_WAIT: Duration = Duration::from_secs(30);
const MAX_NAMES: usize = 3;
const MAX_LINES: usize = 20;

// ── events ────────────────────────────────────────────────────────────────────

/// What a process is called in a notification. Processes with the same label are
/// one application.
#[derive(Clone, Debug, PartialEq)]
pub struct App {
    label: String,
    tab: bool,
}

impl App {
    pub fn of(p: &Process) -> Self {
        Self::new(&p.name, p.exe_basename.as_deref(), &p.cmdline)
    }

    /// For a process outside a scan. To be read while it still exists.
    /// `name` serves if it does not any more.
    pub fn read(pid: Pid, name: &str) -> Self {
        let Some((_, name, exe)) = mgd_common::settings::identity(pid.0) else {
            return Self::named(name);
        };
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        Self::new(&name, exe.as_deref(), &String::from_utf8_lossy(&cmdline))
    }

    pub fn named(name: &str) -> Self {
        Self::new(name, None, "")
    }

    fn new(name: &str, exe: Option<&str>, cmdline: &str) -> Self {
        const CHROMIUM: [&str; 7] = [
            "chrome",
            "chromium",
            "chromium-browser",
            "msedge",
            "brave",
            "vivaldi-bin",
            "opera",
        ];
        let exe = exe.filter(|e| !mgd_common::settings::shared_runtime(e));
        Self {
            label: exe.unwrap_or(name).to_owned(),
            tab: matches!(name, "Isolated Web Co" | "Web Content")
                || exe.is_some_and(|e| CHROMIUM.contains(&e))
                    && cmdline.contains("--type=renderer")
                    && !cmdline.contains("--extension-process"),
        }
    }
}

/// Memory state when a process was chosen.
#[derive(Clone, Copy, Debug)]
pub struct Reading {
    available: Kb,
    psi: f64,
}

thread_local! {
    /// The evictor decides on the values of its cycle, not on those after the action.
    static CYCLE: std::cell::Cell<Option<Reading>> = const { std::cell::Cell::new(None) };
}

impl Reading {
    /// Values the calling thread bases its next decisions on.
    pub fn set_cycle(available: Kb, psi: f64) {
        CYCLE.set(Some(Self { available, psi }));
    }

    fn at_choice() -> Option<Self> {
        CYCLE.get().or_else(|| {
            Some(Self {
                available: crate::monitor::meminfo::try_read_meminfo()?.available_kb,
                psi: crate::monitor::psi::read_pressure().ok()?.some_avg10,
            })
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum How {
    Closed,
    /// Checkpointed by CRIU, then closed.
    Saved,
    /// Not an application: a forgotten build.
    Deleted,
}

#[derive(Clone, Debug)]
pub struct Closing {
    pub app: App,
    pub freed: Kb,
    pub reason: String,
    how: How,
    reading: Option<Reading>,
    /// Local `HH:MM`, set by [`post`].
    at: String,
}

impl Closing {
    /// To be built when the choice is made, before acting.
    pub fn new(app: App, freed: Kb, how: How, reason: impl Into<String>) -> Self {
        Self {
            app,
            freed,
            reason: reason.into(),
            how,
            reading: Reading::at_choice(),
            at: String::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Event {
    /// Only once confirmed.
    Closed(Closing),
    Problem {
        title: String,
        detail: String,
        /// About the configuration: also told in observe mode, which is what the
        /// daemon falls back to when the file is invalid.
        config: bool,
    },
    Froze(App),
    Resumed(App),
    Restored(App),
    SpikeOver(String),
}

pub fn problem(title: impl Into<String>, detail: impl Into<String>) {
    post(Event::Problem {
        title: title.into(),
        detail: detail.into(),
        config: false,
    });
}

pub fn config_problem(title: &str, detail: impl Into<String>) {
    post(Event::Problem {
        title: title.into(),
        detail: detail.into(),
        config: true,
    });
}

fn admits(level: NotifyLevel, mode: Mode, e: &Event) -> bool {
    if mode == Mode::Observe && !matches!(e, Event::Problem { config: true, .. }) {
        return false;
    }
    match level {
        NotifyLevel::Off => false,
        NotifyLevel::Important => matches!(e, Event::Closed(_) | Event::Problem { .. }),
        NotifyLevel::All => true,
    }
}

// ── queue ─────────────────────────────────────────────────────────────────────

type Queue = (SyncSender<Event>, Mutex<Option<Receiver<Event>>>);
static QUEUE: LazyLock<Queue> = LazyLock::new(|| {
    let (tx, rx) = sync_channel(QUEUE_LEN);
    (tx, Mutex::new(Some(rx)))
});
static DROPPED: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    static POSTED: std::cell::RefCell<Vec<Event>> = const { std::cell::RefCell::new(Vec::new()) };
}
/// What the current test thread posted since the last call.
#[cfg(test)]
pub(crate) fn take_posted() -> Vec<Event> {
    POSTED.take()
}

/// Never blocks: with a full queue the event is dropped and counted.
pub fn post(mut e: Event) {
    if let Event::Closed(c) = &mut e {
        c.at = mgd_common::logger::clock();
    }
    // Unit tests must not reach the desktop of whoever runs them.
    #[cfg(test)]
    POSTED.with_borrow_mut(|p| p.push(e));
    #[cfg(not(test))]
    {
        // No configuration yet, or being replaced: the thread checks again.
        let refused =
            crate::config::try_get().is_some_and(|c| !admits(c.notify_level, c.policy_mode, &e));
        if !refused {
            enqueue(&QUEUE.0, e);
        }
    }
}

fn enqueue(tx: &SyncSender<Event>, e: Event) {
    if tx.try_send(e).is_err() {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Body of the notification thread, started by `main`. Never joined: `notify-send`
/// may be waiting for the desktop.
pub fn run() {
    let Some(rx) = QUEUE.1.lock().unwrap().take() else {
        return;
    };
    let mut notifier = Notifier::new(mgd_common::util::system_program("notify-send"));
    loop {
        let event = match notifier.next_due() {
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(due) => rx.recv_timeout(due.saturating_duration_since(Instant::now())),
        };
        if crate::lifecycle::should_shutdown() {
            return;
        }
        match event {
            Ok(e) => {
                let cfg = crate::config::get();
                if admits(cfg.notify_level, cfg.policy_mode, &e) {
                    notifier.add(e, Instant::now());
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let cfg = crate::config::get();
        notifier.tick(Instant::now(), &|exe| cfg.is_desktop_app(exe));
        let dropped = DROPPED.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            mgd_common::sync_eprint!("[notify] queue full: {dropped} notifications dropped");
        }
    }
}

// ── grouping ──────────────────────────────────────────────────────────────────

/// Events told by one notification.
#[derive(Default)]
struct Group {
    events: Vec<Event>,
    /// When to send, and since when something is waiting to be sent.
    due: Option<(Instant, Instant)>,
    /// ID and first display of the notification to update.
    shown: Option<(u32, Instant)>,
}

struct Notifier {
    /// Closings, problems, freezes.
    groups: [Group; 3],
    sender: Sender,
    missing_logged: bool,
}

impl Notifier {
    fn new(program: impl Into<std::path::PathBuf>) -> Self {
        Self {
            groups: Default::default(),
            sender: Sender {
                program: program.into(),
                support: Support::Actions,
                waiter: None,
            },
            missing_logged: false,
        }
    }

    fn add(&mut self, e: Event, now: Instant) {
        let g = &mut self.groups[match e {
            Event::Closed(_) => 0,
            Event::Problem { .. } => 1,
            _ => 2,
        }];
        if g.due.is_none() && g.shown.is_some_and(|(_, at)| now >= at + WINDOW) {
            *g = Group::default();
        }
        g.events.push(e);
        g.due.get_or_insert((now + GATHER, now));
    }

    fn next_due(&self) -> Option<Instant> {
        self.groups.iter().filter_map(|g| Some(g.due?.0)).min()
    }

    fn tick(&mut self, now: Instant, known: &dyn Fn(&str) -> bool) {
        for g in &mut self.groups {
            let Some((_, since)) = g.due.filter(|(at, _)| *at <= now) else {
                continue;
            };
            let note = compose(&g.events, known);
            match self.sender.send(&note, g.shown.map(|(id, _)| id)) {
                Ok(Some(id)) => {
                    g.shown = Some((id, g.shown.map_or(now, |(_, at)| at)));
                    g.due = None;
                }
                // Without an ID it cannot be updated: the next one starts afresh.
                Ok(None) => *g = Group::default(),
                Err(Failure::Missing) => {
                    if !std::mem::replace(&mut self.missing_logged, true) {
                        mgd_common::sync_eprint!(
                            "[notify] notify-send not found: no desktop notifications"
                        );
                    }
                    *g = Group::default();
                }
                // The desktop may still be starting, or plasmashell restarting.
                Err(Failure::Refused(_)) if now < since + WINDOW => {
                    g.due = Some((now + GATHER, since));
                }
                Err(Failure::Refused(why)) => {
                    mgd_common::sync_eprint!("[notify] not delivered: {}", printable(&why));
                    *g = Group::default();
                }
            }
        }
    }
}

// ── text ──────────────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq)]
struct Note {
    title: String,
    body: String,
    /// List shown by the "Details" button.
    details: Option<String>,
}

/// One application, whatever the number of its processes.
struct Row<'a> {
    label: &'a str,
    count: usize,
    tabs: usize,
    freed: Kb,
    /// The latest one.
    last: Option<&'a Closing>,
}

fn rows<'a>(apps: impl Iterator<Item = (&'a App, Option<&'a Closing>)>) -> Vec<Row<'a>> {
    let mut rows: Vec<Row> = Vec::new();
    for (app, closing) in apps {
        let i = rows.iter().position(|r| r.label == app.label);
        let i = i.unwrap_or_else(|| {
            rows.push(Row {
                label: &app.label,
                count: 0,
                tabs: 0,
                freed: Kb(0),
                last: None,
            });
            rows.len() - 1
        });
        let r = &mut rows[i];
        r.count += 1;
        r.tabs += usize::from(app.tab);
        r.freed = r.freed.saturating_add(closing.map_or(Kb(0), |c| c.freed));
        r.last = closing;
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.freed));
    rows
}

/// "Firefox (8 tabs)". `known` tells the programs of a `.desktop` file.
// ponytail: a capital letter, not the translated name of the .desktop file.
fn label(r: &Row, known: &dyn Fn(&str) -> bool) -> String {
    let mut name = printable(r.label);
    if known(r.label)
        && let Some(first) = name.get_mut(..1)
    {
        first.make_ascii_uppercase();
    }
    let s = if r.count == 1 { "" } else { "s" };
    match (r.count, r.tabs) {
        (n, tabs) if n == tabs => format!("{name} ({n} tab{s})"),
        (1, _) => name,
        (n, _) => format!("{name} ({n} processes)"),
    }
}

fn names(rows: &[Row], known: &dyn Fn(&str) -> bool) -> String {
    let first: Vec<_> = rows
        .iter()
        .take(MAX_NAMES)
        .map(|r| label(r, known))
        .collect();
    let mut out = first.join(", ");
    if rows.len() > MAX_NAMES {
        out += &format!(" and {} more", rows.len() - MAX_NAMES);
    }
    out
}

/// The name of the only one, or how many there are.
fn one_or_count(rows: &[Row], what: &str, known: &dyn Fn(&str) -> bool) -> String {
    match rows {
        [one] => label(one, known),
        _ => format!("{} {what}", rows.len()),
    }
}

fn size(kb: Kb) -> String {
    match kb.mib() {
        mb if mb >= 1024.0 => format!("{:.1} GB", mb / 1024.0),
        mb => format!("{mb:.0} MB"),
    }
}

fn compose(events: &[Event], known: &dyn Fn(&str) -> bool) -> Note {
    match events.first() {
        Some(Event::Closed(_)) => compose_closings(events, known),
        Some(Event::Problem { .. }) => compose_problems(events),
        _ => compose_freezes(events, known),
    }
}

fn compose_closings(events: &[Event], known: &dyn Fn(&str) -> bool) -> Note {
    let closings = || {
        events.iter().filter_map(|e| match e {
            Event::Closed(c) => Some(c),
            _ => None,
        })
    };
    let of = |deleted: bool| {
        let wanted = closings().filter(|c| (c.how == How::Deleted) == deleted);
        rows(wanted.map(|c| (&c.app, Some(c))))
    };
    let (apps, builds) = (of(false), of(true));
    let mut done = Vec::new();
    if !apps.is_empty() {
        done.push(format!("closed {}", one_or_count(&apps, "apps", known)));
    }
    if !builds.is_empty() {
        done.push(format!(
            "deleted {}",
            one_or_count(&builds, "builds", known)
        ));
    }
    let title = format!("mgd {}", done.join(" and "));

    let all: Vec<Row> = apps.into_iter().chain(builds).collect();
    let mut reasons: Vec<&str> = Vec::new();
    for c in closings() {
        if !reasons.contains(&c.reason.as_str()) {
            reasons.push(&c.reason);
        }
    }
    reasons.truncate(MAX_NAMES);
    let freed = Kb(closings().map(|c| c.freed.0).sum());
    let mut body = String::new();
    if all.len() > 1 {
        body = format!("{}\n", names(&all, known));
    }
    body += &format!(
        "Freed about {}. Reason: {}.",
        size(freed),
        printable(&reasons.join(", "))
    );
    if closings().any(|c| c.how == How::Saved) {
        body += " State saved: mgd reopens it once memory allows.";
    }
    if let Some(r) = closings().find_map(|c| c.reading) {
        body += &format!(
            "\nAt that time: {} of RAM available, memory pressure (PSI) {:.0}%.",
            size(r.available),
            r.psi
        );
    }
    let details = (all.len() > 1).then(|| {
        let mut lines: Vec<String> = all
            .iter()
            .take(MAX_LINES)
            .filter_map(|r| {
                let c = r.last?;
                let saved = if c.how == How::Saved { ", saved" } else { "" };
                Some(format!(
                    "{} {}: {}, {}{saved}",
                    c.at,
                    label(r, known),
                    size(r.freed),
                    printable(&c.reason)
                ))
            })
            .collect();
        if all.len() > MAX_LINES {
            lines.push(format!(
                "and {} more: run mgctl events",
                all.len() - MAX_LINES
            ));
        }
        lines.join("\n")
    });
    Note {
        title,
        body,
        details,
    }
}

fn compose_problems(events: &[Event]) -> Note {
    let mut all: Vec<(&str, &str)> = Vec::new();
    for e in events {
        if let Event::Problem { title, detail, .. } = e
            && !all.contains(&(title, detail))
        {
            all.push((title, detail));
        }
    }
    // An error message may quote a whole configuration line.
    let short = |s: &str| printable(&s.chars().take(300).collect::<String>());
    let (title, body) = match all[..] {
        [(title, detail)] => (short(title), short(detail)),
        _ => {
            let lines: Vec<_> = all
                .iter()
                .take(MAX_LINES)
                .map(|(t, d)| format!("{}: {}", short(t), short(d)))
                .collect();
            (format!("mgd: {} problems", all.len()), lines.join("\n"))
        }
    };
    Note {
        title,
        body,
        details: None,
    }
}

fn compose_freezes(events: &[Event], known: &dyn Fn(&str) -> bool) -> Note {
    type Pick = fn(&Event) -> Option<&App>;
    let kinds: [(&str, Pick); 3] = [
        ("froze", |e| match e {
            Event::Froze(a) => Some(a),
            _ => None,
        }),
        ("resumed", |e| match e {
            Event::Resumed(a) => Some(a),
            _ => None,
        }),
        ("restored", |e| match e {
            Event::Restored(a) => Some(a),
            _ => None,
        }),
    ];
    let (mut done, mut lines) = (Vec::new(), Vec::new());
    for (verb, pick) in kinds {
        let rows = rows(events.iter().filter_map(pick).map(|a| (a, None)));
        if !rows.is_empty() {
            done.push(format!("{verb} {}", one_or_count(&rows, "apps", known)));
            lines.push(format!("{verb}: {}", names(&rows, known)));
        }
    }
    let spikes = events.iter().filter_map(|e| match e {
        Event::SpikeOver(text) => Some(printable(text)),
        _ => None,
    });
    lines.extend(spikes);
    Note {
        title: match done.is_empty() {
            true => "mgd: build finished".into(),
            false => format!("mgd {}", done.join(", ")),
        },
        body: lines.join("\n"),
        details: None,
    }
}

// ── notify-send ───────────────────────────────────────────────────────────────

/// What `notify-send` and the notification server can do, found out by trying.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
enum Support {
    Plain,
    /// `--print-id`, `--replace-id`
    Replace,
    /// `--action`
    Actions,
}

enum Failure {
    Missing,
    Refused(String),
}

struct Sender {
    program: std::path::PathBuf,
    support: Support,
    /// The only wait for a click.
    waiter: Option<(Arc<AtomicBool>, std::thread::JoinHandle<()>)>,
}

fn command(program: &std::path::Path, options: &[String], title: &str, body: &str) -> Command {
    // Servers read the body as markup, and notify-send expands its backslashes.
    let body = body
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\\', "\\\\");
    let mut cmd = Command::new(program);
    cmd.arg("--app-name=mgd")
        .args(options)
        .args(["--", title, &body])
        // "Unknown option" is recognized below.
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // One that hangs must not outlive the daemon: systemd would wait for it.
    // SAFETY: prctl is async-signal-safe and touches no memory.
    unsafe {
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    cmd
}

/// Status of `child` if it ends within `limit`.
fn ended(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let end = Instant::now() + limit;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if Instant::now() >= end {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// First line of the output; empty at the end of the stream or after `limit`.
fn first_line(out: &mut BufReader<ChildStdout>, limit: Duration) -> String {
    let mut fd = libc::pollfd {
        fd: out.get_ref().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let mut line = String::new();
    // SAFETY: one valid pollfd, whose descriptor `out` keeps open.
    if unsafe { libc::poll(&mut fd, 1, limit.as_millis() as i32) } > 0 {
        let _ = out.read_line(&mut line);
    }
    line
}

impl Sender {
    /// Returns the ID to give back in `replace` to update this notification.
    fn send(&mut self, note: &Note, mut replace: Option<u32>) -> Result<Option<u32>, Failure> {
        if note.details.is_some() {
            self.stop_waiting();
        }
        loop {
            let details = note.details.as_ref();
            let button = details.filter(|_| self.support == Support::Actions);
            let mut body = note.body.clone();
            if details.is_some() && button.is_none() {
                body += "\nRun mgctl events for the list.";
            }
            let mut options = Vec::new();
            if self.support >= Support::Replace {
                options.push("--print-id".to_owned());
                options.extend(replace.map(|id| format!("--replace-id={id}")));
            }
            if button.is_some() {
                // Implies --wait. Given explicitly, notify-send would wait even on a
                // server without buttons, instead of reporting it.
                options.push("--action=details=Details".into());
            }
            let mut child = command(&self.program, &options, &note.title, &body)
                .spawn()
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => Failure::Missing,
                    _ => Failure::Refused(e.to_string()),
                })?;
            let mut out = BufReader::new(child.stdout.take().expect("piped"));
            let line = first_line(&mut out, SERVER_WAIT);
            let id = line.trim().parse().ok().filter(|id| *id > 0);
            if let Some(id) = id {
                if let Some(list) = button {
                    // Shown, but an error follows: this server has no buttons.
                    if ended(&mut child, Duration::from_secs(1)).is_some_and(|s| !s.success()) {
                        self.support = Support::Replace;
                        replace = Some(id);
                        continue;
                    }
                    self.wait_for_click(child, out, list.clone());
                } else if ended(&mut child, SERVER_WAIT).is_none() {
                    kill(&mut child);
                }
                return Ok(Some(id));
            }
            // An ID of 0 is a failure; with a button it would then wait for nothing.
            let limit = if line.is_empty() { 2 } else { 0 };
            if ended(&mut child, Duration::from_secs(limit)).is_some_and(|s| s.success()) {
                return Ok(None);
            }
            kill(&mut child);
            let mut error = String::new();
            if let Some(mut e) = child.stderr.take() {
                let _ = e.read_to_string(&mut error);
            }
            self.support = match self.support {
                Support::Actions if error.contains("Unknown option") => Support::Replace,
                Support::Replace if error.contains("Unknown option") => Support::Plain,
                _ => return Err(Failure::Refused(error.trim().to_owned())),
            };
        }
    }

    fn stop_waiting(&mut self) {
        if let Some((stop, thread)) = self.waiter.take() {
            stop.store(true, Ordering::Relaxed);
            let _ = thread.join();
        }
    }

    /// Show `list` if the button is clicked within [`CLICK_WAIT`].
    fn wait_for_click(&mut self, mut child: Child, mut out: BufReader<ChildStdout>, list: String) {
        let stop = Arc::new(AtomicBool::new(false));
        let (stopped, program) = (Arc::clone(&stop), self.program.clone());
        let wait = move || {
            let end = Instant::now() + CLICK_WAIT;
            while ended(&mut child, Duration::from_millis(100)).is_none() {
                if stopped.load(Ordering::Relaxed)
                    || Instant::now() >= end
                    || crate::lifecycle::should_shutdown()
                {
                    // Not SIGINT, on which notify-send closes the notification.
                    return kill(&mut child);
                }
            }
            let mut answer = String::new();
            let _ = out.read_to_string(&mut answer);
            if answer.trim() == "details"
                && let Ok(mut c) = command(&program, &[], "Closed by mgd", &list).spawn()
                && ended(&mut c, SERVER_WAIT).is_none()
            {
                kill(&mut c);
            }
        };
        match std::thread::Builder::new()
            .name("mgd-notify-click".into())
            .spawn(wait)
        {
            Ok(thread) => self.waiter = Some((stop, thread)),
            Err(e) => mgd_common::sync_eprint!("[notify] Details button inactive: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;

    const NOBODY: &dyn Fn(&str) -> bool = &|_| false;

    fn closing(name: &str, tab: bool) -> Event {
        let mut app = App::named(name);
        app.tab = tab;
        Event::Closed(Closing {
            app,
            freed: Kb(100 * 1024),
            reason: "memory pressure".into(),
            how: How::Closed,
            reading: Some(Reading {
                available: Kb(1536 * 1024),
                psi: 34.2,
            }),
            at: "14:03".into(),
        })
    }

    /// A `notify-send` that records its arguments, one call per line, then runs `then`.
    fn fake(dir: &TestDir, then: &str) -> Notifier {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.0.join("notify-send");
        let log = dir.0.join("calls");
        let script = format!(
            "#!/bin/sh\n{{ printf '%s|' \"$@\" | tr '\\n' '~'; echo; }} >>'{}'\n{then}\n",
            log.display()
        );
        let source = dir.0.join("source");
        std::fs::write(&source, script).unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Written by another process: a descriptor inherited by the child of a
        // parallel test would make the script "busy" (ETXTBSY).
        let copied = Command::new("cp").args([&source, &path]).status().unwrap();
        assert!(copied.success());
        Notifier::new(path)
    }

    fn calls(dir: &TestDir) -> Vec<String> {
        std::fs::read_to_string(dir.0.join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn wait_for_calls(dir: &TestDir, n: usize) -> Vec<String> {
        let end = Instant::now() + Duration::from_secs(10);
        while calls(dir).len() < n && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        calls(dir)
    }

    #[test]
    fn one_application_is_named_with_gain_reason_and_memory_state() {
        let note = compose(&[closing("foo", false)], NOBODY);
        assert_eq!(note.title, "mgd closed foo");
        assert_eq!(
            note.body,
            "Freed about 100 MB. Reason: memory pressure.\n\
             At that time: 1.5 GB of RAM available, memory pressure (PSI) 34%."
        );
        assert_eq!(note.details, None);
    }

    #[test]
    fn eight_tabs_are_one_application() {
        let tabs: Vec<_> = (0..8).map(|_| closing("firefox", true)).collect();
        let known: &dyn Fn(&str) -> bool = &|exe| exe == "firefox";
        let note = compose(&tabs, known);
        assert_eq!(note.title, "mgd closed Firefox (8 tabs)");
        assert!(
            note.body.starts_with("Freed about 800 MB."),
            "{}",
            note.body
        );
        assert_eq!(note.details, None);
        // The main process with its tabs is not "nine tabs".
        let mut all = tabs;
        all.push(closing("firefox", false));
        assert_eq!(
            compose(&all, known).title,
            "mgd closed Firefox (9 processes)"
        );
    }

    #[test]
    fn processes_are_attributed_to_their_application() {
        let app = |name, exe, cmdline| App::new(name, exe, cmdline);
        let tab = app("Isolated Web Co", Some("firefox"), "");
        assert_eq!((tab.label.as_str(), tab.tab), ("firefox", true));
        assert!(!app("RDD Process", Some("firefox"), "").tab);
        assert!(app("chrome", Some("chrome"), "/x/chrome --type=renderer --y").tab);
        assert!(!app("code", Some("code"), "/x/code --type=renderer").tab);
        // Two scripts are not one application called "python3".
        assert_eq!(app("foo.py", Some("python3.14"), "").label, "foo.py");
    }

    #[test]
    fn eleven_applications_make_one_notification_then_updates_for_a_minute() {
        let dir = TestDir::new();
        let mut n = fake(&dir, "echo 7");
        let t = Instant::now();
        let at = |s| t + Duration::from_secs(s);
        for i in 0..11 {
            n.add(closing(&format!("app{i}"), false), at(i / 3));
        }
        n.tick(at(4), NOBODY);
        assert!(calls(&dir).is_empty(), "still gathering");
        n.tick(at(5), NOBODY);
        let first = calls(&dir);
        assert_eq!(first.len(), 1, "{first:?}");
        assert!(first[0].contains("|--|mgd closed 11 apps|app0, app1, app2 and 8 more~"));
        assert!(first[0].contains("--action=details=Details"));
        assert!(!first[0].contains("--replace-id"));

        n.add(closing("late", false), at(30));
        n.tick(at(35), NOBODY);
        let second = calls(&dir);
        assert_eq!(second.len(), 2);
        assert!(second[1].contains("--replace-id=7|"));
        assert!(second[1].contains("mgd closed 12 apps"));

        // The minute runs from the first display (5 s), not from the update.
        n.add(closing("new", false), at(66));
        n.tick(at(71), NOBODY);
        let third = calls(&dir);
        assert_eq!(third.len(), 3);
        assert!(third[2].contains("mgd closed new") && !third[2].contains("--replace-id"));
        n.sender.stop_waiting();
    }

    #[test]
    fn one_notification_per_category() {
        let dir = TestDir::new();
        let mut n = fake(&dir, "echo 7");
        let t = Instant::now();
        n.add(closing("foo", false), t);
        for title in ["first", "second", "second"] {
            n.add(
                Event::Problem {
                    title: title.into(),
                    detail: "why".into(),
                    config: false,
                },
                t,
            );
        }
        n.add(Event::Froze(App::named("bar")), t);
        n.add(Event::Froze(App::named("baz")), t);
        n.add(Event::Resumed(App::named("bar")), t);
        n.add(Event::SpikeOver("cargo session ended".into()), t);
        n.tick(t + GATHER, NOBODY);
        let calls = calls(&dir);
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert!(calls[0].contains("mgd closed foo"));
        assert!(calls[1].contains("mgd: 2 problems|first: why~second: why|"));
        assert!(calls[2].contains(
            "mgd froze 2 apps, resumed bar|froze: bar, baz~resumed: bar~cargo session ended|"
        ));
    }

    #[test]
    fn a_click_shows_the_list_and_a_new_wait_replaces_the_old_one() {
        let dir = TestDir::new();
        // Waits for a click only when a button was asked for.
        let mut n = fake(
            &dir,
            "echo 7\ncase \"$*\" in *--action*) \
             while [ ! -e \"$0.click\" ]; do sleep 0.05; done; echo details;; esac",
        );
        let two = compose(&[closing("foo", false), closing("bar", false)], NOBODY);
        assert!(n.sender.send(&two, None).is_ok_and(|id| id == Some(7)));
        let old = Arc::clone(&n.sender.waiter.as_ref().unwrap().0);
        assert!(n.sender.send(&two, Some(7)).is_ok());
        assert!(old.load(Ordering::Relaxed), "the first wait was ended");
        assert_eq!(calls(&dir).len(), 2);
        std::fs::write(dir.0.join("notify-send.click"), "").unwrap();
        let calls = wait_for_calls(&dir, 3);
        assert_eq!(
            calls.get(2).map(String::as_str),
            Some(
                "--app-name=mgd|--|Closed by mgd|\
                 14:03 foo: 100 MB, memory pressure~14:03 bar: 100 MB, memory pressure|"
            )
        );
        n.sender.stop_waiting();
    }

    #[test]
    fn without_actions_the_text_points_to_mgctl_events() {
        // A server without buttons: shown, then an error.
        let dir = TestDir::new();
        let mut n = fake(&dir, "echo 7\ncase \"$*\" in *--action*) exit 1;; esac");
        let two = compose(&[closing("foo", false), closing("bar", false)], NOBODY);
        assert!(n.sender.send(&two, None).is_ok_and(|id| id == Some(7)));
        let calls_ = calls(&dir);
        assert_eq!(calls_.len(), 2);
        assert!(calls_[1].contains("--replace-id=7|") && !calls_[1].contains("--action"));
        assert!(calls_[1].contains("Run mgctl events"));
        assert!(!calls_[0].contains("--wait"), "it would hide the error");
        assert!(n.sender.waiter.is_none());

        // An old notify-send that knows none of the options.
        let dir = TestDir::new();
        let mut n = fake(
            &dir,
            "case \"$*\" in *--print-id*) echo 'Unknown option --print-id' >&2; exit 1;; esac",
        );
        assert!(n.sender.send(&two, None).is_ok_and(|id| id.is_none()));
        assert_eq!(n.sender.support, Support::Plain);
        let last = calls(&dir).pop().unwrap();
        assert!(
            last.starts_with("--app-name=mgd|--|mgd closed 2 apps|"),
            "{last}"
        );
        assert!(last.contains("Run mgctl events"));
    }

    #[test]
    fn hostile_names_stay_text() {
        let dir = TestDir::new();
        let mut n = fake(&dir, "echo 7");
        let t = Instant::now();
        n.add(closing("--help", false), t);
        n.add(closing("<b>&\\n\u{1b}[31m", false), t);
        n.tick(t + GATHER, NOBODY);
        let call = calls(&dir).pop().unwrap();
        let (_, text) = call
            .split_once("|--|")
            .expect("options end before the title");
        assert!(
            text.starts_with("mgd closed 2 apps|--help, &lt;b&gt;&amp;\\\\n\\\\u{1b}[31m~"),
            "{text}"
        );
        n.sender.stop_waiting();
        let alone = compose(&[closing("é", false)], &|_| true);
        assert_eq!(alone.title, "mgd closed é");
    }

    #[test]
    fn a_missing_notify_send_is_logged_once_and_a_failing_one_is_retried() {
        let mut n = Notifier::new("/nonexistent/notify-send");
        let t = Instant::now();
        for i in 0..2 {
            let at = t + Duration::from_secs(i * 10);
            n.add(closing("foo", false), at);
            n.tick(at + GATHER, NOBODY);
            assert!(n.missing_logged && n.next_due().is_none());
        }

        let dir = TestDir::new();
        let mut n = fake(&dir, "[ -e \"$0.up\" ] || exit 1; echo 7");
        n.add(closing("foo", false), t);
        n.tick(t + GATHER, NOBODY);
        assert!(n.next_due().is_some(), "kept for later");
        std::fs::write(dir.0.join("notify-send.up"), "").unwrap();
        n.tick(t + GATHER * 2, NOBODY);
        assert!(n.next_due().is_none());
        assert_eq!(calls(&dir).len(), 2);
    }

    #[test]
    fn a_full_queue_drops_and_counts_without_waiting() {
        // Nobody reads: a blocking send would hang here.
        let (tx, _rx) = sync_channel(QUEUE_LEN);
        let before = DROPPED.load(Ordering::Relaxed);
        for _ in 0..QUEUE_LEN + 5 {
            enqueue(&tx, closing("foo", false));
        }
        assert_eq!(DROPPED.load(Ordering::Relaxed) - before, 5);
    }

    #[test]
    fn levels_and_observe_mode() {
        let problem = |config| Event::Problem {
            title: String::new(),
            detail: String::new(),
            config,
        };
        let events = [
            closing("foo", false),
            problem(false),
            problem(true),
            Event::Froze(App::named("foo")),
            Event::Resumed(App::named("foo")),
            Event::Restored(App::named("foo")),
            Event::SpikeOver(String::new()),
        ];
        let admitted = |level, mode| events.iter().filter(|e| admits(level, mode, e)).count();
        assert_eq!(admitted(NotifyLevel::Off, Mode::Apply), 0);
        assert_eq!(admitted(NotifyLevel::Important, Mode::Apply), 3);
        assert_eq!(admitted(NotifyLevel::All, Mode::Apply), 7);
        // Only the rejected configuration, which causes the observe mode itself.
        assert_eq!(admitted(NotifyLevel::All, Mode::Observe), 1);
        assert!(admits(
            NotifyLevel::Important,
            Mode::Observe,
            &problem(true)
        ));
        assert_eq!(NotifyLevel::default(), NotifyLevel::Important);
    }
}
