//! Forgotten files on a tmpfs, which occupy RAM or swap until someone deletes
//! them. `[[clean_paths]]` says where to look and for what.
//!
//! An element is a recognized Cargo target directory at any depth, or else a whole
//! top-level entry: a directory still partly used is never split. It is forgotten
//! once BOTH clocks reach the rule's delay:
//!  - time since a scan last saw it open, mapped or used as a working directory
//!    (starts from zero with the daemon, does not advance during suspend);
//!  - time since the newest access or change of any file inside. tmp.mount uses
//!    strictatime, so even a read that falls between two scans is caught.
//!
//! Any doubt (foreign owner, socket, mount, unreadable entry...) counts as use.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mgd_common::logger::{LogAction, Logger};
use mgd_common::settings::{CleanAction, CleanKind, CleanPath, clean_root};

use crate::config::CompiledConfig;

const SCAN_EVERY: Duration = Duration::from_secs(300);
const MAX_DEPTH: usize = 64;
const MAX_ENTRIES: usize = 500_000;
const CACHEDIR_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

// ── reading a tree without leaving a trace ────────────────────────────────────

fn cvt(ret: i32) -> io::Result<i32> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

/// Open relative to `at`, never through a symlink. O_NOATIME keeps our own scans
/// from looking like use, to us and to systemd-tmpfiles.
fn open_at(at: RawFd, name: &CStr, flags: i32) -> io::Result<OwnedFd> {
    let flags = flags | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: `name` is NUL-terminated; the returned descriptor is owned by nobody else.
    unsafe {
        let fd = cvt(libc::openat(at, name.as_ptr(), flags | libc::O_NOATIME))?;
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// The root itself often belongs to root, which forbids O_NOATIME.
fn open_root(root: &Path) -> io::Result<OwnedFd> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)
        .map(OwnedFd::from)
}

fn stat_at(at: RawFd, name: &CStr) -> io::Result<libc::stat> {
    // SAFETY: zeroed stat is valid storage and `name` is NUL-terminated.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        cvt(libc::fstatat(
            at,
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        ))?;
        Ok(st)
    }
}

fn names_in(dir: OwnedFd) -> io::Result<Vec<CString>> {
    // SAFETY: fdopendir takes ownership of the descriptor on success and closedir
    // releases it; each entry is copied before the next readdir.
    unsafe {
        let raw = dir.into_raw_fd();
        let stream = libc::fdopendir(raw);
        if stream.is_null() {
            let e = io::Error::last_os_error();
            libc::close(raw);
            return Err(e);
        }
        let mut names = Vec::new();
        let result = loop {
            *libc::__errno_location() = 0;
            let entry = libc::readdir(stream);
            if entry.is_null() {
                let e = io::Error::last_os_error();
                break if e.raw_os_error() == Some(0) {
                    Ok(names)
                } else {
                    Err(e)
                };
            }
            let name = CStr::from_ptr((*entry).d_name.as_ptr());
            if name != c"." && name != c".." {
                names.push(name.to_owned());
            }
        };
        libc::closedir(stream);
        result
    }
}

/// What one element looks like now.
#[derive(Clone, Debug, Default, PartialEq)]
struct Tree {
    ino: u64,
    bytes: u64,
    entries: usize,
    /// Newest access or change, in ns since the epoch. Directory access times are
    /// ignored: listing a directory is not using its files.
    newest: i64,
    /// Change time of the top directory alone: renaming it touches nothing else.
    top_changed: i64,
    doubt: Option<&'static str>,
}

impl Tree {
    fn last_use(&self) -> i64 {
        self.newest.max(self.top_changed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Build,
    Other,
}

struct Element {
    path: PathBuf,
    kind: Kind,
    tree: Tree,
}

struct Walk {
    uid: u32,
    dev: u64,
    /// Files with several links, counted once.
    linked: HashSet<u64>,
    find_builds: bool,
    builds: Vec<Element>,
}

/// The path of `name` under `parent`, unless it could not be compared or logged
/// reliably.
fn child_path(parent: Option<&Path>, name: &CStr) -> Option<PathBuf> {
    let name = name.to_str().ok()?;
    (!name.chars().any(char::is_control)).then(|| parent.map(|p| p.join(name)))?
}

fn is_cargo_build(dir: RawFd, names: &[CString]) -> bool {
    let has = |n: &CStr| names.iter().any(|x| x.as_c_str() == n);
    if !has(c"CACHEDIR.TAG") || !has(c".rustc_info.json") {
        return false;
    }
    let Ok(fd) = open_at(dir, c"CACHEDIR.TAG", 0) else {
        return false;
    };
    let mut head = Vec::new();
    use io::Read;
    std::fs::File::from(fd)
        .take(4096)
        .read_to_end(&mut head)
        .is_ok()
        && head.starts_with(CACHEDIR_SIGNATURE)
        && head.windows(16).any(|w| w == b"created by cargo")
}

impl Walk {
    fn new(dev: u64, find_builds: bool) -> Self {
        Self {
            uid: mgd_common::util::current_uid(),
            dev,
            linked: HashSet::new(),
            find_builds,
            builds: Vec::new(),
        }
    }

    /// Measure `name`. Builds found on the way are set aside in `builds` and their
    /// size is left out of the directory containing them.
    fn measure(&mut self, at: RawFd, name: &CStr, path: Option<&Path>, depth: usize) -> Tree {
        let doubtful = |why| Tree {
            doubt: Some(why),
            ..Tree::default()
        };
        let Ok(st) = stat_at(at, name) else {
            return doubtful("changed while being read");
        };
        if st.st_uid != self.uid {
            return doubtful("owned by another user");
        }
        if st.st_dev != self.dev {
            return doubtful("contains a mount point");
        }
        let ns = |s: i64, n: i64| s.saturating_mul(1_000_000_000).saturating_add(n);
        let mtime = ns(st.st_mtime, st.st_mtime_nsec);
        let ctime = ns(st.st_ctime, st.st_ctime_nsec);
        let mut tree = Tree {
            ino: st.st_ino,
            bytes: st.st_blocks as u64 * 512,
            entries: 1,
            newest: mtime,
            top_changed: ctime,
            doubt: None,
        };
        match st.st_mode & libc::S_IFMT {
            libc::S_IFREG => {
                tree.newest = mtime.max(ns(st.st_atime, st.st_atime_nsec));
                if st.st_nlink > 1 && !self.linked.insert(st.st_ino) {
                    tree.bytes = 0;
                }
                return tree;
            }
            libc::S_IFLNK => return tree,
            libc::S_IFDIR => {}
            _ => return doubtful("contains a socket or special file"),
        }
        if depth >= MAX_DEPTH {
            return doubtful("too deep");
        }
        let Ok(dir) = open_at(at, name, libc::O_DIRECTORY) else {
            return doubtful("unreadable directory");
        };
        let Ok(names) = dir.try_clone().and_then(names_in) else {
            return doubtful("unreadable directory");
        };
        let found_before = self.builds.len();
        for n in &names {
            let child = child_path(path, n);
            let t = self.measure(dir.as_raw_fd(), n, child.as_deref(), depth + 1);
            tree.bytes += t.bytes;
            tree.entries += t.entries;
            tree.newest = tree.newest.max(t.last_use());
            tree.doubt = tree.doubt.or(t.doubt);
            if tree.entries > MAX_ENTRIES {
                return doubtful("too many files");
            }
        }
        if self.find_builds
            && let Some(path) = path
            && is_cargo_build(dir.as_raw_fd(), &names)
        {
            // A build directory swallows any build nested in it.
            for nested in self.builds.drain(found_before..) {
                tree.bytes += nested.tree.bytes;
            }
            self.builds.push(Element {
                path: path.to_owned(),
                kind: Kind::Build,
                tree: tree.clone(),
            });
            tree.bytes = 0;
        }
        tree
    }
}

/// Every element under `root`.
fn elements(root: &Path, find_builds: bool) -> io::Result<Vec<Element>> {
    let dir = open_root(root)?;
    let dev = stat_at(dir.as_raw_fd(), c".")?.st_dev;
    let mut walk = Walk::new(dev, find_builds);
    let mut found = Vec::new();
    for name in names_in(dir.try_clone()?)? {
        let Some(path) = child_path(Some(root), &name) else {
            continue;
        };
        let tree = walk.measure(dir.as_raw_fd(), &name, Some(&path), 0);
        if !walk.builds.last().is_some_and(|b| b.path == path) {
            found.push(Element {
                path,
                kind: Kind::Other,
                tree,
            });
        }
    }
    found.append(&mut walk.builds);
    Ok(found)
}

// ── who uses what ─────────────────────────────────────────────────────────────

struct Mount {
    dev: String,
    fs_root: PathBuf,
    point: PathBuf,
    exact_atime: bool,
}

fn parse_mount(line: &str) -> Option<Mount> {
    // mountinfo writes blanks and backslashes as \ooo.
    let unescape = |s: &str| {
        let mut out = Vec::new();
        let mut b = s.as_bytes();
        while let Some((&c, rest)) = b.split_first() {
            let code = (c == b'\\')
                .then(|| rest.get(..3))
                .flatten()
                .and_then(|o| std::str::from_utf8(o).ok())
                .and_then(|o| u8::from_str_radix(o, 8).ok());
            out.push(code.unwrap_or(c));
            b = if code.is_some() { &rest[3..] } else { rest };
        }
        PathBuf::from(std::ffi::OsStr::from_bytes(&out))
    };
    let f: Vec<&str> = line.split(' ').collect();
    Some(Mount {
        dev: f.get(2)?.to_string(),
        fs_root: unescape(f.get(3)?),
        point: unescape(f.get(4)?),
        exact_atime: !f
            .get(5)?
            .split(',')
            .any(|o| matches!(o, "noatime" | "relatime" | "ro")),
    })
}

fn mounts() -> io::Result<Vec<Mount>> {
    Ok(std::fs::read_to_string("/proc/self/mountinfo")?
        .lines()
        .filter_map(parse_mount)
        .collect())
}

fn mount_of<'a>(mounts: &'a [Mount], path: &Path) -> Option<&'a Mount> {
    mounts
        .iter()
        // The last one wins between mounts stacked on the same point.
        .rev()
        .filter(|m| path.starts_with(&m.point))
        .max_by_key(|m| m.point.as_os_str().len())
}

/// Are reads always reflected in access times below `root`?
fn exact_atime(root: &Path) -> bool {
    mounts().is_ok_and(|m| mount_of(&m, root).is_some_and(|m| m.exact_atime))
}

/// Every path below `root` that a process holds (descriptor, mapping, working or
/// root directory, executable) or that is mounted somewhere.
/// Processes we may not inspect are covered by access times only.
fn used_paths(root: &Path) -> io::Result<Vec<PathBuf>> {
    let own = std::process::id();
    let mut used = Vec::new();
    let mut add = |bytes: &[u8]| {
        let bytes = bytes.strip_suffix(b" (deleted)").unwrap_or(bytes);
        let p = Path::new(std::ffi::OsStr::from_bytes(bytes));
        if p != root && p.starts_with(root) {
            used.push(p.to_owned());
        }
    };
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        match entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        {
            Some(pid) if pid != own => {}
            _ => continue,
        }
        let dir = entry.path();
        for link in ["cwd", "root", "exe"] {
            if let Ok(p) = std::fs::read_link(dir.join(link)) {
                add(p.as_os_str().as_bytes());
            }
        }
        for fd in std::fs::read_dir(dir.join("fd"))
            .into_iter()
            .flatten()
            .flatten()
        {
            if let Ok(p) = std::fs::read_link(fd.path()) {
                add(p.as_os_str().as_bytes());
            }
        }
        let maps = std::fs::read(dir.join("maps")).unwrap_or_default();
        for line in maps.split(|b| *b == b'\n') {
            if let Some(i) = line.iter().position(|b| *b == b'/') {
                add(&line[i..]);
            }
        }
    }
    let mounts = mounts()?;
    if let Some(home) = mount_of(&mounts, root) {
        for m in &mounts {
            add(m.point.as_os_str().as_bytes());
            // A part of this tmpfs mounted elsewhere.
            if m.dev == home.dev
                && m.fs_root != home.fs_root
                && let Ok(rel) = m.fs_root.strip_prefix(&home.fs_root)
            {
                add(home.point.join(rel).as_os_str().as_bytes());
            }
        }
    }
    Ok(used)
}

fn in_use(used: &[PathBuf], element: &Path) -> bool {
    used.iter().any(|u| u.starts_with(element))
}

// ── tracking ──────────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
struct Clock {
    /// Monotonic, stopped during suspend.
    now: Instant,
    /// Nanoseconds since the epoch, comparable with file times.
    wall: i64,
}

impl Clock {
    fn read() -> Self {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self {
            now: Instant::now(),
            wall: wall.as_nanos() as i64,
        }
    }
}

struct Track {
    kind: Kind,
    rule: CleanPath,
    tree: Tree,
    last_seen_open: Instant,
    flagged: Option<Instant>,
}

impl Track {
    /// Seconds without use: the smaller of the two clocks.
    fn idle(&self, clock: Clock) -> u64 {
        let files = clock.wall.saturating_sub(self.tree.last_use()).max(0) as u64 / 1_000_000_000;
        clock
            .now
            .saturating_duration_since(self.last_seen_open)
            .as_secs()
            .min(files)
    }
}

type Key = (PathBuf, u64);

#[derive(Default)]
struct State {
    tracks: HashMap<Key, Track>,
    scanned: Option<Instant>,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(Default::default);

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn rule_for<'a>(rules: &[&'a CleanPath], e: &Element) -> Option<&'a CleanPath> {
    rules.iter().copied().find(|r| match (r.kind, e.kind) {
        (Some(CleanKind::CargoBuild), Kind::Build) => true,
        (None, Kind::Other) => r
            .min_size_mb
            .is_some_and(|mb| e.tree.bytes >= mb.saturating_mul(1 << 20)),
        _ => false,
    })
}

const MIB: f64 = 1024.0 * 1024.0;

impl State {
    /// Compare what is there now with the previous scan of the same root.
    fn update(
        &mut self,
        root: &Path,
        watched: Vec<(Element, CleanPath)>,
        used: &[PathBuf],
        clock: Clock,
        mode: &str,
        log: &Logger,
    ) {
        let name = |p: &Path| p.display().to_string();
        let live: HashSet<Key> = watched
            .iter()
            .map(|(e, _)| (e.path.clone(), e.tree.ino))
            .collect();
        self.tracks.retain(|key, t| {
            let keep = !key.0.starts_with(root) || live.contains(key);
            if let (false, Some(at)) = (keep, t.flagged) {
                let detail = format!(
                    "no longer present {}s after being flagged",
                    clock.now.saturating_duration_since(at).as_secs()
                );
                log.log_system(LogAction::CleanGone, &name(&key.0), 0.0, &detail);
            }
            keep
        });
        for (e, rule) in watched {
            let open = in_use(used, &e.path);
            let size = e.tree.bytes as f64 / MIB;
            let key = (e.path, e.tree.ino);
            let Some(t) = self.tracks.get_mut(&key) else {
                self.tracks.insert(
                    key,
                    Track {
                        kind: e.kind,
                        rule,
                        tree: e.tree,
                        last_seen_open: clock.now,
                        flagged: None,
                    },
                );
                continue;
            };
            let idle_before = t.idle(clock);
            let used_again =
                open || e.tree.doubt.is_some() || e.tree.last_use() != t.tree.last_use();
            t.tree = e.tree;
            t.rule = rule;
            if used_again {
                t.last_seen_open = clock.now;
                if let Some(at) = t.flagged.take() {
                    let detail = format!(
                        "used again after {idle_before}s idle, {}s after being flagged{}",
                        clock.now.saturating_duration_since(at).as_secs(),
                        t.tree.doubt.map(|d| format!(" ({d})")).unwrap_or_default()
                    );
                    log.log_system(LogAction::CleanReused, &name(&key.0), size, &detail);
                }
                continue;
            }
            let idle = t.idle(clock);
            if t.flagged.is_some() || idle < t.rule.idle_after {
                continue;
            }
            t.flagged = Some(clock.now);
            let detail = format!(
                "kind={} size={size:.0}MB idle={idle}s >= {}s action={} mode={mode}",
                match t.kind {
                    Kind::Build => "build",
                    Kind::Other => "file",
                },
                t.rule.idle_after,
                match t.rule.action {
                    CleanAction::Delete => "delete",
                    CleanAction::Report => "report",
                },
            );
            mgd_common::sync_print!("[cleanup] candidate {}: {detail}", name(&key.0));
            log.log_system(LogAction::CleanCandidate, &name(&key.0), size, &detail);
        }
    }
}

/// One observation pass over every configured root, at most every five minutes.
pub fn cycle(log: &Logger, cfg: &CompiledConfig) {
    let mut state = state();
    if state.scanned.is_some_and(|t| t.elapsed() < SCAN_EVERY) {
        return;
    }
    let first = state.scanned.replace(Instant::now()).is_none();
    let mut roots: Vec<(PathBuf, Vec<&CleanPath>)> = Vec::new();
    for rule in &cfg.clean_paths {
        // Checked again on every scan: mounts come and go.
        match clean_root(&rule.root) {
            Ok(real) => match roots.iter_mut().find(|r| r.0 == real) {
                Some(r) => r.1.push(rule),
                None => roots.push((real, vec![rule])),
            },
            Err(e) if first => mgd_common::sync_print!("[cleanup] rule inactive: {e}"),
            Err(_) => {}
        }
    }
    state
        .tracks
        .retain(|key, _| roots.iter().any(|r| key.0.starts_with(&r.0)));
    for (root, rules) in roots {
        let scan = || -> io::Result<_> {
            let find_builds = rules.iter().any(|r| r.kind.is_some());
            let watched: Vec<_> = elements(&root, find_builds)?
                .into_iter()
                .filter(|e| !protected(cfg, &e.path))
                .filter_map(|e| rule_for(&rules, &e).cloned().map(|r| (e, r)))
                .collect();
            // /proc is only read when there is something to look for.
            let used = if watched.is_empty() {
                Vec::new()
            } else {
                used_paths(&root)?
            };
            Ok((watched, used))
        };
        match scan() {
            Ok((watched, used)) => state.update(
                &root,
                watched,
                &used,
                Clock::read(),
                &if exact_atime(&root) {
                    cfg.cleanup.files.as_str().to_owned()
                } else {
                    format!("{} (access times unreliable)", cfg.cleanup.files.as_str())
                },
                log,
            ),
            Err(e) => mgd_common::sync_eprint!("[cleanup] {}: {e}", root.display()),
        }
    }
}

/// `[[protect]]` also covers an element bearing a protected name.
fn protected(cfg: &CompiledConfig, path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_none_or(|n| cfg.protects(n, None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;
    use std::fs;

    const DELAY: u64 = 7200;

    fn rule(kind: Option<CleanKind>) -> CleanPath {
        CleanPath {
            root: "/tmp".into(),
            kind,
            min_size_mb: kind.is_none().then_some(1),
            idle_after: DELAY,
            action: match kind {
                Some(_) => CleanAction::Delete,
                None => CleanAction::Report,
            },
        }
    }

    fn make_build(dir: &Path) {
        fs::create_dir_all(dir.join("debug")).unwrap();
        fs::write(
            dir.join("CACHEDIR.TAG"),
            [
                CACHEDIR_SIGNATURE,
                b"\n# This file is a cache directory tag created by cargo.\n",
            ]
            .concat(),
        )
        .unwrap();
        fs::write(dir.join(".rustc_info.json"), "{}").unwrap();
        fs::write(dir.join("debug/app"), vec![7u8; 1 << 20]).unwrap();
    }

    struct Bench {
        dir: TestDir,
        state: State,
        start: Clock,
    }

    impl Bench {
        fn new() -> Self {
            Self {
                dir: TestDir::new(),
                state: State::default(),
                start: Clock::read(),
            }
        }
        fn at(&self, secs: u64) -> Clock {
            Clock {
                now: self.start.now + Duration::from_secs(secs),
                wall: self.start.wall + secs as i64 * 1_000_000_000,
            }
        }
        /// Scan as if `secs` had passed.
        fn scan(&mut self, secs: u64) {
            let rules = [rule(Some(CleanKind::CargoBuild)), rule(None)];
            let refs: Vec<_> = rules.iter().collect();
            let root = &self.dir.0;
            let watched = elements(root, true)
                .unwrap()
                .into_iter()
                .filter_map(|e| rule_for(&refs, &e).cloned().map(|r| (e, r)))
                .collect();
            let used = used_paths(root).unwrap();
            let clock = self.at(secs);
            self.state
                .update(root, watched, &used, clock, "observe", &Logger::null());
        }
        fn flagged(&self) -> Vec<String> {
            let mut v: Vec<_> = self
                .state
                .tracks
                .iter()
                .filter(|(_, t)| t.flagged.is_some())
                .map(|(k, _)| k.0.strip_prefix(&self.dir.0).unwrap().display().to_string())
                .collect();
            v.sort();
            v
        }
    }

    #[test]
    fn a_build_is_recognized_by_content_at_any_depth() {
        let mut b = Bench::new();
        make_build(&b.dir.0.join("work/project/my-output"));
        // Right name, wrong content.
        let fake = b.dir.0.join("target");
        fs::create_dir(&fake).unwrap();
        fs::write(fake.join("CACHEDIR.TAG"), "nope").unwrap();
        fs::write(fake.join(".rustc_info.json"), "{}").unwrap();
        fs::write(fake.join("big"), vec![1u8; 2 << 20]).unwrap();
        b.scan(0);
        assert!(
            b.flagged().is_empty(),
            "the count starts with the first scan"
        );
        b.scan(DELAY - 1);
        assert!(b.flagged().is_empty());
        b.scan(DELAY + 60);
        // "work" holds nothing but the build, so it is not reported on top of it.
        assert_eq!(b.flagged(), ["target", "work/project/my-output"]);
        let kinds: Vec<_> = b.state.tracks.values().map(|t| t.rule.action).collect();
        assert!(kinds.contains(&CleanAction::Delete) && kinds.contains(&CleanAction::Report));
    }

    #[test]
    fn a_file_reopened_before_the_delay_restarts_the_count() {
        let mut b = Bench::new();
        make_build(&b.dir.0.join("t"));
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .stdin(fs::File::open(b.dir.0.join("t/debug/app")).unwrap())
            .spawn()
            .unwrap();
        b.scan(0);
        // Held open the whole time, never read.
        b.scan(DELAY + 60);
        assert!(b.flagged().is_empty());
        let _ = child.kill();
        let _ = child.wait();
        b.scan(2 * DELAY);
        assert!(b.flagged().is_empty(), "closed too recently");
        b.scan(3 * DELAY);
        assert_eq!(b.flagged(), ["t"]);
    }

    #[test]
    fn a_working_directory_is_use() {
        let mut b = Bench::new();
        make_build(&b.dir.0.join("t"));
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .current_dir(b.dir.0.join("t/debug"))
            .spawn()
            .unwrap();
        b.scan(0);
        b.scan(DELAY + 60);
        assert!(b.flagged().is_empty());
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn a_brief_read_between_scans_is_caught_and_scans_leave_no_trace() {
        let mut b = Bench::new();
        make_build(&b.dir.0.join("t"));
        if !exact_atime(&b.dir.0) {
            return; // the access time says nothing on this machine
        }
        b.scan(0);
        b.scan(DELAY + 60);
        b.scan(DELAY + 120);
        assert_eq!(b.flagged(), ["t"], "our own scans are not use");
        std::thread::sleep(Duration::from_millis(20));
        fs::read(b.dir.0.join("t/debug/app")).unwrap();
        b.scan(DELAY + 180);
        assert!(b.flagged().is_empty(), "flagged, then used again");
    }

    #[test]
    fn a_restart_forgets_the_count() {
        let mut b = Bench::new();
        make_build(&b.dir.0.join("t"));
        b.scan(0);
        b.scan(DELAY + 60);
        assert_eq!(b.flagged(), ["t"]);
        b.state = State::default();
        b.scan(2 * DELAY);
        assert!(b.flagged().is_empty());
    }

    #[test]
    fn symlinks_are_neither_followed_nor_counted() {
        let mut b = Bench::new();
        let outside = TestDir::new();
        make_build(&outside.0.join("real"));
        std::os::unix::fs::symlink(outside.0.join("real"), b.dir.0.join("link")).unwrap();
        fs::create_dir(b.dir.0.join("d")).unwrap();
        std::os::unix::fs::symlink(outside.0.join("real"), b.dir.0.join("d/inner")).unwrap();
        b.scan(0);
        b.scan(DELAY + 60);
        assert!(b.state.tracks.is_empty());
    }

    #[test]
    fn a_socket_inside_means_hands_off() {
        let mut b = Bench::new();
        make_build(&b.dir.0.join("t"));
        let _s = std::os::unix::net::UnixListener::bind(b.dir.0.join("t/s")).unwrap();
        b.scan(0);
        b.scan(DELAY + 60);
        assert!(b.flagged().is_empty());
        let foreign = Walk::new(0, true).measure(libc::AT_FDCWD, c"/proc/1", None, 0);
        assert_eq!(foreign.doubt, Some("owned by another user"));
    }

    #[test]
    fn mountinfo_is_parsed() {
        let m = parse_mount("62 46 0:53 /a\\040b /tmp/x\\040y rw,nosuid shared:1 - tmpfs tmpfs rw")
            .unwrap();
        assert_eq!(m.fs_root, Path::new("/a b"));
        assert_eq!(m.point, Path::new("/tmp/x y"));
        assert!(m.exact_atime);
        assert!(
            !parse_mount("1 2 0:5 / /t rw,relatime - t t rw")
                .unwrap()
                .exact_atime
        );
    }
}
