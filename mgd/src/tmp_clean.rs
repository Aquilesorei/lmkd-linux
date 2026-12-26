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
use mgd_common::settings::{CleanAction, CleanKind, CleanMode, CleanPath, clean_root};

use crate::cleanup::{LAST_ACTIONS, Trigger};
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
    /// Last reason not to delete it automatically, logged once.
    refused: Option<String>,
}

/// The rule's own value; `compile` filled it from `[cleanup]`.
fn mode_of(rule: &CleanPath) -> CleanMode {
    rule.cleanup_mode.unwrap_or(CleanMode::Observe)
}

fn enough(rule: &CleanPath, bytes: u64) -> bool {
    bytes >= rule.min_gain_mb.unwrap_or(0).saturating_mul(1 << 20)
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

/// A path as it may be displayed or logged.
fn shown(path: &Path) -> String {
    mgd_common::util::printable(&path.display().to_string())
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
        exact: bool,
        log: &Logger,
    ) {
        let name = shown;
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
                        refused: None,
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
            if t.flagged.is_some()
                || idle < t.rule.idle_after
                || (t.rule.action == CleanAction::Delete && !enough(&t.rule, t.tree.bytes))
            {
                continue;
            }
            t.flagged = Some(clock.now);
            t.refused = None;
            let fate = match t.rule.action {
                CleanAction::Report => "action=report".to_owned(),
                CleanAction::Delete => format!(
                    "action=delete mode={}{}",
                    mode_of(&t.rule).as_str(),
                    if exact {
                        ""
                    } else {
                        " (access times unreliable, would be refused)"
                    }
                ),
            };
            let detail = format!(
                "kind={} size={size:.0}MB idle={idle}s >= {}s {fate}",
                match t.kind {
                    Kind::Build => "build",
                    Kind::Other => "file",
                },
                t.rule.idle_after,
            );
            mgd_common::sync_print!("[cleanup] candidate {}: {detail}", name(&key.0));
            log.log_system(LogAction::CleanCandidate, &name(&key.0), size, &detail);
        }
    }
}

/// Scan when it is time to, then delete what `auto` rules allow if `may_act`.
pub fn cycle(log: &Logger, cfg: &CompiledConfig, may_act: bool) {
    scan(log, cfg);
    if may_act {
        delete_automatic(log, cfg);
    }
}

/// One observation pass over every configured root, at most every five minutes.
fn scan(log: &Logger, cfg: &CompiledConfig) {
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
                exact_atime(&root),
                log,
            ),
            Err(e) => mgd_common::sync_eprint!("[cleanup] {}: {e}", shown(&root)),
        }
    }
}

// ── deletion ──────────────────────────────────────────────────────────────────

/// Open the directory holding `path`, walking down from `root` without following
/// any symlink. Returns it with the element's own name.
fn open_parent(root: &Path, path: &Path) -> io::Result<(OwnedFd, CString)> {
    let gone = || io::Error::from(io::ErrorKind::NotFound);
    let rel = path.strip_prefix(root).map_err(|_| gone())?;
    let mut parts = rel
        .iter()
        .map(|c| CString::new(c.as_bytes()).map_err(io::Error::other))
        .collect::<io::Result<Vec<_>>>()?;
    let name = parts.pop().ok_or_else(gone)?;
    let mut dir = open_root(root)?;
    for part in parts {
        dir = open_at(dir.as_raw_fd(), &part, libc::O_DIRECTORY)?;
    }
    Ok((dir, name))
}

/// Rename that never replaces anything.
fn rename_at(from: RawFd, name: &CStr, to: RawFd, new: &CStr) -> io::Result<()> {
    // SAFETY: valid descriptors and NUL-terminated names.
    cvt(unsafe {
        libc::renameat2(
            from,
            name.as_ptr(),
            to,
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    })
    .map(drop)
}

impl State {
    /// Delete a tracked build that is still forgotten. It is first moved into a
    /// private directory of the same tmpfs, where nobody can newly reach it by its
    /// path, then checked again: if anything used it meanwhile it is put back.
    /// `moved` runs right after the move (tests).
    fn delete(
        &mut self,
        root: &Path,
        key: &Key,
        clock: Clock,
        moved: &dyn Fn(&Path),
    ) -> Result<u64, String> {
        use std::os::unix::fs::DirBuilderExt;
        let path = &key.0;
        let track = self.tracks.get(key).ok_or("no longer a candidate")?;
        if track.kind != Kind::Build || track.rule.action != CleanAction::Delete {
            return Err("only recognized builds can be deleted".into());
        }
        if track.idle(clock) < track.rule.idle_after {
            return Err("used too recently".into());
        }

        let (parent, name) = open_parent(root, path).map_err(|e| e.to_string())?;
        let look = |dir: RawFd, name: &CStr, path: &Path| -> Result<Tree, String> {
            let dev = stat_at(dir, c".").map_err(|e| e.to_string())?.st_dev;
            let mut walk = Walk::new(dev, true);
            walk.measure(dir, name, Some(path), 0);
            let build = walk.builds.pop().filter(|b| b.path == path);
            let tree = build.ok_or("no longer a readable build directory")?.tree;
            match tree.doubt {
                _ if tree.ino != key.1 => Err("replaced by another directory".into()),
                Some(why) => Err(why.into()),
                None => Ok(tree),
            }
        };
        let unused = |path: &Path| match used_paths(root) {
            Ok(used) if in_use(&used, path) => Err("in use".to_owned()),
            Ok(_) => Ok(()),
            Err(e) => Err(format!("cannot tell whether it is in use: {e}")),
        };
        let before = look(parent.as_raw_fd(), &name, path)?;
        if !enough(&track.rule, before.bytes) {
            return Err("gain below min_gain_mb".into());
        }
        if before.last_use() != track.tree.last_use() {
            return Err("used since the last scan".into());
        }
        unused(path)?;

        let private = root.join(format!(".mgd-clean-{}-{}", std::process::id(), key.1));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&private)
            .map_err(|e| format!("{}: {e}", shown(&private)))?;
        let aside = private.join("build");
        let holder = open_root(&private).map_err(|e| e.to_string())?;
        if let Err(e) = rename_at(parent.as_raw_fd(), &name, holder.as_raw_fd(), c"build") {
            let _ = std::fs::remove_dir(&private);
            return Err(format!("cannot move it aside: {e}"));
        }
        moved(&aside);
        // The move itself only changed `top_changed`.
        let still = look(holder.as_raw_fd(), c"build", &aside).and_then(|now| {
            unused(&aside)?;
            if (now.newest, now.entries) == (before.newest, before.entries) {
                Ok(())
            } else {
                Err("used during the check".into())
            }
        });
        if let Err(why) = still {
            return match rename_at(holder.as_raw_fd(), c"build", parent.as_raw_fd(), &name) {
                Ok(()) => {
                    let _ = std::fs::remove_dir(&private);
                    Err(format!("{why}; put back"))
                }
                Err(e) => Err(format!(
                    "{why}; could not put it back ({e}), it is in {}",
                    shown(&aside)
                )),
            };
        }
        // std removes by descriptor and does not follow symlinks.
        std::fs::remove_dir_all(&private)
            .map_err(|e| format!("partly deleted, the rest is in {}: {e}", shown(&aside)))?;
        self.tracks.remove(key);
        Ok(before.bytes)
    }
}

/// What `mgctl clean` shows.
pub fn candidates(cfg: &CompiledConfig) -> Vec<serde_json::Value> {
    let clock = Clock::read();
    let policy = cfg
        .policy_mode
        .require_apply("cleanup")
        .map_err(|e| e.to_string());
    state()
        .tracks
        .iter()
        .filter(|(_, t)| t.flagged.is_some())
        .map(|((path, ino), t)| {
            let blocked = match t.rule.action {
                CleanAction::Report => Some("reported only".to_owned()),
                CleanAction::Delete => policy
                    .clone()
                    .and_then(|_| mode_of(&t.rule).require_clean())
                    .err(),
            };
            serde_json::json!({
                "id": format!("file:{ino}"),
                "target": shown(path),
                "action": "delete",
                "total_mb": t.tree.bytes >> 20,
                "idle_sec": t.idle(clock),
                "reason": match t.kind {
                    Kind::Build => "Cargo build directory on a tmpfs, unused",
                    Kind::Other => "large element on a tmpfs, unused",
                },
                "blocked": blocked,
            })
        })
        .collect()
}

/// Delete the flagged builds whose rule is in mode `auto`, longest unused first.
fn delete_automatic(log: &Logger, cfg: &CompiledConfig) {
    if cfg.policy_mode.require_apply("cleanup").is_err() {
        return;
    }
    let clock = Clock::read();
    let mut due: Vec<(u64, u64)> = state()
        .tracks
        .iter()
        .filter(|(_, t)| {
            t.flagged.is_some()
                && t.rule.action == CleanAction::Delete
                && mode_of(&t.rule) == CleanMode::Auto
        })
        .map(|((_, ino), t)| (t.idle(clock), *ino))
        .collect();
    due.sort_unstable_by_key(|d| std::cmp::Reverse(d.0));
    for (idle, ino) in due {
        match delete_candidate(ino, Trigger::Automatic, cfg, log) {
            Ok(d) => {
                let (title, text) = notice(&d, idle);
                crate::notify::notify(&title, &text);
            }
            Err(why) => {
                let mut state = state();
                if let Some((key, t)) = state.tracks.iter_mut().find(|(k, _)| k.1 == ino)
                    && t.refused.as_ref() != Some(&why)
                {
                    mgd_common::sync_print!("[cleanup] {} not deleted: {why}", shown(&key.0));
                    t.refused = Some(why);
                }
            }
        }
    }
}

fn notice(d: &Deleted, idle_sec: u64) -> (String, String) {
    (
        format!("Deleted {}", d.name),
        format!(
            "Freed {} MB of RAM and swap. Reason: Cargo build unused for {} min.",
            d.mb,
            idle_sec / 60
        ),
    )
}

#[derive(Debug)]
pub struct Deleted {
    /// Safe to display.
    pub name: String,
    pub mb: u64,
}

/// Delete the candidate `ino` after checking everything again.
pub fn delete_candidate(
    ino: u64,
    trigger: Trigger,
    cfg: &CompiledConfig,
    log: &Logger,
) -> Result<Deleted, String> {
    cfg.policy_mode
        .require_apply("cleanup")
        .map_err(|e| e.to_string())?;
    let mut state = state();
    let (key, rule) = state
        .tracks
        .iter()
        .find(|(k, t)| k.1 == ino && t.flagged.is_some())
        .map(|(k, t)| (k.clone(), t.rule.clone()))
        .ok_or("no longer a candidate")?;
    // The rule as it is now: a reload may have changed it since the last scan.
    let rule = cfg
        .clean_paths
        .iter()
        .find(|r| r.root == rule.root && r.kind == rule.kind && r.action == rule.action)
        .ok_or("no longer named by a rule")?;
    trigger.allowed_by(mode_of(rule))?;
    let rule_id = format!("files:{}:{:?}", rule.root.display(), rule.kind);
    if trigger == Trigger::Automatic {
        LAST_ACTIONS.lock().unwrap().ready(
            &rule_id,
            rule.cooldown_sec.unwrap_or(0),
            Instant::now(),
        )?;
    }
    if let Some(t) = state.tracks.get_mut(&key) {
        t.rule = rule.clone();
    }
    let root = clean_root(&rule.root)?;
    if protected(cfg, &key.0) {
        return Err("protected by [[protect]]".into());
    }
    if !exact_atime(&root) {
        return Err("access times are not reliable on this mount".into());
    }
    let name = shown(&key.0);
    let bytes = state.delete(&root, &key, Clock::read(), &|_| {})?;
    LAST_ACTIONS.lock().unwrap().record(rule_id, Instant::now());
    log.log_system(
        LogAction::CleanDone,
        &name,
        bytes as f64 / MIB,
        &format!("kind=build deleted {}", trigger.as_str()),
    );
    Ok(Deleted {
        name,
        mb: bytes >> 20,
    })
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
            cleanup_mode: None,
            min_gain_mb: None,
            cooldown_sec: None,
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
                .update(root, watched, &used, clock, true, &Logger::null());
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

    impl Bench {
        fn delete(&mut self, name: &str, secs: u64, moved: &dyn Fn(&Path)) -> Result<u64, String> {
            let path = self.dir.0.join(name);
            let found = self.state.tracks.keys().find(|k| k.0 == path);
            let key = found.cloned().unwrap_or((path, 0));
            let (root, clock) = (self.dir.0.clone(), self.at(secs));
            self.state.delete(&root, &key, clock, moved)
        }
        fn entries(&self) -> Vec<String> {
            let mut v: Vec<_> = fs::read_dir(&self.dir.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            v.sort();
            v
        }
    }

    #[test]
    fn a_forgotten_build_is_deleted_and_nothing_else() {
        let mut b = Bench::new();
        let outside = TestDir::new();
        fs::write(outside.0.join("precious"), "x").unwrap();
        make_build(&b.dir.0.join("p/t"));
        fs::write(b.dir.0.join("p/source.rs"), "fn main() {}").unwrap();
        std::os::unix::fs::symlink(&outside.0, b.dir.0.join("p/t/link")).unwrap();
        b.scan(0);
        b.scan(DELAY + 60);
        let freed = b.delete("p/t", DELAY + 60, &|_| {}).unwrap();
        assert!(freed >= 1 << 20);
        assert_eq!(b.entries(), ["p"]);
        assert!(b.dir.0.join("p/source.rs").exists() && !b.dir.0.join("p/t").exists());
        assert!(outside.0.join("precious").exists(), "symlink not followed");
    }

    #[test]
    fn deletion_checks_everything_again() {
        let mut b = Bench::new();
        make_build(&b.dir.0.join("t"));
        fs::write(b.dir.0.join("blob"), vec![1u8; 2 << 20]).unwrap();
        b.scan(0);
        assert!(
            b.delete("t", 60, &|_| {})
                .unwrap_err()
                .contains("too recently")
        );
        let late = DELAY + 60;
        b.scan(late);
        assert!(
            b.delete("blob", late, &|_| {})
                .unwrap_err()
                .contains("only recognized")
        );
        assert!(
            b.delete("nope", late, &|_| {})
                .unwrap_err()
                .contains("no longer")
        );

        // Reopened since the scan, without being read.
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .stdin(fs::File::open(b.dir.0.join("t/debug/app")).unwrap())
            .spawn()
            .unwrap();
        assert_eq!(b.delete("t", late, &|_| {}).unwrap_err(), "in use");
        let _ = child.kill();
        let _ = child.wait();

        // Changed since the scan.
        std::thread::sleep(Duration::from_millis(20));
        fs::write(b.dir.0.join("t/new"), "x").unwrap();
        assert!(
            b.delete("t", late, &|_| {})
                .unwrap_err()
                .contains("since the last scan")
        );

        // Replaced by a symlink to a real build.
        let elsewhere = TestDir::new();
        fs::rename(b.dir.0.join("t"), elsewhere.0.join("t")).unwrap();
        std::os::unix::fs::symlink(elsewhere.0.join("t"), b.dir.0.join("t")).unwrap();
        assert!(
            b.delete("t", late, &|_| {})
                .unwrap_err()
                .contains("no longer a readable")
        );
        assert!(elsewhere.0.join("t/debug/app").exists());
        assert_eq!(
            b.entries(),
            ["blob", "t"],
            "no private directory left behind"
        );
    }

    #[test]
    fn use_during_the_move_puts_the_build_back() {
        let mut b = Bench::new();
        make_build(&b.dir.0.join("t"));
        b.scan(0);
        let late = DELAY + 60;
        b.scan(late);
        std::thread::sleep(Duration::from_millis(20));
        let touch = |aside: &Path| fs::write(aside.join("late"), "x").unwrap();
        let e = b.delete("t", late, &touch).unwrap_err();
        assert_eq!(e, "used during the check; put back");
        assert_eq!(b.entries(), ["t"]);
        assert!(b.dir.0.join("t/late").exists());

        // The old name was taken again: nothing is overwritten or lost.
        fs::remove_file(b.dir.0.join("t/late")).unwrap();
        b.scan(late);
        b.scan(2 * late);
        std::thread::sleep(Duration::from_millis(20));
        let old = b.dir.0.join("t");
        let retake = |aside: &Path| {
            fs::write(aside.join("late"), "x").unwrap();
            fs::create_dir(&old).unwrap();
        };
        let e = b.delete("t", 2 * late, &retake).unwrap_err();
        assert!(e.contains("could not put it back"), "{e}");
        let aside = PathBuf::from(e.rsplit_once("it is in ").unwrap().1);
        assert!(aside.join("debug/app").exists());
    }

    #[test]
    fn unprintable_names_are_never_tracked_and_deceptive_ones_are_escaped() {
        use std::os::unix::ffi::OsStrExt;
        let mut b = Bench::new();
        for bad in [
            &b"esc\x1b[2Jx"[..],
            b"new\nline",
            b"c1\xc2\x9bx",
            b"not-utf8\xff",
        ] {
            let name = std::ffi::OsStr::from_bytes(bad);
            make_build(&b.dir.0.join(name));
            make_build(&b.dir.0.join("in").join(name).join("deeper"));
        }
        make_build(&b.dir.0.join("ok\u{202e}gpj\u{200b}"));
        b.scan(0);
        b.scan(DELAY + 60);
        // The builds inside "in" are not elements, so it is one large entry, which
        // can only be reported.
        assert_eq!(b.flagged(), ["in", "ok\u{202e}gpj\u{200b}"]);
        for ((path, _), t) in &b.state.tracks {
            if t.kind == Kind::Build {
                assert!(shown(path).ends_with("/ok\\u{202e}gpj\\u{200b}"));
            } else {
                assert_eq!(t.rule.action, CleanAction::Report);
            }
        }
    }

    #[test]
    fn a_build_below_the_minimum_gain_is_left_alone() {
        let mut b = Bench::new();
        make_build(&b.dir.0.join("t"));
        b.scan(0);
        b.scan(DELAY + 60);
        assert_eq!(b.flagged(), ["t"]);
        b.state.tracks.values_mut().next().unwrap().rule.min_gain_mb = Some(50);
        let e = b.delete("t", DELAY + 60, &|_| {}).unwrap_err();
        assert!(e.contains("min_gain_mb"));
        assert_eq!(b.entries(), ["t"]);
    }

    #[test]
    fn the_notice_names_the_build_the_gain_and_the_reason() {
        let d = Deleted {
            name: "/tmp/foo".into(),
            mb: 900,
        };
        let (title, text) = notice(&d, 7260);
        assert_eq!(title, "Deleted /tmp/foo");
        assert_eq!(
            text,
            "Freed 900 MB of RAM and swap. Reason: Cargo build unused for 121 min."
        );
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
