//! Application groups: which processes belong to ONE running application.
//!
//! Evidence, all of it required together (none of it alone is proof):
//!
//! * a verified parent→child chain (`ppid`, with the parent older than the child
//!   so a recycled PID cannot join a family),
//! * the SAME cgroup (a shared cgroup never merges unrelated applications:
//!   different parents or different executables stay separate groups),
//! * the SAME executable path (`/proc/PID/exe`; the name alone is never used),
//! * process generations (`start` ticks) for every process on the chain.
//!
//! A group is identified by its topmost verified ancestor (`GroupKey`). When any
//! evidence is missing the process resolves to nothing and callers keep their
//! per-PID behaviour. The walk is bounded by `MAX_HOPS`.

/// Longest ancestor chain followed. Real applications are 1-4 deep.
pub const MAX_HOPS: usize = 32;

/// Identity of an application instance. Two instances of the same executable
/// have different roots, so they are different groups.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct GroupKey {
    pub cgroup: String,
    pub exe: String,
    pub root_pid: u32,
    pub root_start: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Confidence {
    /// The group lives in its own systemd unit (`*.scope` / `*.service`).
    High,
    /// Verified chain in a cgroup that is not a dedicated unit.
    Medium,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Medium => "medium",
        }
    }
}

/// Where facts about a process come from. `ProcFs` in production, a map in tests.
pub trait ProcSource {
    /// `(ppid, start_time_ticks)` or None when the process is gone/unreadable.
    fn stat(&self, pid: u32) -> Option<(u32, u64)>;
    fn cgroup(&self, pid: u32) -> Option<String>;
    fn exe(&self, pid: u32) -> Option<String>;
}

pub struct ProcFs;

impl ProcSource for ProcFs {
    fn stat(&self, pid: u32) -> Option<(u32, u64)> {
        let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The comm field may contain spaces and parentheses: split after the LAST ") ".
        let (_, rest) = text.rsplit_once(") ")?;
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let ppid = fields.get(1)?.parse().ok()?;
        let start = fields.get(19)?.parse().ok()?;
        Some((ppid, start))
    }

    fn cgroup(&self, pid: u32) -> Option<String> {
        mgd_common::util::read_process_cgroup_path(pid)
    }

    fn exe(&self, pid: u32) -> Option<String> {
        let target = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let s = target.to_string_lossy();
        // A binary replaced by an update reads "<path> (deleted)" for old instances.
        Some(s.trim_end_matches(" (deleted)").to_owned())
    }
}

/// Is this cgroup a dedicated systemd unit (as opposed to a shared one such as a
/// login session)?
pub fn is_dedicated(cgroup: &str) -> bool {
    let leaf = cgroup.rsplit('/').next().unwrap_or("");
    (leaf.ends_with(".scope") || leaf.ends_with(".service")) && !leaf.starts_with("session-")
}

/// Desktop shells: they launch every application, so being their child says
/// nothing about belonging to the window in front.
const DESKTOP_SHELLS: [&str; 5] = [
    "plasmashell",
    "krunner",
    "kwin_wayland",
    "gnome-shell",
    "cosmic-panel",
];

fn is_desktop(key: &GroupKey) -> bool {
    crate::config::is_session_service(Some(&key.cgroup))
        || DESKTOP_SHELLS.contains(&key.exe.rsplit('/').next().unwrap_or(""))
}

/// Does `pid` belong to the application of the focused `window` (pid, start),
/// whose group is `key`? Wider than group equality, for the foreground only:
/// every member of the window's dedicated unit, plus every verified descendant of
/// the window wherever systemd put it (embedded browsers get their own scope).
pub fn belongs_to_window(
    src: &dyn ProcSource,
    key: &GroupKey,
    window: (u32, u64),
    pid: u32,
    start: u64,
    cgroup: Option<&str>,
) -> bool {
    if is_desktop(key) {
        return false;
    }
    if is_dedicated(&key.cgroup) && cgroup == Some(key.cgroup.as_str()) {
        return true;
    }
    let Some((mut ppid, seen)) = src.stat(pid) else {
        return false;
    };
    if seen != start {
        return false;
    }
    let mut child_start = start;
    for _ in 0..MAX_HOPS {
        if ppid <= 1 {
            return false;
        }
        let Some((next, parent_start)) = src.stat(ppid) else {
            return false;
        };
        // A parent is never younger than its child: otherwise the PID was reused.
        if parent_start > child_start {
            return false;
        }
        if (ppid, parent_start) == window {
            return true;
        }
        (ppid, child_start) = (next, parent_start);
    }
    false
}

/// `ProcFs` that reads each PID's stat once: one pass over all processes walks the
/// same few ancestors again and again.
#[derive(Default)]
pub struct CachedStat(std::cell::RefCell<std::collections::HashMap<u32, Option<(u32, u64)>>>);

impl ProcSource for CachedStat {
    fn stat(&self, pid: u32) -> Option<(u32, u64)> {
        *self
            .0
            .borrow_mut()
            .entry(pid)
            .or_insert_with(|| ProcFs.stat(pid))
    }
    fn cgroup(&self, pid: u32) -> Option<String> {
        ProcFs.cgroup(pid)
    }
    fn exe(&self, pid: u32) -> Option<String> {
        ProcFs.exe(pid)
    }
}

/// Resolve the group of `pid`. `expect_start` pins the process generation: a
/// recycled PID resolves to None.
pub fn resolve(
    src: &dyn ProcSource,
    pid: u32,
    expect_start: Option<u64>,
) -> Option<(GroupKey, Confidence)> {
    let (mut ppid, start) = src.stat(pid)?;
    if expect_start.is_some_and(|s| s != start) {
        return None;
    }
    let cgroup = src.cgroup(pid)?;
    let exe = src.exe(pid)?;
    let dedicated = is_dedicated(&cgroup);
    let (mut root, mut root_start) = (pid, start);
    let mut root_exe = exe;
    for _ in 0..MAX_HOPS {
        if ppid <= 1 || ppid == root {
            break;
        }
        // A parent that cannot be read while it is still a real process is
        // INCOMPLETE evidence, not a boundary: fall back to "no group".
        let (parent_ppid, parent_start) = src.stat(ppid)?;
        // A parent is never younger than its child: otherwise the PID was reused.
        if parent_start > root_start {
            break;
        }
        let parent_cgroup = src.cgroup(ppid)?;
        if parent_cgroup != cgroup {
            break; // verified boundary: another cgroup
        }
        let parent_exe = src.exe(ppid)?;
        // Outside a dedicated application unit the executable must match at every
        // edge (a shared session scope proves nothing). Inside one, the unit is
        // the launcher's statement that this lineage is one application instance,
        // so differing helper executables belong to it.
        if !dedicated && parent_exe != root_exe {
            break;
        }
        root = ppid;
        root_start = parent_start;
        root_exe = parent_exe;
        ppid = parent_ppid;
    }
    let confidence = if is_dedicated(&cgroup) {
        Confidence::High
    } else {
        Confidence::Medium
    };
    Some((
        GroupKey {
            cgroup,
            exe: root_exe,
            root_pid: root,
            root_start,
        },
        confidence,
    ))
}

#[cfg(test)]
pub(crate) mod fake {
    use super::ProcSource;
    use std::collections::HashMap;

    /// pid -> (ppid, start, cgroup, exe)
    #[derive(Default)]
    pub struct Fake(pub HashMap<u32, (u32, u64, String, String)>);

    impl Fake {
        pub fn add(&mut self, pid: u32, ppid: u32, start: u64, cgroup: &str, exe: &str) {
            self.0
                .insert(pid, (ppid, start, cgroup.to_owned(), exe.to_owned()));
        }
    }

    impl ProcSource for Fake {
        fn stat(&self, pid: u32) -> Option<(u32, u64)> {
            self.0.get(&pid).map(|e| (e.0, e.1))
        }
        fn cgroup(&self, pid: u32) -> Option<String> {
            self.0.get(&pid).map(|e| e.2.clone())
        }
        fn exe(&self, pid: u32) -> Option<String> {
            self.0.get(&pid).map(|e| e.3.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::Fake;
    use super::*;

    const SCOPE: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-a.scope";

    fn key(src: &Fake, pid: u32) -> GroupKey {
        resolve(src, pid, None).expect("resolves").0
    }

    #[test]
    fn multiprocess_application_shares_one_group() {
        let mut s = Fake::default();
        s.add(100, 1, 10, SCOPE, "/opt/app/bin");
        s.add(101, 100, 20, SCOPE, "/opt/app/bin");
        s.add(102, 101, 30, SCOPE, "/opt/app/bin"); // grandchild
        assert_eq!(key(&s, 100), key(&s, 101));
        assert_eq!(key(&s, 100), key(&s, 102));
        assert_eq!(key(&s, 102).root_pid, 100);
        assert_eq!(resolve(&s, 100, None).unwrap().1, Confidence::High);
    }

    const APP: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice";

    fn in_front(src: &Fake, window: u32, pid: u32) -> bool {
        let (key, _) = resolve(src, window, None).unwrap();
        let (_, start) = src.stat(pid).unwrap();
        let win = (window, src.stat(window).unwrap().1);
        belongs_to_window(src, &key, win, pid, start, src.cgroup(pid).as_deref())
    }

    /// Regression (2026-12-25): the IDE's embedded browser sits in its own scope
    /// and its children are back in the IDE's unit; both were frozen.
    #[test]
    fn the_whole_ide_tree_is_in_front_across_scopes() {
        let ide = format!("{APP}/app-jetbrains-rustrover@1.service");
        let cef = format!("{APP}/app-org.chromium.Chromium-98579.scope");
        let other = format!("{APP}/app-other.scope");
        let mut s = Fake::default();
        s.add(
            1574,
            1,
            1,
            "/user@1000.service/init.scope",
            "/usr/lib/systemd/systemd",
        );
        s.add(98193, 1574, 10, &ide, "/opt/rustrover/bin/rustrover");
        s.add(98579, 98193, 20, &cef, "/opt/rustrover/jbr/lib/cef_server");
        s.add(98597, 98579, 30, &ide, "/opt/rustrover/jbr/lib/cef_server");
        s.add(98620, 98597, 40, &ide, "/opt/rustrover/jbr/lib/cef_server");
        s.add(98700, 1574, 50, &ide, "/opt/rustrover/bin/fsnotifier"); // orphaned helper
        s.add(98800, 98620, 60, &cef, "/usr/bin/cargo"); // descendant only
        s.add(200, 1574, 15, &other, "/usr/bin/other");
        for pid in [98193, 98579, 98597, 98620, 98700, 98800] {
            assert!(in_front(&s, 98193, pid), "{pid}");
        }
        assert!(!in_front(&s, 98193, 200), "unrelated application");
        assert!(!in_front(&s, 98193, 1574), "an ancestor is not a member");
        // Wrong generation, or a recycled parent PID, proves nothing.
        let (key, _) = resolve(&s, 98193, None).unwrap();
        let hit =
            |window, start| belongs_to_window(&s, &key, window, 98579, start, Some(cef.as_str()));
        assert!(hit((98193, 10), 20));
        assert!(!hit((98193, 10), 21));
        assert!(!hit((98193, 11), 20));
    }

    /// The desktop is the parent of everything it launched: focusing it must not
    /// shield every application.
    #[test]
    fn the_desktop_in_front_does_not_adopt_the_applications_it_launched() {
        let shell_unit = "/user.slice/user-1000.slice/user@1000.service/session.slice/plasma-plasmashell.service";
        let launched = format!("{APP}/app-browser.scope");
        for unit in [
            shell_unit.to_owned(),
            format!("{APP}/run-plasmashell.scope"),
        ] {
            let mut s = Fake::default();
            s.add(3449, 1574, 10, &unit, "/usr/bin/plasmashell");
            s.add(
                1574,
                1,
                1,
                "/user@1000.service/init.scope",
                "/usr/lib/systemd/systemd",
            );
            s.add(500, 3449, 20, &launched, "/usr/bin/browser");
            s.add(501, 500, 30, &launched, "/usr/bin/browser");
            assert!(!in_front(&s, 3449, 500), "{unit}");
            assert!(!in_front(&s, 3449, 501), "{unit}");
        }
    }

    #[test]
    fn unrelated_applications_in_a_shared_cgroup_stay_separate() {
        let shared = "/user.slice/user-1000.slice/session-3.scope";
        let mut s = Fake::default();
        s.add(100, 1, 10, shared, "/usr/bin/one");
        s.add(200, 1, 11, shared, "/usr/bin/two");
        s.add(201, 200, 12, shared, "/usr/bin/two");
        assert_ne!(key(&s, 100), key(&s, 200));
        assert_eq!(key(&s, 200), key(&s, 201));
        assert_eq!(resolve(&s, 100, None).unwrap().1, Confidence::Medium);
    }

    #[test]
    fn a_child_with_another_executable_is_not_merged_in_a_shared_scope() {
        let shared = "/user.slice/user-1000.slice/session-3.scope";
        let mut s = Fake::default();
        s.add(100, 1, 10, shared, "/usr/bin/terminal");
        s.add(101, 100, 20, shared, "/usr/bin/bash");
        assert_ne!(key(&s, 100), key(&s, 101));
    }

    #[test]
    fn distinct_helpers_join_inside_a_dedicated_application_unit() {
        // ui -> renderer -> ui-helper, all in the application's own scope.
        let mut s = Fake::default();
        s.add(100, 1, 10, SCOPE, "/opt/editor/ui");
        s.add(101, 100, 20, SCOPE, "/opt/editor/renderer");
        s.add(102, 101, 30, SCOPE, "/opt/editor/ui");
        assert_eq!(key(&s, 100), key(&s, 101));
        assert_eq!(key(&s, 100), key(&s, 102));
        assert_eq!(key(&s, 102).exe, "/opt/editor/ui");
    }

    #[test]
    fn dedicated_units_do_not_merge_unrelated_instances() {
        let other = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-b.scope";
        let mut s = Fake::default();
        s.add(100, 1, 10, SCOPE, "/opt/editor/ui");
        s.add(200, 1, 11, other, "/opt/editor/ui");
        assert_ne!(key(&s, 100), key(&s, 200));
    }

    #[test]
    fn an_unreadable_ancestor_is_incomplete_evidence_not_a_boundary() {
        // Parent 100 is a live process whose cgroup cannot be read.
        struct Partial;
        impl ProcSource for Partial {
            fn stat(&self, pid: u32) -> Option<(u32, u64)> {
                Some(if pid == 101 { (100, 20) } else { (1, 10) })
            }
            fn cgroup(&self, pid: u32) -> Option<String> {
                (pid == 101).then(|| SCOPE.to_owned())
            }
            fn exe(&self, _: u32) -> Option<String> {
                Some("/opt/app/bin".into())
            }
        }
        assert!(resolve(&Partial, 101, None).is_none());
    }

    #[test]
    fn same_name_different_path_is_not_proof() {
        let shared = "/user.slice/user-1000.slice/session-3.scope";
        let mut s = Fake::default();
        s.add(100, 1, 10, shared, "/opt/a/server");
        s.add(101, 100, 20, shared, "/tmp/evil/server");
        assert_ne!(key(&s, 100), key(&s, 101));
    }

    #[test]
    fn two_instances_of_the_same_executable_are_distinct() {
        let mut s = Fake::default();
        s.add(100, 1, 10, SCOPE, "/opt/app/bin");
        s.add(101, 100, 20, SCOPE, "/opt/app/bin");
        s.add(300, 1, 50, SCOPE, "/opt/app/bin");
        s.add(301, 300, 60, SCOPE, "/opt/app/bin");
        assert_ne!(key(&s, 101), key(&s, 301));
        assert_eq!(key(&s, 100), key(&s, 101));
    }

    #[test]
    fn pid_reuse_is_rejected() {
        let mut s = Fake::default();
        s.add(100, 1, 10, SCOPE, "/opt/app/bin");
        // Wrong generation pinned by the caller.
        assert!(resolve(&s, 100, Some(11)).is_none());
        assert!(resolve(&s, 100, Some(10)).is_some());
        // A "parent" younger than its child is a recycled PID, not an ancestor.
        s.add(101, 100, 5, SCOPE, "/opt/app/bin");
        assert_eq!(key(&s, 101).root_pid, 101);
    }

    #[test]
    fn reparented_orphan_is_its_own_root() {
        let mut s = Fake::default();
        s.add(101, 1, 20, SCOPE, "/opt/app/bin"); // parent died, adopted by init
        assert_eq!(key(&s, 101).root_pid, 101);
    }

    #[test]
    fn parent_in_another_cgroup_ends_the_walk() {
        let mut s = Fake::default();
        s.add(100, 1, 10, "/other.scope", "/opt/app/bin");
        s.add(101, 100, 20, SCOPE, "/opt/app/bin");
        assert_eq!(key(&s, 101).root_pid, 101);
    }

    #[test]
    fn missing_identity_resolves_to_nothing() {
        let s = Fake::default();
        assert!(resolve(&s, 100, None).is_none());
        // cgroup or exe unreadable -> nothing, never a guess.
        struct NoExe;
        impl ProcSource for NoExe {
            fn stat(&self, _: u32) -> Option<(u32, u64)> {
                Some((1, 1))
            }
            fn cgroup(&self, _: u32) -> Option<String> {
                Some("/x.scope".into())
            }
            fn exe(&self, _: u32) -> Option<String> {
                None
            }
        }
        assert!(resolve(&NoExe, 5, None).is_none());
    }

    #[test]
    fn the_walk_is_bounded() {
        let mut s = Fake::default();
        // A chain far longer than MAX_HOPS: parent i is pid i-1.
        for pid in 100..400u32 {
            let ppid = if pid == 100 { 1 } else { pid - 1 };
            s.add(pid, ppid, u64::from(pid), SCOPE, "/opt/app/bin");
        }
        let k = key(&s, 399);
        assert_eq!(k.root_pid, 399 - MAX_HOPS as u32);
    }

    #[test]
    fn dedicated_units_are_recognised() {
        assert!(is_dedicated("/a/app.slice/app-x.scope"));
        assert!(is_dedicated("/a/app.slice/app-x@1.service"));
        assert!(!is_dedicated("/user.slice/user-1000.slice/session-2.scope"));
        assert!(!is_dedicated(
            "/user.slice/user-1000.slice/user@1000.service/app.slice"
        ));
    }
}
