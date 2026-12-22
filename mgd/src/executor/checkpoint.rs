use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use mgd_common::types::Pid;

static HELPER_PATH: OnceLock<Option<PathBuf>> = OnceLock::new();
static CHECKPOINT_DISABLED: AtomicBool = AtomicBool::new(false);
static CHECKPOINT_FAILED_BINARIES: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn failed_binaries() -> &'static Mutex<HashSet<String>> {
    CHECKPOINT_FAILED_BINARIES.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Record that a checkpoint dump failed for this binary name so future pressure
/// cycles skip the CRIU path for it without a destructive checkpoint fallback.
/// Session-permanent by design: retrying a failed dump under Critical pressure adds
/// I/O cost to the exact moment the system can least afford it, with no different outcome guaranteed.
pub fn mark_binary_failed(name: &str) {
    failed_binaries().lock().unwrap().insert(name.to_string());
}

/// System-level check: helper present + not globally disabled.
pub fn is_checkpoint_supported() -> bool {
    let _ = helper_path();
    !CHECKPOINT_DISABLED.load(Ordering::Relaxed)
}

/// Per-process eligibility: system check AND binary not in the per-name failed set.
pub fn is_checkpoint_eligible(name: &str) -> bool {
    is_checkpoint_supported() && !failed_binaries().lock().unwrap().contains(name)
}

/// Force disable checkpointing (e.g. after a privilege or security error)
pub fn disable_checkpoint() {
    CHECKPOINT_DISABLED.store(true, Ordering::Relaxed);
}

/// Absolute path to the mgd-checkpoint helper, resolved once. None if not found.
pub fn helper_path() -> Option<&'static PathBuf> {
    let path = HELPER_PATH.get_or_init(|| {
        // Probe /usr/local/bin/mgd-checkpoint first
        let system_path = PathBuf::from("/usr/local/bin/mgd-checkpoint");
        if is_executable(&system_path) {
            return Some(system_path);
        }
        // Probe ~/.local/bin/mgd-checkpoint next
        let local_path = mgd_common::util::home_dir().join(".local/bin/mgd-checkpoint");
        if is_executable(&local_path) {
            return Some(local_path);
        }
        None
    });
    if path.is_none() {
        CHECKPOINT_DISABLED.store(true, Ordering::Relaxed);
    }
    path.as_ref()
}

fn is_executable(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 }
}

/// Whether stderr looks like a capability/privilege shortfall or a security error
pub fn looks_like_privilege_error(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("operation not permitted")
        || s.contains("eperm")
        || s.contains("cap_sys_ptrace")
        || s.contains("cap_checkpoint_restore")
        || s.contains("permission denied")
        || (s.contains("ptrace") && s.contains("denied"))
        || s.contains("security error")
        || s.contains("capability warning")
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct CheckpointResult {
    pub pid: Pid,
    pub success: bool,
    pub snapshot_dir: Option<PathBuf>,
    pub error: Option<String>,
}

impl CheckpointResult {
    pub fn ok(pid: Pid, snapshot_dir: PathBuf) -> Self {
        Self {
            pid,
            success: true,
            snapshot_dir: Some(snapshot_dir),
            error: None,
        }
    }

    pub fn err(pid: Pid, error: impl Into<String>) -> Self {
        Self {
            pid,
            success: false,
            snapshot_dir: None,
            error: Some(error.into()),
        }
    }
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct RestoreResult {
    pub success: bool,
    pub error: Option<String>,
}

impl RestoreResult {
    pub fn ok() -> Self {
        Self {
            success: true,
            error: None,
        }
    }

    pub fn err(error: impl Into<String>) -> Self {
        Self {
            success: false,
            error: Some(error.into()),
        }
    }
}

/// A handle to an observed member of the source tree. Signals use a pidfd so
/// rollback (and finalizing the root) cannot signal a recycled numeric PID.
struct DumpTask {
    pid: Pid,
    fd: OwnedFd,
    start_time: u64,
    was_stopped: bool,
}

fn task_state(pid: Pid) -> io::Result<(u64, char)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid process stat");
    let mut fields = stat
        .rsplit_once(") ")
        .ok_or_else(invalid)?
        .1
        .split_whitespace();
    let state = fields
        .next()
        .and_then(|s| s.chars().next())
        .ok_or_else(invalid)?;
    let start_time = fields
        .nth(18)
        .and_then(|s| s.parse().ok())
        .ok_or_else(invalid)?;
    Ok((start_time, state))
}

impl DumpTask {
    fn capture(pid: Pid) -> io::Result<Self> {
        let target = i32::try_from(pid.0)
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid checkpoint PID"))?;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, target, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pidfd_open returned a new owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        let (start_time, state) = task_state(pid)?;
        let task = Self {
            pid,
            fd,
            start_time,
            was_stopped: matches!(state, 'T' | 't'),
        };
        task.signal(0)?; // Reject a source that exited while reading its state.
        Ok(task)
    }

    fn signal(&self, signal: i32) -> io::Result<()> {
        let ret = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.fd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn resume_after_failure(&self) -> io::Result<()> {
        if self.was_stopped {
            return Ok(());
        }
        let (start_time, state) = match task_state(self.pid) {
            Ok(state) => state,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if start_time != self.start_time {
            return Ok(());
        }
        match state {
            'T' => match self.signal(libc::SIGCONT) {
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(()),
                result => result,
            },
            't' => Err(io::Error::other(
                "process remains ptrace-stopped; recovery required",
            )),
            _ => Ok(()), // Do not deliver SIGCONT to a process already running.
        }
    }
}

/// Best-effort rollback for the tree observed before CRIU starts. A dynamically
/// growing tree is not made atomic by this snapshot; CRIU still owns its unwind.
fn capture_dump_tree(root: Pid) -> io::Result<Vec<DumpTask>> {
    let mut tasks = Vec::new();
    let mut pending = vec![root];
    let mut seen = HashSet::new();
    while let Some(pid) = pending.pop() {
        if !seen.insert(pid) {
            continue;
        }
        if seen.len() > 4096 {
            return Err(io::Error::other(
                "checkpoint tree exceeds rollback tracking limit",
            ));
        }
        let task = DumpTask::capture(pid)?;
        // Children may belong to any thread, not just the thread-group leader.
        for thread in fs::read_dir(format!("/proc/{pid}/task"))? {
            let children = fs::read_to_string(thread?.path().join("children"))?;
            for child in children.split_whitespace() {
                pending.push(Pid(child
                    .parse()
                    .map_err(|_| io::Error::other("invalid child PID"))?));
            }
        }
        task.signal(0)?;
        tasks.push(task);
    }
    Ok(tasks)
}

fn failed_dump(pid: Pid, error: String, tasks: &[DumpTask]) -> CheckpointResult {
    let mut error = error;
    // Resume descendants before their parents, preserving pre-existing stops.
    for task in tasks.iter().rev() {
        if let Err(e) = task.resume_after_failure() {
            error.push_str(&format!("; resume PID {} failed: {e}", task.pid));
        }
    }
    CheckpointResult::err(pid, error)
}

/// Steps the caller's durable ledger must perform around the destructive step.
pub enum LedgerStage<'a> {
    /// The dump is complete and the source is still alive. Persist the recovery
    /// record durably; returning an error aborts the checkpoint (source survives).
    Prepare(&'a std::path::Path),
    /// The source could not be terminated after `Prepare`: withdraw the record.
    Rollback,
}
pub type Ledger<'a> = &'a mut dyn FnMut(LedgerStage<'_>) -> io::Result<()>;

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Checkpoint a process using the mgd-checkpoint helper wrapper, then SIGKILL on success.
/// Kept for callers without a ledger; production uses [`checkpoint_registered`].
pub fn checkpoint(pid: Pid, name: &str) -> CheckpointResult {
    checkpoint_registered(pid, name, &mut |_| Ok(()))
}

/// Like [`checkpoint`], but the recovery record is made durable through `ledger`
/// AFTER the dump and BEFORE the source is terminated.
pub fn checkpoint_registered(pid: Pid, name: &str, ledger: Ledger<'_>) -> CheckpointResult {
    if let Err(e) = crate::policy::require_apply("checkpoint") {
        return CheckpointResult::err(pid, e.to_string());
    }
    // comm may contain '/' (prctl-set), which would escape the snapshot dir.
    let safe_name: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    // Unique per checkpoint: a reused numeric PID can never collide with an older
    // unresolved snapshot.
    let snapshot_dir = mgd_common::util::home_dir().join(format!(
        ".local/share/mgd/snapshots/{}_{}_{}_{}",
        pid,
        safe_name,
        mgd_common::util::unix_timestamp_secs(),
        SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed)
    ));

    let Some(helper) = helper_path() else {
        return CheckpointResult::err(pid, "mgd-checkpoint helper not found (checkpoint skipped)");
    };
    checkpoint_with_helper(pid, helper, snapshot_dir, ledger)
}

fn checkpoint_with_helper(
    pid: Pid,
    helper: &std::path::Path,
    snapshot_dir: PathBuf,
    ledger: Ledger<'_>,
) -> CheckpointResult {
    checkpoint_with_ledger(pid, Command::new(helper), snapshot_dir, ledger)
}

#[cfg(test)]
fn checkpoint_with_command(
    pid: Pid,
    command: Command,
    snapshot_dir: PathBuf,
) -> CheckpointResult {
    checkpoint_with_ledger(pid, command, snapshot_dir, &mut |_| Ok(()))
}

/// A descendant that policy protects must never be stopped or killed as a side
/// effect of checkpointing its parent.
fn descendant_protected(task: &DumpTask) -> bool {
    let comm = fs::read_to_string(format!("/proc/{}/comm", task.pid))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let exe = fs::read_link(format!("/proc/{}/exe", task.pid))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
    let cfg = crate::config::get();
    cfg.protects(&comm, exe.as_deref()) || cfg.priority_for(&comm, exe.as_deref()) < 20
}

fn checkpoint_with_ledger(
    pid: Pid,
    mut command: Command,
    snapshot_dir: PathBuf,
    ledger: Ledger<'_>,
) -> CheckpointResult {
    let tasks = match capture_dump_tree(pid) {
        Ok(tasks) => tasks,
        Err(e) => {
            return CheckpointResult::err(pid, format!("Cannot track checkpoint source: {e}"));
        }
    };
    if let Some(task) = tasks.iter().skip(1).find(|t| descendant_protected(t)) {
        return CheckpointResult::err(
            pid,
            format!(
                "descendant PID {} is protected; the process tree is not checkpointed",
                task.pid
            ),
        );
    }

    if let Err(e) = fs::create_dir_all(&snapshot_dir) {
        return CheckpointResult::err(pid, format!("Failed to create snapshot dir: {e}"));
    }

    let snapshot_dir_str = match snapshot_dir.to_str() {
        Some(s) => s.to_string(),
        None => {
            return CheckpointResult::err(pid, "snapshot path contains non-UTF8 characters");
        }
    };

    if let Err(e) = tasks[0].signal(0) {
        return CheckpointResult::err(
            pid,
            format!("Checkpoint source exited before helper launch: {e}"),
        );
    }

    let output = command
        .args(["dump", &pid.to_string(), &snapshot_dir_str])
        .output();

    match output {
        Ok(out) if out.status.success() => {
            finalize_dump(pid, snapshot_dir, &tasks, ledger)
        }
        Ok(out) => {
            let _ = fs::remove_dir_all(&snapshot_dir);
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            let is_priv_err = looks_like_privilege_error(&stderr) || out.status.code() == Some(2); // 2 is EXIT_SECURITY_FAIL
            if is_priv_err {
                disable_checkpoint();
            }
            let error = if is_priv_err {
                format!(
                    "mgd-checkpoint lacks privilege (run: sudo setcap cap_checkpoint_restore,cap_sys_ptrace,cap_net_admin+ep {}): {stderr}",
                    command.get_program().to_string_lossy()
                )
            } else {
                format!("mgd-checkpoint dump failed ({}): {stderr}", out.status)
            };
            failed_dump(pid, error, &tasks)
        }
        Err(e) => failed_dump(
            pid,
            format!("Failed to run mgd-checkpoint helper: {e}"),
            &tasks,
        ),
    }
}

/// Dump succeeded and the whole observed tree is still stopped. Order matters:
/// 1. write a manifest next to the images (manual recovery evidence),
/// 2. make the recovery record durable (`Prepare`),
/// 3. only then terminate the source tree.
/// Any failure before step 3 resumes the source and discards the redundant images.
fn finalize_dump(
    pid: Pid,
    snapshot_dir: PathBuf,
    tasks: &[DumpTask],
    ledger: Ledger<'_>,
) -> CheckpointResult {
    let abort = |why: String, snapshot_dir: &PathBuf| {
        let _ = fs::remove_dir_all(snapshot_dir);
        failed_dump(pid, why, tasks)
    };
    let manifest = format!(
        "{{\"pid\":{},\"start_time\":{},\"tree\":{:?},\"created\":{}}}",
        pid,
        tasks[0].start_time,
        tasks.iter().map(|t| t.pid.0).collect::<Vec<_>>(),
        mgd_common::util::unix_timestamp_secs()
    );
    if let Err(e) =
        mgd_common::util::write_file_atomic(&snapshot_dir.join("mgd-manifest.json"), &manifest)
    {
        return abort(format!("cannot write checkpoint manifest: {e}"), &snapshot_dir);
    }
    if let Err(e) = ledger(LedgerStage::Prepare(&snapshot_dir)) {
        return abort(
            format!("cannot durably register checkpoint (source preserved): {e}"),
            &snapshot_dir,
        );
    }
    if let Err(e) = tasks[0].signal(libc::SIGKILL)
        && e.raw_os_error() != Some(libc::ESRCH)
    {
        let _ = ledger(LedgerStage::Rollback);
        return abort(format!("CRIU succeeded but SIGKILL failed: {e}"), &snapshot_dir);
    }
    // The helper dumps the whole tree stopped; leaving descendants behind would
    // strand them (and their RAM) and conflict with a later restore.
    for task in tasks.iter().skip(1) {
        if let Err(e) = task.signal(libc::SIGKILL)
            && e.raw_os_error() != Some(libc::ESRCH)
        {
            mgd_common::sync_eprint!(
                "[checkpoint] descendant PID {} of {pid} could not be terminated: {e}",
                task.pid
            );
        }
    }
    CheckpointResult::ok(pid, snapshot_dir)
}

/// Upper bound for one restore helper run.
const RESTORE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Run `command` to completion or kill it at `timeout`.
fn output_with_timeout(
    mut command: Command,
    timeout: std::time::Duration,
) -> io::Result<std::process::Output> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let read = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = pipe {
                let _ = p.by_ref().take(1 << 20).read_to_end(&mut buf);
            }
            buf
        })
    };
    let out_t = read(out.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let err_t = read(err.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("helper exceeded {}s", timeout.as_secs()),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    Ok(std::process::Output {
        status,
        stdout: out_t.join().unwrap_or_default(),
        stderr: err_t.join().unwrap_or_default(),
    })
}

/// Restore a previously checkpointed process from disk.
#[allow(dead_code)]
pub fn restore(snapshot_dir: &std::path::Path) -> RestoreResult {
    if let Err(e) = crate::policy::require_apply("restore") {
        return RestoreResult::err(e.to_string());
    }
    if !snapshot_dir.exists() {
        return RestoreResult::err(format!(
            "Snapshot dir not found: {}",
            snapshot_dir.display()
        ));
    }

    let snapshot_dir_str = match snapshot_dir.to_str() {
        Some(s) => s.to_string(),
        None => return RestoreResult::err("snapshot path contains non-UTF8 characters"),
    };

    let Some(helper) = helper_path() else {
        return RestoreResult::err(
            "mgd-checkpoint helper not found (please install it to enable restore)",
        );
    };

    let mut command = Command::new(helper);
    command.args(["restore", &snapshot_dir_str]);
    let output = output_with_timeout(command, RESTORE_TIMEOUT);

    match output {
        Ok(out) if out.status.success() => RestoreResult::ok(),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            let is_priv_err = looks_like_privilege_error(&stderr) || out.status.code() == Some(2); // 2 is EXIT_SECURITY_FAIL
            let error = if is_priv_err {
                format!(
                    "mgd-checkpoint restore lacks privilege (run: sudo setcap cap_checkpoint_restore,cap_sys_ptrace,cap_net_admin+ep {}): {stderr}",
                    helper.display()
                )
            } else {
                format!("mgd-checkpoint restore failed: {stderr}")
            };
            RestoreResult::err(error)
        }
        Err(e) => RestoreResult::err(format!("Failed to run mgd-checkpoint helper: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Stdio};
    use std::sync::atomic::AtomicU64;
    use std::time::{Duration, Instant};

    struct TestSource(Child);

    impl TestSource {
        fn spawn(tree: bool) -> Self {
            let mut command = Command::new("/bin/sh");
            command.args([
                "-c",
                if tree {
                    "sleep 60 & wait"
                } else {
                    "exec sleep 60"
                },
            ]);
            Self(
                command
                    .process_group(0)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            )
        }

        fn pid(&self) -> Pid {
            Pid(self.0.id())
        }
    }

    impl Drop for TestSource {
        fn drop(&mut self) {
            // Only our disposable process group; the unreaped leader pins its PID.
            unsafe {
                libc::kill(-(self.0.id() as i32), libc::SIGKILL);
            }
            let _ = self.0.wait();
        }
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "mgd-dump-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn failing_helper(&self) -> PathBuf {
            let path = self.0.join("helper");
            fs::write(&path, "#!/bin/sh\nkill -STOP \"$2\" || exit 3\ni=0\nwhile [ \"$i\" -lt 200 ]; do\n read -r pid name state rest < \"/proc/$2/stat\" || exit 3\n [ \"$state\" = T ] && break\n i=$((i + 1))\n sleep 0.01\ndone\necho 'scripted dump failure' >&2\nexit 3\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            path
        }
    }

    // Execute fixture scripts through the installed interpreter. Direct exec of
    // a freshly written script can race inherited write FDs from concurrent
    // test subprocesses and yield ETXTBSY before the scripted behavior runs.
    fn script_command(path: &std::path::Path) -> Command {
        let mut command = Command::new("/bin/sh");
        command.arg(path);
        command
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn wait_for_state(pid: Pid, stopped: bool) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let (_, state) = task_state(pid).unwrap();
            assert!(
                !matches!(state, 'Z' | 'X'),
                "source must survive the failed checkpoint"
            );
            if (state == 'T') == stopped {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "PID {pid} stuck in state {state}"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn failed_helper_resumes_the_original_source() {
        let source = TestSource::spawn(false);
        let dir = TestDir::new();
        let images = dir.0.join("images");
        let result = checkpoint_with_command(
            source.pid(),
            script_command(&dir.failing_helper()),
            images.clone(),
        );
        assert!(!result.success);
        assert!(result.snapshot_dir.is_none());
        let error = result.error.unwrap();
        assert!(error.contains("scripted dump failure"), "{error}");
        assert!(
            !images.exists(),
            "incomplete images must not be retained as a snapshot"
        );
        wait_for_state(source.pid(), false);
    }

    #[test]
    fn failed_helper_preserves_a_pre_existing_stop() {
        let source = TestSource::spawn(false);
        DumpTask::capture(source.pid())
            .unwrap()
            .signal(libc::SIGSTOP)
            .unwrap();
        wait_for_state(source.pid(), true);
        let dir = TestDir::new();
        let result = checkpoint_with_command(
            source.pid(),
            script_command(&dir.failing_helper()),
            dir.0.join("images"),
        );
        assert!(!result.success);
        assert_eq!(task_state(source.pid()).unwrap().1, 'T');
    }

    #[test]
    fn successful_helper_still_finalizes_the_original_source() {
        let source = TestSource::spawn(false);
        let dir = TestDir::new();
        let helper = dir.0.join("helper");
        fs::write(&helper, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
        let images = dir.0.join("images");
        let result = checkpoint_with_command(source.pid(), script_command(&helper), images.clone());
        assert!(result.success, "{:?}", result.error);
        assert_eq!(result.snapshot_dir, Some(images));
        let deadline = Instant::now() + Duration::from_secs(2);
        while task_state(source.pid()).unwrap().1 != 'Z' {
            assert!(
                Instant::now() < deadline,
                "successful dump did not finalize the source"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        // Leave reaping to Drop, which owns the group's numeric PID until then.
    }

    #[test]
    fn missing_helper_preserves_the_source() {
        let source = TestSource::spawn(false);
        let dir = TestDir::new();
        let result =
            checkpoint_with_helper(
                source.pid(),
                &dir.0.join("missing"),
                dir.0.join("images"),
                &mut |_| Ok(()),
            );
        assert!(!result.success);
        assert!(result.error.unwrap().contains("Failed to run"));
        wait_for_state(source.pid(), false);
    }

    #[test]
    fn rollback_resumes_observed_descendants_too() {
        let source = TestSource::spawn(true);
        let deadline = Instant::now() + Duration::from_secs(2);
        let tasks = loop {
            let tasks = capture_dump_tree(source.pid()).unwrap();
            if tasks.len() == 2 {
                break tasks;
            }
            assert!(Instant::now() < deadline, "test child was not created");
            std::thread::sleep(Duration::from_millis(2));
        };
        for task in &tasks {
            task.signal(libc::SIGSTOP).unwrap();
            wait_for_state(task.pid, true);
        }
        let result = failed_dump(source.pid(), "dump failed".into(), &tasks);
        assert_eq!(result.error.as_deref(), Some("dump failed"));
        for task in &tasks {
            wait_for_state(task.pid, false);
        }
    }

    #[test]
    fn rollback_does_not_resume_a_mismatched_identity() {
        let source = TestSource::spawn(false);
        let mut task = DumpTask::capture(source.pid()).unwrap();
        task.signal(libc::SIGSTOP).unwrap();
        wait_for_state(source.pid(), true);
        task.start_time += 1;
        task.resume_after_failure().unwrap();
        assert_eq!(task_state(source.pid()).unwrap().1, 'T');
    }

    #[test]
    fn rollback_errors_are_reported_with_the_dump_failure() {
        let source = TestSource::spawn(false);
        let mut task = DumpTask::capture(source.pid()).unwrap();
        task.signal(libc::SIGSTOP).unwrap();
        wait_for_state(source.pid(), true);
        task.fd = fs::File::open("/dev/null").unwrap().into();
        let result = failed_dump(source.pid(), "dump failed".into(), &[task]);
        assert!(!result.success);
        let error = result.error.unwrap();
        assert!(error.starts_with("dump failed; resume PID"));
        assert!(error.contains("failed:"));
        assert_eq!(task_state(source.pid()).unwrap().1, 'T');
    }

    #[test]
    fn checkpoint_rejects_group_signal_pids() {
        assert!(DumpTask::capture(Pid(0)).is_err());
        assert!(DumpTask::capture(Pid(u32::MAX)).is_err());
    }

    #[test]
    fn privilege_error_detection() {
        assert!(looks_like_privilege_error("Operation not permitted"));
        assert!(looks_like_privilege_error(
            "can't seize task: Operation not permitted"
        ));
        assert!(looks_like_privilege_error(
            "Unable to ptrace: permission denied"
        ));
        assert!(looks_like_privilege_error("requires CAP_SYS_PTRACE"));
        assert!(looks_like_privilege_error(
            "Security Error: target process is not owned by the calling user"
        ));
        assert!(looks_like_privilege_error(
            "Capability Warning: capget failed"
        ));
        // A normal restore failure must NOT be flagged as a privilege issue.
        assert!(!looks_like_privilege_error(
            "Can't restore tcp connection: address in use"
        ));
        assert!(!looks_like_privilege_error("image file not found"));
    }

    fn ok_helper(dir: &TestDir) -> PathBuf {
        let helper = dir.0.join("ok-helper");
        fs::write(&helper, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
        helper
    }

    fn wait_dead(pid: Pid) {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match task_state(pid) {
                Err(_) => return,
                Ok((_, 'Z' | 'X')) => return,
                Ok(_) => {}
            }
            assert!(Instant::now() < deadline, "PID {pid} was not terminated");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// D1: when the recovery record cannot be made durable, the source is NOT
    /// terminated and the (redundant) images are discarded.
    #[test]
    fn registration_failure_preserves_the_source() {
        let source = TestSource::spawn(false);
        let dir = TestDir::new();
        let images = dir.0.join("images");
        let result = checkpoint_with_ledger(
            source.pid(),
            script_command(&ok_helper(&dir)),
            images.clone(),
            &mut |_| Err(io::Error::other("disk full")),
        );
        assert!(!result.success);
        assert!(result.error.unwrap().contains("durably register"));
        assert!(!images.exists());
        wait_for_state(source.pid(), false);
    }

    /// D1: Prepare runs while the source is still alive; Rollback is not invoked
    /// on the success path.
    #[test]
    fn record_is_durable_before_the_source_is_terminated() {
        let source = TestSource::spawn(false);
        let dir = TestDir::new();
        let pid = source.pid();
        let mut states = Vec::new();
        let mut rollbacks = 0;
        let result = checkpoint_with_ledger(
            pid,
            script_command(&ok_helper(&dir)),
            dir.0.join("images"),
            &mut |stage| {
                match stage {
                    LedgerStage::Prepare(images) => {
                        assert!(images.join("mgd-manifest.json").exists());
                        states.push(task_state(pid).unwrap().1);
                    }
                    LedgerStage::Rollback => rollbacks += 1,
                }
                Ok(())
            },
        );
        assert!(result.success, "{:?}", result.error);
        assert_eq!(states.len(), 1);
        assert!(!matches!(states[0], 'Z' | 'X'), "source already dead at Prepare");
        assert_eq!(rollbacks, 0);
        wait_dead(pid);
    }

    /// D2: a successful tree checkpoint leaves no stopped descendant behind.
    #[test]
    fn successful_tree_checkpoint_terminates_every_descendant() {
        let source = TestSource::spawn(true);
        let deadline = Instant::now() + Duration::from_secs(2);
        let tree = loop {
            let tasks = capture_dump_tree(source.pid()).unwrap();
            if tasks.len() == 2 {
                break tasks.iter().map(|t| t.pid).collect::<Vec<_>>();
            }
            assert!(Instant::now() < deadline, "test child was not created");
            std::thread::sleep(Duration::from_millis(2));
        };
        let dir = TestDir::new();
        let result = checkpoint_with_command(
            source.pid(),
            script_command(&ok_helper(&dir)),
            dir.0.join("images"),
        );
        assert!(result.success, "{:?}", result.error);
        for pid in tree {
            wait_dead(pid);
        }
    }

    /// D1: images are accompanied by a manifest usable for manual recovery.
    #[test]
    fn snapshot_carries_a_manifest() {
        let source = TestSource::spawn(false);
        let dir = TestDir::new();
        let images = dir.0.join("images");
        let result = checkpoint_with_command(
            source.pid(),
            script_command(&ok_helper(&dir)),
            images.clone(),
        );
        assert!(result.success);
        let manifest = fs::read_to_string(images.join("mgd-manifest.json")).unwrap();
        assert!(manifest.contains(&format!("\"pid\":{}", source.pid())), "{manifest}");
    }

    /// D7: a stuck restore helper cannot hold its caller forever.
    #[test]
    fn helper_runs_are_bounded() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exec sleep 30"]);
        let started = Instant::now();
        let error = output_with_timeout(command, Duration::from_millis(150)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
        let mut quick = Command::new("/bin/sh");
        quick.args(["-c", "echo hi"]);
        let out = output_with_timeout(quick, Duration::from_secs(5)).unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hi");
    }
}
