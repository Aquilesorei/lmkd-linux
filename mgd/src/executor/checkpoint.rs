use std::collections::HashSet;
use std::process::Command;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, Ordering};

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
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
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
        Self { pid, success: true, snapshot_dir: Some(snapshot_dir), error: None }
    }

    pub fn err(pid: Pid, error: impl Into<String>) -> Self {
        Self { pid, success: false, snapshot_dir: None, error: Some(error.into()) }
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
        Self { success: true, error: None }
    }

    pub fn err(error: impl Into<String>) -> Self {
        Self { success: false, error: Some(error.into()) }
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
    let mut fields = stat.rsplit_once(") ").ok_or_else(invalid)?.1.split_whitespace();
    let state = fields.next().and_then(|s| s.chars().next()).ok_or_else(invalid)?;
    let start_time = fields.nth(18).and_then(|s| s.parse().ok()).ok_or_else(invalid)?;
    Ok((start_time, state))
}

impl DumpTask {
    fn capture(pid: Pid) -> io::Result<Self> {
        let target = i32::try_from(pid.0).ok().filter(|p| *p > 0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid checkpoint PID"))?;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, target, 0) };
        if raw < 0 { return Err(io::Error::last_os_error()); }
        // SAFETY: pidfd_open returned a new owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        let (start_time, state) = task_state(pid)?;
        let task = Self { pid, fd, start_time, was_stopped: matches!(state, 'T' | 't') };
        task.signal(0)?; // Reject a source that exited while reading its state.
        Ok(task)
    }

    fn signal(&self, signal: i32) -> io::Result<()> {
        let ret = unsafe {
            libc::syscall(libc::SYS_pidfd_send_signal, self.fd.as_raw_fd(), signal,
                std::ptr::null::<libc::siginfo_t>(), 0)
        };
        if ret < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn resume_after_failure(&self) -> io::Result<()> {
        if self.was_stopped { return Ok(()); }
        let (start_time, state) = match task_state(self.pid) {
            Ok(state) => state,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if start_time != self.start_time { return Ok(()); }
        match state {
            'T' => match self.signal(libc::SIGCONT) {
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(()),
                result => result,
            },
            't' => Err(io::Error::other("process remains ptrace-stopped; recovery required")),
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
        if !seen.insert(pid) { continue; }
        if seen.len() > 4096 {
            return Err(io::Error::other("checkpoint tree exceeds rollback tracking limit"));
        }
        let task = DumpTask::capture(pid)?;
        // Children may belong to any thread, not just the thread-group leader.
        for thread in fs::read_dir(format!("/proc/{pid}/task"))? {
            let children = fs::read_to_string(thread?.path().join("children"))?;
            for child in children.split_whitespace() {
                pending.push(Pid(child.parse().map_err(|_| io::Error::other("invalid child PID"))?));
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

/// Checkpoint a process using the mgd-checkpoint helper wrapper, then SIGKILL on success.
pub fn checkpoint(pid: Pid, name: &str) -> CheckpointResult {
    if let Err(e) = crate::policy::require_apply("checkpoint") {
        return CheckpointResult::err(pid, e.to_string());
    }
    // comm may contain '/' (prctl-set), which would escape the snapshot dir.
    let safe_name: String = name
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' })
        .take(32)
        .collect();
    let snapshot_dir = mgd_common::util::home_dir()
        .join(format!(".local/share/mgd/snapshots/{}_{}", pid, safe_name));

    let Some(helper) = helper_path() else {
        return CheckpointResult::err(pid, "mgd-checkpoint helper not found (checkpoint skipped)");
    };
    checkpoint_with_helper(pid, helper, snapshot_dir)
}

fn checkpoint_with_helper(pid: Pid, helper: &std::path::Path, snapshot_dir: PathBuf) -> CheckpointResult {
    checkpoint_with_command(pid, Command::new(helper), snapshot_dir)
}

fn checkpoint_with_command(pid: Pid, mut command: Command, snapshot_dir: PathBuf) -> CheckpointResult {
    let tasks = match capture_dump_tree(pid) {
        Ok(tasks) => tasks,
        Err(e) => return CheckpointResult::err(pid, format!("Cannot track checkpoint source: {e}")),
    };

    if let Err(e) = fs::create_dir_all(&snapshot_dir) {
        return CheckpointResult::err(pid,format!("Failed to create snapshot dir: {e}"));
    }

    let snapshot_dir_str = match snapshot_dir.to_str() {
        Some(s) => s.to_string(),
        None => {
            return CheckpointResult::err(pid,"snapshot path contains non-UTF8 characters");
        }
    };

    if let Err(e) = tasks[0].signal(0) {
        return CheckpointResult::err(pid, format!("Checkpoint source exited before helper launch: {e}"));
    }

    let output = command.args([
            "dump",
            &pid.to_string(),
            &snapshot_dir_str,
        ])
        .output();

    match output {
        Ok(out) if out.status.success() => {
            // State saved — kill the process.
            if let Err(e) = tasks[0].signal(libc::SIGKILL) {
                if e.raw_os_error() != Some(libc::ESRCH) {
                    return failed_dump(pid, format!("CRIU succeeded but SIGKILL failed: {e}"), &tasks);
                }
            }
            CheckpointResult::ok(pid, snapshot_dir)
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
        Err(e) => {
            failed_dump(pid, format!("Failed to run mgd-checkpoint helper: {e}"), &tasks)
        }
    }
}

/// Restore a previously checkpointed process from disk.
#[allow(dead_code)]
pub fn restore(snapshot_dir: &std::path::Path) -> RestoreResult {
    if let Err(e) = crate::policy::require_apply("restore") {
        return RestoreResult::err(e.to_string());
    }
    if !snapshot_dir.exists() {
        return RestoreResult::err(format!("Snapshot dir not found: {}", snapshot_dir.display()))
    }

    let snapshot_dir_str = match snapshot_dir.to_str() {
        Some(s) => s.to_string(),
        None => {
            return RestoreResult::err("snapshot path contains non-UTF8 characters")
        }
    };

    let Some(helper) = helper_path() else {
        return RestoreResult::err("mgd-checkpoint helper not found (please install it to enable restore)")
    };

    let output = Command::new(helper)
        .args([
            "restore",
            &snapshot_dir_str,
        ])
        .output();

    match output {
        Ok(out) if out.status.success() => {
            RestoreResult::ok()
        }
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
        Err(e) => {
            RestoreResult::err(format!("Failed to run mgd-checkpoint helper: {e}"))
        }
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
            command.args(["-c", if tree { "sleep 60 & wait" } else { "exec sleep 60" }]);
            Self(command.process_group(0).stdin(Stdio::null()).stdout(Stdio::null())
                .stderr(Stdio::null()).spawn().unwrap())
        }

        fn pid(&self) -> Pid { Pid(self.0.id()) }
    }

    impl Drop for TestSource {
        fn drop(&mut self) {
            // Only our disposable process group; the unreaped leader pins its PID.
            unsafe { libc::kill(-(self.0.id() as i32), libc::SIGKILL); }
            let _ = self.0.wait();
        }
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!("mgd-dump-test-{}-{}",
                std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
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
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    fn wait_for_state(pid: Pid, stopped: bool) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let (_, state) = task_state(pid).unwrap();
            assert!(!matches!(state, 'Z' | 'X'), "source must survive the failed checkpoint");
            if (state == 'T') == stopped { return; }
            assert!(Instant::now() < deadline, "PID {pid} stuck in state {state}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn failed_helper_resumes_the_original_source() {
        let source = TestSource::spawn(false);
        let dir = TestDir::new();
        let images = dir.0.join("images");
        let result = checkpoint_with_command(source.pid(), script_command(&dir.failing_helper()), images.clone());
        assert!(!result.success);
        assert!(result.snapshot_dir.is_none());
        let error = result.error.unwrap();
        assert!(error.contains("scripted dump failure"), "{error}");
        assert!(!images.exists(), "incomplete images must not be retained as a snapshot");
        wait_for_state(source.pid(), false);
    }

    #[test]
    fn failed_helper_preserves_a_pre_existing_stop() {
        let source = TestSource::spawn(false);
        DumpTask::capture(source.pid()).unwrap().signal(libc::SIGSTOP).unwrap();
        wait_for_state(source.pid(), true);
        let dir = TestDir::new();
        let result = checkpoint_with_command(source.pid(), script_command(&dir.failing_helper()), dir.0.join("images"));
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
            assert!(Instant::now() < deadline, "successful dump did not finalize the source");
            std::thread::sleep(Duration::from_millis(2));
        }
        // Leave reaping to Drop, which owns the group's numeric PID until then.
    }

    #[test]
    fn missing_helper_preserves_the_source() {
        let source = TestSource::spawn(false);
        let dir = TestDir::new();
        let result = checkpoint_with_helper(source.pid(), &dir.0.join("missing"), dir.0.join("images"));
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
            if tasks.len() == 2 { break tasks; }
            assert!(Instant::now() < deadline, "test child was not created");
            std::thread::sleep(Duration::from_millis(2));
        };
        for task in &tasks {
            task.signal(libc::SIGSTOP).unwrap();
            wait_for_state(task.pid, true);
        }
        let result = failed_dump(source.pid(), "dump failed".into(), &tasks);
        assert_eq!(result.error.as_deref(), Some("dump failed"));
        for task in &tasks { wait_for_state(task.pid, false); }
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
        assert!(looks_like_privilege_error("can't seize task: Operation not permitted"));
        assert!(looks_like_privilege_error("Unable to ptrace: permission denied"));
        assert!(looks_like_privilege_error("requires CAP_SYS_PTRACE"));
        assert!(looks_like_privilege_error("Security Error: target process is not owned by the calling user"));
        assert!(looks_like_privilege_error("Capability Warning: capget failed"));
        // A normal restore failure must NOT be flagged as a privilege issue.
        assert!(!looks_like_privilege_error("Can't restore tcp connection: address in use"));
        assert!(!looks_like_privilege_error("image file not found"));
    }
}
