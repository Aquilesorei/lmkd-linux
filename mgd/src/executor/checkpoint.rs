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

/// Is this generation of `pid` stopped by a signal?
pub(crate) fn is_stopped(pid: Pid, start: Option<u64>) -> bool {
    task_state(pid).is_ok_and(|(s, state)| Some(s) == start && matches!(state, 'T' | 't'))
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
    let failures = mgd_common::util::home_dir().join(".local/share/mgd/checkpoint-failures");
    checkpoint_with_ledger(pid, Command::new(helper), snapshot_dir, &failures, ledger)
}

#[cfg(test)]
fn checkpoint_with_command(pid: Pid, command: Command, snapshot_dir: PathBuf) -> CheckpointResult {
    let failures = snapshot_dir.with_file_name("checkpoint-failures");
    checkpoint_with_ledger(pid, command, snapshot_dir, &failures, &mut |_| Ok(()))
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
    let cgroup = mgd_common::util::read_process_cgroup_path(task.pid.0);
    crate::config::is_session_service(cgroup.as_deref())
        || cfg.protects(&comm, exe.as_deref())
        || cfg.priority_for(&comm, exe.as_deref()) < 20
}

fn checkpoint_with_ledger(
    pid: Pid,
    mut command: Command,
    snapshot_dir: PathBuf,
    failures_dir: &std::path::Path,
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

    // The helper leaves the tree STOPPED. If the daemon itself dies while the
    // dump runs, nothing would ever resume it: record who must be resumed so the
    // next start can (see `recover_interrupted_dumps`). Without the record the
    // dump is not started.
    if let Err(e) = write_dump_intent(&snapshot_dir, &tasks) {
        let _ = fs::remove_dir_all(&snapshot_dir);
        return CheckpointResult::err(pid, format!("cannot record dump intent: {e}"));
    }

    command.args(["dump", &pid.to_string(), &snapshot_dir_str]);
    if crate::config::get().checkpoint_unprivileged {
        command.arg("--unprivileged");
    }
    // Bounded, and abandoned at shutdown: the whole helper process group is killed
    // and the (still stopped) source tree is resumed below.
    let output = output_with_timeout(&mut command, DUMP_TIMEOUT, &|| {
        crate::lifecycle::should_shutdown()
    });

    match output {
        Ok(out) if out.status.success() => finalize_dump(pid, snapshot_dir, tasks, ledger),
        Ok(out) => {
            // CRIU's dump.log lives in the snapshot dir: keep it before the dir goes.
            let log_tail = preserve_failure_log(&snapshot_dir, failures_dir, pid);
            let _ = fs::remove_dir_all(&snapshot_dir);
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();
            let is_priv_err = looks_like_privilege_error(&stderr) || out.status.code() == Some(2); // 2 is EXIT_SECURITY_FAIL
            if is_priv_err {
                disable_checkpoint();
            }
            // Detection above used the helper's stderr only; the log tail is for the journal.
            let stderr = match log_tail {
                Some(tail) => format!("{stderr} | criu log: {tail}"),
                None => stderr,
            };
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
            let _ = fs::remove_dir_all(&snapshot_dir);
            failed_dump(
                pid,
                format!("Failed to run mgd-checkpoint helper: {e}"),
                &tasks,
            )
        }
    }
}

const FAILURE_LOG_MAX_BYTES: u64 = 256 * 1024;
const FAILURE_LOGS_KEPT: usize = 20;
const FAILURE_TAIL_LINES: usize = 15;
const FAILURE_TAIL_CHARS: usize = 1000;

/// Copy `<snapshot>/dump.log` (last 256 KiB, 0600) to
/// `failures_dir/<ts>_<pid>_<comm>.log`, keep the newest 20, and return the last
/// lines of the log for the journal (single line; lines that may carry command
/// lines or environment are dropped). The copy keeps everything: it is 0600.
fn preserve_failure_log(
    snapshot_dir: &std::path::Path,
    failures_dir: &std::path::Path,
    pid: Pid,
) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let mut f = fs::File::open(snapshot_dir.join("dump.log")).ok()?;
    let len = f.metadata().ok()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(FAILURE_LOG_MAX_BYTES)))
        .ok()?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy(&bytes).into_owned();

    let comm: String = fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    let comm = if comm.is_empty() {
        "unknown".into()
    } else {
        comm
    };
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(failures_dir)
        .ok()?;
    let ts = mgd_common::util::unix_timestamp_secs();
    let path = failures_dir.join(format!("{ts:010}_{pid}_{comm}.log"));
    if let Ok(mut out) = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
    {
        let _ = out.write_all(text.as_bytes());
    }
    prune_failure_logs(failures_dir);
    Some(journal_tail(&text))
}

/// Delete the oldest logs beyond the cap (names start with a zero-padded timestamp).
fn prune_failure_logs(dir: &std::path::Path) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut names: Vec<_> = rd
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "log"))
        .map(|e| e.path())
        .collect();
    names.sort();
    let excess = names.len().saturating_sub(FAILURE_LOGS_KEPT);
    for old in names.into_iter().take(excess) {
        let _ = fs::remove_file(old);
    }
}

fn journal_tail(log: &str) -> String {
    let lines: Vec<&str> = log
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter(|l| !["cmdline", "environ", "env="].iter().any(|k| l.contains(k)))
        .collect();
    let start = lines.len().saturating_sub(FAILURE_TAIL_LINES);
    lines[start..]
        .join(" | ")
        .chars()
        .take(FAILURE_TAIL_CHARS)
        .collect()
}

const DUMP_INTENT: &str = "mgd-dump.pending";

#[derive(serde::Deserialize)]
struct DumpIntent {
    /// (pid, start_time, was_stopped_before_the_dump)
    tasks: Vec<(u32, u64, bool)>,
}

fn write_dump_intent(snapshot_dir: &std::path::Path, tasks: &[DumpTask]) -> io::Result<()> {
    let body = format!(
        "{{\"tasks\":[{}]}}",
        tasks
            .iter()
            .map(|t| format!("[{},{},{}]", t.pid.0, t.start_time, t.was_stopped))
            .collect::<Vec<_>>()
            .join(",")
    );
    mgd_common::util::write_file_atomic(&snapshot_dir.join(DUMP_INTENT), &body)
}

/// Startup recovery for a daemon that died during a dump: every task the dump may
/// have left stopped (and that was running before) is resumed — verified by start
/// time, so a recycled PID is never signalled. Returns the tasks resumed. The
/// snapshot directory itself is kept (never deleted automatically).
pub fn recover_interrupted_dumps(
    snapshots: &std::path::Path,
    registered: &HashSet<PathBuf>,
) -> usize {
    let Ok(entries) = fs::read_dir(snapshots) else {
        return 0;
    };
    let mut resumed = 0;
    for entry in entries.flatten() {
        let dir = entry.path();
        let intent_path = dir.join(DUMP_INTENT);
        if registered.contains(&dir) || !intent_path.exists() {
            continue;
        }
        let intent: Option<DumpIntent> = fs::read_to_string(&intent_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok());
        let Some(intent) = intent else {
            continue; // unreadable: leave it for manual recovery
        };
        let mut all_ok = true;
        // Descendants first, like the live rollback.
        for (pid, start, was_stopped) in intent.tasks.iter().rev() {
            if *was_stopped {
                continue;
            }
            match super::signal_verified(Pid(*pid), *start, libc::SIGCONT) {
                Ok(super::Signaled::Delivered) => resumed += 1,
                Ok(_) => {}
                Err(e) => {
                    all_ok = false;
                    mgd_common::sync_eprint!(
                        "[startup] cannot resume PID {pid} after an interrupted dump: {e}"
                    );
                }
            }
        }
        if all_ok {
            let _ = fs::remove_file(&intent_path);
        }
    }
    resumed
}

/// Discard the (redundant) images and resume everything observed.
fn abort_dump(
    pid: Pid,
    snapshot_dir: &std::path::Path,
    why: String,
    tasks: &[DumpTask],
) -> CheckpointResult {
    let _ = fs::remove_dir_all(snapshot_dir);
    failed_dump(pid, why, tasks)
}

/// Dump succeeded and the tree is still stopped (`--leave-stopped`). Order matters:
/// 1. re-walk the tree: a task forked after the first observation was stopped and
///    dumped by CRIU too and must be terminated (and policy-checked) as well,
/// 2. write a manifest next to the images (liveness evidence for restore),
/// 3. make the recovery record durable (`Prepare`),
/// 4. only then terminate the whole tree, and confirm it is gone.
///    Any failure before step 4 resumes the source and discards the redundant images.
fn finalize_dump(
    pid: Pid,
    snapshot_dir: PathBuf,
    mut tasks: Vec<DumpTask>,
    ledger: Ledger<'_>,
) -> CheckpointResult {
    match capture_dump_tree(pid) {
        Ok(now) => {
            let known: HashSet<(u32, u64)> =
                tasks.iter().map(|t| (t.pid.0, t.start_time)).collect();
            for mut late in now {
                if !known.contains(&(late.pid.0, late.start_time)) {
                    // Running before CRIU stopped it; resume it on rollback.
                    late.was_stopped = false;
                    tasks.push(late);
                }
            }
        }
        Err(e) => {
            return abort_dump(
                pid,
                &snapshot_dir,
                format!("cannot re-verify the dumped process tree: {e}"),
                &tasks,
            );
        }
    }
    if let Some(task) = tasks.iter().skip(1).find(|t| descendant_protected(t)) {
        let why = format!(
            "descendant PID {} is protected; the process tree is not checkpointed",
            task.pid
        );
        return abort_dump(pid, &snapshot_dir, why, &tasks);
    }

    let manifest = format!(
        "{{\"pid\":{},\"start_time\":{},\"tree\":{:?},\"tree_start\":{:?},\"created\":{}}}",
        pid,
        tasks[0].start_time,
        tasks.iter().map(|t| t.pid.0).collect::<Vec<_>>(),
        tasks.iter().map(|t| t.start_time).collect::<Vec<_>>(),
        mgd_common::util::unix_timestamp_secs()
    );
    if let Err(e) =
        mgd_common::util::write_file_atomic(&snapshot_dir.join("mgd-manifest.json"), &manifest)
    {
        let why = format!("cannot write checkpoint manifest: {e}");
        return abort_dump(pid, &snapshot_dir, why, &tasks);
    }
    if let Err(e) = ledger(LedgerStage::Prepare(&snapshot_dir)) {
        let why = format!("cannot durably register checkpoint (source preserved): {e}");
        return abort_dump(pid, &snapshot_dir, why, &tasks);
    }
    // The recovery record is durable now: restore-time preflight owns any
    // leftover stopped source from here on.
    let _ = fs::remove_file(snapshot_dir.join(DUMP_INTENT));
    if let Err(e) = tasks[0].signal(libc::SIGKILL)
        && e.raw_os_error() != Some(libc::ESRCH)
    {
        let _ = ledger(LedgerStage::Rollback);
        let why = format!("CRIU succeeded but SIGKILL failed: {e}");
        return abort_dump(pid, &snapshot_dir, why, &tasks);
    }
    // Past this point the source is gone: nothing can be rolled back, so every
    // remaining task is terminated and then verified.
    for task in tasks.iter().skip(1) {
        let name = super::killer::comm(task.pid);
        let outcome = match task.signal(libc::SIGKILL) {
            Ok(()) => format!("killed: descendant of checkpointed PID {pid}"),
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => continue,
            Err(e) => {
                mgd_common::sync_eprint!(
                    "[checkpoint] descendant PID {} of {pid} could not be terminated: {e}",
                    task.pid
                );
                format!("fail: descendant of checkpointed PID {pid}: {e}")
            }
        };
        super::killer::audit(
            mgd_common::logger::LogAction::Kill,
            task.pid,
            &name,
            &outcome,
        );
    }
    let survivors = wait_until_gone(&tasks, std::time::Duration::from_secs(3));
    if !survivors.is_empty() {
        // Not a rollback case. The record stays; `preflight_restore` refuses to
        // restore while any member of the recorded tree is alive, so a survivor
        // can never be duplicated by an automatic restore.
        mgd_common::sync_eprint!(
            "[checkpoint] PIDs {survivors:?} of {pid}'s tree are still alive after SIGKILL; restore stays blocked until they exit"
        );
    }
    CheckpointResult::ok(pid, snapshot_dir)
}

/// True when the generation is gone: no such PID, a different start time, or a
/// zombie (its memory is already released).
fn task_gone(pid: Pid, start_time: u64) -> bool {
    match task_state(pid) {
        Ok((start, state)) => start != start_time || matches!(state, 'Z' | 'X'),
        Err(e) => e.kind() == io::ErrorKind::NotFound,
    }
}

/// Poll until every task is gone or `timeout` passes; returns the survivors.
fn wait_until_gone(tasks: &[DumpTask], timeout: std::time::Duration) -> Vec<u32> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let alive: Vec<u32> = tasks
            .iter()
            .filter(|t| !task_gone(t.pid, t.start_time))
            .map(|t| t.pid.0)
            .collect();
        if alive.is_empty() || std::time::Instant::now() >= deadline {
            return alive;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[derive(serde::Deserialize)]
struct Manifest {
    pid: u32,
    start_time: u64,
    #[serde(default)]
    tree: Vec<u32>,
    #[serde(default)]
    tree_start: Vec<u64>,
}

impl Manifest {
    fn read(snapshot_dir: &std::path::Path) -> Option<Self> {
        let text = fs::read_to_string(snapshot_dir.join("mgd-manifest.json")).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// (pid, start_time) of every recorded task; the root only when the tree
    /// carries no start times (older manifests).
    fn members(&self) -> Vec<(u32, u64)> {
        if self.tree.len() == self.tree_start.len() && !self.tree.is_empty() {
            self.tree
                .iter()
                .copied()
                .zip(self.tree_start.iter().copied())
                .collect()
        } else {
            vec![(self.pid, self.start_time)]
        }
    }
}

/// What a restore must do about the recorded source before running CRIU.
#[derive(Debug, PartialEq, Eq)]
pub enum Preflight {
    /// The recorded tree is gone (or there is no manifest to say otherwise).
    Proceed,
    /// The recorded root is still alive: the checkpoint never completed (crash or
    /// failed termination). The source tree was resumed; the record must be
    /// dropped and the images kept. Restoring would create a duplicate.
    Abandoned(String),
    /// The root is gone but a recorded descendant is alive. Restoring would
    /// duplicate it; try again later.
    Blocked(String),
}

/// Durable restore markers inside the snapshot directory. A restored process has a
/// NEW start time, so the manifest alone cannot recognise it: these markers let a
/// later run (after a crash, a timeout or a failed registry save) know that a
/// restore may already have produced the process, and never restore it twice.
const RESTORE_STARTED: &str = "mgd-restore.started";
const RESTORE_DONE: &str = "mgd-restore.done";

/// Boot-clock ticks (the unit of /proc/PID/stat start time) and ticks per second.
fn boot_ticks() -> Option<(u64, u64)> {
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let ns = mgd_common::util::boottime_nanos()?;
    (hz > 0).then(|| ((ns * hz as u128 / 1_000_000_000) as u64, hz as u64))
}

/// A marker records WHEN (boot ticks) it was written, so a later run can tell a
/// process the interrupted restore produced from one that merely holds the same
/// PID number afterwards.
fn mark(snapshot_dir: &std::path::Path, name: &str) -> io::Result<()> {
    let ticks = boot_ticks().map_or(0, |(t, _)| t);
    mgd_common::util::write_file_atomic(&snapshot_dir.join(name), &format!("{ticks}\n"))
}

/// An interrupted-restore marker only vouches for a process that started AFTER it
/// was written, and only for a day: after that, PID reuse by something unrelated is
/// far likelier than a still-pending restore, and CRIU itself refuses to restore
/// into an occupied PID, so the marker is not the only safeguard. Unreadable
/// information never blocks forever.
const MARKER_TRUST_SECS: u64 = 24 * 3600;
fn marker_vouches(
    marker_ticks: Option<u64>,
    now: Option<(u64, u64)>,
    proc_start: Option<u64>,
) -> bool {
    match (marker_ticks, now, proc_start) {
        (Some(m), Some((now, hz)), Some(start)) => {
            start >= m && now.saturating_sub(m) <= MARKER_TRUST_SECS * hz
        }
        _ => false,
    }
}
fn read_marker_ticks(snapshot_dir: &std::path::Path) -> Option<u64> {
    fs::read_to_string(snapshot_dir.join(RESTORE_STARTED))
        .ok()?
        .trim()
        .parse()
        .ok()
        .filter(|t| *t > 0)
}

/// Pure decision from the markers and whether ANY process holds the recorded PID.
fn restore_marker_verdict(started: bool, done: bool, pid_in_use: bool) -> Option<String> {
    if done {
        return Some(
            "this snapshot was already restored (delete its mgd-restore.done file to allow another restore)"
                .to_string(),
        );
    }
    if started && pid_in_use {
        return Some(
            "an earlier restore was interrupted and a process now holds the recorded PID; not restoring again"
                .to_string(),
        );
    }
    None
}

/// Must run (outside any lock) before every restore.
pub fn preflight_restore(snapshot_dir: &std::path::Path) -> Preflight {
    if let Some(manifest) = Manifest::read(snapshot_dir) {
        let in_use = marker_vouches(
            read_marker_ticks(snapshot_dir),
            boot_ticks(),
            task_state(Pid(manifest.pid)).ok().map(|(start, _)| start),
        );
        if let Some(why) = restore_marker_verdict(
            snapshot_dir.join(RESTORE_STARTED).exists(),
            snapshot_dir.join(RESTORE_DONE).exists(),
            in_use,
        ) {
            return Preflight::Abandoned(why);
        }
    } else if let Some(why) = restore_marker_verdict(
        snapshot_dir.join(RESTORE_STARTED).exists(),
        snapshot_dir.join(RESTORE_DONE).exists(),
        false,
    ) {
        // No manifest to name the PID: only a completed restore is certain.
        if snapshot_dir.join(RESTORE_DONE).exists() {
            return Preflight::Abandoned(why);
        }
    }
    let Some(manifest) = Manifest::read(snapshot_dir) else {
        return Preflight::Proceed; // legacy snapshot: CRIU refuses an occupied PID itself
    };
    // Conservative on unreadable state: only a definitive "gone" counts as gone.
    let alive: Vec<(u32, u64)> = manifest
        .members()
        .into_iter()
        .filter(|(pid, start)| !task_gone(Pid(*pid), *start))
        .collect();
    if alive.is_empty() {
        return Preflight::Proceed;
    }
    if alive.iter().any(|(pid, _)| *pid == manifest.pid) {
        for (pid, start) in &alive {
            // SIGCONT only the verified generation; a stopped leftover of an
            // aborted checkpoint must not stay frozen.
            let _ = super::signal_verified(Pid(*pid), *start, libc::SIGCONT);
        }
        return Preflight::Abandoned(format!(
            "recorded source PID {} is still alive; checkpoint never completed",
            manifest.pid
        ));
    }
    Preflight::Blocked(format!(
        "recorded descendants {:?} are still alive",
        alive.iter().map(|(p, _)| *p).collect::<Vec<_>>()
    ))
}

/// Upper bound for one restore helper run.
const RESTORE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// Upper bound for one dump helper run.
const DUMP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Run `command` to completion; kill its whole process group at `timeout` or as
/// soon as `abort()` is true (TimedOut / Interrupted respectively). The group
/// kill matters: killing only the wrapper would orphan the CRIU child.
fn output_with_timeout(
    command: &mut Command,
    timeout: std::time::Duration,
    abort: &dyn Fn() -> bool,
) -> io::Result<std::process::Output> {
    use std::io::Read;
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    let mut child = command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let out = child.stdout.take();
    let err = child.stderr.take();
    let read = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::Builder::new()
            .name("mgd-helper-pipe".into())
            .spawn(move || {
                let mut buf = Vec::new();
                if let Some(mut p) = pipe {
                    let _ = p.by_ref().take(1 << 20).read_to_end(&mut buf);
                }
                buf
            })
    };
    let (out_t, err_t) = match (
        read(out.map(|p| Box::new(p) as Box<dyn Read + Send>)),
        read(err.map(|p| Box::new(p) as Box<dyn Read + Send>)),
    ) {
        (Ok(o), Ok(e)) => (o, e),
        (o, e) => {
            // No thread, no safe way to drain the pipes: stop the helper rather
            // than let it block on a full pipe or panic the caller.
            unsafe { libc::killpg(child.id() as i32, libc::SIGKILL) };
            let _ = child.kill();
            let _ = child.wait();
            drop((o, e));
            return Err(io::Error::other("cannot start helper output readers"));
        }
    };
    let deadline = std::time::Instant::now() + timeout;
    let kill_group = |child: &mut std::process::Child| {
        // SAFETY: killpg on the group this function created for the child.
        unsafe { libc::killpg(child.id() as i32, libc::SIGKILL) };
        let _ = child.kill();
        let _ = child.wait();
    };
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if abort() {
            kill_group(&mut child);
            return Err(io::Error::new(io::ErrorKind::Interrupted, "helper aborted"));
        }
        if std::time::Instant::now() >= deadline {
            kill_group(&mut child);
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

    // Durable intent BEFORE CRIU runs. Without it a crash or timeout could leave a
    // restored process that nothing remembers, and the next run would restore it
    // again. No marker, no restore.
    if let Err(e) = mark(snapshot_dir, RESTORE_STARTED) {
        return RestoreResult::err(format!("cannot record restore intent: {e}"));
    }

    let mut command = Command::new(helper);
    command.args(["restore", &snapshot_dir_str]);
    if crate::config::get().checkpoint_unprivileged {
        command.arg("--unprivileged");
    }
    // Not abandoned at shutdown: killing CRIU mid-restore could leave a partially
    // restored tree, and shutdown never waits for this thread (see main.rs).
    let output = output_with_timeout(&mut command, RESTORE_TIMEOUT, &|| false);

    match output {
        Ok(out) if out.status.success() => {
            // Completed. Failing to write this is survivable: `started` plus the
            // now-occupied PID still blocks a second restore.
            if let Err(e) = mark(snapshot_dir, RESTORE_DONE) {
                mgd_common::sync_eprint!("[checkpoint] cannot record completed restore: {e}");
            }
            RestoreResult::ok()
        }
        Ok(out) => {
            // CRIU reported failure and cleans up after itself: nothing was
            // restored, so the next attempt may start fresh. (A timeout or an
            // abort below keeps the marker — the outcome is unknown.)
            let _ = fs::remove_file(snapshot_dir.join(RESTORE_STARTED));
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
            if e.kind() != io::ErrorKind::TimedOut && e.kind() != io::ErrorKind::Interrupted {
                // Never started: the intent marker would only block a valid retry.
                let _ = fs::remove_file(snapshot_dir.join(RESTORE_STARTED));
            }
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
    fn failed_dump_keeps_criu_log_and_reports_its_tail() {
        use std::os::unix::fs::PermissionsExt;
        let source = TestSource::spawn(false);
        let dir = TestDir::new();
        let helper = dir.0.join("criu-fake");
        fs::write(
            &helper,
            "#!/bin/sh\nprintf 'Error (criu/cr-dump.c): early\\nenviron=SECRET=1\\nError: cannot dump fd 7: gpu device\\n' > \"$3/dump.log\"\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
        let images = dir.0.join("images");
        let result = checkpoint_with_command(source.pid(), script_command(&helper), images.clone());
        assert!(!result.success);
        assert!(!images.exists(), "snapshot dir must still be removed");
        let error = result.error.unwrap();
        assert!(
            error.contains("criu log:") && error.contains("cannot dump fd 7"),
            "{error}"
        );
        assert!(
            !error.contains("SECRET"),
            "env line must stay out of the journal: {error}"
        );
        let kept: Vec<_> = fs::read_dir(dir.0.join("checkpoint-failures"))
            .unwrap()
            .collect();
        assert_eq!(kept.len(), 1);
        let path = kept[0].as_ref().unwrap().path();
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .contains("environ=SECRET=1")
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        wait_for_state(source.pid(), false); // source untouched, never killed
    }

    #[test]
    fn only_twenty_failure_logs_are_kept() {
        let dir = TestDir::new();
        let snap = dir.0.join("snap");
        fs::create_dir_all(&snap).unwrap();
        fs::write(snap.join("dump.log"), "x\n").unwrap();
        let failures = dir.0.join("f");
        for pid in 1000..1025 {
            preserve_failure_log(&snap, &failures, Pid(pid)).unwrap();
        }
        assert_eq!(fs::read_dir(&failures).unwrap().count(), FAILURE_LOGS_KEPT);
    }

    #[test]
    fn journal_tail_is_bounded_single_line() {
        let log: String = (0..40).map(|i| format!("line {i}\n")).collect();
        let t = journal_tail(&log);
        assert!(t.starts_with("line 25") && t.ends_with("line 39") && !t.contains('\n'));
        assert!(journal_tail(&"y".repeat(5000)).len() <= FAILURE_TAIL_CHARS);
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
        let result = checkpoint_with_helper(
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
            &dir.0.join("failures"),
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
            &dir.0.join("failures"),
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
        assert!(
            !matches!(states[0], 'Z' | 'X'),
            "source already dead at Prepare"
        );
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
        assert!(
            manifest.contains(&format!("\"pid\":{}", source.pid())),
            "{manifest}"
        );
    }

    /// D7: a stuck restore helper cannot hold its caller forever.
    #[test]
    fn helper_runs_are_bounded() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exec sleep 30"]);
        let started = Instant::now();
        let error =
            output_with_timeout(&mut command, Duration::from_millis(150), &|| false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(5));
        let mut slow = Command::new("/bin/sh");
        slow.args(["-c", "exec sleep 30"]);
        let aborted =
            output_with_timeout(&mut slow, Duration::from_secs(30), &|| true).unwrap_err();
        assert_eq!(aborted.kind(), io::ErrorKind::Interrupted);
        let mut quick = Command::new("/bin/sh");
        quick.args(["-c", "echo hi"]);
        let out = output_with_timeout(&mut quick, Duration::from_secs(5), &|| false).unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hi");
    }

    fn write_manifest(dir: &TestDir, json: &str) -> PathBuf {
        let images = dir.0.join("images");
        fs::create_dir_all(&images).unwrap();
        fs::write(images.join("mgd-manifest.json"), json).unwrap();
        images
    }

    fn start_of(pid: Pid) -> u64 {
        task_state(pid).unwrap().0
    }

    /// Item 8: snapshots without a manifest (every pre-existing recovery record)
    /// restore exactly as before.
    #[test]
    fn legacy_snapshot_without_manifest_proceeds() {
        let dir = TestDir::new();
        assert_eq!(preflight_restore(&dir.0), Preflight::Proceed);
        let images = write_manifest(&dir, "not json");
        assert_eq!(preflight_restore(&images), Preflight::Proceed);
    }

    /// Item 6: a recorded source that is still alive is never duplicated; it is
    /// resumed and the record is abandoned. Once it is gone the restore proceeds.
    #[test]
    fn restore_is_refused_while_the_recorded_source_is_alive() {
        let mut source = TestSource::spawn(false);
        let dir = TestDir::new();
        let pid = source.pid();
        let images = write_manifest(
            &dir,
            &format!(
                "{{\"pid\":{pid},\"start_time\":{},\"tree\":[{pid}],\"tree_start\":[{}]}}",
                start_of(pid),
                start_of(pid)
            ),
        );
        // Stopped, as an aborted checkpoint leaves it.
        assert_eq!(unsafe { libc::kill(pid.0 as i32, libc::SIGSTOP) }, 0);
        wait_for_state(pid, true);
        assert!(matches!(
            preflight_restore(&images),
            Preflight::Abandoned(_)
        ));
        wait_for_state(pid, false); // resumed by the preflight
        // Killed but not reaped (a zombie counts as gone): the unreaped leader
        // keeps pinning its PID for TestSource::drop.
        source.0.kill().unwrap();
        wait_dead(pid);
        assert_eq!(preflight_restore(&images), Preflight::Proceed);
    }

    /// A start-time mismatch is a recycled PID, not the recorded source.
    #[test]
    fn recycled_pid_does_not_block_restore() {
        let source = TestSource::spawn(false);
        let dir = TestDir::new();
        let pid = source.pid();
        let images = write_manifest(
            &dir,
            &format!(
                "{{\"pid\":{pid},\"start_time\":{},\"tree\":[{pid}],\"tree_start\":[{}]}}",
                start_of(pid) + 1,
                start_of(pid) + 1
            ),
        );
        assert_eq!(preflight_restore(&images), Preflight::Proceed);
    }

    /// Item 5: a dead root with a live recorded descendant blocks the restore.
    #[test]
    fn live_descendant_blocks_restore_until_it_exits() {
        let mut survivor = TestSource::spawn(false);
        let dir = TestDir::new();
        let pid = survivor.pid();
        let dead_root = u32::MAX - 7;
        let images = write_manifest(
            &dir,
            &format!(
                "{{\"pid\":{dead_root},\"start_time\":1,\"tree\":[{dead_root},{pid}],\"tree_start\":[1,{}]}}",
                start_of(pid)
            ),
        );
        assert!(matches!(preflight_restore(&images), Preflight::Blocked(_)));
        survivor.0.kill().unwrap();
        wait_dead(pid);
        assert_eq!(preflight_restore(&images), Preflight::Proceed);
    }

    fn group_alive(pgid: u32) -> bool {
        fs::read_dir("/proc").unwrap().flatten().any(|entry| {
            let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                return false;
            };
            let Some((_, rest)) = stat.rsplit_once(") ") else {
                return false;
            };
            let mut fields = rest.split_whitespace();
            let state = fields.next().unwrap_or("Z");
            let pgrp: u32 = fields.nth(1).and_then(|f| f.parse().ok()).unwrap_or(0);
            pgrp == pgid && state != "Z" && state != "X"
        })
    }

    /// Item 5: a task forked AFTER the first tree observation (so unknown to the
    /// initial capture, but dumped by CRIU) is terminated as well.
    #[test]
    fn late_descendant_is_terminated_with_the_tree() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 0.2; sleep 60 & wait"]);
        let source = TestSource(
            command
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let dir = TestDir::new();
        // The fake helper outlasts the fork of the late `sleep 60`.
        let helper = dir.0.join("slow-helper");
        fs::write(&helper, "#!/bin/sh\nsleep 1\nexit 0\n").unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
        let result =
            checkpoint_with_command(source.pid(), script_command(&helper), dir.0.join("images"));
        assert!(result.success, "{:?}", result.error);
        let deadline = Instant::now() + Duration::from_secs(3);
        while group_alive(source.pid().0) {
            assert!(
                Instant::now() < deadline,
                "a descendant survived the checkpoint"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let manifest = fs::read_to_string(dir.0.join("images/mgd-manifest.json")).unwrap();
        assert!(manifest.contains("tree_start"), "{manifest}");
    }

    /// S3-S1: a completed restore is never repeated, even if the registry kept the record.
    #[test]
    fn marker_only_vouches_for_a_process_started_after_it_and_within_a_day() {
        let hz = 100;
        let now = Some((1_000_000, hz));
        // Restored process: started after the marker.
        assert!(marker_vouches(Some(500_000), now, Some(500_050)));
        // Unrelated process that already held the PID before the restore began.
        assert!(!marker_vouches(Some(500_000), now, Some(499_000)));
        // Marker older than a day (8.64M ticks at 100 Hz): PID reuse is likelier.
        let later = Some((10_000_000, hz));
        assert!(marker_vouches(Some(1_500_000), later, Some(2_000_000)));
        assert!(!marker_vouches(Some(1), later, Some(2_000_000)));
        // Missing information never blocks.
        assert!(!marker_vouches(None, now, Some(1)));
        assert!(!marker_vouches(Some(5), None, Some(9)));
        assert!(!marker_vouches(Some(5), now, None));
    }
    #[test]
    fn completed_restore_is_never_repeated() {
        assert!(restore_marker_verdict(true, true, false).is_some());
        assert!(restore_marker_verdict(false, true, false).is_some());
    }

    /// An interrupted restore whose PID is now occupied is treated as restored;
    /// an interrupted one with a free PID may be retried.
    #[test]
    fn interrupted_restore_is_judged_by_pid_occupancy() {
        assert!(restore_marker_verdict(true, false, true).is_some());
        assert!(restore_marker_verdict(true, false, false).is_none());
        assert!(restore_marker_verdict(false, false, true).is_none());
    }

    #[test]
    fn preflight_abandons_a_directory_marked_done() {
        let dir = std::env::temp_dir().join(format!("mgd_done_marker_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(preflight_restore(&dir), Preflight::Proceed);
        mark(&dir, RESTORE_DONE).unwrap();
        assert!(matches!(preflight_restore(&dir), Preflight::Abandoned(_)));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A daemon that died mid-dump leaves an intent record; startup resumes the
    /// recorded (running-before) tasks and keeps the directory.
    #[test]
    fn interrupted_dump_is_resumed_at_startup_and_directory_kept() {
        let source = TestSource::spawn(false);
        let pid = source.pid();
        let start = task_state(pid).unwrap().0;
        unsafe { libc::kill(pid.0 as i32, libc::SIGSTOP) };
        let root = std::env::temp_dir().join(format!("mgd_intent_{}", std::process::id()));
        let dir = root.join("snap");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(DUMP_INTENT),
            format!("{{\"tasks\":[[{},{},false]]}}", pid.0, start),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while task_state(pid).map(|s| s.1).unwrap_or('?') != 'T' && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(recover_interrupted_dumps(&root, &HashSet::new()), 1);
        assert!(dir.exists() && !dir.join(DUMP_INTENT).exists());
        let deadline = Instant::now() + Duration::from_secs(3);
        while task_state(pid).map(|s| s.1).unwrap_or('?') == 'T' && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_ne!(task_state(pid).unwrap().1, 'T');
        fs::remove_dir_all(&root).unwrap();
    }

    /// A registered directory's intent is never acted on, and a recycled PID is not signalled.
    #[test]
    fn registered_or_replaced_tasks_are_not_signalled() {
        let source = TestSource::spawn(false);
        let pid = source.pid();
        let start = task_state(pid).unwrap().0;
        let root = std::env::temp_dir().join(format!("mgd_intent2_{}", std::process::id()));
        let reg = root.join("reg");
        let stale = root.join("stale");
        for d in [&reg, &stale] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(
            reg.join(DUMP_INTENT),
            format!("{{\"tasks\":[[{},{},false]]}}", pid.0, start),
        )
        .unwrap();
        fs::write(
            stale.join(DUMP_INTENT),
            format!("{{\"tasks\":[[{},{},false]]}}", pid.0, start + 1),
        )
        .unwrap();
        let registered = HashSet::from([reg.clone()]);
        assert_eq!(recover_interrupted_dumps(&root, &registered), 0);
        assert!(reg.join(DUMP_INTENT).exists());
        fs::remove_dir_all(&root).unwrap();
    }
}
