use std::path::{Path, PathBuf};

pub fn home_dir() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp"))
}

/// Current time as seconds since the Unix epoch. Returns 0 on the (impossible) pre-epoch error.
pub fn unix_timestamp_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Seconds on CLOCK_BOOTTIME (monotonic, keeps counting across suspend, immune to
/// wall-clock steps). For in-memory cooldowns and deadlines; never 0 once booted,
/// so 0 stays usable as "never". Persisted timestamps stay wall-clock.
pub fn boottime_secs() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid, writable timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return unix_timestamp_secs().max(1);
    }
    (ts.tv_sec as u64).max(1)
}

/// CLOCK_BOOTTIME in nanoseconds (None if the clock cannot be read).
pub fn boottime_nanos() -> Option<u128> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid, writable timespec.
    (unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } == 0)
        .then(|| ts.tv_sec as u128 * 1_000_000_000 + ts.tv_nsec as u128)
}

pub fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Durably replace `path` with `data`: write a sibling temporary file, fsync it,
/// rename it over the target, then fsync the directory so the rename survives a
/// crash. Readers see either the old or the new content, never a torn file.
pub fn write_file_atomic(path: &Path, data: &str) -> std::io::Result<()> {
    use std::io::Write;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no file name"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".tmp.{}", std::process::id()));
    let tmp = parent.join(tmp_name);
    let result = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(data.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Read the unified cgroup v2 path for `pid` from `/proc/<pid>/cgroup`.
/// Returns `None` if the file is unreadable or the process is in the root cgroup.
pub fn read_process_cgroup_path(pid: u32) -> Option<String> {
    let content = std::fs::read_to_string(format!("/proc/{}/cgroup", pid)).ok()?;
    for line in content.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            let path = path.trim();
            if path != "/" {
                return Some(path.to_string());
            }
        }
    }
    None
}

/// Text safe to print in a terminal or a log line: control characters, invisible
/// characters and those that reorder text are written as `\u{..}`. Applying it
/// twice changes nothing.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\'' | '"' | '\\' => out.push(c),
            // Letters and symbols by category, yet drawn as nothing.
            '\u{115f}' | '\u{1160}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}' => {
                out.extend(c.escape_unicode())
            }
            // Escapes everything that is not printable, combining marks included.
            _ => out.extend(c.escape_debug()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mgd-util-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn atomic_write_replaces_content_and_leaves_no_temporary_file() {
        let dir = scratch("atomic");
        let path = dir.join("nested/state.json");
        write_file_atomic(&path, "first").unwrap();
        write_file_atomic(&path, "second").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second");
        let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["state.json".to_string()], "no .tmp residue");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_failure_keeps_the_previous_file() {
        let dir = scratch("atomic-fail");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        write_file_atomic(&path, "good").unwrap();
        // A directory squatting on the temporary name makes the write fail.
        let tmp = dir.join(format!(".state.json.tmp.{}", std::process::id()));
        std::fs::create_dir(&tmp).unwrap();
        assert!(write_file_atomic(&path, "bad").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "good");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod printable_tests {
    #[test]
    fn printable_escapes_control_invisible_and_bidirectional_characters() {
        for c in [
            '\u{0}',
            '\n',
            '\u{1b}',
            '\u{7f}',
            '\u{9b}',
            '\u{a0}',
            '\u{ad}',
            '\u{61c}',
            '\u{115f}',
            '\u{200b}',
            '\u{200d}',
            '\u{200e}',
            '\u{200f}',
            '\u{2028}',
            '\u{202a}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0041}',
            '\u{e0100}',
        ] {
            let shown = super::printable(&format!("a{c}b"));
            assert!(
                shown.is_ascii() && shown.starts_with("a\\"),
                "{c:?}: {shown}"
            );
            assert_eq!(super::printable(&shown), shown);
        }
        let plain = "/tmp/été d'hiver/\"日本\"/a\\b";
        assert_eq!(super::printable(plain), plain);
    }
}
