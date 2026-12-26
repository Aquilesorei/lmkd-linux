use mgd_common::logger::{LogAction, Logger};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::config::CompiledConfig;
use crate::monitor::psi::PressureLevel;

/// CLOCK_BOOTTIME seconds of the last page-cache drop (0 = never).
static LAST_CACHE_DROP: AtomicU64 = AtomicU64::new(0);

pub(super) fn gate_state() -> u64 {
    LAST_CACHE_DROP.load(Ordering::Relaxed)
}

static RUNNING: AtomicBool = AtomicBool::new(false);

/// Clears [`RUNNING`] even if the walk panics.
struct Running;

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::Release);
    }
}

/// Start a page-cache drop if one is due. The walk opens thousands of files and
/// lasts up to seconds, so it has its own thread, one at a time. Nothing in the
/// cycle waits for it: clean page cache already counts as available memory.
pub(crate) fn check_cache_drop(level: &PressureLevel, log: &Arc<Logger>, cfg: &CompiledConfig) {
    start(level, log, cfg, crate::monitor::cache::drop_caches);
}

type DropResults = std::io::Result<Vec<crate::monitor::cache::CacheDropResult>>;

fn start(
    level: &PressureLevel,
    log: &Arc<Logger>,
    cfg: &CompiledConfig,
    drop_caches: impl FnOnce(&[String]) -> DropResults + Send + 'static,
) -> Option<std::thread::JoinHandle<()>> {
    if RUNNING.load(Ordering::Acquire) {
        return None;
    }
    let last = arm(level, log, cfg)?;
    RUNNING.store(true, Ordering::Release);
    let running = Running;
    let (log, paths) = (Arc::clone(log), cfg.cache_drop_paths.clone());
    let spawned = std::thread::Builder::new()
        .name("mgd-cache-drop".into())
        .spawn(move || {
            let _running = running;
            super::leave_realtime();
            carry_out(last, &log, &paths, drop_caches);
        });
    if spawned.is_err() {
        LAST_CACHE_DROP.store(last, Ordering::Relaxed);
    }
    spawned.ok()
}

/// Is a drop due? Arms the cooldown and returns its previous value.
fn arm(level: &PressureLevel, log: &Logger, cfg: &CompiledConfig) -> Option<u64> {
    if !cfg.cache_drop_enabled || cfg.cache_drop_paths.is_empty() {
        return None;
    }
    if *level < cfg.cache_drop_trigger {
        return None;
    }

    let now = mgd_common::util::boottime_secs();
    let last = LAST_CACHE_DROP.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < cfg.cache_drop_cooldown_secs {
        return None;
    }
    // Arm up-front: the walk is the cost being rate-limited.
    if cfg.policy_mode == crate::policy::Mode::Observe {
        crate::policy::record(
            log,
            mgd_common::types::Pid::NONE,
            "cache",
            "page-cache eviction",
            &format!(
                "pressure={level} trigger={} configured_paths={}",
                cfg.cache_drop_trigger,
                cfg.cache_drop_paths.len()
            ),
        );
        return None;
    }
    LAST_CACHE_DROP.store(now, Ordering::Relaxed);
    Some(last)
}

fn carry_out(
    last: u64,
    log: &Logger,
    paths: &[String],
    drop_caches: impl FnOnce(&[String]) -> DropResults,
) {
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;
    let results = match drop_caches(paths) {
        Ok(results) => results,
        Err(e) => {
            // Cooldowns are not armed on failure.
            LAST_CACHE_DROP.store(last, Ordering::Relaxed);
            mgd_common::sync_eprint!("[cache] {e}");
            return;
        }
    };
    for r in results {
        if r.files_advised > 0 {
            log.log_system(
                LogAction::Cache,
                &r.pattern,
                (r.bytes_advised / (1024 * 1024)) as f64,
                &format!("advised {} files", r.files_advised),
            );
        }
        total_files += r.files_advised;
        total_bytes += r.bytes_advised;
    }

    if total_files > 0 {
        let mb = total_bytes / (1024 * 1024);
        mgd_common::sync_print!("[cache] dropped cache for {total_files} files (~{mb}MB advised)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed drop must not leave the cooldown armed.
    #[test]
    fn failed_drop_does_not_arm_the_cooldown() {
        let mut cfg = crate::config::test_config();
        cfg.cache_drop_enabled = true;
        cfg.cache_drop_paths = vec!["~/nonexistent".into()];
        cfg.cache_drop_trigger = PressureLevel::Elevated;
        cfg.cache_drop_cooldown_secs = 3600;
        cfg.policy_mode = crate::policy::Mode::Apply;
        LAST_CACHE_DROP.store(0, Ordering::Relaxed);
        let log = Arc::new(Logger::null());
        let run = |drop: fn(&[String]) -> DropResults| {
            let t = start(&PressureLevel::High, &log, &cfg, drop).unwrap();
            t.join().unwrap();
        };
        run(|_| Err(std::io::Error::other("boom")));
        assert_eq!(LAST_CACHE_DROP.load(Ordering::Relaxed), 0);
        // A successful (even empty) drop still arms it.
        run(|_| Ok(vec![]));
        assert_ne!(LAST_CACHE_DROP.load(Ordering::Relaxed), 0);

        // A slow walk does not hold the caller, and a second one does not start.
        LAST_CACHE_DROP.store(0, Ordering::Relaxed);
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let slow = start(&PressureLevel::High, &log, &cfg, move |_| {
            wait.recv().unwrap();
            Ok(vec![])
        })
        .unwrap();
        LAST_CACHE_DROP.store(0, Ordering::Relaxed);
        assert!(start(&PressureLevel::High, &log, &cfg, |_| Ok(vec![])).is_none());
        release.send(()).unwrap();
        slow.join().unwrap();
        assert!(!RUNNING.load(Ordering::Acquire));
        LAST_CACHE_DROP.store(0, Ordering::Relaxed);
    }
}
