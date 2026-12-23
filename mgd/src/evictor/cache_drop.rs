use mgd_common::logger::{LogAction, Logger};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::CompiledConfig;
use crate::monitor::psi::PressureLevel;

/// CLOCK_BOOTTIME seconds of the last page-cache drop (0 = never).
static LAST_CACHE_DROP: AtomicU64 = AtomicU64::new(0);

pub(super) fn gate_state() -> u64 {
    LAST_CACHE_DROP.load(Ordering::Relaxed)
}

pub(crate) fn check_cache_drop(level: &PressureLevel, log: &Logger, cfg: &CompiledConfig) {
    check_cache_drop_with(level, log, cfg, crate::monitor::cache::drop_caches);
}

fn check_cache_drop_with(
    level: &PressureLevel,
    log: &Logger,
    cfg: &CompiledConfig,
    drop_caches: impl FnOnce(&[String]) -> std::io::Result<Vec<crate::monitor::cache::CacheDropResult>>,
) {
    if !cfg.cache_drop_enabled || cfg.cache_drop_paths.is_empty() {
        return;
    }
    if *level < cfg.cache_drop_trigger {
        return;
    }

    let now = mgd_common::util::boottime_secs();
    let last = LAST_CACHE_DROP.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < cfg.cache_drop_cooldown_secs {
        return;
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
        return;
    }
    LAST_CACHE_DROP.store(now, Ordering::Relaxed);

    let mut total_files = 0usize;
    let mut total_bytes = 0u64;
    let results = match drop_caches(&cfg.cache_drop_paths) {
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
        mgd_common::sync_print!(
            "[cache] dropped cache for {total_files} files (~{mb}MB advised) before freeze"
        );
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
        check_cache_drop_with(&PressureLevel::High, &Logger::null(), &cfg, |_| {
            Err(std::io::Error::other("boom"))
        });
        assert_eq!(LAST_CACHE_DROP.load(Ordering::Relaxed), 0);
        // A successful (even empty) drop still arms it.
        check_cache_drop_with(&PressureLevel::High, &Logger::null(), &cfg, |_| Ok(vec![]));
        assert_ne!(LAST_CACHE_DROP.load(Ordering::Relaxed), 0);
        LAST_CACHE_DROP.store(0, Ordering::Relaxed);
    }
}
