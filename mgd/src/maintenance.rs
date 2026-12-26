//! MaintenanceManager — slow/blocking housekeeping kept off the 5s evictor loop.
//!
//! The CPU-idle sample (plasma-discover) and swapoff/swapon (reclaim) block, so
//! they run here on a 60s poll. Acts only at Normal pressure; under pressure the
//! evictor owns all process actions and the two must not act on one concurrently.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(crate) use crate::engine::calibrate::{Calibrator, render_suggestion};
use crate::executor::registry::{CheckpointRegistry, FrozenRegistry};
use crate::monitor;
use crate::monitor::psi::PressureLevel;
use mgd_common::logger::{LogAction, Logger};
use mgd_common::output::locked_print;
use mgd_common::types::Pid;

const POLL_SECS: u64 = 60;

/// Persist calibration aggregates at most this often (plus shutdown flush).
const CALIBRATION_FLUSH_SECS: u64 = 600;

const RECLAIM_HELPER_CANDIDATES: &[&str] = &[
    "/usr/local/bin/mgd-zram-reclaim",
    "/usr/bin/mgd-zram-reclaim",
];

/// CLOCK_BOOTTIME seconds of the last proactive swap reclaim (0 = never).
static LAST_RECLAIM: AtomicU64 = AtomicU64::new(0);

/// Set once when the reclaim helper is absent/uncapped, to log only once.
static RECLAIM_DISABLED: AtomicBool = AtomicBool::new(false);

/// (last_reclaim_boottime_secs, disabled_for_session) — read by `mgctl status`.
pub(crate) fn reclaim_gate() -> (u64, bool) {
    (
        LAST_RECLAIM.load(Ordering::Relaxed),
        RECLAIM_DISABLED.load(Ordering::Relaxed),
    )
}

pub fn run(
    log: Arc<Logger>,
    frozen: Arc<Mutex<FrozenRegistry>>,
    checkpointed: Arc<Mutex<CheckpointRegistry>>,
    calibrator: Arc<Mutex<Calibrator>>,
    reclaim_wake: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
) {
    // A device a previous run (or a crash) left swapped off is re-enabled before
    // anything else; the helper is a no-op when nothing is recorded.
    if !crate::policy::observing()
        && let Some(helper) = resolve_reclaim_helper()
    {
        recover_disabled_zram(helper, &log);
    }
    let mut last_calibration_flush = Instant::now();
    // (pid, start_time) → last instant we saw cpu_pct > 0
    let mut auto_kill_last_active: HashMap<(Pid, u64), Instant> = HashMap::new();

    loop {
        if crate::lifecycle::should_shutdown() {
            return;
        }

        crate::plugin_server::check_and_restart_plugins();

        // One config snapshot per cycle; everything below borrows it.
        let cfg = crate::config::get();

        let pressure = monitor::psi::read_pressure().ok();
        // A PSI read error counts as not-calm, and so does any non-Normal effective
        // state published by the responder (composite score, swap overrides).
        let calm = pressure
            .as_ref()
            .map(|p| monitor::psi::pressure_level_with(p, &cfg.psi) == PressureLevel::Normal)
            .unwrap_or(false)
            && crate::pressure_state::calm_for_recovery();

        // Check if evictor signalled that kills freed headroom.
        let kill_triggered = {
            let (lock, _) = &*reclaim_wake;
            let mut flag = lock.lock().unwrap();
            let was_set = *flag;
            *flag = false;
            was_set
        };

        let cycle_start = Instant::now();
        // Activity is sampled every cycle, so a burst during pressure is not averaged
        // away over a long gap; signals are only sent when calm.
        check_auto_kill_idle(&mut auto_kill_last_active, &frozen, &log, &cfg, calm);
        if calm && let Some(p) = pressure.as_ref() {
            check_proactive_reclaim(p, &log, false, &cfg);

            let frozen_n = frozen.lock().unwrap().count();
            let checkpointed_n = checkpointed.lock().unwrap().count();
            let intervention =
                frozen_n > 0 || checkpointed_n > 0 || crate::pressure_state::recently_intervened();
            calibrator.lock().unwrap().observe_elapsed(
                p.some_avg10,
                p.full_avg10,
                intervention,
                Instant::now(),
            );
        }

        if last_calibration_flush.elapsed().as_secs() >= CALIBRATION_FLUSH_SECS {
            last_calibration_flush = Instant::now();
            flush_calibration(&calibrator, &log, &cfg.psi);
        }

        if kill_triggered
            && !calm
            && let Some(p) = pressure.as_ref()
        {
            mgd_common::sync_print!(
                "[maintenance] Kill-triggered reclaim attempt (post-eviction headroom)"
            );
            check_proactive_reclaim(p, &log, true, &cfg);
        }

        // Subtract time already spent (the idle sample) to hold the period at ~POLL_SECS.
        let spent = cycle_start.elapsed().as_secs();

        // Block on condvar instead of fixed sleep so the evictor can wake us early
        // when kills create headroom. Timeout = POLL_SECS (normal maintenance cadence).
        // Predicate-based wait: shutdown and the evictor's wake flag are re-checked
        // at least once a second, so a notification that arrived while this thread
        // was busy cannot cost a full period.
        let deadline = Instant::now() + Duration::from_secs(POLL_SECS.saturating_sub(spent));
        let (lock, cvar) = &*reclaim_wake;
        let mut guard = lock.lock().unwrap();
        loop {
            if crate::lifecycle::should_shutdown() || *guard {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let slice = (deadline - now).min(Duration::from_secs(1));
            guard = cvar.wait_timeout(guard, slice).unwrap().0;
        }
    }
}

// ── Passive calibration persistence (Phase D) ─────────────────────────────────
// The Calibrator itself is pure (engine/calibrate.rs); all file I/O lives here.

pub fn calibration_state_path() -> PathBuf {
    mgd_common::util::home_dir().join(".local/share/mgd/calibration_state.toml")
}

pub fn calibration_suggestion_path() -> PathBuf {
    mgd_common::util::home_dir().join(".local/share/mgd/calibration_suggestion.toml")
}

/// Load persisted aggregates, or start fresh (first run / unparseable file).
pub fn load_calibrator() -> Calibrator {
    fs::read_to_string(calibration_state_path())
        .ok()
        .and_then(|s| Calibrator::from_toml(&s))
        .unwrap_or_else(Calibrator::new)
}

/// Persist aggregates if dirty, and (re)write the suggestion file once the
/// data gates pass. Called periodically from the loop and at shutdown.
/// `psi` comes from the caller's config snapshot (loop cycle or main).
pub fn flush_calibration(
    calibrator: &Arc<Mutex<Calibrator>>,
    log: &Logger,
    psi: &crate::monitor::psi::PsiThresholds,
) {
    let (state_toml, suggestion, rev) = {
        let cal = calibrator.lock().unwrap();
        if !cal.dirty() {
            return;
        }
        (cal.to_toml(), cal.suggest(), cal.rev())
    };

    let state_path = calibration_state_path();
    if let Some(parent) = state_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(e) = mgd_common::util::write_file_atomic(&state_path, &state_toml) {
        // Still dirty: the next flush retries with everything accumulated since.
        mgd_common::sync_print!(
            "[calibrate] cannot persist state to {}: {e}",
            state_path.display()
        );
        return;
    }
    calibrator.lock().unwrap().mark_persisted(rev);

    let Some(s) = suggestion else { return };
    let rendered = render_suggestion(&s, psi, now_secs());
    let sug_path = calibration_suggestion_path();
    // Rewrite only on change so the mtime stays meaningful and we log once
    // per actual revision, not every flush.
    if fs::read_to_string(&sug_path).ok().as_deref() == Some(rendered.as_str()) {
        return;
    }
    match fs::write(&sug_path, &rendered) {
        Ok(()) => {
            mgd_common::sync_print!(
                "[calibrate] [psi] suggestion ready ({:.0}h observed, {} stalls) → {}",
                s.observed_hours,
                s.stall_events,
                sug_path.display()
            );
            log.log_system(
                LogAction::Calibrate,
                "psi",
                s.elevated_pct,
                &format!(
                    "suggested elevated_pct={:.1} full_critical_pct={:.1}",
                    s.elevated_pct, s.full_critical_pct
                ),
            );
        }
        Err(e) => mgd_common::sync_print!(
            "[calibrate] cannot write suggestion to {}: {e}",
            sug_path.display()
        ),
    }
}

fn now_secs() -> u64 {
    mgd_common::util::unix_timestamp_secs()
}

fn check_auto_kill_idle(
    last_active: &mut HashMap<(Pid, u64), Instant>,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    log: &Logger,
    cfg: &crate::config::CompiledConfig,
    may_act: bool,
) {
    if cfg.auto_kill_rules.is_empty() {
        return;
    }
    // Own CPU baseline: IPC/responder scans in between must not eat this interval.
    let procs = monitor::process::list_processes_as(monitor::process::Observer::Maintenance);
    let now = Instant::now();

    let live_keys: HashMap<(Pid, u64), &crate::monitor::process::Process> = procs
        .iter()
        // Identity comes from the scan that selected the process, not a later lookup.
        .filter_map(|p| p.start.map(|st| ((p.pid, st), p)))
        .collect();

    for (&key, &p) in &live_keys {
        if cfg.protects_proc(p) || cfg.priority_for(&p.name, p.exe_basename.as_deref()) < 20 {
            continue;
        }
        let Some(idle_secs) = cfg.auto_kill_idle_after_for(&p.name, p.exe_basename.as_deref())
        else {
            continue;
        };
        // A member of the focused application (or one just resumed) is never
        // auto-killed as "idle", whatever the pressure while it was focused.
        // Foreground time counts as activity: the idle clock restarts, so the
        // process is not killed the instant protection lapses.
        // Time spent frozen is not idleness either.
        if crate::app_recovery::protects_at(p.pid, p.start, PressureLevel::Normal)
            || frozen.lock().unwrap().is_frozen(p.pid)
        {
            last_active.insert(key, now);
            continue;
        }
        if p.cpu_pct > 0.1 {
            last_active.insert(key, now);
        } else {
            last_active.entry(key).or_insert(now);
        }
        let elapsed = now.duration_since(last_active[&key]).as_secs();
        if may_act && elapsed >= idle_secs {
            if cfg.policy_mode == crate::policy::Mode::Observe {
                crate::policy::record(
                    log,
                    p.pid,
                    &p.name,
                    "idle SIGTERM",
                    &format!("idle {elapsed}s >= {idle_secs}s"),
                );
                continue;
            }
            match crate::policy::require_apply("process signal")
                .and_then(|_| crate::executor::signal_verified(p.pid, key.1, libc::SIGTERM))
            {
                Ok(crate::executor::Signaled::Delivered) => {}
                Ok(other) => {
                    mgd_common::sync_eprint!(
                        "[auto-kill] PID {} not signalled: {other:?} (identity changed)",
                        p.pid
                    );
                    continue;
                }
                Err(e) => {
                    mgd_common::sync_eprint!("[auto-kill] PID {}: {e}", p.pid);
                    continue;
                }
            }
            mgd_common::sync_print!(
                "[auto-kill] {} (pid {}) idle {}s >= {}s threshold — SIGTERM",
                p.name,
                p.pid,
                elapsed,
                idle_secs
            );
            log.log(
                LogAction::Kill,
                p.pid,
                &p.name,
                p.rss_kb.mib(),
                "auto-kill-idle",
            );
            last_active.remove(&key);
        }
    }

    last_active.retain(|k, _| live_keys.contains_key(k));
}

/// Pure gate inputs for proactive reclaim (I/O-free for unit tests).
struct ReclaimGates {
    swap_used_pct: f64,
    zram_used_mb: u64,
    /// Decompressed footprint, MB — the figure the OOM guard uses.
    zram_orig_mb: u64,
    mem_available_mb: u64,
    threshold_pct: f64,
    min_zram_used_mb: u64,
    headroom_mult: f64,
}

/// Err(reason) if any reclaim gate fails. The headroom check is the OOM guard:
/// pages expand 2-3x decompressing, so compare against the decompressed footprint.
fn reclaim_gates_pass(g: &ReclaimGates) -> Result<(), String> {
    if g.swap_used_pct < g.threshold_pct {
        return Err(format!(
            "swap {:.0}% < threshold {:.0}%",
            g.swap_used_pct, g.threshold_pct
        ));
    }
    if g.zram_used_mb < g.min_zram_used_mb {
        return Err(format!(
            "zram used {}MB < min {}MB",
            g.zram_used_mb, g.min_zram_used_mb
        ));
    }
    let required_mb = (g.zram_orig_mb as f64 * g.headroom_mult) as u64;
    if g.mem_available_mb <= required_mb {
        return Err(format!(
            "insufficient headroom: avail {}MB <= decompressed {}MB × {:.1} = {}MB",
            g.mem_available_mb, g.zram_orig_mb, g.headroom_mult, required_mb
        ));
    }
    Ok(())
}

/// Minimum cooldown for the kill-triggered path (2 min). Shorter than the calm
/// path default (10 min) so post-eviction reclaim is more responsive.
const KILL_RECLAIM_COOLDOWN_SECS: u64 = 120;

/// Proactive swap reclaim via the capped helper (PRIVILEGED, PRIVILEGE_DESIGN
/// §2). No-op unless `[reclaim] proactive_swap_reclaim = true`. All gates live
/// here; the helper is dumb.
///
/// `skip_calm_gate`: when true (kill-triggered path), bypasses `some_avg60 < 5%`
/// and uses a shorter cooldown — kills just freed headroom, calm check is
/// irrelevant.
fn check_proactive_reclaim(
    pressure: &monitor::psi::MemoryPressure,
    log: &Logger,
    skip_calm_gate: bool,
    cfg: &crate::config::CompiledConfig,
) {
    if !cfg.proactive_swap_reclaim || RECLAIM_DISABLED.load(Ordering::Relaxed) {
        return;
    }
    let (threshold_pct, cooldown_secs, min_used_mb, headroom_mult) = (
        cfg.reclaim_threshold_pct,
        cfg.reclaim_cooldown_secs,
        cfg.reclaim_min_zram_used_mb,
        cfg.reclaim_headroom_mult,
    );

    if !skip_calm_gate && pressure.some_avg60 >= 5.0 {
        return;
    }

    let effective_cooldown = if skip_calm_gate {
        cooldown_secs.min(KILL_RECLAIM_COOLDOWN_SECS)
    } else {
        cooldown_secs
    };
    let now = mgd_common::util::boottime_secs();
    let last = LAST_RECLAIM.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < effective_cooldown {
        return;
    }

    let Some(helper) = resolve_reclaim_helper() else {
        RECLAIM_DISABLED.store(true, Ordering::Relaxed);
        locked_print(
            "[reclaim] swap reclaim unavailable: mgd-zram-reclaim not found in \
             /usr/local/bin or /usr/bin — disabling for session. See docs/PRIVILEGE_DESIGN.md §2.",
        );
        log.log_system(
            LogAction::Reclaim,
            "zram",
            0.0,
            "unavailable: helper absent",
        );
        return;
    };

    // Complete accounting or no reclaim: an unreadable device would make the
    // decompression estimate (and the OOM guard built on it) too small.
    let (Some(zram_used_mb), Some(zram_orig_mb)) = (
        monitor::zram::zram_used_mb_total(),
        monitor::zram::zram_orig_mb_total(),
    ) else {
        log.log_system(
            LogAction::Reclaim,
            "zram",
            0.0,
            "skipped: zram statistics incomplete",
        );
        return;
    };
    let Some(meminfo) = monitor::meminfo::try_read_meminfo() else {
        return;
    };
    let gates = ReclaimGates {
        swap_used_pct: meminfo.swap_used_pct(),
        zram_used_mb,
        zram_orig_mb,
        mem_available_mb: meminfo.available_kb.0 / 1024,
        threshold_pct,
        min_zram_used_mb: min_used_mb,
        headroom_mult,
    };

    if let Err(reason) = reclaim_gates_pass(&gates) {
        log.log_system(
            LogAction::Reclaim,
            "zram",
            0.0,
            &format!("skipped: {reason}"),
        );
        return;
    }

    if cfg.policy_mode == crate::policy::Mode::Observe {
        crate::policy::record(
            log,
            Pid::NONE,
            "zram",
            "swap reclaim helper",
            &format!(
                "swap {:.0}%, zram {}MB, available {}MB; reclaim gates passed",
                gates.swap_used_pct, gates.zram_orig_mb, gates.mem_available_mb
            ),
        );
        return;
    }

    mgd_common::sync_print!(
        "[reclaim] {} swap {:.0}% full, zram {}MB compressed ({}MB decompressed), \
         avail {}MB — reclaiming",
        if skip_calm_gate {
            "post-eviction:"
        } else {
            "calm,"
        },
        gates.swap_used_pct,
        gates.zram_used_mb,
        gates.zram_orig_mb,
        gates.mem_available_mb
    );

    match run_reclaim_helper(helper) {
        Ok(()) => {
            LAST_RECLAIM.store(now, Ordering::Relaxed);
            let after = monitor::meminfo::read_meminfo();
            log.log_system(
                LogAction::Reclaim,
                "zram",
                gates.zram_orig_mb as f64,
                &format!(
                    "reclaimed: swap {:.0}%→{:.0}%, avail {}MB→{}MB",
                    gates.swap_used_pct,
                    after.swap_used_pct(),
                    gates.mem_available_mb,
                    after.available_kb.0 / 1024
                ),
            );
        }
        Err((code, e)) => {
            // Don't arm the cooldown on failure.
            mgd_common::sync_print!("[reclaim] helper failed (exit {code:?}): {e}");
            log.log_system(LogAction::Reclaim, "zram", 0.0, &format!("failed: {e}"));
            // Exit 5 = a zram device was left swapped OFF: recover it NOW.
            if code == Some(EXIT_LEFT_OFF) {
                recover_disabled_zram(helper, log);
            }
            // Exit 2 = uncapped binary (persistent); other codes are transient.
            if code == Some(2) {
                RECLAIM_DISABLED.store(true, Ordering::Relaxed);
                locked_print(
                    "[reclaim] disabling for session: helper present but not capped \
                     (setcap cap_sys_admin+ep). See docs/PRIVILEGE_DESIGN.md §2.",
                );
            }
        }
    }
}

/// First existing+executable candidate, or None. No PATH search, no env/config.
fn resolve_reclaim_helper() -> Option<&'static str> {
    RECLAIM_HELPER_CANDIDATES
        .iter()
        .copied()
        .find(|p| helper_available(p))
}

fn helper_available(path: &str) -> bool {
    let Ok(c) = std::ffi::CString::new(path) else {
        return false;
    };
    unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 }
}

/// How long the daemon waits for one helper run before it stops waiting.
const HELPER_WAIT_LIMIT: Duration = Duration::from_secs(600);

/// Helper exit code: a zram device could not be re-enabled after swapoff.
const EXIT_LEFT_OFF: i32 = 5;

/// Re-enable zram devices the helper recorded as disabled (a persistent swapon
/// failure, or a crash between swapoff and swapon). Retried a few times: losing
/// swap capacity is worse than any reclaim benefit. A no-op when nothing is
/// recorded.
pub(crate) fn recover_disabled_zram(helper: &str, log: &Logger) {
    for attempt in 1..=3 {
        match run_reclaim_helper_args(helper, &["--recover"]) {
            Ok(()) => {
                log.log_system(
                    LogAction::Reclaim,
                    "zram",
                    0.0,
                    "recovery: no zram device left off",
                );
                return;
            }
            Err((code, e)) => {
                mgd_common::sync_eprint!(
                    "[reclaim] zram recovery attempt {attempt}/3 failed (exit {code:?}): {e}"
                );
                crate::lifecycle::interruptible_sleep(Duration::from_secs(1));
            }
        }
    }
    log.log_system(
        LogAction::Reclaim,
        "zram",
        0.0,
        "recovery FAILED: a zram swap device may still be disabled; run mgd-zram-reclaim --recover",
    );
}

fn run_reclaim_helper(path: &str) -> Result<(), (Option<i32>, String)> {
    run_reclaim_helper_args(path, &[])
}

/// Exec the helper with a cleared environment. Err carries the exit code so the
/// caller can distinguish uncapped (2) and left-off (5) from transient failures.
fn run_reclaim_helper_args(path: &str, args: &[&str]) -> Result<(), (Option<i32>, String)> {
    crate::policy::require_apply("swap reclaim helper").map_err(|e| (None, e.to_string()))?;
    let mut child = std::process::Command::new(path)
        .args(args)
        .env_clear()
        .spawn()
        .map_err(|e| (None, format!("spawn failed: {e}")))?;
    // Wait in short slices so the maintenance thread stays responsive, but NEVER
    // cancel the helper: it holds the device between swapoff and swapon and blocks
    // its own interrupts across that pair. At shutdown (or after a generous bound)
    // we simply stop waiting; the helper finishes its swapon on its own, and the
    // durable recovery ledger covers the case where it is killed regardless.
    let deadline = Instant::now() + HELPER_WAIT_LIMIT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(e) => return Err((None, format!("wait failed: {e}"))),
        }
        if crate::lifecycle::should_shutdown() || Instant::now() >= deadline {
            return Err((
                None,
                "helper still running; left to finish on its own (not cancelled)".to_string(),
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    if status.success() {
        Ok(())
    } else {
        Err((status.code(), format!("{status}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_does_not_launch_reclaim_helper() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::test_support::TestDir::new();
        let helper = dir.0.join("helper");
        let marker = dir.0.join("launched");
        std::fs::write(
            &helper,
            format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (_, error) = run_reclaim_helper(helper.to_str().unwrap()).unwrap_err();
        assert!(error.contains("policy.mode=observe"));
        assert!(!marker.exists());
    }

    fn base_gates() -> ReclaimGates {
        ReclaimGates {
            swap_used_pct: 50.0,
            zram_used_mb: 3000,
            zram_orig_mb: 6000,
            mem_available_mb: 10_000,
            threshold_pct: 30.0,
            min_zram_used_mb: 2048,
            headroom_mult: 1.5,
        }
    }

    #[test]
    fn all_gates_pass() {
        assert!(reclaim_gates_pass(&base_gates()).is_ok()); // 10000 > 6000*1.5
    }

    #[test]
    fn fails_below_swap_threshold() {
        let mut g = base_gates();
        g.swap_used_pct = 20.0;
        assert!(reclaim_gates_pass(&g).is_err());
    }

    #[test]
    fn fails_below_min_zram_used() {
        let mut g = base_gates();
        g.zram_used_mb = 1000;
        assert!(reclaim_gates_pass(&g).is_err());
    }

    #[test]
    fn fails_insufficient_headroom() {
        let mut g = base_gates();
        g.mem_available_mb = 8000; // < 6000*1.5
        assert!(reclaim_gates_pass(&g).is_err());
    }

    #[test]
    fn headroom_boundary_is_strict() {
        let mut g = base_gates();
        g.mem_available_mb = 9000; // == 6000*1.5 must fail (<=)
        assert!(reclaim_gates_pass(&g).is_err());
        g.mem_available_mb = 9001;
        assert!(reclaim_gates_pass(&g).is_ok());
    }

    #[test]
    fn missing_helper_is_unavailable() {
        assert!(!helper_available("/nonexistent/mgd-zram-reclaim-xyz"));
    }

    #[test]
    fn resolver_probes_only_root_controlled_absolute_paths() {
        for p in RECLAIM_HELPER_CANDIDATES {
            assert!(p.starts_with('/'), "candidate not absolute: {p}");
            assert!(
                p.starts_with("/usr/local/bin/") || p.starts_with("/usr/bin/"),
                "candidate not in a root-controlled dir: {p}"
            );
        }
        assert!(
            resolve_reclaim_helper().is_none()
                || resolve_reclaim_helper().unwrap().starts_with('/')
        );
    }
}
