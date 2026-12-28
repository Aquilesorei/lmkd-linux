use mgd_common::logger::{LogAction, Logger};
use std::sync::{Arc, Mutex};

use crate::config::CompiledConfig;
use crate::engine::decision::get_priority;
use crate::executor::killer;
use crate::monitor::process::Process;
use crate::notify::{App, Closing, How};

/// Processes the leak tracker may observe (priority and explicit protections only;
/// foreground protection is applied to terminations, not to counting).
pub(crate) fn leak_candidates(procs: &[Process], cfg: &CompiledConfig) -> Vec<Process> {
    procs
        .iter()
        .filter(|p| get_priority(&p.name, p.exe_basename.as_deref(), cfg) > 19)
        .filter(|p| !cfg.protects_proc(p))
        .cloned()
        .collect()
}

pub(crate) fn run_leak_guard_cycle(
    cfg: &CompiledConfig,
    leak_tracker: &mut crate::leak_guard::LeakTracker,
    log: &Logger,
    event_log: &crate::events::EventLog,
    leak_snapshot: &Arc<Mutex<crate::leak_guard::LeakSnapshot>>,
    procs: &[Process],
) {
    if !cfg.leak_guard_enabled {
        *leak_snapshot.lock().unwrap() = leak_tracker.snapshot();
        return;
    }

    // Protected (focused-application) members still COUNT toward their family:
    // dropping them would hide a growing family and distort the staleness view.
    // They are only exempt from termination, checked per decision below.
    let candidates = leak_candidates(procs, cfg);

    let decisions = leak_tracker.update(&candidates, &crate::leak_guard::Params::from_config(cfg));
    for decision in decisions {
        let crate::leak_guard::LeakDecision::TerminateStale { pid, name, group } = decision;
        if cfg.policy_mode == crate::policy::Mode::Observe {
            let detail = crate::policy::record(
                log,
                pid,
                &name,
                &format!("terminate pid={pid}"),
                &format!("leak tracker flagged stale instance in '{group}'"),
            );
            crate::events::push(event_log, LogAction::Observe, pid, &name, &detail);
            continue;
        }
        // Act only on the generation the tracker observed.
        let Some((p, start)) = procs
            .iter()
            .find(|p| p.pid == pid)
            .and_then(|p| Some((p, p.start?)))
        else {
            mgd_common::sync_eprint!(
                "[leak_guard] PID {pid} identity unavailable — not terminating"
            );
            continue;
        };
        if crate::app_recovery::protects(pid, Some(start)) {
            crate::app_recovery::note_veto();
            continue;
        }
        let notice = Closing::new(
            App::of(p),
            p.rss_kb,
            How::Closed,
            "too many copies of it were left running",
        );
        if !crate::executor::spawn_signal_worker(move || {
            let r = killer::close(pid, start, notice, killer::sigterm_verified);
            if let Some(why) = r.error {
                mgd_common::sync_eprint!("[leak_guard] PID {pid} not terminated: {why}");
            }
        }) {
            mgd_common::sync_eprint!(
                "[leak_guard] signal workers busy — {pid} left for next cycle"
            );
            continue;
        }
        let detail = format!("leaked process family '{group}' — stale instance reaped");
        mgd_common::sync_print!(
            "[leak_guard] Terminating {} (PID {}): {}",
            name,
            pid,
            detail
        );
        log.log(LogAction::LeakGuardKill, pid, &name, 0.0, &detail);
        crate::events::push(event_log, LogAction::LeakGuardKill, pid, &name, &detail);
    }
    *leak_snapshot.lock().unwrap() = leak_tracker.snapshot();
}

#[cfg(test)]
mod tests {
    use super::*;
    use mgd_common::types::{Kb, Pid};

    fn proc(pid: u32) -> Process {
        Process {
            pid: Pid(pid),
            name: "zz-expendable-leaky".into(),
            exe_basename: None,
            rss_kb: Kb(1000),
            swap_kb: Kb(0),
            oom_score: 0,
            cgroup_path: Some("/app/x".into()),
            cpu_pct: 0.0,
            majflt: 0,
            start: Some(u64::from(pid)),
            cmdline: String::new(),
        }
    }

    #[test]
    fn protected_members_still_count_toward_their_family() {
        let _g = crate::app_recovery::test_guard();
        crate::app_recovery::reset_for_test();
        crate::app_recovery::protect_for_test(Pid(2), 2, "/app/x");
        let procs = vec![proc(1), proc(2), proc(3)];
        let cfg = crate::config::get();
        let c = leak_candidates(&procs, &cfg);
        assert_eq!(
            c.len(),
            3,
            "count is not distorted by foreground protection"
        );
        assert!(crate::app_recovery::protects_at(
            Pid(2),
            Some(2),
            crate::monitor::psi::PressureLevel::Normal
        ));
        crate::app_recovery::reset_for_test();
    }
}
