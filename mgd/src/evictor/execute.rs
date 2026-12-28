use mgd_common::logger::{LogAction, Logger};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::engine::decision::{Action, Decision};
use crate::executor::ActionSink;
use crate::executor::registry::{CheckpointRegistry, FrozenRegistry};
use crate::monitor::process::Process;
use crate::notify::{self, App, Closing, Event, How};

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_plan(
    decisions: &[Decision],
    plan_procs: &[&Process],
    frozen: &Arc<Mutex<FrozenRegistry>>,
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    log: &Logger,
    event_log: &crate::events::EventLog,
    recently_killed_cgroups: &mut HashMap<String, std::time::Instant>,
    sink: &mut impl ActionSink,
    mode: crate::policy::Mode,
) -> u32 {
    mgd_common::sync_print!("[plan] mode={}", mode.as_str());
    let mut destructive_count = 0u32;
    let mut reclaimed = std::collections::HashSet::new();
    for d in decisions {
        if mode == crate::policy::Mode::Observe {
            let detail = crate::policy::record(
                log,
                d.pid,
                &d.name,
                &format!("{} pid={} name={}", d.action, d.pid, d.name),
                &d.reason,
            );
            crate::events::push(event_log, LogAction::Observe, d.pid, &d.name, &detail);
            continue;
        }
        if frozen.lock().unwrap().is_frozen(d.pid) {
            continue;
        }
        // No new intervention once shutdown began: shutdown resumes the workload
        // and must not race a freshly frozen process.
        if crate::lifecycle::should_shutdown() {
            break;
        }

        crate::metrics::count_action(&d.action);
        let proc = plan_procs.iter().find(|p| p.pid == d.pid).copied();
        let (result_str, destroyed) =
            execute_decision(d, proc, frozen, checkpointed, log, event_log, sink);
        mgd_common::sync_print!(
            "  {:<10} {:<8} {:<22} {:>6.1}MB  {}",
            d.action,
            d.pid,
            d.name,
            d.rss.mib(),
            result_str
        );

        if d.action == Action::Freeze
            && result_str == "frozen"
            && let Some(cgroup_path) = plan_procs
                .iter()
                .find(|p| p.pid == d.pid)
                .and_then(|p| p.cgroup_path.as_deref())
            && !reclaimed.contains(cgroup_path)
            // The write hits every member of the leaf: spare protected, critical
            // and foreground siblings of the frozen victim.
            && super::cgroup_guard::leaf_members_allow(
                &crate::config::get(),
                cgroup_path,
                plan_procs.iter().copied(),
                crate::plugin_server::get_active_foreground_pid(),
                sink.cgroup_members(cgroup_path),
            )
        {
            reclaimed.insert(cgroup_path);
            let _ = sink.reclaim(d, cgroup_path, d.rss.bytes());
        }

        // Terminate is async (SIGTERM→5s→SIGKILL): RAM not freed yet when we
        // signal maintenance. Count completed synchronous kills/checkpoints,
        // not failed attempts.
        if destroyed {
            destructive_count += 1;
        }

        // Track recently terminated/killed cgroups
        if (d.action == Action::Kill && destroyed) || d.action == Action::Terminate {
            let cgroup_path = plan_procs
                .iter()
                .find(|p| p.pid == d.pid)
                .and_then(|p| p.cgroup_path.clone())
                .or_else(|| mgd_common::util::read_process_cgroup_path(d.pid.0));
            if let Some(cgroup_path) = cgroup_path {
                recently_killed_cgroups.insert(cgroup_path, std::time::Instant::now());
            }
        }
    }
    destructive_count
}

/// What to tell the user if `d` closes its process.
fn closing(d: &Decision, proc: Option<&Process>, how: How) -> Closing {
    let app = proc.map_or_else(|| App::named(&d.name), App::of);
    Closing::new(app, d.rss, how, "memory was running out")
}

fn execute_decision(
    d: &Decision,
    proc: Option<&Process>,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    log: &Logger,
    event_log: &crate::events::EventLog,
    sink: &mut impl ActionSink,
) -> (String, bool) {
    let (action, s, destroyed) = match d.action {
        Action::Freeze => {
            let s = freeze_process(d, frozen, sink);
            if s == "frozen" {
                let app = proc.map_or_else(|| App::named(&d.name), App::of);
                notify::post(Event::Froze(app));
            }
            (LogAction::Freeze, s, false)
        }
        Action::Terminate => (
            LogAction::Terminate,
            terminate_process(d, proc, sink),
            false,
        ),
        Action::Kill => {
            let notice = closing(d, proc, How::Closed);
            let r = sink.kill(d.pid, d.start);
            let detail = if r.success {
                notify::post(Event::Closed(notice));
                "killed".to_string()
            } else {
                format!("fail: {}", r.error.unwrap_or_default())
            };
            (LogAction::Kill, detail, r.success)
        }
        Action::Checkpoint => {
            let notice = closing(d, proc, How::Saved);
            let done = execute_checkpoint(d, checkpointed, sink);
            if done.2 {
                notify::post(Event::Closed(notice));
            }
            done
        }
        Action::None => return (String::new(), false),
    };
    let detail = format!("{s} [{}]", d.reason);
    log.log(action, d.pid, &d.name, d.rss.mib(), &detail);
    crate::events::push(event_log, action, d.pid, &d.name, &detail);
    (s, destroyed)
}

fn freeze_process(
    d: &Decision,
    frozen: &Arc<Mutex<FrozenRegistry>>,
    sink: &mut impl ActionSink,
) -> String {
    // Write-ahead ownership: the intent is made durable BEFORE the stop, so a crash
    // between SIGSTOP and the save can never leave an unrecorded stopped process.
    // (A record for a process that is in fact running is harmless: resuming it is a
    // no-op SIGCONT.) A failed save means no stop at all (fail closed).
    let intent = match d.start {
        Some(st) => {
            let ev = crate::app_recovery::evidence(d.pid, st);
            match crate::app_recovery::register_freeze(
                frozen,
                d.pid,
                &d.name,
                st,
                crate::executor::registry::Owner::Reactive,
                &d.reason,
                d.rss.0,
                ev,
            ) {
                Ok(id) => Some((st, id)),
                Err(e) => return format!("fail: ownership could not be saved ({e}); not frozen"),
            }
        }
        None => None,
    };
    // Sink aborts if start_time is gone rather than freeze a recycled PID.
    let r = sink.freeze(d.pid, d.start);
    if r.success {
        let registered = match intent {
            // A concurrent resume may have consumed the intent between the record
            // and the stop: then the stop is unowned and must be undone.
            Some((st, id)) => frozen.lock().unwrap().has_stop(d.pid, st, id),
            // Unknown generation: the legacy registration (reads it itself).
            None => frozen.lock().unwrap().add(d.pid, &d.name),
        };
        if registered {
            "frozen".into()
        } else {
            sink.unfreeze(d.pid, d.start);
            "aborted: process vanished before fingerprint".into()
        }
    } else {
        if let Some((st, id)) = intent {
            frozen.lock().unwrap().rollback_stop(d.pid, st, id);
        }
        let msg = r.error.unwrap_or_default();
        if msg.starts_with("process vanished") {
            format!("aborted: {msg}")
        } else {
            format!("fail: {msg}")
        }
    }
}

fn terminate_process(d: &Decision, proc: Option<&Process>, sink: &mut impl ActionSink) -> String {
    let r = sink.terminate(d.pid, d.start, closing(d, proc, How::Closed));
    if r.success {
        "terminating (async SIGTERM→SIGKILL)".into()
    } else {
        format!("fail: {}", r.error.unwrap_or_default())
    }
}

fn execute_checkpoint(
    d: &Decision,
    checkpointed: &Arc<Mutex<CheckpointRegistry>>,
    sink: &mut impl ActionSink,
) -> (LogAction, String, bool) {
    use crate::executor::checkpoint::LedgerStage;
    // A numeric PID with an unresolved snapshot must not be checkpointed again:
    // the registry is keyed by PID and the older snapshot may be the only copy.
    if checkpointed.lock().unwrap().contains(d.pid) {
        return (
            LogAction::CheckpointFail,
            format!(
                "checkpoint skipped at priority {}: an unresolved snapshot already exists for PID {}",
                d.prio, d.pid
            ),
            false,
        );
    }
    let (pid, name, rss) = (d.pid, d.name.clone(), d.rss);
    // The recovery record becomes durable between the dump and the termination
    // of the source, so a crash can never leave a killed source without a record.
    let mut ledger = |stage: LedgerStage<'_>| match stage {
        LedgerStage::Prepare(dir) => {
            checkpointed
                .lock()
                .unwrap()
                .register_durable(pid, &name, dir.to_path_buf(), rss)
        }
        LedgerStage::Rollback => {
            checkpointed.lock().unwrap().remove(pid);
            Ok(())
        }
    };
    let r = sink.checkpoint_registered(d.pid, &d.name, &mut ledger);
    if r.success {
        // The source is gone: the record stops being "in flight" and becomes
        // restorable.
        checkpointed.lock().unwrap().finish_checkpoint(d.pid);
        let dir = r.snapshot_dir.unwrap();
        (
            LogAction::Checkpoint,
            format!("checkpointed → {dir:?}"),
            true,
        )
    } else {
        let error = r.error.unwrap_or_default();
        // A registry failure says nothing about the binary's checkpointability.
        if !error.contains("durably register") {
            crate::executor::checkpoint::mark_binary_failed(&d.name);
        }
        (
            LogAction::CheckpointFail,
            format!(
                "checkpoint failed at priority {}; no destructive fallback: {error}",
                d.prio
            ),
            false,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mgd_common::types::{Kb, Pid};

    fn make_process(pid: u32, name: &str, rss_kb: u64) -> Process {
        Process {
            pid: Pid(pid),
            name: name.to_string(),
            exe_basename: None,
            rss_kb: Kb(rss_kb),
            swap_kb: Kb(0),
            oom_score: 0,
            cgroup_path: None,
            cpu_pct: 0.0,
            majflt: 0,
            start: None,
            cmdline: String::new(),
        }
    }

    // ── execute_plan / execute_decision (MockSink) ───────────────────────────

    use crate::executor::OpResult;
    use crate::executor::checkpoint::CheckpointResult;

    #[derive(Clone, Copy)]
    enum ReclaimScript {
        OkTrue,
        OkFalse,
        WouldBlock,
    }

    /// Records every sink call in order; return values are scriptable per test.
    struct MockSink {
        calls: Vec<(&'static str, Pid)>,
        reclaims: Vec<(String, u64)>,
        freeze_ok: bool,
        checkpoint_ok: bool,
        kill_ok: bool,
        reclaim_script: ReclaimScript,
        /// Synthetic `cgroup.procs` content; None = unreadable (reclaim denied).
        members: Option<Vec<u32>>,
        /// Simulates a concurrent resume consuming the intent during the stop.
        consume_on_freeze: Option<Arc<Mutex<FrozenRegistry>>>,
    }

    impl MockSink {
        fn new() -> Self {
            Self {
                calls: Vec::new(),
                reclaims: Vec::new(),
                freeze_ok: true,
                checkpoint_ok: true,
                kill_ok: true,
                reclaim_script: ReclaimScript::OkTrue,
                members: None,
                consume_on_freeze: None,
            }
        }

        fn names(&self) -> Vec<&'static str> {
            self.calls.iter().map(|(n, _)| *n).collect()
        }
    }

    impl ActionSink for MockSink {
        fn freeze(&mut self, pid: Pid, _start: Option<u64>) -> OpResult {
            self.calls.push(("freeze", pid));
            if let Some(reg) = &self.consume_on_freeze {
                reg.lock().unwrap().remove(pid);
            }
            if self.freeze_ok {
                OpResult::success()
            } else {
                OpResult::fail("scripted freeze failure")
            }
        }

        fn unfreeze(&mut self, pid: Pid, _start: Option<u64>) -> OpResult {
            self.calls.push(("unfreeze", pid));
            OpResult::success()
        }

        fn terminate(&mut self, pid: Pid, _start: Option<u64>, _: Closing) -> OpResult {
            self.calls.push(("terminate", pid));
            OpResult::success()
        }

        fn kill(&mut self, pid: Pid, _start: Option<u64>) -> OpResult {
            self.calls.push(("kill", pid));
            if self.kill_ok {
                OpResult::success()
            } else {
                OpResult::fail("scripted kill failure")
            }
        }

        fn checkpoint(&mut self, pid: Pid, _name: &str) -> CheckpointResult {
            self.calls.push(("checkpoint", pid));
            if self.checkpoint_ok {
                CheckpointResult::ok(pid, std::path::PathBuf::from("/tmp/mock-snap"))
            } else {
                CheckpointResult::err(pid, "scripted CRIU failure")
            }
        }

        fn cgroup_members(&mut self, _cgroup: &str) -> Option<Vec<u32>> {
            self.members.clone()
        }

        fn reclaim(&mut self, _: &Decision, cgroup: &str, bytes: u64) -> std::io::Result<bool> {
            self.reclaims.push((cgroup.to_string(), bytes));
            match self.reclaim_script {
                ReclaimScript::OkTrue => Ok(true),
                ReclaimScript::OkFalse => Ok(false),
                ReclaimScript::WouldBlock => Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "cgroup busy",
                )),
            }
        }
    }

    fn decision(pid: u32, name: &str, action: Action, prio: u8) -> Decision {
        Decision {
            pid: Pid(pid),
            name: name.to_string(),
            action,
            rss: Kb(200 * 1024),
            reason: "test".into(),
            prio,
            start: None,
        }
    }

    fn exec_fixture() -> (
        Arc<Mutex<FrozenRegistry>>,
        Arc<Mutex<CheckpointRegistry>>,
        Logger,
        crate::events::EventLog,
    ) {
        (
            Arc::new(Mutex::new(FrozenRegistry::new())),
            Arc::new(Mutex::new(CheckpointRegistry::new())),
            Logger::null(),
            crate::events::new_log(),
        )
    }

    #[test]
    fn observe_records_every_decision_without_calls_cooldowns_or_registry_changes() {
        let (frozen, checkpointed, log, events) = exec_fixture();
        let decisions: Vec<_> = [
            Action::Freeze,
            Action::Terminate,
            Action::Kill,
            Action::Checkpoint,
        ]
        .into_iter()
        .enumerate()
        .map(|(i, action)| decision(900_100 + i as u32, "candidate", action, 80))
        .collect();
        let mut sink = MockSink::new();
        let mut cooldowns = HashMap::new();
        let n = execute_plan(
            &decisions,
            &[],
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut cooldowns,
            &mut sink,
            crate::policy::Mode::Observe,
        );
        assert_eq!(n, 0);
        assert!(sink.calls.is_empty());
        assert!(sink.reclaims.is_empty());
        assert!(cooldowns.is_empty());
        assert_eq!(frozen.lock().unwrap().count(), 0);
        assert_eq!(checkpointed.lock().unwrap().count(), 0);
        let events = events.lock().unwrap();
        assert_eq!(events.len(), decisions.len());
        for event in events.iter() {
            assert!(matches!(event.action, LogAction::Observe));
            assert!(event.detail.contains("not executed"));
        }
    }

    #[test]
    fn only_confirmed_closings_are_announced() {
        let (frozen, checkpointed, log, events) = exec_fixture();
        let run = |mode, ok: bool| {
            let decisions = [
                decision(900_401, "a", Action::Kill, 80),
                decision(900_402, "notify-cp-test", Action::Checkpoint, 80),
                // Asynchronous: announced by the worker, not here.
                decision(900_403, "c", Action::Terminate, 80),
            ];
            let mut sink = MockSink::new();
            (sink.kill_ok, sink.checkpoint_ok) = (ok, ok);
            notify::take_posted();
            execute_plan(
                &decisions,
                &[],
                &frozen,
                &checkpointed,
                &log,
                &events,
                &mut HashMap::new(),
                &mut sink,
                mode,
            );
            notify::take_posted().len()
        };
        assert_eq!(run(crate::policy::Mode::Observe, true), 0);
        assert_eq!(run(crate::policy::Mode::Apply, false), 0);
        assert_eq!(run(crate::policy::Mode::Apply, true), 2);
    }

    #[test]
    fn a_failed_freeze_is_not_announced() {
        let (frozen, checkpointed, log, events) = exec_fixture();
        let me = std::process::id();
        let run = |freeze_ok| {
            let mut sink = MockSink::new();
            sink.freeze_ok = freeze_ok;
            notify::take_posted();
            execute_plan(
                &[decision(me, "self", Action::Freeze, 80)],
                &[],
                &frozen,
                &checkpointed,
                &log,
                &events,
                &mut HashMap::new(),
                &mut sink,
                crate::policy::Mode::Apply,
            );
            notify::take_posted().len()
        };
        assert_eq!(run(false), 0);
        assert_eq!(run(true), 1);
    }

    #[test]
    fn execute_plan_skips_already_frozen_pid() {
        let (frozen, checkpointed, log, events) = exec_fixture();
        // Deserialize a fixture entry — add() would need a live /proc entry.
        *frozen.lock().unwrap() =
            serde_json::from_str(r#"{"frozen":{"4242":["stale",0,1]}}"#).unwrap();
        let decisions = vec![decision(4242, "stale", Action::Kill, 80)];
        let mut sink = MockSink::new();
        let n = execute_plan(
            &decisions,
            &[],
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut HashMap::new(),
            &mut sink,
            crate::policy::Mode::Apply,
        );
        assert_eq!(n, 0);
        assert!(
            sink.calls.is_empty(),
            "sink must never be called for a frozen PID"
        );
    }

    #[test]
    fn destructive_count_counts_kill_and_checkpoint_not_freeze_or_terminate() {
        let (frozen, checkpointed, log, events) = exec_fixture();
        let decisions = vec![
            decision(900_001, "a", Action::Kill, 80),
            decision(900_002, "b", Action::Terminate, 80),
            decision(900_003, "c", Action::Checkpoint, 80),
            decision(900_004, "d", Action::Freeze, 80),
        ];
        let mut sink = MockSink::new();
        let n = execute_plan(
            &decisions,
            &[],
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut HashMap::new(),
            &mut sink,
            crate::policy::Mode::Apply,
        );
        // Kill + Checkpoint are synchronous frees; Terminate is async (RAM not
        // freed yet), Freeze frees nothing.
        assert_eq!(n, 2);
        assert_eq!(checkpointed.lock().unwrap().count(), 1);
    }

    #[test]
    fn post_freeze_reclaim_fires_on_frozen_result_with_cgroup() {
        let (frozen, checkpointed, log, events) = exec_fixture();
        // Own PID: registry fingerprint (start_time re-read) succeeds, so the
        // result string is "frozen" — the only path that arms post-freeze reclaim.
        let me = std::process::id();
        let mut p = make_process(me, "self", 200 * 1024);
        p.cgroup_path = Some("/user.slice/test.scope".to_string());
        let procs = [&p];
        let decisions = vec![decision(me, "self", Action::Freeze, 80)];
        let mut sink = MockSink::new();
        sink.members = Some(vec![me]);
        execute_plan(
            &decisions,
            &procs,
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut HashMap::new(),
            &mut sink,
            crate::policy::Mode::Apply,
        );
        assert_eq!(sink.names(), vec!["freeze"]);
        assert_eq!(
            sink.reclaims,
            vec![("/user.slice/test.scope".to_string(), Kb(200 * 1024).bytes())]
        );
        assert!(frozen.lock().unwrap().is_frozen(Pid(me)));
    }

    #[test]
    fn post_freeze_reclaim_skipped_without_frozen_result_or_cgroup() {
        // Failed freeze → no reclaim, even with a cgroup present.
        let (frozen, checkpointed, log, events) = exec_fixture();
        let me = std::process::id();
        let mut p = make_process(me, "self", 200 * 1024);
        p.cgroup_path = Some("/user.slice/test.scope".to_string());
        let mut sink = MockSink::new();
        sink.freeze_ok = false;
        execute_plan(
            &[decision(me, "self", Action::Freeze, 80)],
            &[&p],
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut HashMap::new(),
            &mut sink,
            crate::policy::Mode::Apply,
        );
        assert!(sink.reclaims.is_empty(), "no reclaim after a failed freeze");
        assert!(!frozen.lock().unwrap().is_frozen(Pid(me)));

        // Successful freeze but no cgroup known → no reclaim.
        let (frozen, checkpointed, log, events) = exec_fixture();
        let p = make_process(me, "self", 200 * 1024); // cgroup_path: None
        let mut sink = MockSink::new();
        execute_plan(
            &[decision(me, "self", Action::Freeze, 80)],
            &[&p],
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut HashMap::new(),
            &mut sink,
            crate::policy::Mode::Apply,
        );
        assert!(sink.reclaims.is_empty(), "no reclaim without a cgroup path");
        assert!(frozen.lock().unwrap().is_frozen(Pid(me)));
    }

    #[test]
    fn post_freeze_reclaim_ok_false_and_wouldblock_are_silent() {
        // Ok(false) and WouldBlock must not disturb execution: freeze stays
        // registered, no fallback action fires, destructive count stays 0.
        for script in [ReclaimScript::OkFalse, ReclaimScript::WouldBlock] {
            let (frozen, checkpointed, log, events) = exec_fixture();
            let me = std::process::id();
            let mut p = make_process(me, "self", 200 * 1024);
            p.cgroup_path = Some("/user.slice/test.scope".to_string());
            let mut sink = MockSink::new();
            sink.reclaim_script = script;
            sink.members = Some(vec![me]);
            let n = execute_plan(
                &[decision(me, "self", Action::Freeze, 80)],
                &[&p],
                &frozen,
                &checkpointed,
                &log,
                &events,
                &mut HashMap::new(),
                &mut sink,
                crate::policy::Mode::Apply,
            );
            assert_eq!(n, 0);
            assert_eq!(sink.names(), vec!["freeze"]);
            assert_eq!(sink.reclaims.len(), 1);
            assert!(frozen.lock().unwrap().is_frozen(Pid(me)));
        }
    }

    #[test]
    fn freeze_rolls_back_when_registry_fingerprint_fails() {
        // Nonexistent PID: sink freeze succeeds (scripted) but the registry
        // start_time re-read fails → unfreeze rollback, nothing registered.
        let (frozen, checkpointed, log, events) = exec_fixture();
        let decisions = vec![decision(900_005, "ghost", Action::Freeze, 80)];
        let mut sink = MockSink::new();
        execute_plan(
            &decisions,
            &[],
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut HashMap::new(),
            &mut sink,
            crate::policy::Mode::Apply,
        );
        assert_eq!(sink.names(), vec!["freeze", "unfreeze"]);
        assert!(sink.reclaims.is_empty());
        assert_eq!(frozen.lock().unwrap().count(), 0);
    }

    #[test]
    fn checkpoint_failure_preserves_processes_and_reports_no_memory_release() {
        let (frozen, checkpointed, log, events) = exec_fixture();
        let decisions = vec![
            decision(900_006, "cp-fail-expendable-t", Action::Checkpoint, 60),
            decision(900_007, "cp-fail-protected-t", Action::Checkpoint, 30),
        ];
        let mut sink = MockSink::new();
        sink.checkpoint_ok = false;
        let n = execute_plan(
            &decisions,
            &[],
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut HashMap::new(),
            &mut sink,
            crate::policy::Mode::Apply,
        );
        assert_eq!(sink.names(), vec!["checkpoint", "checkpoint"]);
        assert_eq!(
            checkpointed.lock().unwrap().count(),
            0,
            "failed dumps must not be registered"
        );
        assert_eq!(n, 0, "failed dumps must not trigger post-kill maintenance");
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .all(|e| matches!(e.action, LogAction::CheckpointFail))
        );
        assert!(
            events
                .iter()
                .all(|e| e.detail.contains("scripted CRIU failure"))
        );
    }

    #[test]
    fn failed_checkpoint_is_not_killed_on_the_next_pressure_cycle() {
        use crate::engine::decision::plan;
        use crate::monitor::psi::PressureLevel;

        let (frozen, checkpointed, log, events) = exec_fixture();
        let cfg = crate::config::test_config();
        let p = make_process(900_011, "cp-fail-next-cycle-t", 200 * 1024);
        let mut sink = MockSink::new();
        sink.checkpoint_ok = false;
        execute_plan(
            &[decision(p.pid.0, &p.name, Action::Checkpoint, 50)],
            &[&p],
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut HashMap::new(),
            &mut sink,
            crate::policy::Mode::Apply,
        );
        assert!(!crate::executor::checkpoint::is_checkpoint_eligible(
            &p.name
        ));

        let next = plan(
            &PressureLevel::Critical,
            &[&p],
            Kb(500_000),
            Kb(16_000_000),
            false,
            &cfg,
        );
        let n = execute_plan(
            &next,
            &[&p],
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut HashMap::new(),
            &mut sink,
            crate::policy::Mode::Apply,
        );
        assert!(next.is_empty());
        assert_eq!(sink.names(), vec!["checkpoint"]);
        assert_eq!(n, 0);
    }

    #[test]
    fn failed_kill_is_not_counted_as_memory_release() {
        let (frozen, checkpointed, log, events) = exec_fixture();
        let mut sink = MockSink::new();
        sink.kill_ok = false;
        let mut recently = HashMap::new();
        let mut p = make_process(900_012, "kill-fail-t", 200 * 1024);
        p.cgroup_path = Some("/u/kill-fail.scope".into());
        let n = execute_plan(
            &[decision(p.pid.0, &p.name, Action::Kill, 80)],
            &[&p],
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut recently,
            &mut sink,
            crate::policy::Mode::Apply,
        );
        assert_eq!(n, 0);
        assert!(recently.is_empty());
    }

    #[test]
    fn recently_killed_cgroups_tracks_kill_and_terminate_only() {
        let (frozen, checkpointed, log, events) = exec_fixture();
        let mut a = make_process(900_008, "kill-me", 100 * 1024);
        a.cgroup_path = Some("/u/kill.scope".to_string());
        let mut b = make_process(900_009, "term-me", 100 * 1024);
        b.cgroup_path = Some("/u/term.scope".to_string());
        let mut c = make_process(900_010, "freeze-me", 100 * 1024);
        c.cgroup_path = Some("/u/freeze.scope".to_string());
        let procs = [&a, &b, &c];
        let decisions = vec![
            decision(900_008, "kill-me", Action::Kill, 80),
            decision(900_009, "term-me", Action::Terminate, 80),
            decision(900_010, "freeze-me", Action::Freeze, 80),
        ];
        let mut recently = HashMap::new();
        let mut sink = MockSink::new();
        execute_plan(
            &decisions,
            &procs,
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut recently,
            &mut sink,
            crate::policy::Mode::Apply,
        );
        assert!(recently.contains_key("/u/kill.scope"));
        assert!(recently.contains_key("/u/term.scope"));
        assert!(
            !recently.contains_key("/u/freeze.scope"),
            "freeze must not arm the kill cooldown"
        );
        assert_eq!(recently.len(), 2);
    }

    // ── S1 regressions ───────────────────────────────────────────────────────

    /// D1: the recovery record exists once the checkpoint succeeded, and an
    /// unresolved snapshot for the same numeric PID blocks a second checkpoint
    /// (its entry would otherwise be overwritten and its images orphaned).
    #[test]
    fn checkpoint_is_registered_and_blocks_same_pid_reuse() {
        let (frozen, checkpointed, log, events) = exec_fixture();
        let mut sink = MockSink::new();
        let run = |sink: &mut MockSink| {
            execute_plan(
                &[decision(900_300, "idea", Action::Checkpoint, 40)],
                &[],
                &frozen,
                &checkpointed,
                &log,
                &events,
                &mut HashMap::new(),
                sink,
                crate::policy::Mode::Apply,
            )
        };
        assert_eq!(run(&mut sink), 1);
        assert_eq!(checkpointed.lock().unwrap().count(), 1);
        assert_eq!(sink.names(), vec!["checkpoint"]);
        assert_eq!(
            run(&mut sink),
            0,
            "second dump for a live record must not run"
        );
        assert_eq!(sink.names(), vec!["checkpoint"]);
        assert_eq!(checkpointed.lock().unwrap().count(), 1);
    }

    /// Forwards to MockSink but records the identity each verified call received.
    struct IdentitySink {
        inner: MockSink,
        starts: Vec<(&'static str, Option<u64>)>,
    }
    impl ActionSink for IdentitySink {
        fn freeze(&mut self, pid: Pid, start: Option<u64>) -> OpResult {
            self.starts.push(("freeze", start));
            self.inner.freeze(pid, start)
        }
        fn unfreeze(&mut self, pid: Pid, start: Option<u64>) -> OpResult {
            self.starts.push(("unfreeze", start));
            self.inner.unfreeze(pid, start)
        }
        fn terminate(&mut self, pid: Pid, start: Option<u64>, n: Closing) -> OpResult {
            self.starts.push(("terminate", start));
            self.inner.terminate(pid, start, n)
        }
        fn kill(&mut self, pid: Pid, start: Option<u64>) -> OpResult {
            self.starts.push(("kill", start));
            self.inner.kill(pid, start)
        }
        fn checkpoint(&mut self, pid: Pid, name: &str) -> CheckpointResult {
            self.inner.checkpoint(pid, name)
        }
        fn reclaim(&mut self, d: &Decision, cgroup: &str, bytes: u64) -> std::io::Result<bool> {
            self.inner.reclaim(d, cgroup, bytes)
        }
    }

    /// The rollback SIGCONT carries the same identity as the stop it undoes.
    #[test]
    fn rollback_is_bound_to_the_stopped_generation() {
        let (frozen, checkpointed, log, events) = exec_fixture();
        let mut inner = MockSink::new();
        inner.consume_on_freeze = Some(Arc::clone(&frozen));
        let mut sink = IdentitySink {
            inner,
            starts: Vec::new(),
        };
        let mut d = decision(900_313, "victim", Action::Freeze, 80);
        d.start = Some(4242);
        execute_plan(
            &[d],
            &[],
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut HashMap::new(),
            &mut sink,
            crate::policy::Mode::Apply,
        );
        assert_eq!(
            sink.starts,
            vec![("freeze", Some(4242)), ("unfreeze", Some(4242))]
        );
    }

    /// D3: the generation observed at selection time reaches every executor, and
    /// the frozen registry records THAT generation (not a later lookup).
    #[test]
    fn selection_identity_reaches_every_destructive_action() {
        let (frozen, checkpointed, log, events) = exec_fixture();
        let mut sink = IdentitySink {
            inner: MockSink::new(),
            starts: Vec::new(),
        };
        let with_start = |pid: u32, action: Action| {
            let mut d = decision(pid, "victim", action, 80);
            d.start = Some(4242);
            d
        };
        let decisions = vec![
            with_start(900_310, Action::Freeze),
            with_start(900_311, Action::Terminate),
            with_start(900_312, Action::Kill),
        ];
        execute_plan(
            &decisions,
            &[],
            &frozen,
            &checkpointed,
            &log,
            &events,
            &mut HashMap::new(),
            &mut sink,
            crate::policy::Mode::Apply,
        );
        assert_eq!(
            sink.starts,
            vec![
                ("freeze", Some(4242)),
                ("terminate", Some(4242)),
                ("kill", Some(4242))
            ]
        );
        assert_eq!(frozen.lock().unwrap().start_time(Pid(900_310)), 4242);
    }

    /// D4: post-freeze reclaim is denied when the leaf's kernel membership is
    /// unreadable or contains a process the scan did not report.
    fn started(pid: u32) -> Decision {
        Decision {
            start: Some(77),
            ..decision(pid, "intent", Action::Freeze, 80)
        }
    }

    #[test]
    fn ownership_is_durable_before_the_stop_and_failed_save_means_no_stop() {
        let (frozen, _c, _l, _e) = exec_fixture();
        let mut sink = MockSink::new();
        crate::executor::registry::FAIL_PERSIST.with(|f| f.set(true));
        let msg = freeze_process(&started(900_300), &frozen, &mut sink);
        crate::executor::registry::FAIL_PERSIST.with(|f| f.set(false));
        assert!(msg.starts_with("fail:"), "{msg}");
        assert!(
            sink.calls.is_empty(),
            "no SIGSTOP without durable ownership"
        );
    }

    #[test]
    fn a_failed_stop_rolls_the_intent_back() {
        let (frozen, _c, _l, _e) = exec_fixture();
        let mut sink = MockSink::new();
        sink.freeze_ok = false;
        let msg = freeze_process(&started(900_301), &frozen, &mut sink);
        assert!(msg.starts_with("fail:"), "{msg}");
        assert_eq!(frozen.lock().unwrap().count(), 0);
    }

    #[test]
    fn a_successful_stop_leaves_one_owned_entry() {
        let (frozen, _c, _l, _e) = exec_fixture();
        let mut sink = MockSink::new();
        assert_eq!(
            freeze_process(&started(900_302), &frozen, &mut sink),
            "frozen"
        );
        let e = frozen.lock().unwrap().entry(Pid(900_302)).unwrap();
        assert_eq!(e.start, 77);
        assert_eq!(e.meta.owner, crate::executor::registry::Owner::Reactive);
        assert_ne!(e.meta.stop_id, 0);
    }

    #[test]
    fn an_intent_consumed_during_the_stop_is_undone_not_left_unowned() {
        let (frozen, _c, _l, _e) = exec_fixture();
        let mut sink = MockSink::new();
        sink.consume_on_freeze = Some(Arc::clone(&frozen));
        let msg = freeze_process(&started(900_303), &frozen, &mut sink);
        assert!(msg.starts_with("aborted"), "{msg}");
        assert!(sink.names().contains(&"unfreeze"), "stop was undone");
    }

    #[test]
    fn post_freeze_reclaim_is_denied_for_unknown_or_unreadable_membership() {
        for members in [None, Some(vec![std::process::id(), 4_000_000])] {
            let (frozen, checkpointed, log, events) = exec_fixture();
            let me = std::process::id();
            let mut p = make_process(me, "self", 200 * 1024);
            p.cgroup_path = Some("/user.slice/test.scope".to_string());
            let mut sink = MockSink::new();
            sink.members = members;
            execute_plan(
                &[decision(me, "self", Action::Freeze, 80)],
                &[&p],
                &frozen,
                &checkpointed,
                &log,
                &events,
                &mut HashMap::new(),
                &mut sink,
                crate::policy::Mode::Apply,
            );
            assert_eq!(sink.names(), vec!["freeze"]);
            assert!(sink.reclaims.is_empty());
        }
    }
}
