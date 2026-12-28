use mgd_common::logger::Logger;
use mgd_common::types::{Kb, Pid};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::CompiledConfig;
use crate::engine::decision::get_priority;
use crate::monitor::process::Process;
use crate::monitor::psi::PressureLevel;

use super::reclaim_worker::{MAX_PER_PASS, Request, Source, request};

/// CLOCK_BOOTTIME seconds of the last early background process reclaim.
static LAST_EARLY_RECLAIM: AtomicU64 = AtomicU64::new(0);

pub(super) fn gate_state() -> u64 {
    LAST_EARLY_RECLAIM.load(Ordering::Relaxed)
}

pub(crate) fn check_early_process_reclaim(
    level: &PressureLevel,
    plan_procs: &[&Process],
    active_pid: Option<Pid>,
    log: &Logger,
    cfg: &CompiledConfig,
) {
    if *level != PressureLevel::Elevated {
        return;
    }

    let now = mgd_common::util::boottime_secs();
    let last = LAST_EARLY_RECLAIM.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < 30 {
        return; // 30s cooldown
    }
    if cfg.policy_mode == crate::policy::Mode::Apply {
        LAST_EARLY_RECLAIM.store(now, Ordering::Relaxed);
    }

    let mut targets: Vec<&Process> = plan_procs
        .iter()
        .filter(|p| {
            p.rss_kb > Kb(20_000)
                && Some(p.pid) != active_pid
                && !crate::app_recovery::is_fg_member(p.pid, p.start)
                && {
                    let prio = get_priority(&p.name, p.exe_basename.as_deref(), cfg);
                    (50..60).contains(&prio)
                }
        })
        .copied()
        .collect();

    // Sort by RSS descending to target the largest background processes first
    targets.sort_by_key(|p| std::cmp::Reverse(p.rss_kb));

    let mut targeted = std::collections::HashSet::new();
    let mut sent = 0;
    for p in &targets {
        if sent >= MAX_PER_PASS {
            break;
        }
        let reclaim_kb = p.rss_kb.percent_of(50); // reclaim 50% of RSS
        let Some(cgroup) = p.cgroup_path.as_deref() else {
            continue;
        };
        if targeted.contains(cgroup)
            || cfg.protects_proc(p)
            || crate::behavior::denied::check(cgroup) == crate::behavior::denied::Verdict::Avoid
            || !super::cgroup_guard::leaf_members_allow(
                cfg,
                cgroup,
                plan_procs.iter().copied(),
                active_pid,
                crate::executor::cgroup_members(cgroup),
            )
        {
            continue;
        }
        let (bytes, advice) =
            crate::behavior::budget(cfg.behavior.mode, cgroup, reclaim_kb.bytes(), &mut targeted);
        let reclaim_kb = Kb(bytes / 1024);
        if reclaim_kb.0 == 0 {
            continue;
        }
        if cfg.policy_mode == crate::policy::Mode::Observe {
            targeted.insert(cgroup);
            sent += 1;
            crate::policy::record(
                log,
                p.pid,
                &p.name,
                &format!("memory.reclaim={} cgroup={cgroup}", reclaim_kb.bytes()),
                "Elevated pressure; background priority 50..59",
            );
            continue;
        }
        // One request per leaf per pass.
        targeted.insert(cgroup);
        let queued = request(Request {
            pid: p.pid,
            start: p.start,
            name: p.name.clone(),
            cgroup: cgroup.to_owned(),
            bytes: reclaim_kb.bytes(),
            source: Source::Early,
            advice,
        });
        if queued.unwrap_or(false) {
            sent += 1;
        }
    }
}
