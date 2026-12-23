use mgd_common::logger::{LogAction, Logger};
use mgd_common::types::{Kb, Pid};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::CompiledConfig;
use crate::engine::decision::get_priority;
use crate::monitor::process::Process;
use crate::monitor::psi::PressureLevel;

use super::reclaim_primitive::{ReclaimOutcome, try_reclaim_cgroup};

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
    let mut budget = super::reclaim_primitive::PassBudget::default();
    for p in &targets {
        if !budget.allows() {
            break;
        }
        let reclaim_kb = p.rss_kb.percent_of(50); // reclaim 50% of RSS
        let Some(cgroup) = p.cgroup_path.as_deref() else {
            continue;
        };
        if targeted.contains(cgroup)
            || cfg.protects(&p.name, p.exe_basename.as_deref())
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
        let reclaim_kb = Kb(crate::behavior::budget(
            cfg.behavior.mode,
            cgroup,
            reclaim_kb.bytes(),
            &mut targeted,
        ) / 1024);
        if reclaim_kb.0 == 0 {
            continue;
        }
        if cfg.policy_mode == crate::policy::Mode::Observe {
            targeted.insert(cgroup);
            budget.record(&ReclaimOutcome::Accepted);
            crate::policy::record(
                log,
                p.pid,
                &p.name,
                &format!("memory.reclaim={} cgroup={cgroup}", reclaim_kb.bytes()),
                "Elevated pressure; background priority 50..59",
            );
            continue;
        }
        // One attempt per leaf per pass, recorded before the write so sibling
        // processes cannot repeat an EAGAIN or failed write on the same leaf.
        targeted.insert(cgroup);
        let outcome = try_reclaim_cgroup(cgroup, reclaim_kb.bytes(), "early");
        budget.record(&outcome);
        match outcome {
            ReclaimOutcome::Accepted => {
                mgd_common::sync_print!(
                    "[reclaim] Requested reclaim of {:.0}MB of background PID {} ({})",
                    reclaim_kb.mib(),
                    p.pid,
                    p.name
                );
                log.log(
                    LogAction::EarlyReclaim,
                    p.pid,
                    &p.name,
                    reclaim_kb.mib(),
                    "reclaim request accepted",
                );
            }
            ReclaimOutcome::Skipped
            | ReclaimOutcome::Avoided
            | ReclaimOutcome::Denied
            | ReclaimOutcome::Blocked => {
                // Blocked = EAGAIN (partial or none) — it consumed a slot above.
            }
            ReclaimOutcome::Failed(e) => {
                mgd_common::sync_print!(
                    "[reclaim] Early reclaim failed for PID {} ({}): {}",
                    p.pid,
                    p.name,
                    e
                );
            }
        }
    }
}
