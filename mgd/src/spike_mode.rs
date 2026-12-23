use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use mgd_common::types::{Kb, Pid};
use regex::Regex;

use crate::monitor::process::Process;

#[derive(Debug, Clone, PartialEq)]
pub enum SpikePhase {
    Observing,
    Tracking,
}

#[derive(Debug)]
pub struct SpikeVictim {
    pub pid: Pid,
    pub name: String,
    pub start_time: u64,
    pub frozen_for_spike_pid: Pid,
    pub frozen_at: Instant,
}

#[derive(Debug)]
pub enum SpikeDecision {
    FreezeForHeadroom { needed: Kb },
    ThrottleSpike { spike_pid: Pid, cgroup_path: String },
    RestoreThrottle { spike_pid: Pid, cgroup_path: String },
    ReleaseVictims { victims: Vec<SpikeVictim> },
}

pub struct SpikeSnapshot {
    pub active: Vec<(Pid, String, SpikePhase, Kb, usize, bool)>,
    pub victims: Vec<(Pid, String, Pid)>,
}

// ── Internal types ────────────────────────────────────────────────────────────

struct RssSample {
    rss: Kb,
    taken_at: Instant,
}

struct SpikeState {
    pid: Pid,
    name: String,
    phase: SpikePhase,
    samples: VecDeque<RssSample>,
    initial_rss: Kb,
    rss_max: Kb,
    has_peaked: bool,
    has_oscillated: bool,
    cpu_throttled: bool,
    /// The cgroup whose CPU weight this state actually lowered (the process may
    /// move to another cgroup afterwards; the restore must target this one).
    throttled_cgroup: Option<String>,
    idle_ticks: u32,
    cgroup_path: Option<String>,
    #[allow(dead_code)] // read in test assertions
    force_included: bool,
}

impl SpikeState {
    fn new(
        pid: Pid,
        name: String,
        baseline: Kb,
        cgroup_path: Option<String>,
        force_included: bool,
    ) -> Self {
        SpikeState {
            pid,
            name,
            phase: SpikePhase::Observing,
            samples: VecDeque::new(),
            initial_rss: baseline,
            rss_max: baseline,
            has_peaked: false,
            has_oscillated: false,
            cpu_throttled: false,
            throttled_cgroup: None,
            idle_ticks: 0,
            cgroup_path,
            force_included,
        }
    }
}

// ── Params — borrowed view of the `[spike_mode]` config fields ────────────────

pub(crate) struct Params<'a> {
    pub window_sec: u64,
    pub min_rss: Kb,
    pub growth_threshold: Kb,
    pub majflt_threshold: u64,
    pub oscillation_drop_factor: f64,
    pub min_samples: usize,
    pub headroom_factor: f64,
    pub cpu_threshold_pct: f32,
    pub idle_cpu_threshold_pct: f32,
    pub idle_rss_delta: Kb,
    pub idle_ticks_required: u32,
    pub include: Vec<&'a Regex>,
    pub exclude: Vec<&'a Regex>,
    /// Processes that must never be CPU-throttled (protected, critical priority,
    /// or matching `throttle_exclude`) — the same rules the regular throttle uses.
    pub no_throttle: HashSet<Pid>,
}

impl<'a> Params<'a> {
    pub(crate) fn from_config(cfg: &'a crate::config::CompiledConfig) -> Params<'a> {
        Params {
            window_sec: cfg.spike_window_sec,
            min_rss: Kb(cfg.spike_min_rss_kb),
            growth_threshold: Kb(cfg.spike_growth_threshold_kb),
            majflt_threshold: cfg.spike_majflt_threshold,
            oscillation_drop_factor: cfg.spike_oscillation_drop_factor,
            min_samples: cfg.spike_min_samples,
            headroom_factor: cfg.spike_headroom_factor,
            cpu_threshold_pct: cfg.spike_cpu_threshold_pct,
            idle_cpu_threshold_pct: cfg.spike_idle_cpu_threshold_pct,
            idle_rss_delta: Kb(cfg.spike_idle_rss_delta_kb),
            idle_ticks_required: cfg.spike_idle_ticks_required,
            include: cfg.spike_include.iter().collect(),
            exclude: cfg.spike_exclude.iter().collect(),
            no_throttle: HashSet::new(),
        }
    }
}

#[cfg(test)]
impl<'a> Params<'a> {
    pub(crate) fn default_test() -> Params<'static> {
        Params {
            window_sec: 120,
            min_rss: Kb(524_288),
            growth_threshold: Kb(102_400),
            majflt_threshold: 500,
            oscillation_drop_factor: 0.90,
            min_samples: 6,
            headroom_factor: 1.25,
            cpu_threshold_pct: 80.0,
            idle_cpu_threshold_pct: 3.0,
            idle_rss_delta: Kb(20_000),
            idle_ticks_required: 10,
            include: vec![],
            exclude: vec![],
            no_throttle: HashSet::new(),
        }
    }
}

// ── Persistence helpers ───────────────────────────────────────────────────────

fn state_dir() -> PathBuf {
    mgd_common::util::home_dir().join(".local/share/mgd/state")
}

// ── SpikeTracker ──────────────────────────────────────────────────────────────

/// All state is owned by the evictor thread. No Arc/Mutex needed.
pub struct SpikeTracker {
    spikes: HashMap<Pid, SpikeState>,
    victims: HashMap<Pid, SpikeVictim>,
    victim_cooldowns: HashMap<Pid, Instant>,
    /// CPU-weight restores owed by candidates that exited while throttled.
    pending_restores: Vec<String>,
    prev_rss: HashMap<Pid, Kb>,     // for growth-signal on new candidates
    prev_majflt: HashMap<Pid, u64>, // for majflt-signal on new candidates
    // scratch buffers — cleared and reused every cycle
    scratch_live: HashSet<Pid>,
    scratch_rss_d: HashMap<Pid, Kb>,
    scratch_majflt_d: HashMap<Pid, u64>,
}

/// Victims the previous run left stopped and this run could not resume yet.
static STARTUP_UNRESOLVED: std::sync::LazyLock<std::sync::Mutex<Vec<SpikeVictim>>> =
    std::sync::LazyLock::new(Default::default);

impl SpikeTracker {
    pub fn new() -> Self {
        SpikeTracker {
            spikes: HashMap::new(),
            victims: HashMap::new(),
            victim_cooldowns: HashMap::new(),
            pending_restores: Vec::new(),
            prev_rss: HashMap::new(),
            prev_majflt: HashMap::new(),
            scratch_live: HashSet::new(),
            scratch_rss_d: HashMap::new(),
            scratch_majflt_d: HashMap::new(),
        }
    }

    pub(crate) fn update(
        &mut self,
        procs: &[Process],
        available: Kb,
        p: &Params,
    ) -> Vec<SpikeDecision> {
        let now = Instant::now();
        let window = Duration::from_secs(p.window_sec);

        self.scratch_live.clear();
        self.scratch_live.extend(procs.iter().map(|pr| pr.pid));

        // ── Step 0: Compute per-PID deltas BEFORE updating caches ────────────
        // Deltas are used in steps 1 and 2; caches must not be updated yet.
        self.scratch_rss_d.clear();
        for pr in procs {
            let prev = self.prev_rss.get(&pr.pid).copied().unwrap_or(pr.rss_kb);
            self.scratch_rss_d
                .insert(pr.pid, pr.rss_kb.saturating_sub(prev));
        }

        self.scratch_majflt_d.clear();
        for pr in procs {
            let prev = self.prev_majflt.get(&pr.pid).copied().unwrap_or(pr.majflt);
            self.scratch_majflt_d
                .insert(pr.pid, pr.majflt.saturating_sub(prev));
        }

        // ── Step 1: Register new candidates ──────────────────────────────────
        for proc in procs {
            use std::collections::hash_map::Entry;
            let slot = match self.spikes.entry(proc.pid) {
                Entry::Occupied(_) => continue,
                Entry::Vacant(v) => v,
            };
            if p.exclude.iter().any(|re| {
                mgd_common::settings::matches_process(re, &proc.name, proc.exe_basename.as_deref())
            }) {
                continue;
            }
            let force_included = p.include.iter().any(|re| {
                mgd_common::settings::matches_process(re, &proc.name, proc.exe_basename.as_deref())
            });
            let growth_signal =
                self.scratch_rss_d.get(&proc.pid).copied().unwrap_or(Kb(0)) > p.growth_threshold;
            let majflt_signal =
                self.scratch_majflt_d.get(&proc.pid).copied().unwrap_or(0) > p.majflt_threshold;
            let is_behavioral = proc.rss_kb >= p.min_rss && (growth_signal || majflt_signal);

            if force_included || is_behavioral {
                mgd_common::sync_print!(
                    "[spike] tracking new candidate: {} (PID {}, rss={:.0}MB, force={})",
                    proc.name,
                    proc.pid,
                    proc.rss_kb.mib(),
                    force_included
                );
                // Use prev_rss as baseline so a process detected at its peak
                // (large delta triggers registration) can still satisfy has_peaked.
                let baseline = self.prev_rss.get(&proc.pid).copied().unwrap_or(proc.rss_kb);
                slot.insert(SpikeState::new(
                    proc.pid,
                    proc.name.clone(),
                    baseline,
                    proc.cgroup_path.clone(),
                    force_included,
                ));
            }
        }

        let mut just_demoted: Vec<Pid> = Vec::new();
        let mut decisions: Vec<SpikeDecision> = Vec::new();

        // ── Step 2: Update all tracked states ────────────────────────────────
        for proc in procs {
            let Some(state) = self.spikes.get_mut(&proc.pid) else {
                continue;
            };

            state.cgroup_path = proc.cgroup_path.clone();

            // Push new RSS sample
            state.samples.push_back(RssSample {
                rss: proc.rss_kb,
                taken_at: now,
            });

            // Evict samples outside the rolling window
            while state
                .samples
                .front()
                .map(|s| now.duration_since(s.taken_at) > window)
                .unwrap_or(false)
            {
                state.samples.pop_front();
            }

            // Recompute rss_max from the live window
            state.rss_max = state
                .samples
                .iter()
                .map(|s| s.rss)
                .max()
                .unwrap_or(proc.rss_kb);

            // has_peaked: rss_max grew meaningfully above initial RSS
            if !state.has_peaked
                && state.rss_max > state.initial_rss.saturating_add(p.growth_threshold)
            {
                state.has_peaked = true;
                mgd_common::sync_print!(
                    "[spike] {} (PID {}) peaked at {:.0}MB",
                    state.name,
                    state.pid,
                    state.rss_max.mib()
                );
            }

            // has_oscillated: current RSS dropped ≥(1-drop_factor) from the peak
            if state.has_peaked && !state.has_oscillated {
                let valley_floor = Kb((state.rss_max.0 as f64 * p.oscillation_drop_factor) as u64);
                if proc.rss_kb < valley_floor {
                    state.has_oscillated = true;
                    mgd_common::sync_print!(
                        "[spike] {} (PID {}) oscillated: peak={:.0}MB valley={:.0}MB",
                        state.name,
                        state.pid,
                        state.rss_max.mib(),
                        proc.rss_kb.mib()
                    );
                }
            }

            // Phase transition: Observing → Tracking
            if state.phase == SpikePhase::Observing
                && state.has_peaked
                && state.has_oscillated
                && state.samples.len() >= p.min_samples
            {
                state.phase = SpikePhase::Tracking;
                state.idle_ticks = 0;
                mgd_common::sync_print!(
                    "[spike] {} (PID {}) → Tracking (rss_max={:.0}MB, {} samples)",
                    state.name,
                    state.pid,
                    state.rss_max.mib(),
                    state.samples.len()
                );
            } else if state.phase == SpikePhase::Tracking {
                let rss_delta = self.scratch_rss_d.get(&proc.pid).copied().unwrap_or(Kb(0));
                let is_idle_tick =
                    proc.cpu_pct < p.idle_cpu_threshold_pct && rss_delta < p.idle_rss_delta;
                if is_idle_tick {
                    state.idle_ticks += 1;
                    if state.idle_ticks >= p.idle_ticks_required {
                        state.phase = SpikePhase::Observing;
                        state.has_peaked = false;
                        state.has_oscillated = false;
                        state.idle_ticks = 0;
                        state.samples.clear();
                        state.initial_rss = proc.rss_kb;
                        state.rss_max = proc.rss_kb;
                        if state.cpu_throttled {
                            state.cpu_throttled = false;
                            if let Some(cg) = state.throttled_cgroup.take() {
                                decisions.push(SpikeDecision::RestoreThrottle {
                                    spike_pid: state.pid,
                                    cgroup_path: cg,
                                });
                            }
                        }
                        mgd_common::sync_print!(
                            "[spike] {} (PID {}) idle for {} ticks → demoted to Observing",
                            state.name,
                            state.pid,
                            p.idle_ticks_required
                        );
                        just_demoted.push(proc.pid);
                    }
                } else {
                    state.idle_ticks = 0;
                }
            }
        }

        // ── Step 3: Advance caches for ALL live procs ─────────────────────────
        // Done AFTER steps 1 and 2 so deltas computed in step 0 are valid.
        for proc in procs {
            self.prev_rss.insert(proc.pid, proc.rss_kb);
            self.prev_majflt.insert(proc.pid, proc.majflt);
        }
        self.prev_rss
            .retain(|pid, _| self.scratch_live.contains(pid));
        self.prev_majflt
            .retain(|pid, _| self.scratch_live.contains(pid));
        // ponytail: fixed 1h prune bound; must exceed any configured max_victim_freeze_sec.
        self.victim_cooldowns
            .retain(|_, t| t.elapsed().as_secs() < 3600);

        // ── Step 4: Collect decisions — RAM first, CPU after ─────────────────

        if !just_demoted.is_empty() {
            let released = self.drain_if_none_tracking();
            if !released.is_empty() {
                decisions.push(SpikeDecision::ReleaseVictims { victims: released });
            }
        }

        // RAM check: required headroom = remaining growth to peak across Tracking
        // states. `available` already excludes the spike's current RSS, so reserving
        // full rss_max double-counts it (a 4 GB IDE sitting at 4 GB demanded 5 GB free).
        let tracking: Vec<&SpikeState> = self
            .spikes
            .values()
            .filter(|s| s.phase == SpikePhase::Tracking)
            .collect();
        let growth: Kb = tracking
            .iter()
            .map(|s| {
                s.rss_max
                    .saturating_sub(s.samples.back().map_or(Kb(0), |x| x.rss))
            })
            .sum();
        if !tracking.is_empty() {
            let required = Kb((growth.0 as f64 * p.headroom_factor) as u64);
            if available < required {
                decisions.push(SpikeDecision::FreezeForHeadroom {
                    needed: required.saturating_sub(available),
                });
            }
        }

        // CPU check: per Tracking state; skip foreground PID to avoid user-visible lag
        let foreground_pid = crate::plugin_server::get_active_foreground_pid();
        for proc in procs {
            let Some(state) = self.spikes.get_mut(&proc.pid) else {
                continue;
            };
            if state.phase != SpikePhase::Tracking {
                continue;
            }
            // Foreground, protected, critical or excluded processes are never
            // throttled — and one that BECAME foreground (or moved cgroups, or cooled
            // down) while throttled gets its original weight back first.
            let denied = foreground_pid == Some(proc.pid) || p.no_throttle.contains(&proc.pid);
            if state.cpu_throttled {
                let moved = state.throttled_cgroup.as_deref() != state.cgroup_path.as_deref();
                if denied || moved || proc.cpu_pct < p.cpu_threshold_pct {
                    state.cpu_throttled = false;
                    if let Some(cg) = state.throttled_cgroup.take() {
                        decisions.push(SpikeDecision::RestoreThrottle {
                            spike_pid: proc.pid,
                            cgroup_path: cg,
                        });
                    }
                }
            }
            if denied {
                continue;
            }

            let Some(cg) = state.cgroup_path.as_deref() else {
                continue;
            };

            if proc.cpu_pct >= p.cpu_threshold_pct && !state.cpu_throttled {
                state.cpu_throttled = true;
                state.throttled_cgroup = Some(cg.to_owned());
                decisions.push(SpikeDecision::ThrottleSpike {
                    spike_pid: proc.pid,
                    cgroup_path: cg.to_owned(),
                });
            }
        }

        decisions
    }

    pub fn on_spike_exit(&mut self, spike_pid: Pid) -> Vec<SpikeVictim> {
        // Exiting while throttled must not strand the lowered weight on a cgroup
        // that other processes may still use.
        if let Some(state) = self.spikes.remove(&spike_pid)
            && state.cpu_throttled
            && let Some(cg) = state.throttled_cgroup
        {
            self.pending_restores.push(cg);
        }
        self.prev_rss.remove(&spike_pid);
        self.prev_majflt.remove(&spike_pid);
        self.drain_if_none_tracking()
    }

    /// Victims are frozen for the headroom *sum* of all Tracking spikes, not for
    /// one initiator (`frozen_for_spike_pid` is informational only). So they are
    /// held while any spike is still Tracking and released together once none is.
    /// Releasing per-initiator freed headroom another live spike still counted on,
    /// and the next cycle froze a fresh batch (churn).
    fn drain_if_none_tracking(&mut self) -> Vec<SpikeVictim> {
        if self.victims.is_empty()
            || self
                .spikes
                .values()
                .any(|s| s.phase == SpikePhase::Tracking)
        {
            return vec![];
        }
        let victims: Vec<SpikeVictim> = self.victims.drain().map(|(_, v)| v).collect();
        self.persist_victims();
        victims
    }

    pub fn spike_pids(&self) -> HashSet<Pid> {
        self.spikes.keys().copied().collect()
    }

    /// PIDs shielded from the reactive evictor. Only spikes that qualified as
    /// oscillating (Tracking) are shielded — newly observed, never-oscillating and
    /// demoted candidates are ordinary processes — and nothing is shielded during
    /// Emergency, when sacrificing unrelated processes instead is the worse option.
    pub fn eviction_shield(&self, emergency: bool) -> HashSet<Pid> {
        if emergency {
            return HashSet::new();
        }
        self.spikes
            .values()
            .filter(|s| s.phase == SpikePhase::Tracking)
            .map(|s| s.pid)
            .collect()
    }

    /// Spike mode was disabled: drop every candidate. Returns the cgroups whose
    /// CPU weight this tracker had lowered so the caller can restore them.
    /// Frozen victims are released by the normal orphan path (no spike remains).
    pub fn deactivate(&mut self) -> Vec<String> {
        let throttled = self.throttled_cgroup_paths();
        self.spikes.clear();
        self.prev_rss.clear();
        self.prev_majflt.clear();
        throttled
    }

    pub fn victim_pids(&self) -> HashSet<Pid> {
        self.victims.keys().copied().collect()
    }

    /// Drop a write-ahead record whose stop never happened (the exact generation).
    pub fn forget_victim(&mut self, pid: Pid, start_time: u64) {
        if self
            .victims
            .get(&pid)
            .is_some_and(|v| v.start_time == start_time)
        {
            self.victims.remove(&pid);
            self.persist_victims();
        }
    }

    pub fn record_victim_frozen(&mut self, v: SpikeVictim) {
        self.victims.insert(v.pid, v);
        self.persist_victims();
    }

    fn persist_victims(&self) {
        if cfg!(test) || crate::policy::observing() {
            return;
        }
        let dir = state_dir();
        let _ = fs::create_dir_all(&dir);
        let entries: Vec<serde_json::Value> = self
            .victims
            .values()
            .map(|v| {
                serde_json::json!({
                    "pid":        v.pid,
                    "name":       v.name,
                    "start_time": v.start_time,
                })
            })
            .collect();
        if let Ok(json) = serde_json::to_string(&entries) {
            let _ = mgd_common::util::write_file_atomic(&dir.join("spike_victims.json"), &json);
        }
    }

    /// Load any victims persisted by a previous daemon run and unfreeze them.
    /// Called once at startup, before the evictor thread starts.
    pub fn load_and_unfreeze_victims() {
        Self::recover_victims_from(&state_dir().join("spike_victims.json"));
    }

    fn recover_victims_from(path: &std::path::Path) {
        if crate::policy::observing() {
            return;
        }
        let left = Self::recover_victims_with(path, |pid, start| {
            crate::executor::freezer::unfreeze_checked(pid, start).success
        });
        // Entries that could not be resumed stay owned: the tracker adopts them so
        // they are retried, remain visible to recovery and are never rewritten away.
        *STARTUP_UNRESOLVED.lock().unwrap_or_else(|e| e.into_inner()) = left;
    }

    /// Take over victims a previous run could not resume (see `recover_victims_from`).
    pub fn adopt_startup_unresolved(&mut self) {
        let left =
            std::mem::take(&mut *STARTUP_UNRESOLVED.lock().unwrap_or_else(|e| e.into_inner()));
        for v in left {
            self.victims.entry(v.pid).or_insert(v);
        }
    }

    /// `resume` returns true once the process is verifiably running again, gone,
    /// or replaced.
    fn recover_victims_with(
        path: &std::path::Path,
        resume: impl Fn(Pid, u64) -> bool,
    ) -> Vec<SpikeVictim> {
        let Ok(data) = fs::read_to_string(path) else {
            return Vec::new();
        };
        // An unparseable file is evidence, not garbage: keep it for manual recovery.
        let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(&data) else {
            let aside = path.with_extension(format!(
                "corrupt-{}",
                mgd_common::util::unix_timestamp_secs()
            ));
            mgd_common::sync_eprint!(
                "[spike] victim file unreadable; preserved as {aside:?} ({:?})",
                fs::rename(path, &aside)
            );
            return Vec::new();
        };
        // Only entries whose process was verifiably resumed (or is verifiably gone
        // or replaced) leave the file; the rest survive for the next attempt.
        let mut unresolved: Vec<&serde_json::Value> = Vec::new();
        let mut adoptable: Vec<SpikeVictim> = Vec::new();
        for e in &entries {
            let (Some(pid), Some(start_time)) = (
                e["pid"]
                    .as_u64()
                    .filter(|p| *p > 0 && *p <= u32::MAX as u64),
                e["start_time"].as_u64(),
            ) else {
                unresolved.push(e); // malformed entry: keep, never silently drop
                continue;
            };
            let pid = Pid(pid as u32);
            let name = e["name"].as_str().unwrap_or("?");
            if resume(pid, start_time) {
                mgd_common::sync_print!(
                    "[spike] Recovered victim {} (PID {}) after daemon restart",
                    name,
                    pid
                );
            } else {
                unresolved.push(e);
                adoptable.push(SpikeVictim {
                    pid,
                    name: name.to_string(),
                    start_time,
                    frozen_for_spike_pid: Pid::NONE,
                    frozen_at: Instant::now(),
                });
            }
        }
        if unresolved.is_empty() {
            let _ = fs::remove_file(path);
        } else if let Ok(json) = serde_json::to_string(&unresolved) {
            let _ = mgd_common::util::write_file_atomic(path, &json);
        }
        adoptable
    }

    /// Release victims left behind with no Tracking spike (orphaned victims).
    /// Called every cycle so orphans don't wait for the next spike exit event.
    pub fn drain_orphaned_victims(&mut self) -> Vec<SpikeVictim> {
        self.drain_if_none_tracking()
    }

    /// Release victims frozen beyond `max_secs`. Returns drained victims for caller to unfreeze.
    pub fn drain_timed_out_victims(&mut self, max_secs: u64) -> Vec<SpikeVictim> {
        if max_secs == 0 {
            return vec![];
        }
        let now = Instant::now();
        let timed_out: Vec<Pid> = self
            .victims
            .values()
            .filter(|v| v.frozen_at.elapsed().as_secs() >= max_secs)
            .map(|v| v.pid)
            .collect();
        if timed_out.is_empty() {
            return vec![];
        }
        let victims: Vec<SpikeVictim> = timed_out
            .iter()
            .filter_map(|pid| self.victims.remove(pid))
            .collect();
        for v in &victims {
            self.victim_cooldowns.insert(v.pid, now);
        }
        self.persist_victims();
        victims
    }

    /// Release specific victims on manual request (`mgctl unfreeze`), regardless
    /// of timeout or spike-exit state. Returns drained victims for caller to unfreeze.
    pub fn release_requested(&mut self, pids: &[Pid]) -> Vec<SpikeVictim> {
        let victims: Vec<SpikeVictim> = pids
            .iter()
            .filter_map(|pid| self.victims.remove(pid))
            .collect();
        if victims.is_empty() {
            return victims;
        }
        let now = Instant::now();
        for v in &victims {
            self.victim_cooldowns.insert(v.pid, now);
        }
        self.persist_victims();
        victims
    }

    pub fn is_victim_cooldown(&self, pid: Pid, cooldown_sec: u64) -> bool {
        self.victim_cooldowns
            .get(&pid)
            .map(|t| t.elapsed().as_secs() < cooldown_sec)
            .unwrap_or(false)
    }

    /// Cgroup paths of spike processes currently CPU-throttled by spike mode.
    pub fn throttled_cgroup_paths(&self) -> Vec<String> {
        self.spikes
            .values()
            .filter(|s| s.cpu_throttled)
            .filter_map(|s| s.throttled_cgroup.clone())
            .collect()
    }

    /// CPU-weight restores owed by candidates that exited while throttled.
    pub fn take_pending_restores(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_restores)
    }

    /// The executor could not apply (or refused) a throttle: forget it, so the
    /// tracker neither believes it is throttled nor later "restores" it.
    pub fn mark_throttle_failed(&mut self, pid: Pid) {
        if let Some(state) = self.spikes.get_mut(&pid) {
            state.cpu_throttled = false;
            state.throttled_cgroup = None;
        }
    }

    pub fn all_victims(&self) -> impl Iterator<Item = &SpikeVictim> {
        self.victims.values()
    }

    pub fn snapshot(&self) -> SpikeSnapshot {
        SpikeSnapshot {
            active: self
                .spikes
                .values()
                .map(|s| {
                    (
                        s.pid,
                        s.name.clone(),
                        s.phase.clone(),
                        s.rss_max,
                        s.samples.len(),
                        s.cpu_throttled,
                    )
                })
                .collect(),
            victims: self
                .victims
                .values()
                .map(|v| (v.pid, v.name.clone(), v.frozen_for_spike_pid))
                .collect(),
        }
    }
}

// ── Helper for tests ──────────────────────────────────────────────────────────

#[cfg(test)]
fn make_process(pid: u32, name: &str, rss_kb: u64, cpu_pct: f32, majflt: u64) -> Process {
    Process {
        pid: Pid(pid),
        name: name.to_string(),
        exe_basename: None,
        rss_kb: Kb(rss_kb),
        swap_kb: Kb(0),
        oom_score: 0,
        cgroup_path: Some(format!("/user.slice/app-{pid}.scope")),
        cpu_pct,
        majflt,
        start: None,
        cmdline: String::new(),
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_preserves_previous_spike_victim_file() {
        let dir = crate::test_support::TestDir::new();
        let path = dir.0.join("spike_victims.json");
        let data = r#"[{"pid":900100,"name":"fixture","start_time":123}]"#;
        fs::write(&path, data).unwrap();
        SpikeTracker::recover_victims_from(&path);
        assert_eq!(fs::read_to_string(&path).unwrap(), data);
    }

    fn p() -> Params<'static> {
        Params::default_test()
    }

    fn p_fast() -> Params<'static> {
        Params {
            min_samples: 1,
            window_sec: 10,
            min_rss: Kb(0),
            growth_threshold: Kb(100_000),
            ..Params::default_test()
        }
    }

    /// Drive a tracker through N RSS values for one PID, returns tracker.
    fn feed(pid: u32, name: &str, rss_vals: &[u64], params: &Params) -> SpikeTracker {
        let mut t = SpikeTracker::new();
        for &rss in rss_vals {
            t.update(
                &[make_process(pid, name, rss, 0.0, 0)],
                Kb(u64::MAX),
                params,
            );
        }
        t
    }

    fn make_state_tracking(pid: u32, name: &str, rss_max_kb: u64) -> SpikeState {
        SpikeState {
            pid: Pid(pid),
            name: name.to_string(),
            phase: SpikePhase::Tracking,
            // seed peak sample so rss_max survives the window recompute
            samples: VecDeque::from([RssSample {
                rss: Kb(rss_max_kb),
                taken_at: Instant::now(),
            }]),
            initial_rss: Kb(0),
            rss_max: Kb(rss_max_kb),
            has_peaked: true,
            has_oscillated: true,
            cpu_throttled: false,
            throttled_cgroup: None,
            idle_ticks: 0,
            cgroup_path: Some(format!("/user.slice/app-{pid}.scope")),
            force_included: false,
        }
    }

    fn make_victim(pid: u32, name: &str, for_spike: u32) -> SpikeVictim {
        SpikeVictim {
            pid: Pid(pid),
            name: name.to_string(),
            start_time: 0,
            frozen_for_spike_pid: Pid(for_spike),
            frozen_at: Instant::now(),
        }
    }

    // T1 ─ window eviction drops old samples
    #[test]
    fn t1_window_eviction() {
        let params = Params {
            window_sec: 0,
            min_rss: Kb(0),
            growth_threshold: Kb(0),
            min_samples: 1,
            ..p()
        };
        let mut t = feed(1, "blender", &[600_000], &params);
        t.update(
            &[make_process(1, "blender", 700_000, 0.0, 0)],
            Kb(u64::MAX),
            &params,
        );
        let s = t.spikes.get(&Pid(1)).unwrap();
        assert_eq!(s.samples.len(), 1);
        assert_eq!(s.samples[0].rss, Kb(700_000));
    }

    // T2 ─ rss_max recomputed correctly after eviction
    // Direct insertion avoids behavioral detection (shrinking process has delta=0).
    #[test]
    fn t2_rss_max_after_eviction() {
        let params = Params {
            window_sec: 0,
            ..p()
        };
        let mut t = SpikeTracker::new();
        t.spikes
            .insert(Pid(1), make_state_tracking(1, "blender", 0));
        // Push peak sample; window_sec=0 means it evicts as soon as time advances.
        t.update(
            &[make_process(1, "blender", 2_000_000, 0.0, 0)],
            Kb(u64::MAX),
            &params,
        );
        // Next cycle: old sample evicted, rss_max recalculated from surviving samples.
        t.update(
            &[make_process(1, "blender", 800_000, 0.0, 0)],
            Kb(u64::MAX),
            &params,
        );
        assert_eq!(t.spikes.get(&Pid(1)).unwrap().rss_max, Kb(800_000));
    }

    // T3 ─ FreezeForHeadroom when available < (rss_max - rss_now) * factor
    #[test]
    fn t3_freeze_headroom_when_insufficient() {
        // peak 4.2 GB, valley 3.5 GB (>10% drop) → Tracking; growth to peak = 700 MB
        let mut t = feed(1, "cargo", &[500_000, 4_200_000, 3_500_000], &p_fast());
        assert_eq!(t.spikes.get(&Pid(1)).unwrap().phase, SpikePhase::Tracking);
        let d = t.update(
            &[make_process(1, "cargo", 3_500_000, 0.0, 0)],
            Kb(500_000),
            &p_fast(),
        );
        assert!(
            d.iter()
                .any(|x| matches!(x, SpikeDecision::FreezeForHeadroom { .. }))
        );
    }

    // T3b ─ spike sitting near its peak needs no headroom (CLion regression:
    // 4 GB IDE at 4 GB with 5.4 GB free froze Firefox under the old rss_max formula)
    #[test]
    fn t3b_no_freeze_when_spike_near_peak() {
        let mut t = feed(1, "cargo", &[500_000, 4_200_000, 3_500_000], &p_fast());
        let d = t.update(
            &[make_process(1, "cargo", 4_150_000, 0.0, 0)],
            Kb(1_000_000),
            &p_fast(),
        );
        assert!(
            !d.iter()
                .any(|x| matches!(x, SpikeDecision::FreezeForHeadroom { .. }))
        );
    }

    // T4 ─ no freeze when headroom sufficient
    #[test]
    fn t4_no_freeze_when_sufficient() {
        let mut t = feed(1, "cargo", &[500_000, 4_200_000, 3_500_000], &p_fast());
        let rss_max = t.spikes.get(&Pid(1)).unwrap().rss_max;
        let available = Kb((rss_max.0 as f64 * 2.0) as u64);
        let d = t.update(
            &[make_process(1, "cargo", 3_500_000, 0.0, 0)],
            available,
            &p_fast(),
        );
        assert!(
            !d.iter()
                .any(|x| matches!(x, SpikeDecision::FreezeForHeadroom { .. }))
        );
    }

    // T5 ─ ThrottleSpike when cpu >= threshold
    #[test]
    fn t5_throttle_spike_high_cpu() {
        let mut t = feed(1, "blender", &[500_000, 4_200_000, 3_500_000], &p_fast());
        let d = t.update(
            &[make_process(1, "blender", 3_500_000, 90.0, 0)],
            Kb(u64::MAX),
            &p_fast(),
        );
        assert!(
            d.iter()
                .any(|x| matches!(x, SpikeDecision::ThrottleSpike { .. }))
        );
    }

    // T6 ─ RestoreThrottle when CPU drops
    #[test]
    fn t6_restore_throttle_on_cpu_drop() {
        let mut t = feed(1, "blender", &[500_000, 4_200_000, 3_500_000], &p_fast());
        t.update(
            &[make_process(1, "blender", 3_500_000, 90.0, 0)],
            Kb(u64::MAX),
            &p_fast(),
        );
        assert!(t.spikes.get(&Pid(1)).unwrap().cpu_throttled);
        let d = t.update(
            &[make_process(1, "blender", 3_500_000, 10.0, 0)],
            Kb(u64::MAX),
            &p_fast(),
        );
        assert!(
            d.iter()
                .any(|x| matches!(x, SpikeDecision::RestoreThrottle { .. }))
        );
        assert!(!t.spikes.get(&Pid(1)).unwrap().cpu_throttled);
    }

    // T7 ─ no CPU throttle decisions while still Observing
    #[test]
    fn t7_no_cpu_throttle_while_observing() {
        // Only 1 sample with default min_samples=6 → Observing
        let params = Params {
            min_rss: Kb(0),
            cpu_threshold_pct: 80.0,
            ..p()
        };
        let mut t = SpikeTracker::new();
        let d = t.update(
            &[make_process(1, "blender", 600_000, 95.0, 0)],
            Kb(u64::MAX),
            &params,
        );
        assert!(
            !d.iter()
                .any(|x| matches!(x, SpikeDecision::ThrottleSpike { .. }))
        );
    }

    // T8 ─ victims are held while any spike is still Tracking (headroom is a sum
    // across spikes), then released together. Victim 10 is tagged with spike 1
    // but must stay frozen when spike 1 exits, because spike 2 still needs room.
    #[test]
    fn t8_collective_release() {
        let mut t = SpikeTracker::new();
        t.spikes
            .insert(Pid(1), make_state_tracking(1, "gradle", 1_000_000));
        t.spikes
            .insert(Pid(2), make_state_tracking(2, "rustc", 500_000));
        t.victims.insert(Pid(10), make_victim(10, "spotify", 1));
        t.victims.insert(Pid(20), make_victim(20, "discord", 2));

        // spike 1 exits, spike 2 still Tracking: nothing released
        assert!(t.on_spike_exit(Pid(1)).is_empty());
        assert!(
            t.drain_orphaned_victims().is_empty(),
            "tag of exited spike is not an orphan"
        );
        assert_eq!(t.victims.len(), 2);

        // spike 2 demoted to Observing: no Tracking spike left → orphan sweep releases all
        t.spikes.get_mut(&Pid(2)).unwrap().phase = SpikePhase::Observing;
        assert_eq!(t.drain_orphaned_victims().len(), 2);
        assert!(t.victims.is_empty());
    }

    // T9 ─ no action before min_samples reached
    #[test]
    fn t9_no_action_before_min_samples() {
        let params = Params {
            min_rss: Kb(0),
            growth_threshold: Kb(100_000),
            min_samples: 6,
            ..p()
        };
        // 3 samples (< 6): oscillation seen but not enough samples
        let mut t = feed(1, "cargo", &[500_000, 4_200_000, 3_500_000], &params);
        assert_eq!(t.spikes.get(&Pid(1)).unwrap().phase, SpikePhase::Observing);
        let d = t.update(
            &[make_process(1, "cargo", 3_500_000, 0.0, 0)],
            Kb(0),
            &params,
        );
        assert!(d.is_empty());
    }

    // T10 ─ multiple spikes: headroom = sum of remaining growth to peak
    #[test]
    fn t10_multiple_spikes_headroom_sum() {
        let params = Params {
            headroom_factor: 1.0,
            ..p_fast()
        };
        let mut t = SpikeTracker::new();
        // Directly insert two Tracking states with known rss_max
        t.spikes
            .insert(Pid(1), make_state_tracking(1, "cargo", 4_000_000));
        t.spikes
            .insert(Pid(2), make_state_tracking(2, "blender", 3_000_000));
        let procs = vec![
            make_process(1, "cargo", 2_000_000, 0.0, 0),
            make_process(2, "blender", 1_500_000, 0.0, 0),
        ];
        // growth 2_000_000 + 1_500_000 = 3_500_000 > available 3_000_000 → freeze
        // (either spike alone would fit — proves the sum)
        let d = t.update(&procs, Kb(3_000_000), &params);
        assert!(
            d.iter()
                .any(|x| matches!(x, SpikeDecision::FreezeForHeadroom { .. }))
        );
    }

    // T11 ─ monotonic startup stays Observing
    #[test]
    fn t11_monotonic_startup_stays_observing() {
        let params = Params {
            min_rss: Kb(0),
            growth_threshold: Kb(100_000),
            min_samples: 1,
            ..p()
        };
        let t = feed(
            1,
            "idea",
            &[
                1_000_000, 2_000_000, 3_000_000, 4_000_000, 5_000_000, 6_000_000,
            ],
            &params,
        );
        let s = t.spikes.get(&Pid(1)).unwrap();
        assert_eq!(s.phase, SpikePhase::Observing);
        assert!(s.has_peaked);
        assert!(!s.has_oscillated);
    }

    // T12 ─ small wiggle (<10% drop) does NOT promote to Tracking
    #[test]
    fn t12_small_wiggle_not_promoted() {
        let params = Params {
            min_rss: Kb(0),
            growth_threshold: Kb(100_000),
            min_samples: 1,
            oscillation_drop_factor: 0.90,
            ..p()
        };
        // Peak 4.2 GB, then 4.18 GB — only ~0.5% drop
        let t = feed(1, "idea", &[500_000, 4_200_000, 4_180_000], &params);
        let s = t.spikes.get(&Pid(1)).unwrap();
        assert!(s.has_peaked);
        assert!(!s.has_oscillated, "0.5% drop is not a real valley");
        assert_eq!(s.phase, SpikePhase::Observing);
    }

    // T13 ─ genuine peak + ≥10% drop promotes to Tracking
    #[test]
    fn t13_genuine_oscillation_promotes_to_tracking() {
        let params = Params {
            min_rss: Kb(0),
            growth_threshold: Kb(100_000),
            min_samples: 1,
            oscillation_drop_factor: 0.90,
            ..p()
        };
        // Peak 4.2 GB, valley 3.4 GB — ~19% drop
        let t = feed(1, "cargo", &[500_000, 4_200_000, 3_400_000], &params);
        let s = t.spikes.get(&Pid(1)).unwrap();
        assert!(s.has_peaked);
        assert!(s.has_oscillated);
        assert_eq!(s.phase, SpikePhase::Tracking);
    }

    // T14 ─ excluded process never tracked
    #[test]
    fn t14_excluded_never_tracked() {
        let excl = Regex::new("^blender$").unwrap();
        let params = Params {
            min_rss: Kb(0),
            majflt_threshold: 0,
            exclude: vec![&excl],
            ..p()
        };
        let mut t = SpikeTracker::new();
        t.update(
            &[make_process(1, "blender", 10_000_000, 0.0, 9999)],
            Kb(0),
            &params,
        );
        assert!(t.spikes.is_empty());
    }

    // T15 ─ force-include bypasses behavioral gate but still requires oscillation
    #[test]
    fn t15_force_include_still_requires_oscillation() {
        let incl = Regex::new("^plasmashell$").unwrap();
        let params = Params {
            min_rss: Kb(u64::MAX), // would filter it out behaviorally
            min_samples: 1,
            growth_threshold: Kb(100_000),
            oscillation_drop_factor: 0.90,
            include: vec![&incl],
            ..p()
        };
        // Monotonic growth — tracked but stays Observing
        let mut t = feed(1, "plasmashell", &[200_000, 300_000, 400_000], &params);
        let s = t.spikes.get(&Pid(1)).unwrap();
        assert!(s.force_included);
        assert_eq!(s.phase, SpikePhase::Observing);
        // No decisions at Observing
        let d = t.update(
            &[make_process(1, "plasmashell", 400_000, 0.0, 0)],
            Kb(0),
            &params,
        );
        assert!(d.is_empty());
    }

    // T16 ─ needed == exact deficit
    #[test]
    fn t16_needed_kb_equals_deficit() {
        let mut t = feed(1, "cargo", &[500_000, 4_200_000, 3_500_000], &p_fast());
        let rss_max = t.spikes.get(&Pid(1)).unwrap().rss_max;
        let required = Kb(((rss_max.0 - 3_500_000) as f64 * 1.25) as u64);
        let available = required.saturating_sub(Kb(500_000));
        let d = t.update(
            &[make_process(1, "cargo", 3_500_000, 0.0, 0)],
            available,
            &p_fast(),
        );
        let SpikeDecision::FreezeForHeadroom { needed } = d.into_iter().next().unwrap() else {
            panic!("expected FreezeForHeadroom");
        };
        assert_eq!(needed, required.saturating_sub(available));
    }

    // T17 ─ majflt_delta computed from prev cache, not instantaneous value
    #[test]
    fn t17_majflt_delta_from_cache() {
        let params = Params {
            min_rss: Kb(0),
            growth_threshold: Kb(u64::MAX), // disable growth signal
            majflt_threshold: 100,
            min_samples: 1,
            ..p()
        };
        let mut t = SpikeTracker::new();
        // Cycle 1: cumulative majflt=50, no prev → delta=0, below threshold → not tracked
        t.update(
            &[make_process(1, "ld", 600_000, 0.0, 50)],
            Kb(u64::MAX),
            &params,
        );
        assert!(
            t.spikes.is_empty(),
            "delta=0 on first observation, should not track"
        );
        assert_eq!(
            *t.prev_majflt.get(&Pid(1)).unwrap(),
            50,
            "prev_majflt must be updated"
        );

        // Cycle 2: cumulative=250, delta=200 > 100 → should track now
        t.update(
            &[make_process(1, "ld", 600_000, 0.0, 250)],
            Kb(u64::MAX),
            &params,
        );
        assert!(
            !t.spikes.is_empty(),
            "delta=200>100 should trigger tracking"
        );
        assert_eq!(*t.prev_majflt.get(&Pid(1)).unwrap(), 250);
    }

    // T18 ─ idle-demotion transition: peak → oscillate → N idle ticks → back to Observing
    #[test]
    fn t18_idle_demotion_to_observing() {
        let params = Params {
            idle_ticks_required: 3,
            idle_cpu_threshold_pct: 3.0,
            idle_rss_delta: Kb(20_000),
            ..p_fast()
        };
        // Reach Tracking: peak 4.2GB, valley 3.5GB
        let mut t = feed(1, "gradle", &[500_000, 4_200_000, 3_500_000], &params);
        assert_eq!(t.spikes.get(&Pid(1)).unwrap().phase, SpikePhase::Tracking);

        // Tick 1: idle (CPU=0.0%, RSS flat)
        t.update(
            &[make_process(1, "gradle", 3_500_000, 0.0, 0)],
            Kb(u64::MAX),
            &params,
        );
        assert_eq!(t.spikes.get(&Pid(1)).unwrap().phase, SpikePhase::Tracking);
        assert_eq!(t.spikes.get(&Pid(1)).unwrap().idle_ticks, 1);

        // Tick 2: still idle
        t.update(
            &[make_process(1, "gradle", 3_500_000, 0.0, 0)],
            Kb(u64::MAX),
            &params,
        );
        assert_eq!(t.spikes.get(&Pid(1)).unwrap().phase, SpikePhase::Tracking);
        assert_eq!(t.spikes.get(&Pid(1)).unwrap().idle_ticks, 2);

        // Tick 3: idle_ticks reaches 3 → demoted to Observing
        t.update(
            &[make_process(1, "gradle", 3_500_000, 0.0, 0)],
            Kb(u64::MAX),
            &params,
        );
        let s = t.spikes.get(&Pid(1)).unwrap();
        assert_eq!(s.phase, SpikePhase::Observing);
        assert_eq!(s.idle_ticks, 0);
        assert!(!s.has_peaked);
        assert!(!s.has_oscillated);
    }

    // T19 ─ headroom sum excludes demoted spike
    #[test]
    fn t19_headroom_excludes_demoted_spike() {
        let params = Params {
            idle_ticks_required: 2,
            idle_cpu_threshold_pct: 3.0,
            idle_rss_delta: Kb(20_000),
            headroom_factor: 1.25,
            ..p_fast()
        };
        let mut t = SpikeTracker::new();
        t.spikes
            .insert(Pid(1), make_state_tracking(1, "gradle", 4_000_000));
        let available = Kb(300_000); // 300MB < (4GB - 3.5GB) * 1.25 (625MB)

        // Tick 1: idle tick 1 → still Tracking, emits FreezeForHeadroom
        let d = t.update(
            &[make_process(1, "gradle", 3_500_000, 0.0, 0)],
            available,
            &params,
        );
        assert!(
            d.iter()
                .any(|x| matches!(x, SpikeDecision::FreezeForHeadroom { .. }))
        );

        // Tick 2: idle tick 2 → reaches required 2 → demoted to Observing
        let d = t.update(
            &[make_process(1, "gradle", 3_500_000, 0.0, 0)],
            available,
            &params,
        );
        // Demoted: sum_rss_max drops to 0, so NO FreezeForHeadroom should be emitted
        assert!(
            !d.iter()
                .any(|x| matches!(x, SpikeDecision::FreezeForHeadroom { .. }))
        );
        assert_eq!(t.spikes.get(&Pid(1)).unwrap().phase, SpikePhase::Observing);
    }

    // T20 ─ victim release triggered by idle demotion (not just spike exit)
    #[test]
    fn t20_victim_release_on_idle_demotion() {
        let params = Params {
            idle_ticks_required: 2,
            idle_cpu_threshold_pct: 3.0,
            idle_rss_delta: Kb(20_000),
            ..p_fast()
        };
        let mut t = SpikeTracker::new();
        t.spikes
            .insert(Pid(1), make_state_tracking(1, "gradle", 4_000_000));
        t.victims.insert(Pid(10), make_victim(10, "firefox", 1));

        // Tick 1: idle tick 1 → still tracking, victim remains
        let d = t.update(
            &[make_process(1, "gradle", 4_000_000, 0.0, 0)],
            Kb(u64::MAX),
            &params,
        );
        assert!(
            !d.iter()
                .any(|x| matches!(x, SpikeDecision::ReleaseVictims { .. }))
        );
        assert!(t.victims.contains_key(&Pid(10)));

        // Tick 2: idle tick 2 → demoted! ReleaseVictims decision emitted and victim drained
        let d = t.update(
            &[make_process(1, "gradle", 4_000_000, 0.0, 0)],
            Kb(u64::MAX),
            &params,
        );
        let rel = d
            .into_iter()
            .find(|x| matches!(x, SpikeDecision::ReleaseVictims { .. }));
        assert!(rel.is_some(), "expected ReleaseVictims decision");
        if let Some(SpikeDecision::ReleaseVictims { victims }) = rel {
            assert_eq!(victims.len(), 1);
            assert_eq!(victims[0].pid, Pid(10));
        }
        assert!(
            t.victims.is_empty(),
            "victim should be drained from tracker"
        );
    }

    /// D6: a victim whose resume is not confirmed stays on disk; a confirmed one
    /// leaves; a corrupt file is preserved rather than deleted.
    #[test]
    fn startup_recovery_keeps_unresolved_victims_and_corrupt_files() {
        let dir = crate::test_support::TestDir::new();
        let path = dir.0.join("spike_victims.json");
        std::fs::write(
            &path,
            r#"[{"pid":11,"start_time":1,"name":"ok"},{"pid":12,"start_time":2,"name":"stuck"}]"#,
        )
        .unwrap();
        SpikeTracker::recover_victims_with(&path, |pid, _| pid.0 == 11);
        let left = std::fs::read_to_string(&path).unwrap();
        assert!(left.contains("stuck") && !left.contains("\"ok\""), "{left}");
        SpikeTracker::recover_victims_with(&path, |_, _| true);
        assert!(!path.exists(), "fully resolved file is removed");

        std::fs::write(&path, "not json").unwrap();
        SpikeTracker::recover_victims_with(&path, |_, _| true);
        assert!(!path.exists());
        let kept = std::fs::read_dir(&dir.0).unwrap().count();
        assert_eq!(kept, 1, "corrupt file moved aside, not deleted");
    }

    fn state_in(phase: SpikePhase, pid: u32, throttled: bool) -> SpikeState {
        let mut s = SpikeState::new(
            Pid(pid),
            "x".into(),
            Kb(1),
            Some(format!("/cg{pid}")),
            false,
        );
        s.phase = phase;
        s.cpu_throttled = throttled;
        if throttled {
            s.throttled_cgroup = s.cgroup_path.clone();
        }
        s
    }

    /// E4: only qualified (Tracking) spikes are shielded, and not in Emergency.
    #[test]
    fn only_tracking_spikes_are_shielded_and_never_in_emergency() {
        let mut t = SpikeTracker::new();
        t.spikes
            .insert(Pid(1), state_in(SpikePhase::Observing, 1, false));
        t.spikes
            .insert(Pid(2), state_in(SpikePhase::Tracking, 2, false));
        assert_eq!(t.eviction_shield(false), HashSet::from([Pid(2)]));
        assert!(t.eviction_shield(true).is_empty());
        // Victim selection still treats every candidate as off-limits.
        assert_eq!(t.spike_pids().len(), 2);
    }

    /// E4/E5: disabling spike mode drops candidates and reports lowered CPU weights.
    #[test]
    fn deactivation_clears_candidates_and_reports_throttled_cgroups() {
        let mut t = SpikeTracker::new();
        t.spikes
            .insert(Pid(1), state_in(SpikePhase::Tracking, 1, true));
        t.spikes
            .insert(Pid(2), state_in(SpikePhase::Observing, 2, false));
        assert_eq!(t.deactivate(), vec!["/cg1".to_string()]);
        assert!(t.spike_pids().is_empty());
        assert!(t.eviction_shield(false).is_empty());
    }

    fn live(pid: u32, cpu: f32, cgroup: &str) -> Process {
        Process {
            pid: Pid(pid),
            name: "zz-spike".into(),
            exe_basename: None,
            rss_kb: Kb(1_000_000),
            swap_kb: Kb(0),
            oom_score: 0,
            cgroup_path: Some(cgroup.into()),
            cpu_pct: cpu,
            majflt: 0,
            cmdline: String::new(),
            start: Some(1),
        }
    }

    fn throttles(d: &[SpikeDecision], cg: &str) -> bool {
        d.iter().any(
            |x| matches!(x, SpikeDecision::ThrottleSpike { cgroup_path, .. } if cgroup_path == cg),
        )
    }
    fn restores(d: &[SpikeDecision], cg: &str) -> bool {
        d.iter().any(|x| matches!(x, SpikeDecision::RestoreThrottle { cgroup_path, .. } if cgroup_path == cg))
    }

    /// E5: a protected/critical/excluded spike is never throttled; one that was
    /// throttled before it became ineligible gets its weight back.
    #[test]
    fn ineligible_spike_is_not_throttled_and_is_restored() {
        let mut t = SpikeTracker::new();
        t.spikes.insert(
            Pid(4_000_007),
            state_in(SpikePhase::Tracking, 4_000_007, false),
        );
        let cg = "/cg4000007";
        let mut params = Params::default_test();
        let d = t.update(&[live(4_000_007, 95.0, cg)], Kb(10_000_000), &params);
        assert!(throttles(&d, cg));
        params.no_throttle.insert(Pid(4_000_007));
        let d = t.update(&[live(4_000_007, 95.0, cg)], Kb(10_000_000), &params);
        assert!(restores(&d, cg) && !throttles(&d, cg));
        assert!(t.throttled_cgroup_paths().is_empty());
        let d = t.update(&[live(4_000_007, 95.0, cg)], Kb(10_000_000), &params);
        assert!(!throttles(&d, cg), "stays untouched while ineligible");
    }

    /// E5: moving to another cgroup restores the one actually throttled; exiting
    /// while throttled leaves a restore owed; a failed apply is forgotten.
    #[test]
    fn a_write_ahead_victim_is_forgotten_only_for_its_exact_generation() {
        let mut t = SpikeTracker::new();
        let v = make_victim(500, "wa", 1);
        let start = v.start_time;
        t.record_victim_frozen(v);
        t.forget_victim(Pid(500), start + 1);
        assert_eq!(t.all_victims().count(), 1, "different generation untouched");
        t.forget_victim(Pid(500), start);
        assert_eq!(t.all_victims().count(), 0);
    }

    #[test]
    fn throttle_follows_the_cgroup_it_changed() {
        let mut t = SpikeTracker::new();
        let pid = 4_000_008;
        t.spikes
            .insert(Pid(pid), state_in(SpikePhase::Tracking, pid, false));
        let params = Params::default_test();
        let d = t.update(&[live(pid, 95.0, "/cgA")], Kb(10_000_000), &params);
        assert!(throttles(&d, "/cgA"));
        let d = t.update(&[live(pid, 95.0, "/cgB")], Kb(10_000_000), &params);
        assert!(restores(&d, "/cgA") && throttles(&d, "/cgB"));
        t.on_spike_exit(Pid(pid));
        assert_eq!(t.take_pending_restores(), vec!["/cgB".to_string()]);

        let mut t = SpikeTracker::new();
        t.spikes
            .insert(Pid(pid), state_in(SpikePhase::Tracking, pid, false));
        let d = t.update(&[live(pid, 95.0, "/cgC")], Kb(10_000_000), &params);
        assert!(throttles(&d, "/cgC"));
        t.mark_throttle_failed(Pid(pid));
        assert!(t.throttled_cgroup_paths().is_empty());
        t.on_spike_exit(Pid(pid));
        assert!(t.take_pending_restores().is_empty(), "nothing was applied");
    }
}
