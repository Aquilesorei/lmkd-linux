use super::Member;
use mgd_common::{
    settings::Behavior,
    usage::{self, History},
};
use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};
#[derive(Default)]
pub struct HistoryTracker {
    pub data: History,
    live: HashMap<String, HashSet<(u32, u64)>>,
    absent_since: HashMap<String, Instant>,
    last: Option<Instant>,
    previous_ticks: Option<u64>,
    focus: Option<String>,
    away: HashMap<String, Instant>,
    /// Last SAVE ATTEMPT (success or not): paces retries without hammering the disk.
    attempted: Option<Instant>,
    /// Bumped on every mutation; a snapshot is only written if it is the newest.
    pub rev: u64,
    saved_rev: u64,
    /// True only once the persisted file was read successfully (or is verifiably
    /// absent). Until then in-memory data is a blank slate that must never be
    /// written over the real history — a delayed load, a failed spawn or a
    /// corrupt file all leave this false.
    pub loaded: bool,
    /// Wall clock / boot clock pair from the previous observation, to spot steps.
    clock: Option<(u64, u64)>,
    pub error: bool,
}
impl HistoryTracker {
    pub fn init() -> Self {
        match usage::load() {
            Ok(data) => Self {
                data,
                loaded: true,
                ..Default::default()
            },
            Err(_) => Self {
                error: true,
                ..Default::default()
            },
        }
    }
    /// A tracker with no history that IS authoritative (explicit reset).
    pub fn empty() -> Self {
        Self {
            loaded: true,
            rev: 1,
            ..Default::default()
        }
    }
    /// Is a save due? Never before a successful load, never when nothing changed.
    /// A failed attempt is retried after 60s (a forced shutdown save always tries);
    /// `attempted` is not `saved`, so a transient failure never wedges persistence.
    pub fn should_save(&mut self, now: Instant, force: bool) -> bool {
        if self.error
            || !self.loaded
            || self.rev == self.saved_rev
            || (!force
                && self
                    .attempted
                    .is_some_and(|s| now.saturating_duration_since(s).as_secs() < 60))
        {
            return false;
        }
        self.attempted = Some(now);
        true
    }
    pub fn mark_saved(&mut self, rev: u64) {
        self.saved_rev = self.saved_rev.max(rev);
    }
    pub fn save(data: &usage::History) -> std::io::Result<()> {
        let path = usage::path();
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path.parent().unwrap())?;
        mgd_common::settings::atomic(&path, &serde_json::to_vec(data)?)
    }
    #[cfg(test)]
    pub fn observe(&mut self, members: &[Member], now: Instant, wall: u64, cfg: Behavior) {
        // Tests use a synthetic wall clock: keep the boot clock in step with it.
        self.observe_at(members, now, wall, wall, cfg, boot_ticks());
    }
    pub(super) fn observe_at(
        &mut self,
        members: &[Member],
        now: Instant,
        wall: u64,
        boot: u64,
        cfg: Behavior,
        ticks: Option<u64>,
    ) {
        self.rev += 1;
        let previous = std::mem::replace(&mut self.previous_ticks, ticks);
        // A wall-clock step (NTP, manual, RTC garbage) is not elapsed time. Compare
        // the wall clock against CLOCK_BOOTTIME (which counts suspend): if they
        // disagree, this observation must not age out history.
        let stepped = self
            .clock
            .replace((wall, boot))
            .is_some_and(|(w, b)| (wall as i64 - w as i64 - (boot as i64 - b as i64)).abs() > 600);
        let plausible_wall = wall >= 1_600_000_000;
        let mut live = HashMap::<String, HashSet<_>>::new();
        let mut totals = HashMap::<&str, (u64, f64)>::new();
        let focus = members.iter().find(|m| m.foreground).map(|m| m.app.clone());
        let gap = self
            .last
            .replace(now)
            .map(|t| now.duration_since(t).as_secs_f64())
            .filter(|v| *v <= 15.);
        if gap.is_none() || focus.is_none() {
            self.away.clear();
            self.focus = None
        }
        if self.focus != focus
            && let Some(old) = self.focus.as_ref()
        {
            self.away.insert(old.clone(), now);
        }
        for m in members {
            live.entry(m.app.clone())
                .or_default()
                .insert((m.pid, m.start));
            let t = totals.entry(&m.app).or_default();
            t.0 = t.0.saturating_add(m.rss);
            t.1 += m.cpu;
        }
        let present: HashSet<_> = live.keys().cloned().collect();
        // `ticks == None` marks a scan that was partial (read error, process-limit
        // window) or whose boot clock was unreadable. Not seeing an app then is NOT
        // evidence it exited: no absence is recorded and the previous live set is
        // kept, so its return is neither a launch nor an "uncertain" new sighting.
        let complete = ticks.is_some();
        if complete {
            for app in self.live.keys().filter(|app| !present.contains(*app)) {
                self.absent_since.entry(app.clone()).or_insert(now);
            }
        }
        if !stepped && plausible_wall {
            self.data
                .retain(|_, v| wall.saturating_sub(v.last_seen) <= cfg.retention_days * 86400);
        }
        for (app, (rss, cpu)) in totals {
            let u = self.data.entry(app.to_owned()).or_default();
            let same = self
                .live
                .get(app)
                .is_some_and(|set| !set.is_disjoint(&live[app]));
            // Compare process start ticks to the previous scan. Pre-existing
            // processes, gaps and same-app replacements are never launches.
            if !self.live.contains_key(app) {
                let brief = self
                    .absent_since
                    .get(app)
                    .is_some_and(|t| now.duration_since(*t).as_secs() < 15);
                let born = previous.zip(ticks).is_some_and(|(prev, end)| {
                    live[app]
                        .iter()
                        .all(|(_, start)| *start > prev && *start <= end)
                });
                if gap.is_some() && born && !brief {
                    u.launches = u.launches.saturating_add(1);
                    u.confirmed_launches = u.confirmed_launches.saturating_add(1);
                } else {
                    u.uncertain_observations = u.uncertain_observations.saturating_add(1);
                }
            }
            self.absent_since.remove(app);
            if u.last_seen / 86400 < wall / 86400 || u.last_seen == 0 {
                u.days = u.days.saturating_add(1)
            }
            u.last_seen = wall;
            u.samples = u.samples.saturating_add(1);
            u.mean_rss_kb += (rss as f64 - u.mean_rss_kb) / u.samples as f64;
            u.peak_rss_kb = u.peak_rss_kb.max(rss);
            if same && let Some(dt) = gap {
                u.running_secs += dt;
                u.cpu_samples = u.cpu_samples.saturating_add(1);
                let mean = u.mean_cpu_pct.get_or_insert(0.);
                *mean += (cpu - *mean) / u.cpu_samples as f64;
            }
            if let Some(f) = focus.as_deref() {
                u.foreground_samples = u.foreground_samples.saturating_add(1);
                let secs = u.foreground_secs.get_or_insert(0.);
                let n = u.transitions.get_or_insert(0);
                if f == app {
                    if self.focus.as_deref() == Some(app) && same {
                        *secs += gap.unwrap_or_default()
                    } else if self.focus.is_some() {
                        *n = n.saturating_add(1);
                        if let Some(t) = self.away.remove(app) {
                            u.returns = u.returns.saturating_add(1);
                            let mean = u.mean_return_secs.get_or_insert(0.);
                            *mean +=
                                (now.duration_since(t).as_secs_f64() - *mean) / u.returns as f64;
                        }
                    }
                }
            }
        }
        if self.data.len() > cfg.max_apps {
            let mut keys: Vec<_> = self
                .data
                .iter()
                .map(|(k, v)| (v.last_seen, k.clone()))
                .collect();
            keys.sort();
            for (_, k) in keys.into_iter().take(self.data.len() - cfg.max_apps) {
                self.data.remove(&k);
            }
        }
        self.away.retain(|k, _| self.data.contains_key(k));
        self.absent_since.retain(|k, _| self.data.contains_key(k));
        self.focus = focus;
        if complete {
            self.live = live;
        } else {
            self.live.extend(live);
        }
    }
}

pub(super) fn boot_ticks() -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is writable and _SC_CLK_TCK has no pointer argument.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if hz <= 0 || unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return None;
    }
    Some(ts.tv_sec as u64 * hz as u64 + ts.tv_nsec as u64 * hz as u64 / 1_000_000_000)
}
