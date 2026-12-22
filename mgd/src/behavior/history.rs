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
    saved: Option<Instant>,
    pub error: bool,
}
impl HistoryTracker {
    pub fn init() -> Self {
        match usage::load() {
            Ok(data) => Self {
                data,
                ..Default::default()
            },
            Err(_) => Self {
                error: true,
                ..Default::default()
            },
        }
    }
    pub fn should_save(&mut self, now: Instant, force: bool) -> bool {
        if self.error
            || (!force
                && self
                    .saved
                    .is_some_and(|s| now.duration_since(s).as_secs() < 60))
        {
            return false;
        }
        self.saved = Some(now);
        true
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
        self.observe_at(members, now, wall, cfg, boot_ticks());
    }
    pub(super) fn observe_at(
        &mut self,
        members: &[Member],
        now: Instant,
        wall: u64,
        cfg: Behavior,
        ticks: Option<u64>,
    ) {
        let previous = std::mem::replace(&mut self.previous_ticks, ticks);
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
        for app in self.live.keys().filter(|app| !present.contains(*app)) {
            self.absent_since.entry(app.clone()).or_insert(now);
        }
        self.data
            .retain(|_, v| wall.saturating_sub(v.last_seen) <= cfg.retention_days * 86400);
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
        self.live = live;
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
