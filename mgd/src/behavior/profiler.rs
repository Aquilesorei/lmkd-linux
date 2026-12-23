use super::telemetry::Sample;
use serde::Serialize;
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Profile {
    previous: Option<Sample>,
    older: Option<Sample>,
    fast: f64,
    slow: f64,
    wake: Option<Instant>,
    idle: bool,
    reuse: Option<Instant>,
    interactive: Option<Instant>,
}
#[derive(Default, Clone, Debug, Serialize)]
pub struct Assessment {
    pub forecast_bytes_sec: f64,
    pub fast: f64,
    pub slow: f64,
    pub burst: bool,
    pub interactive: bool,
    pub reuse: bool,
    pub thrashing: bool,
    pub contention: &'static str,
    pub cold_bytes: u64,
    pub inactive_anon_bytes: u64,
    pub constrained: bool,
    /// Swap this cgroup may still use: its hierarchical `memory.swap.max` minus what
    /// it already holds. `None` = not measured (anonymous memory then counts as 0).
    pub local_swap_room: Option<u64>,
}
impl Assessment {
    pub fn reasons(&self) -> Vec<&'static str> {
        [
            (self.interactive, "interactive"),
            (self.reuse, "working_set_reuse"),
            (self.thrashing, "thrashing"),
            (self.constrained, "memory_protection_or_limit"),
            (self.contention != "quiet", "contention"),
            (self.burst, "allocation_burst"),
            (self.forecast_bytes_sec > 0., "sustained_growth"),
        ]
        .into_iter()
        .filter_map(|(yes, why)| yes.then_some(why))
        .collect()
    }
    pub fn protect(&self) -> bool {
        self.interactive
            || self.reuse
            || self.thrashing
            || self.constrained
            || self.contention != "quiet"
            || self.burst
            || self.forecast_bytes_sec > 0.
    }
}
fn clean(x: &Sample) -> Option<u64> {
    let m = &x.fields;
    let mut n = (*m.get("inactive_file")?)
        .min(*m.get("file")?)
        .min(*m.get("bytes")?);
    for k in [
        "file_dirty",
        "file_writeback",
        "file_mapped",
        "shmem",
        "unevictable",
    ] {
        n = n.saturating_sub(*m.get(k)?)
    }
    Some(n)
}
/// Smallest one-interval increase that counts as an allocation burst. Page-sized
/// accounting noise must not earn the same protection as a real allocation.
const BURST_MIN_BYTES: u64 = 1 << 20;
/// Smallest sustained growth rate (bytes/s) that counts as growth.
const GROWTH_MIN_RATE: f64 = 64. * 1024.;

/// Swap this group may still use, or `None` when it cannot be established.
/// A limit of 0 (or exhausted) yields `Some(0)`.
fn swap_room(x: &Sample) -> Option<u64> {
    let limit = *x.fields.get("hierarchy_memory.swap.max")?;
    let used = *x.fields.get("swap_bytes")?;
    Some(limit.saturating_sub(used))
}

fn recent(t: Option<Instant>, now: Instant) -> bool {
    t.is_some_and(|t| now.duration_since(t) < Duration::from_secs(10))
}
impl Profile {
    pub fn stall_rate(&self, x: &Sample) -> Option<f64> {
        let prev = self.previous.as_ref()?;
        let dt = x.elapsed(prev);
        if dt <= 0. || dt > 15. {
            return None;
        }
        Some(x.delta(prev, "memory_some_us")? as f64 / dt)
    }
    pub fn push(&mut self, x: Sample, fg: bool) -> Option<Assessment> {
        // Foreground evidence is independent of slope availability: a workload that
        // was focused only during its FIRST sample still counts as interactive.
        let kept_interactive = fg.then_some(x.at);
        if self.previous.as_ref().is_some_and(|p| {
            p.ino != x.ino
                || x.elapsed(p) > 15.
                // Suspend / clock steps: counters moved while the monotonic clock
                // did not, so every rate across the gap would be inflated.
                || x.discontinuity_since(p)
                // MGD's own reclaim fell between the samples: the rebound, refaults
                // and stalls that follow are OUR effect, not workload behaviour.
                // Start a fresh characterisation after it.
                || x.mixed
                || super::writes::wrote_between(x.ino, p.at, x.at)
        }) {
            *self = Self::default()
        }
        if kept_interactive.is_some() {
            self.interactive = kept_interactive;
        }
        let result = self.assess(&x);
        if result.is_none() && self.older.is_some() {
            self.older = None;
            self.previous = None;
            self.fast = 0.;
            self.slow = 0.;
        }
        self.older = self.previous.replace(x);
        result
    }
    fn assess(&mut self, x: &Sample) -> Option<Assessment> {
        let y = self.previous.as_ref()?;
        let dt = x.elapsed(y);
        if dt <= 0. {
            return None;
        }
        let d = |k: &str| x.delta(y, k);
        let slope = |a: &Sample, b: &Sample| {
            Some((*b.fields.get("bytes")? as f64 - *a.fields.get("bytes")? as f64) / b.elapsed(a))
        };
        let rate = slope(y, x)?;
        self.fast += (rate - self.fast) * -(-dt / 0.5).exp_m1();
        self.slow += (rate - self.slow) * -(-dt / 4.).exp_m1();
        let cpu = d("usage_usec")?;
        if self.idle && cpu > 0 {
            if recent(self.wake, x.at) {
                self.interactive = Some(x.at)
            }
            self.wake = Some(x.at)
        }
        self.idle = cpu == 0;
        let faults = d("workingset_refault_file")? + d("workingset_refault_anon")?;
        // Swap-out is expected after proactive reclaim into ZRAM. Only swap-in
        // or a falling swap charge indicates pages returning to RAM.
        let swap = d("zswpin").unwrap_or(0) > 0
            || x.fields
                .get("swap_bytes")
                .zip(y.fields.get("swap_bytes"))
                .is_some_and(|(new, old)| new < old);
        if faults > 0
            || d("local_pgmajfault")? > 0
            || d("workingset_activate_file")? > 0
            || d("workingset_activate_anon")? > 0
            || swap
        {
            self.reuse = Some(x.at)
        }
        let z = self.older.as_ref()?;
        if x.elapsed(z) < 0.9 || y.elapsed(z) <= 0. {
            return None;
        }
        let raw_forecast = rate.min(slope(z, y)?).min(self.fast).min(self.slow).max(0.);
        // Growth below a meaningful rate is accounting noise, not a trend.
        let forecast = if raw_forecast >= GROWTH_MIN_RATE {
            raw_forecast
        } else {
            0.
        };
        let grew = (*x.fields.get("bytes")?).saturating_sub(*y.fields.get("bytes")?);
        let busy = |k: &str| Some(d(k)? as f64 / dt > 50_000.);
        let (mem, io, cpu) = (
            busy("memory_some_us")?,
            busy("io_some_us")?,
            busy("cpu_some_us")?,
        );
        let contention = match (mem, io, cpu) {
            (false, false, false) => "quiet",
            (true, false, false) => "memory",
            (false, true, false) => "io",
            (false, false, true) => "cpu",
            _ => "mixed",
        };
        let m = &x.fields;
        let constrained = d("high")? > 0
            || d("max")? > 0
            || *m.get("hierarchy_memory.low")? > 0
            || *m.get("hierarchy_memory.min")? > 0
            || *m.get("bytes")?
                >= (*m.get("hierarchy_memory.max")?).min(*m.get("hierarchy_memory.high")?);
        let reuse = recent(self.reuse, x.at);
        let cold_bytes = if reuse || constrained {
            0
        } else {
            clean(x)?.min(clean(y)?).min(clean(z)?)
        };
        Some(Assessment {
            forecast_bytes_sec: forecast,
            fast: self.fast,
            slow: self.slow,
            burst: grew >= BURST_MIN_BYTES && forecast == 0.,
            interactive: recent(self.interactive, x.at),
            reuse,
            // MGD's proactive reclaim is intentionally excluded as corroborating
            // evidence; only independent direct reclaim/kswapd activity counts.
            thrashing: (swap || faults > 0)
                && (mem
                    || d("local_pgsteal_direct")?.saturating_add(d("local_pgsteal_kswapd")?) > 0),
            contention,
            cold_bytes,
            // Like clean file memory, anonymous memory must stay inactive across
            // three samples before it counts as reliably reclaimable.
            inactive_anon_bytes: if reuse || constrained {
                0
            } else {
                (*m.get("inactive_anon")?)
                    .min(*y.fields.get("inactive_anon")?)
                    .min(*z.fields.get("inactive_anon")?)
            },
            constrained,
            local_swap_room: swap_room(x),
        })
    }
}
