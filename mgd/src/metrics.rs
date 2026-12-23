//! Passive time series for stall prediction: one JSON line per sample in
//! `~/.local/share/mgd/metrics/YYYY-MM-DD.jsonl` (UTC day, mode 0600).
//!
//! Sampled from the evictor thread (no extra thread). No process names, command
//! lines or cgroup paths are ever written. Recording is passive, so it also runs
//! in `policy.mode = observe`.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::engine::decision::Action;
use crate::monitor::psi::PressureLevel;

/// Actions issued since the previous sample: freeze, terminate, kill, checkpoint, reclaim.
static ACTIONS: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];

pub fn count_action(a: &Action) {
    let i = match a {
        Action::Freeze => 0,
        Action::Terminate => 1,
        Action::Kill => 2,
        Action::Checkpoint => 3,
        _ => return,
    };
    ACTIONS[i].fetch_add(1, Ordering::Relaxed);
}

pub fn count_reclaim() {
    ACTIONS[4].fetch_add(1, Ordering::Relaxed);
}

/// What the evictor knows that the kernel files do not.
pub struct Inputs {
    pub frozen: usize,
    pub checkpointed: usize,
    pub throttled: usize,
    pub policy_mode: &'static str,
}

/// One reading of the kernel counters.
#[derive(Clone, Copy)]
struct Raw {
    at: Instant,
    some_total: u64,
    full_total: u64,
    pswpin: u64,
    pswpout: u64,
}

pub struct Sampler {
    dir: PathBuf,
    prev: Option<Raw>,
    last: Option<Instant>,
    pruned_day: Option<i64>,
}

impl Sampler {
    pub fn new() -> Self {
        Self::in_dir(mgd_common::util::home_dir().join(".local/share/mgd/metrics"))
    }

    fn in_dir(dir: PathBuf) -> Self {
        Self {
            dir,
            prev: None,
            last: None,
            pruned_day: None,
        }
    }

    /// Cheap to call often: records only when the interval for `level` elapsed
    /// (1 s at Elevated+, 5 s otherwise). Reads PSI once per sample.
    pub fn tick(
        &mut self,
        level: PressureLevel,
        cfg: &crate::config::CompiledConfig,
        inputs: impl FnOnce() -> Inputs,
    ) {
        if !cfg.metrics_enabled {
            return;
        }
        let interval = if level >= PressureLevel::Elevated {
            Duration::from_secs(1)
        } else {
            Duration::from_secs(5)
        };
        // 100 ms slack: callers tick on ~1 s slices.
        if self
            .last
            .is_some_and(|t| t.elapsed() + Duration::from_millis(100) < interval)
        {
            return;
        }
        let Ok(p) = crate::monitor::psi::read_pressure() else {
            return;
        };
        let Some(mem) = crate::monitor::meminfo::try_read_meminfo() else {
            return;
        };
        let (pswpin, pswpout) =
            crate::monitor::meminfo::read_vmstat_swap_counters_checked().unwrap_or((0, 0));
        let now = Raw {
            at: Instant::now(),
            some_total: p.some_total,
            full_total: p.full_total,
            pswpin,
            pswpout,
        };
        let i = inputs();
        let actions: Vec<u64> = ACTIONS
            .iter()
            .map(|a| a.swap(0, Ordering::Relaxed))
            .collect();
        let line = build_line(
            unix_ms(),
            self.prev.as_ref(),
            &now,
            json!({
                "some_avg10": p.some_avg10,
                "some_avg60": p.some_avg60,
                "full_avg10": p.full_avg10,
                "mem_avail_kb": mem.available_kb.0,
                "swap_used_pct": mem.swap_used_pct(),
                "zram_used_mb": crate::monitor::zram::zram_used_mb_total(),
                "level": level.as_str(),
                "psi_source": if crate::monitor::psi::pressure_source().starts_with("/proc") {
                    "global"
                } else {
                    "cgroup"
                },
                "foreground_pid_present": crate::plugin_server::get_active_foreground_pid().is_some(),
                "frozen": i.frozen,
                "checkpointed": i.checkpointed,
                "throttled": i.throttled,
                "policy_mode": i.policy_mode,
                "actions_this_cycle": {
                    "freeze": actions[0], "terminate": actions[1], "kill": actions[2],
                    "checkpoint": actions[3], "reclaim": actions[4],
                },
            }),
        );
        self.prev = Some(now);
        self.last = Some(now.at);

        let day = unix_ms() / 86_400_000;
        if self.pruned_day != Some(day) {
            self.pruned_day = Some(day);
            prune(
                &self.dir,
                day,
                u64::from(cfg.metrics_retention_days),
                cfg.metrics_max_total_mb * 1024 * 1024,
            );
        }
        let _ = append(&self.dir, day, &line);
    }
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Merge the instantaneous fields with rates derived from the previous counters.
/// The first sample after start has no rates (`null`).
fn build_line(ts_ms: i64, prev: Option<&Raw>, now: &Raw, mut fields: Value) -> Value {
    let (some, full, swin, swout) = match prev {
        Some(p) => {
            let us = now.at.duration_since(p.at).as_micros().max(1) as f64;
            let secs = us / 1e6;
            let stall =
                |a: u64, b: u64| (b.saturating_sub(a) as f64 / us * 100.0).clamp(0.0, 100.0);
            let kb_s = |a: u64, b: u64| (b.saturating_sub(a) * 4) as f64 / secs; // 4 KB pages
            (
                Some(stall(p.some_total, now.some_total)),
                Some(stall(p.full_total, now.full_total)),
                Some(kb_s(p.pswpin, now.pswpin)),
                Some(kb_s(p.pswpout, now.pswpout)),
            )
        }
        None => (None, None, None, None),
    };
    let o = fields.as_object_mut().expect("object");
    o.insert("ts".into(), json!(ts_ms));
    o.insert("some_stall_pct_1s".into(), json!(some));
    o.insert("full_stall_pct_1s".into(), json!(full));
    o.insert("pswpin_kb_s".into(), json!(swin));
    o.insert("pswpout_kb_s".into(), json!(swout));
    fields
}

/// `YYYY-MM-DD` for a day count since the Unix epoch (UTC).
fn day_name(days: i64) -> String {
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn append(dir: &Path, day: i64, line: &Value) -> std::io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(dir.join(format!("{}.jsonl", day_name(day))))?;
    writeln!(f, "{line}")
}

/// Delete files older than `retention_days`, then oldest-first until the total
/// size is within `max_bytes`. Only `YYYY-MM-DD.jsonl` names are touched.
fn prune(dir: &Path, today: i64, retention_days: u64, max_bytes: u64) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut files: Vec<(String, PathBuf, u64)> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let stem = name.strip_suffix(".jsonl")?.to_string();
            let ok = stem.len() == 10
                && stem.bytes().enumerate().all(|(i, b)| {
                    if i == 4 || i == 7 {
                        b == b'-'
                    } else {
                        b.is_ascii_digit()
                    }
                });
            ok.then(|| (stem, e.path(), e.metadata().map(|m| m.len()).unwrap_or(0)))
        })
        .collect();
    files.sort();
    let oldest_kept = day_name(today - retention_days as i64);
    files.retain(|(name, path, _)| {
        if *name < oldest_kept {
            let _ = fs::remove_file(path);
            false
        } else {
            true
        }
    });
    let mut total: u64 = files.iter().map(|f| f.2).sum();
    for (_, path, len) in &files {
        if total <= max_bytes {
            break;
        }
        let _ = fs::remove_file(path);
        total -= len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(at: Instant, some: u64, full: u64, pin: u64, pout: u64) -> Raw {
        Raw {
            at,
            some_total: some,
            full_total: full,
            pswpin: pin,
            pswpout: pout,
        }
    }

    #[test]
    fn day_names_are_utc_calendar_days() {
        assert_eq!(day_name(0), "1970-01-01");
        assert_eq!(day_name(20_445), "2025-12-23");
        assert_eq!(day_name(11_016), "2000-02-29");
    }

    #[test]
    fn line_parses_back_with_rates_and_no_identifying_fields() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(1);
        let fields = json!({"level": "Elevated", "frozen": 2, "actions_this_cycle": {"freeze": 1}});
        let first = build_line(1, None, &raw(t0, 0, 0, 0, 0), fields.clone());
        assert!(first["some_stall_pct_1s"].is_null());
        // 250 ms of stall in 1 s = 25%; 100 pages = 400 KB in 1 s.
        let line = build_line(
            2,
            Some(&raw(t0, 0, 0, 0, 0)),
            &raw(t1, 250_000, 5_000_000, 100, 0),
            fields,
        );
        let parsed: Value = serde_json::from_str(&line.to_string()).unwrap();
        assert_eq!(parsed["ts"], 2);
        assert!((parsed["some_stall_pct_1s"].as_f64().unwrap() - 25.0).abs() < 0.5);
        assert_eq!(
            parsed["full_stall_pct_1s"].as_f64().unwrap(),
            100.0,
            "clamped"
        );
        assert!((parsed["pswpin_kb_s"].as_f64().unwrap() - 400.0).abs() < 1.0);
        for k in parsed.as_object().unwrap().keys() {
            assert!(
                !["name", "cmdline", "cgroup"]
                    .iter()
                    .any(|bad| k.contains(bad)),
                "{k}"
            );
        }
    }

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mgd-metrics-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn files_are_private_and_pruned_by_age_and_size() {
        use std::os::unix::fs::PermissionsExt;
        let t = Tmp::new("prune");
        let today = 20_445;
        for d in 0..10 {
            append(&t.0, today - d, &json!({"x": "y".repeat(100)})).unwrap();
        }
        let mode = fs::metadata(t.0.join(format!("{}.jsonl", day_name(today))))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        fs::write(t.0.join("notes.txt"), "keep").unwrap();
        // Age: keep 5 days back (today-5 .. today) = 6 files.
        prune(&t.0, today, 5, u64::MAX);
        assert_eq!(fs::read_dir(&t.0).unwrap().count(), 6 + 1);
        // Size: each file ~110 bytes; allow 3 files; oldest go first.
        prune(&t.0, today, 5, 350);
        assert!(!t.0.join(format!("{}.jsonl", day_name(today - 5))).exists());
        assert!(t.0.join(format!("{}.jsonl", day_name(today))).exists());
        assert!(t.0.join("notes.txt").exists());
        assert_eq!(fs::read_dir(&t.0).unwrap().count(), 3 + 1);
    }
}
