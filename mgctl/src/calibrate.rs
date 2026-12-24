//! `mgctl calibrate` — controlled pressure sweep to derive per-machine thresholds.
//!
//! 3-phase protocol:
//!   Phase 1 — idle baseline (60s): record PSI + MemAvailable fingerprint
//!   Phase 2 — controlled sweep: +200 MB every 20s, stop at PSI inflection or swap spike
//!   Phase 3 — recovery curve (60s): watch PSI return to baseline
//!
//! Output: ~/.local/share/mgd/calibration.json   (machine data)
//!         ~/.config/mgd/calibration.toml         (user-reviewable suggested thresholds)
//!
//! Safety: never runs if battery < 30%, thermal throttling, or system already under PSI load.
//! All allocated memory is freed on SIGINT/SIGTERM before exit.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

// ── Safety guards ─────────────────────────────────────────────────────────────

/// Returns true if system is on battery with < 30% charge.
fn battery_low() -> bool {
    let Ok(entries) = fs::read_dir("/sys/class/power_supply") else {
        return false;
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let base = entry.path();
        let type_path = base.join("type");
        let Ok(typ) = fs::read_to_string(&type_path) else {
            continue;
        };
        if typ.trim() != "Battery" {
            continue;
        }

        let status = fs::read_to_string(base.join("status")).unwrap_or_default();
        if status.trim() == "Discharging" {
            let cap: u32 = fs::read_to_string(base.join("capacity"))
                .unwrap_or_default()
                .trim()
                .parse()
                .unwrap_or(100);
            if cap < 30 {
                return true;
            }
        }
    }
    false
}

/// Returns true if any thermal zone is throttling.
fn thermal_throttling() -> bool {
    let Ok(entries) = fs::read_dir("/sys/class/thermal") else {
        return false;
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path().join("throttle_count");
        if let Ok(val) = fs::read_to_string(&path)
            && val.trim().parse::<u64>().unwrap_or(0) > 0
        {
            return true;
        }
    }
    false
}

// ── PSI + meminfo helpers ─────────────────────────────────────────────────────

#[derive(Clone, Default)]
struct PsiSnapshot {
    some_avg10: f64,
    full_avg10: f64,
}

fn read_psi() -> Option<PsiSnapshot> {
    // Same source the daemon reads (cgroup first, global fallback).
    let content = fs::read_to_string(mgd_common::psi::resolve_pressure_source()).ok()?;
    let mut snap = PsiSnapshot::default();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let get = |prefix: &str| -> f64 {
            parts
                .iter()
                .find(|p| p.starts_with(prefix))
                .and_then(|p| mgd_common::psi::parse_kv(p, prefix).ok())
                .unwrap_or(0.0)
        };
        match parts.first().copied() {
            Some("some") => snap.some_avg10 = get("avg10="),
            Some("full") => snap.full_avg10 = get("avg10="),
            _ => {}
        }
    }
    Some(snap)
}

fn read_swap_in_kb() -> u64 {
    fs::read_to_string("/proc/vmstat")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("pswpin "))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

// ── Controlled allocator (Phase 2) ────────────────────────────────────────────

/// Not exported by every `libc` version.
const MADV_POPULATE_WRITE: libc::c_int = 23;

/// A chunk of memory locked via mmap that can be released cleanly.
struct MemChunk {
    ptr: *mut libc::c_void,
    size: usize,
}

unsafe impl Send for MemChunk {}

impl MemChunk {
    /// Allocate `size` bytes of anonymous memory and write-populate it so it
    /// really consumes RAM (MADV_POPULATE_READ would only map the zero page).
    fn alloc(size: usize) -> Option<Self> {
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return None;
        }

        // MADV_POPULATE_WRITE is Linux 5.14+; fall back to manual touch if unavailable.
        let ret = unsafe { libc::madvise(ptr, size, MADV_POPULATE_WRITE) };
        if ret != 0 {
            // Fallback: write one byte per page.
            let page = 4096usize;
            let mut cursor = ptr as usize;
            let end = cursor + size;
            while cursor < end {
                unsafe { *(cursor as *mut u8) = 1 };
                cursor += page;
            }
        }
        Some(MemChunk { ptr, size })
    }
}

impl Drop for MemChunk {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr, self.size);
        }
    }
}

// ── Sweep (Phase 2) ───────────────────────────────────────────────────────────

/// The sweep's view of the machine; faked in tests.
trait Probe {
    /// Allocate and populate `bytes`, keeping it alive until the probe drops.
    fn alloc(&mut self, bytes: usize) -> bool;
    fn avail_kb(&self) -> u64;
    fn psi_full(&self) -> f64;
    fn swap_in_kb(&self) -> u64;
    fn pause(&self);
    fn interrupted(&self) -> bool;
}

enum Sweep {
    Onset {
        mb: u64,
        psi_full: f64,
    },
    /// Sweep ended (cap or mmap failure) without any pressure signal.
    NoOnset {
        allocated_mb: u64,
    },
    /// An allocation did not lower MemAvailable: the result would be meaningless.
    NotReal {
        at_mb: u64,
    },
    Interrupted,
}

/// The step really took RAM when MemAvailable fell by at least half of it.
fn allocation_was_real(avail_before_kb: u64, avail_after_kb: u64, step_kb: u64) -> bool {
    avail_before_kb.saturating_sub(avail_after_kb) >= step_kb / 2
}

fn sweep(p: &mut dyn Probe, baseline_swap_in: u64, step_mb: usize, max_steps: usize) -> Sweep {
    let mut allocated_mb = 0u64;
    for step in 0..max_steps {
        if p.interrupted() {
            return Sweep::Interrupted;
        }
        let before = p.avail_kb();
        if !p.alloc(step_mb * 1024 * 1024) {
            println!("  mmap failed at {allocated_mb}MB — stopping sweep.");
            break;
        }
        allocated_mb += step_mb as u64;
        if !allocation_was_real(before, p.avail_kb(), step_mb as u64 * 1024) {
            return Sweep::NotReal {
                at_mb: allocated_mb,
            };
        }
        for tick in 0..4 {
            // 4 × 5s = 20s
            p.pause();
            if p.interrupted() {
                return Sweep::Interrupted;
            }
            let psi_full = p.psi_full();
            let swap_rate = p.swap_in_kb().saturating_sub(baseline_swap_in);
            print!(
                "  [step {:>2} tick {}/4] allocated={:>5}MB  PSI full={:.2}%  swap_in_delta={}KB\r",
                step + 1,
                tick + 1,
                allocated_mb,
                psi_full,
                swap_rate
            );
            let _ = std::io::stdout().flush();
            if psi_full > 15.0 {
                println!("\n  ⚠ PSI full_avg10={psi_full:.2}% > 15% — inflection point reached.");
                return Sweep::Onset {
                    mb: allocated_mb,
                    psi_full,
                };
            }
            if swap_rate > 50_000 {
                // 50 MB of swap-in delta
                println!(
                    "\n  ⚠ Swap-in spike detected ({swap_rate} KB delta) — onset point reached."
                );
                return Sweep::Onset {
                    mb: allocated_mb,
                    psi_full,
                };
            }
        }
    }
    Sweep::NoOnset { allocated_mb }
}

struct RealProbe {
    chunks: Vec<MemChunk>,
}

impl Probe for RealProbe {
    fn alloc(&mut self, bytes: usize) -> bool {
        MemChunk::alloc(bytes)
            .map(|c| self.chunks.push(c))
            .is_some()
    }
    fn avail_kb(&self) -> u64 {
        mgd_common::meminfo::read_available_kb()
    }
    fn psi_full(&self) -> f64 {
        read_psi().unwrap_or_default().full_avg10
    }
    fn swap_in_kb(&self) -> u64 {
        read_swap_in_kb()
    }
    fn pause(&self) {
        thread::sleep(Duration::from_secs(5));
    }
    fn interrupted(&self) -> bool {
        INTERRUPTED.load(Ordering::Relaxed)
    }
}

// ── Output paths ──────────────────────────────────────────────────────────────

fn json_path() -> PathBuf {
    mgd_common::util::home_dir().join(".local/share/mgd/calibration.json")
}

fn toml_path() -> PathBuf {
    mgd_common::util::home_dir().join(".config/mgd/calibration.toml")
}

// ── Main entry ────────────────────────────────────────────────────────────────

pub fn run(args: &[String]) -> i32 {
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let apply = args.iter().any(|a| a == "--apply");
    let passive_apply = args.iter().any(|a| a == "--passive-apply");

    if apply {
        return do_apply();
    }
    if passive_apply {
        return do_passive_apply();
    }

    // ── Pre-flight safety checks ──────────────────────────────────────────────
    if battery_low() {
        eprintln!("mgctl calibrate: battery < 30% — refusing to run. Plug in first.");
        return 1;
    }
    if thermal_throttling() {
        eprintln!("mgctl calibrate: thermal throttling detected — refusing to run.");
        return 1;
    }
    let Ok(baseline_check) = read_psi().ok_or("cannot read PSI") else {
        eprintln!("mgctl calibrate: memory PSI unavailable — is CONFIG_PSI enabled?");
        return 1;
    };
    // The sweep creates real pressure; an apply-mode daemon would freeze/kill during it.
    if let Ok(status) = crate::query_socket("status", 2)
        && daemon_applies(&status)
    {
        eprintln!(
            "mgctl calibrate: mgd is running with policy.mode=apply and would act during the sweep. Stop the service (mgctl stop) or switch to observe first."
        );
        return 1;
    }
    if baseline_check.some_avg10 > 2.0 {
        eprintln!(
            "mgctl calibrate: system already under pressure (PSI some_avg10={:.1}%) — wait for idle.",
            baseline_check.some_avg10
        );
        return 1;
    }

    // Install signal handler so Ctrl-C releases all memory before exit.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_interrupt as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_interrupt as *const () as libc::sighandler_t,
        );
    }

    println!("mgctl calibrate: pre-flight OK");
    println!();

    // ── Phase 1: idle baseline ────────────────────────────────────────────────
    println!("Phase 1/3 — idle baseline (60s)...");
    let mut psi_samples: Vec<f64> = Vec::new();
    let mut swap_samples: Vec<u64> = Vec::new();

    for i in 0..12 {
        if INTERRUPTED.load(Ordering::Relaxed) {
            return cleanup_interrupted();
        }
        thread::sleep(Duration::from_secs(5));
        if let Some(p) = read_psi() {
            psi_samples.push(p.full_avg10);
        }
        swap_samples.push(read_swap_in_kb());
        print!(
            "  [{:>2}/12] PSI full_avg10={:.2}%  MemAvailable={:.0}MB\r",
            i + 1,
            psi_samples.last().copied().unwrap_or(0.0),
            mgd_common::meminfo::read_available_kb() as f64 / 1024.0
        );
        let _ = std::io::stdout().flush();
    }
    println!();

    let baseline_psi_full =
        psi_samples.iter().copied().sum::<f64>() / psi_samples.len().max(1) as f64;
    let baseline_psi_some = read_psi().map(|p| p.some_avg10).unwrap_or(0.0);
    let baseline_swap_in = *swap_samples.last().unwrap_or(&0);
    let total_kb = mgd_common::meminfo::read_total_kb();

    println!(
        "  Baseline: PSI full_avg10={:.2}%  some_avg10={:.2}%  RAM={:.0}MB",
        baseline_psi_full,
        baseline_psi_some,
        total_kb as f64 / 1024.0
    );
    println!();

    // ── Phase 2: controlled pressure sweep ───────────────────────────────────
    println!("Phase 2/3 — pressure sweep (+200 MB every 20s)...");
    println!("  Press Ctrl-C at any time to abort safely.");

    const STEP_MB: usize = 200;
    const MAX_STEPS: usize = 30; // cap at 6 GB total to be safe

    let mut probe = RealProbe { chunks: Vec::new() };
    let outcome = sweep(&mut probe, baseline_swap_in, STEP_MB, MAX_STEPS);
    // Release all allocated memory immediately.
    drop(probe);
    println!("  Memory released.");
    println!();
    let (swap_onset_mb, stop_psi_full) = match outcome {
        Sweep::Onset { mb, psi_full } => (mb, psi_full),
        Sweep::Interrupted => return cleanup_interrupted(),
        Sweep::NotReal { at_mb } => {
            eprintln!(
                "mgctl calibrate: allocation did not consume RAM (at {at_mb}MB). Nothing written."
            );
            return 1;
        }
        Sweep::NoOnset { allocated_mb } => {
            println!("No onset found after {allocated_mb}MB, nothing written.");
            return 0;
        }
    };
    println!(
        "  Sweep complete: onset at ~{}MB allocated  PSI_full_at_stop={:.2}%",
        swap_onset_mb, stop_psi_full
    );

    // ── Phase 3: recovery curve ───────────────────────────────────────────────
    println!("Phase 3/3 — recovery observation (up to 60s)...");
    let recovery_start = now_secs();
    let mut psi_recovered_secs = 60u64;

    for _ in 0..12 {
        thread::sleep(Duration::from_secs(5));
        if INTERRUPTED.load(Ordering::Relaxed) {
            return cleanup_interrupted();
        }
        let cur = read_psi().unwrap_or_default();
        print!(
            "  PSI full_avg10={:.2}%  (baseline was {:.2}%)\r",
            cur.full_avg10, baseline_psi_full
        );
        let _ = std::io::stdout().flush();
        // "recovered" when within 110% of baseline
        if cur.full_avg10 <= baseline_psi_full * 1.1 + 0.1 {
            psi_recovered_secs = now_secs() - recovery_start;
            println!();
            println!("  ✓ PSI returned to baseline in {}s", psi_recovered_secs);
            break;
        }
    }
    println!();

    // ── Derive thresholds ─────────────────────────────────────────────────────
    // target_available_pct: swap_onset / total_ram + 3% safety headroom, clamped 10–35%.
    let total_mb = total_kb / 1024;
    let raw_pct = if total_mb > 0 {
        (swap_onset_mb as f64 / total_mb as f64 * 100.0 + 3.0).round() as u32
    } else {
        18
    };
    let target_available_pct = raw_pct.clamp(10, 35);

    println!("─────────────────────────────────────────────────");
    println!("Calibration results:");
    println!("  total_ram_mb          = {}", total_mb);
    println!("  swap_onset_mb         = {}", swap_onset_mb);
    println!("  psi_recovery_secs     = {}", psi_recovered_secs);
    println!("  baseline_psi_full     = {:.2}%", baseline_psi_full);
    println!("  baseline_psi_some     = {:.2}%", baseline_psi_some);
    println!(
        "  → target_available_pct= {}%  (was 15% conservative default)",
        target_available_pct
    );
    println!("─────────────────────────────────────────────────");

    if dry_run {
        println!("\n[dry-run] No files written.");
        return 0;
    }

    // ── Write outputs ─────────────────────────────────────────────────────────
    let ts = chrono_now();

    let json = serde_json::json!({
        "calibrated_at":          ts,
        "total_ram_mb":           total_mb,
        "swap_onset_mb":          swap_onset_mb,
        "psi_recovery_secs":      psi_recovered_secs,
        "baseline_psi_some_avg10": baseline_psi_some,
        "baseline_psi_full_avg10": baseline_psi_full,
    });

    let json_out = json_path();
    if let Some(parent) = json_out.parent() {
        let _ = fs::create_dir_all(parent);
    }
    match fs::write(&json_out, serde_json::to_string_pretty(&json).unwrap()) {
        Ok(_) => println!("Wrote machine data → {}", json_out.display()),
        Err(e) => eprintln!("Warning: could not write {}: {e}", json_out.display()),
    }

    let toml = format!(
        "# Generated by mgctl calibrate ({ts})\n\
         # The daemon IGNORES this file unless you set, in ~/.config/mgd/priorities.toml:\n\
         #   [calibration]\n\
         #   sweep_target = true\n\
         # (and have no explicit [thresholds] target_available_pct).\n\
         # `mgctl calibrate --apply` only previews; it changes nothing.\n\
         \n\
         [thresholds]\n\
         target_available_pct = {target_available_pct:<6}  # swap onset was at {swap_onset_mb}MB / {total_mb}MB RAM + 3% headroom\n\
         # psi_recovery_secs    = {psi_recovered_secs:<6}  # seconds PSI took to return to baseline after load\n"
    );

    let toml_out = toml_path();
    if let Some(parent) = toml_out.parent() {
        let _ = fs::create_dir_all(parent);
    }
    match fs::write(&toml_out, &toml) {
        Ok(_) => println!("Wrote suggested config → {}", toml_out.display()),
        Err(e) => eprintln!("Warning: could not write {}: {e}", toml_out.display()),
    }

    println!();
    println!("Review the suggested config, then apply with:");
    println!("  mgctl calibrate --apply");
    0
}

// ── --passive-apply ───────────────────────────────────────────────────────────

/// Read `key` from a suggestion file structurally: `[psi].key` first, then a
/// top-level `key`. Comments, quoting and header layout cannot confuse it.
fn suggestion_value(data: &str, key: &str) -> Option<f64> {
    let doc = data.parse::<toml_edit::DocumentMut>().ok()?;
    let item = doc
        .get("psi")
        .and_then(|p| p.get(key))
        .or_else(|| doc.get(key))?;
    item.as_float()
        .or_else(|| item.as_integer().map(|n| n as f64))
}

/// Set `[psi] elevated_pct` / `full_critical_pct` by editing the TOML document, so a
/// header with a trailing comment (`[psi] # tuned`), dotted keys, inline tables and
/// every unrelated byte of comments and layout are handled by the parser, not by
/// line matching. Fields are inserted into `[psi]` and nowhere else.
fn patch_psi_block(
    content: &str,
    elevated_pct: f64,
    full_critical_pct: f64,
) -> Result<String, String> {
    let mut doc = content
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| e.to_string())?;
    if !doc.contains_key("psi") {
        doc["psi"] = toml_edit::table();
    }
    let psi = doc["psi"]
        .as_table_like_mut()
        .ok_or("[psi] is not a table")?;
    for (key, value) in [
        ("elevated_pct", elevated_pct),
        ("full_critical_pct", full_critical_pct),
    ] {
        // Keep the user's comment/decor on an existing key; only the value changes.
        let rounded = (value * 10.).round() / 10.;
        match psi.get_mut(key).and_then(|i| i.as_value_mut()) {
            Some(existing) => {
                let decor = existing.decor().clone();
                *existing = toml_edit::Value::from(rounded);
                *existing.decor_mut() = decor;
            }
            None => {
                psi.insert(key, toml_edit::value(rounded));
            }
        }
    }
    Ok(doc.to_string())
}

fn do_passive_apply() -> i32 {
    let sug_path =
        mgd_common::util::home_dir().join(".local/share/mgd/calibration_suggestion.toml");

    let sug_data = match fs::read_to_string(&sug_path) {
        Ok(d) => d,
        Err(_) => {
            eprintln!(
                "mgctl calibrate --passive-apply: no suggestion at {}",
                sug_path.display()
            );
            eprintln!("Run mgd for ≥24h with ≥10 stall episodes first, then check: mgctl doctor");
            return 1;
        }
    };

    let elevated_pct = match suggestion_value(&sug_data, "elevated_pct") {
        Some(v) => v,
        None => {
            eprintln!("mgctl calibrate --passive-apply: could not parse elevated_pct");
            return 1;
        }
    };
    let full_critical_pct = match suggestion_value(&sug_data, "full_critical_pct") {
        Some(v) => v,
        None => {
            eprintln!("mgctl calibrate --passive-apply: could not parse full_critical_pct");
            return 1;
        }
    };

    let apply = || -> crate::management::Result<()> {
        let store = crate::transaction::Store::new(&mgd_common::util::home_dir());
        let old = store.current()?;
        if !store.path.try_exists()? || mgd_common::settings::is_generated_overlay(&old) {
            return Err("explicit PSI overrides require a full user configuration".into());
        }
        let next = patch_psi_block(&old, elevated_pct, full_critical_pct)?;
        mgd_common::settings::validate(&next)?;
        crate::transaction::diff(&old, &next);
        crate::management::confirm("Apply PSI suggestion and reload")?;
        store.commit(&old, &next, crate::transaction::activate)?;
        // Report what the DAEMON now runs, not what was requested: calibration mode
        // may keep manual values, or the suggestion may have been rejected.
        match crate::inspect::live() {
            Some(v) => println!(
                "Activated. Effective PSI: elevated_pct={} full_critical_pct={} (calibration: {})",
                v["values"]["psi"]["elevated_pct"],
                v["values"]["psi"]["full_critical_pct"],
                v["calibration"]
            ),
            None => println!(
                "Activated; the daemon snapshot is unavailable to confirm effective values."
            ),
        }
        Ok(())
    };
    if let Err(e) = apply() {
        eprintln!("cannot apply calibration: {e}");
        return 1;
    }
    0
}

// ── --apply ───────────────────────────────────────────────────────────────────

fn do_apply() -> i32 {
    // `--apply` NEVER modifies configuration. It used to print instructions and
    // exit 0, which scripts read as "applied". It is now an explicit preview with
    // a failing status; the three operations are distinct:
    //   generate  mgctl calibrate            (writes calibration.toml, no config change)
    //   preview   mgctl calibrate --apply    (this; shows the file, changes nothing)
    //   activate  mgctl calibrate --passive-apply (transactional edit + verified reload)
    let src = toml_path();
    if !src.exists() {
        eprintln!(
            "mgctl calibrate --apply: no calibration.toml found at {}",
            src.display()
        );
        eprintln!("Run 'mgctl calibrate' first.");
        return 1;
    }
    println!("PREVIEW ONLY — nothing was applied.");
    println!("Calibration file: {}", src.display());
    println!("Paste its [thresholds] block into ~/.config/mgd/priorities.toml, then run:");
    println!("  mgctl reload");
    println!("(`mgctl calibrate --passive-apply` is the transactional route for [psi].)");
    2
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn now_secs() -> u64 {
    mgd_common::util::unix_timestamp_secs()
}

fn chrono_now() -> String {
    let secs = now_secs();
    format!("{}", secs) // good enough for the JSON timestamp; no chrono dep needed
}

/// `status` reply starts with `mode=observe|apply | ...`.
fn daemon_applies(status: &str) -> bool {
    status.trim_start().starts_with("mode=apply")
}

fn cleanup_interrupted() -> i32 {
    eprintln!("\nmgctl calibrate: interrupted — all memory freed. No files written.");
    1
}

extern "C" fn handle_interrupt(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggestion_value_parses_plain() {
        let data = "elevated_pct = 5.5\nfull_critical_pct = 20.0\n";
        assert_eq!(suggestion_value(data, "elevated_pct"), Some(5.5));
        assert_eq!(suggestion_value(data, "full_critical_pct"), Some(20.0));
    }

    #[test]
    fn suggestion_value_ignores_commented_lines() {
        let data = "#elevated_pct = 99.0\nelevated_pct = 5.5\n";
        assert_eq!(suggestion_value(data, "elevated_pct"), Some(5.5));
    }

    #[test]
    fn suggestion_value_strips_inline_comment() {
        let data = "elevated_pct      = 5.5    # current: 5.0\n";
        assert_eq!(suggestion_value(data, "elevated_pct"), Some(5.5));
    }

    #[test]
    fn suggestion_value_returns_none_when_absent() {
        assert_eq!(suggestion_value("other = 1.0\n", "elevated_pct"), None);
    }

    fn psi_of(text: &str) -> (Option<f64>, Option<f64>) {
        let doc = text.parse::<toml_edit::DocumentMut>().unwrap();
        (
            doc["psi"]["elevated_pct"].as_float(),
            doc["psi"]["full_critical_pct"].as_float(),
        )
    }
    #[test]
    fn patch_psi_block_appends_when_no_section() {
        let result = patch_psi_block("[priorities]\nsome = 1\n", 5.5, 20.0).unwrap();
        assert_eq!(psi_of(&result), (Some(5.5), Some(20.0)));
        assert!(result.contains("[priorities]"));
    }
    #[test]
    fn patch_psi_block_updates_existing_values() {
        let result = patch_psi_block(
            "[psi]\nelevated_pct = 3.0\nfull_critical_pct = 15.0\n",
            5.5,
            20.0,
        )
        .unwrap();
        assert_eq!(psi_of(&result), (Some(5.5), Some(20.0)));
        assert!(!result.contains("= 3.0") && !result.contains("= 15.0"));
    }
    #[test]
    fn patch_psi_block_inserts_missing_keys_into_existing_section() {
        assert_eq!(
            psi_of(&patch_psi_block("[psi]\n", 5.5, 20.0).unwrap()),
            (Some(5.5), Some(20.0))
        );
    }
    #[test]
    fn patch_psi_block_empty_config() {
        assert_eq!(
            psi_of(&patch_psi_block("", 5.5, 20.0).unwrap()),
            (Some(5.5), Some(20.0))
        );
    }
    #[test]
    fn patch_psi_block_preserves_other_sections() {
        let config = "[zram]\ncompact_on_elevated = true\n\n[psi]\nelevated_pct = 3.0\n\n[idle_reclaim]\nenabled = false\n";
        let result = patch_psi_block(config, 6.0, 22.0).unwrap();
        assert!(result.contains("[zram]") && result.contains("[idle_reclaim]"));
        assert_eq!(psi_of(&result), (Some(6.0), Some(22.0)));
    }
}

#[cfg(test)]
mod sweep_tests {
    use super::*;

    fn vm_rss_kb() -> u64 {
        fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
            .unwrap()
    }

    /// Regression: a read-populate maps the zero page and adds ~0 RSS.
    #[test]
    fn alloc_really_consumes_ram() {
        let before = vm_rss_kb();
        let chunk = MemChunk::alloc(64 * 1024 * 1024).unwrap();
        let grown = vm_rss_kb().saturating_sub(before);
        drop(chunk);
        assert!(
            grown >= 60 * 1024,
            "RSS grew only {grown} KB for a 64 MB chunk"
        );
    }

    /// Allocator that consumes nothing: MemAvailable never moves.
    struct Fake {
        calls: usize,
    }
    impl Probe for Fake {
        fn alloc(&mut self, _: usize) -> bool {
            self.calls += 1;
            true
        }
        fn avail_kb(&self) -> u64 {
            8_000_000
        }
        fn psi_full(&self) -> f64 {
            0.0
        }
        fn swap_in_kb(&self) -> u64 {
            0
        }
        fn pause(&self) {}
        fn interrupted(&self) -> bool {
            false
        }
    }

    #[test]
    fn sweep_aborts_when_allocation_consumes_nothing() {
        let mut p = Fake { calls: 0 };
        assert!(matches!(
            sweep(&mut p, 0, 200, 30),
            Sweep::NotReal { at_mb: 200 }
        ));
        assert_eq!(p.calls, 1, "must stop at the first fake step");
    }

    #[test]
    fn real_allocation_check_and_daemon_mode() {
        assert!(allocation_was_real(8_000_000, 7_900_000, 200_000));
        assert!(!allocation_was_real(8_000_000, 7_950_000, 200_000));
        assert!(daemon_applies("mode=apply | pressure=Normal"));
        assert!(!daemon_applies("mode=observe | pressure=Normal"));
    }
}

#[cfg(test)]
mod apply_tests {
    use super::*;
    /// H7: structural editing survives what line matching could not.
    #[test]
    fn commented_headers_and_missing_fields() {
        let cases = [
            ("[psi] # tuned\nelevated_pct = 3.0\n[other]\nx = 1\n", true),
            ("[psi]\n# elevated_pct = 9\n[other]\nx = 1\n", true),
            ("[other]\nx = 1\n", true),
            ("", true),
            ("[psi]\nfull_critical_pct = 30\n", true),
        ];
        for (input, _) in cases {
            let out = patch_psi_block(input, 4.5, 22.0).unwrap();
            let doc = out.parse::<toml_edit::DocumentMut>().unwrap();
            assert_eq!(
                doc["psi"]["elevated_pct"].as_float(),
                Some(4.5),
                "{input:?}"
            );
            assert_eq!(
                doc["psi"]["full_critical_pct"].as_float(),
                Some(22.0),
                "{input:?}"
            );
            if input.contains("[other]") {
                assert_eq!(
                    doc["other"]["x"].as_integer(),
                    Some(1),
                    "no field leaked: {input:?}"
                );
                assert!(
                    doc["other"]
                        .as_table()
                        .unwrap()
                        .get("elevated_pct")
                        .is_none()
                );
            }
        }
        // The user's trailing comment on the header survives.
        let out = patch_psi_block("[psi] # tuned\n", 4.0, 20.0).unwrap();
        assert!(out.contains("# tuned"));
    }
    #[test]
    fn suggestion_parsing_ignores_comments_and_uses_the_psi_table() {
        let text =
            "# elevated_pct = 99\n[psi]\nelevated_pct = 4.2 # suggested\nfull_critical_pct = 18\n";
        assert_eq!(suggestion_value(text, "elevated_pct"), Some(4.2));
        assert_eq!(suggestion_value(text, "full_critical_pct"), Some(18.0));
        assert_eq!(suggestion_value("[psi]\n", "elevated_pct"), None);
    }
}
