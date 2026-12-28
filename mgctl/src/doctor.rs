//! `mgctl doctor` — read-only environment introspection.
//!
//! Reports: detected GPU, swap backend, desktop environment, compositor, PSI
//! availability, active plugin binaries, and calibration status.
//! Makes zero state mutations and sends nothing to the daemon socket.

use std::fs;
use std::path::Path;

// ── Colour helpers ────────────────────────────────────────────────────────────

fn ok(s: &str) -> String {
    format!("\x1b[32m✓\x1b[0m {s}")
}
fn warn(s: &str) -> String {
    format!("\x1b[33m⚠\x1b[0m {s}")
}
fn skip(s: &str) -> String {
    format!("\x1b[90m✗\x1b[0m {s}")
}
fn bold(s: &str) -> String {
    format!("\x1b[1m{s}\x1b[0m")
}

// ── GPU detection ─────────────────────────────────────────────────────────────

#[derive(Debug)]
enum GpuVendor {
    Intel,
    Amd,
    Nvidia,
    Unknown,
}

struct GpuInfo {
    vendor: GpuVendor,
    name: String,
}

fn detect_gpu() -> Option<GpuInfo> {
    let drm_dir = Path::new("/sys/class/drm");
    let Ok(entries) = fs::read_dir(drm_dir) else {
        return None;
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        // Only top-level card nodes (card0, card1 — not card1-DP-1 etc.)
        let name = path.file_name()?.to_string_lossy().to_string();
        if !name.starts_with("card") || name.contains('-') {
            continue;
        }

        let vendor_path = path.join("device/vendor");
        let vendor_id = fs::read_to_string(&vendor_path)
            .unwrap_or_default()
            .trim()
            .to_string();

        let uevent = fs::read_to_string(path.join("device/uevent")).unwrap_or_default();

        let driver = uevent
            .lines()
            .find(|l| l.starts_with("DRIVER="))
            .and_then(|l| l.strip_prefix("DRIVER="))
            .unwrap_or("unknown")
            .to_string();

        let (vendor, label) = match vendor_id.as_str() {
            "0x8086" => (GpuVendor::Intel, format!("Intel iGPU ({})", driver)),
            "0x1002" => (GpuVendor::Amd, format!("AMD GPU ({})", driver)),
            "0x10de" => (GpuVendor::Nvidia, format!("NVIDIA GPU ({})", driver)),
            _ => (
                GpuVendor::Unknown,
                format!("Unknown GPU (vendor {})", vendor_id),
            ),
        };

        return Some(GpuInfo {
            vendor,
            name: label,
        });
    }
    None
}

// ── Swap / zram detection ─────────────────────────────────────────────────────

struct SwapInfo {
    has_zram: bool,
    devices: Vec<String>,
}

fn detect_swap() -> SwapInfo {
    let mut devices = Vec::new();
    let mut has_zram = false;

    if let Ok(content) = fs::read_to_string("/proc/swaps") {
        for line in content.lines().skip(1) {
            let dev = line.split_whitespace().next().unwrap_or("").to_string();
            if dev.contains("zram") {
                has_zram = true;
            }
            if !dev.is_empty() {
                devices.push(dev);
            }
        }
    }
    SwapInfo { has_zram, devices }
}

// ── Desktop environment detection ─────────────────────────────────────────────

struct DesktopInfo {
    de: String,
    compositor: String,
    session: String, // "wayland" or "x11"
}

fn detect_desktop() -> DesktopInfo {
    let de_env = std::env::var("XDG_CURRENT_DESKTOP")
        .or_else(|_| std::env::var("DESKTOP_SESSION"))
        .unwrap_or_else(|_| "unknown".to_string());

    let session = if std::env::var("WAYLAND_DISPLAY").is_ok() {
        "wayland".to_string()
    } else if std::env::var("DISPLAY").is_ok() {
        "x11".to_string()
    } else {
        "headless".to_string()
    };

    // Try to get real version from running process
    let plasma_version = get_version_from_proc("plasmashell");
    let gnome_version = get_version_from_proc("gnome-shell");

    let (de, compositor) = if de_env.to_uppercase().contains("KDE") || plasma_version.is_some() {
        let ver = plasma_version.as_deref().unwrap_or("?");
        let comp = if session == "wayland" {
            "KWin Wayland"
        } else {
            "KWin X11"
        };
        (format!("KDE Plasma {ver}"), comp.to_string())
    } else if de_env.to_uppercase().contains("GNOME") || gnome_version.is_some() {
        let ver = gnome_version.as_deref().unwrap_or("?");
        let comp = if session == "wayland" {
            "Mutter (Wayland)"
        } else {
            "Mutter (X11)"
        };
        (format!("GNOME Shell {ver}"), comp.to_string())
    } else if de_env.to_uppercase().contains("COSMIC") {
        ("COSMIC DE".to_string(), "cosmic-comp".to_string())
    } else {
        (de_env.clone(), format!("unknown ({})", session))
    };

    DesktopInfo {
        de,
        compositor,
        session,
    }
}

/// Try to read version from a running process's /proc/[pid]/status + cmdline.
fn get_version_from_proc(name: &str) -> Option<String> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return None;
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let pid_str = entry.file_name().to_string_lossy().to_string();
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let comm = fs::read_to_string(format!("/proc/{pid_str}/comm")).unwrap_or_default();
        if !comm.trim().starts_with(name) {
            continue;
        }

        // Read the binary path and try --version
        let exe = fs::read_link(format!("/proc/{pid_str}/exe")).ok()?;
        let out = std::process::Command::new(&exe)
            .arg("--version")
            .output()
            .ok()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = format!("{stdout}{stderr}");
        // Extract version number from first line like "plasmashell 6.6.5"
        for line in combined.lines() {
            for token in line.split_whitespace() {
                if token
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
                {
                    return Some(token.to_string());
                }
            }
        }
        return Some("installed".to_string());
    }
    None
}

// ── PSI availability ──────────────────────────────────────────────────────────

use mgd_common::psi::{GLOBAL_PSI, find_trigger_path, resolve_pressure_source};

/// Returns the running systemd version number, or `None` if it cannot be
/// determined. Used to emit a diagnostic hint when PSI trigger arming fails —
/// systemd < 254 leaves the delegated cgroup's `memory.pressure` root-owned.
fn systemd_version() -> Option<u32> {
    let out = std::process::Command::new(mgd_common::util::system_program("systemctl"))
        .arg("--version")
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    // First line is "systemd NNN" or "systemd NNN (distro-tag)"
    let first = stdout.lines().next()?;
    first.split_whitespace().nth(1)?.parse().ok()
}

/// Report the PSI source exactly as the daemon resolves it, plus whether the
/// zero-CPU kernel trigger can be armed on it.
fn report_psi() {
    if !Path::new(GLOBAL_PSI).exists() {
        println!(
            "  {}",
            warn("PSI unavailable — kernel CONFIG_PSI not enabled")
        );
        return;
    }

    let source = resolve_pressure_source();
    if source == GLOBAL_PSI {
        println!(
            "  {}",
            ok(&format!("PSI monitoring ({GLOBAL_PSI}, global)"))
        );
        println!(
            "  {}",
            warn("per-cgroup PSI unusable — daemon reads system-wide pressure")
        );
    } else {
        println!(
            "  {}",
            ok(&format!("PSI monitoring ({source}, per-session cgroup)"))
        );
    }

    match find_trigger_path() {
        Some(path) => println!(
            "  {}",
            ok(&format!(
                "PSI kernel trigger armable on {path} (zero-CPU idle)"
            ))
        ),
        None => {
            // Common cause: systemd < 254 leaves the delegated cgroup's
            // memory.pressure root-owned, so the daemon cannot open it R/W.
            // Upgrade systemd or run: sudo chown $USER
            //   /sys/fs/cgroup/user.slice/user-$(id -u).slice/.../memory.pressure
            let hint = systemd_version()
                .filter(|&v| v < 254)
                .map(|v| format!(" (systemd {v} < 254 — cgroup file is root-owned)"))
                .unwrap_or_default();
            println!(
                "  {}",
                warn(&format!(
                    "PSI trigger not armable — daemon falls back to 5s polling{hint}"
                ))
            );
        }
    }
}

// ── Plugin binary detection ───────────────────────────────────────────────────

struct PluginStatus {
    name: &'static str,
    binary: &'static str,
    running: bool,
    installed: bool,
}

fn detect_plugins() -> Vec<PluginStatus> {
    let bin_dir = mgd_common::util::home_dir().join(".local/bin");
    let plugins: &[(&str, &str)] = &[
        ("mgd-gpu-intel", "mgd-gpu-intel"),
        ("mgd-gpu-amd", "mgd-gpu-amd"),
        ("mgd-kde", "mgd-kde"),
        ("mgd-gnome", "mgd-gnome"),
        ("mgd-cosmic", "mgd-cosmic"),
        ("mgd-zram", "mgd-zram"),
    ];
    plugins
        .iter()
        .map(|(name, binary)| {
            let installed = bin_dir.join(binary).exists() || which(binary);
            let running = process_running(binary);
            PluginStatus {
                name,
                binary,
                running,
                installed,
            }
        })
        .collect()
}

fn which(binary: &str) -> bool {
    std::process::Command::new("which")
        .arg(binary)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn process_running(name: &str) -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let pid_str = entry.file_name().to_string_lossy().to_string();
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let comm = fs::read_to_string(format!("/proc/{pid_str}/comm")).unwrap_or_default();
        if comm.trim() == name {
            return true;
        }
    }
    false
}

// ── GPU cache status (live query, read-only) ──────────────────────────────────

fn report_gpu_cache(daemon_running: bool, gpu_applicable: bool) {
    if !gpu_applicable || !daemon_running {
        return;
    }
    // Err = daemon not reachable — already reported above.
    if let Ok(resp) = crate::query_socket("gpu-info", 3) {
        // Parse "gpu_pids=<n> total_kb=<n> newest_obs=<s>"
        let mut pids: Option<u64> = None;
        let mut total_kb: Option<u64> = None;
        let mut newest: Option<String> = None;
        for part in resp.split_whitespace() {
            if let Some(v) = part.strip_prefix("gpu_pids=") {
                pids = v.parse().ok();
            }
            if let Some(v) = part.strip_prefix("total_kb=") {
                total_kb = v.parse().ok();
            }
            if let Some(v) = part.strip_prefix("newest_obs=") {
                newest = Some(v.to_string());
            }
        }
        let pids = pids.unwrap_or(0);
        let total_mb = total_kb.unwrap_or(0) / 1024;
        let age = newest.as_deref().unwrap_or("none");
        if pids == 0 {
            println!(
                "  {}",
                warn("GPU cache empty — plugin connected but no observations yet")
            );
        } else {
            println!(
                "  {}",
                ok(&format!(
                    "GPU cache: {pids} PID(s), {total_mb} MB resident, last obs {age}"
                ))
            );
        }
    }
}

// ── Calibration status ────────────────────────────────────────────────────────

struct CalibrationInfo {
    calibrated_at: Option<String>,
    target_available_pct: Option<u32>,
    swap_onset_mb: Option<u64>,
    psi_recovery_secs: Option<u64>,
}

fn read_calibration() -> CalibrationInfo {
    let json_path = mgd_common::util::home_dir().join(".local/share/mgd/calibration.json");
    let toml_path = mgd_common::util::home_dir().join(".config/mgd/calibration.toml");

    let mut info = CalibrationInfo {
        calibrated_at: None,
        target_available_pct: None,
        swap_onset_mb: None,
        psi_recovery_secs: None,
    };

    // Read machine data from JSON
    if let Ok(data) = fs::read_to_string(&json_path)
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&data)
    {
        info.calibrated_at = v["calibrated_at"].as_str().map(|s| s.to_string());
        info.swap_onset_mb = v["swap_onset_mb"].as_u64();
        info.psi_recovery_secs = v["psi_recovery_secs"].as_u64();
    }

    // Read derived threshold from TOML suggestion
    if let Ok(data) = fs::read_to_string(&toml_path) {
        for line in data.lines() {
            if let Some(rest) = line.trim().strip_prefix("target_available_pct")
                && let Some(val) = rest.split('=').nth(1)
            {
                let num: String = val
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == ' ')
                    .collect();
                info.target_available_pct = num.trim().parse().ok();
            }
        }
    }

    info
}

/// Old `mgctl calibrate` runs recorded the sweep cap (30 x 200 MB) as the "onset"
/// when no pressure was ever created. Such a record carries no information.
fn sweep_looks_invalid(swap_onset_mb: u64) -> bool {
    swap_onset_mb >= 6000
}

/// Warn about `calibration.toml` and the target. Warn only: never touches the file.
fn calibration_warning(target: &serde_json::Value) -> Option<String> {
    if target["applied"] == true {
        let why = if target["sweep_target"] == true {
            "sweep_target = true, no explicit [thresholds] value"
        } else {
            "older daemon build or config not reloaded: run `mgctl reload`, or restart after upgrading"
        };
        return Some(format!(
            "daemon uses the calibrated target_available_pct={} from ~/.config/mgd/calibration.toml ({why}); verify it",
            target["effective"]
        ));
    }
    (!target["calibrated"].is_null() && target["sweep_target"] != true).then(|| {
        format!(
            "~/.config/mgd/calibration.toml (target {}) exists but is ignored: [calibration] sweep_target = false",
            target["calibrated"]
        )
    })
}

// ── Passive calibration (daemon-side, suggest-don't-apply) ───────────────────

/// First numeric value for `key = <num>` in a flat TOML string (comments ok).
fn toml_num(data: &str, key: &str) -> Option<f64> {
    data.lines().find_map(|line| {
        let line = line.trim();
        let rest = line.strip_prefix(key)?.trim_start();
        let val = rest.strip_prefix('=')?;
        let val = val.split('#').next()?.trim();
        val.parse().ok()
    })
}

/// Reports the daemon's passive [psi] calibration: a ready suggestion file,
/// accumulation progress, or nothing yet. Read-only, mirrors the paths in
/// mgd's maintenance.rs.
fn report_passive_calibration() {
    let base = mgd_common::util::home_dir().join(".local/share/mgd");
    let suggestion_path = base.join("calibration_suggestion.toml");
    let state_path = base.join("calibration_state.toml");

    if let Ok(data) = fs::read_to_string(&suggestion_path) {
        println!(
            "  {}",
            ok(&format!(
                "passive [psi] suggestion ready → {}",
                suggestion_path.display()
            ))
        );
        if let Some(v) = toml_num(&data, "elevated_pct") {
            println!("  {:30} {:.1}%", "suggested elevated_pct:", v);
        }
        if let Some(v) = toml_num(&data, "full_critical_pct") {
            println!("  {:30} {:.1}%", "suggested full_critical_pct:", v);
        }
        println!("  Review the file, paste into ~/.config/mgd/priorities.toml, then: mgctl reload");
    } else if let Ok(data) = fs::read_to_string(&state_path) {
        let hours = toml_num(&data, "observed_secs").unwrap_or(0.0) / 3600.0;
        let events = toml_num(&data, "stall_events").unwrap_or(0.0) as u64;
        println!(
            "  {}",
            warn(&format!(
                "passive [psi] calibration accumulating — {hours:.1}h observed, {events} stall episodes (suggests after 24h + 10 episodes)"
            ))
        );
    } else {
        println!(
            "  {}",
            skip("passive [psi] calibration: no data yet (collected while mgd runs)")
        );
    }
}

// ── Main entry ────────────────────────────────────────────────────────────────

pub fn run() -> i32 {
    let gpu = detect_gpu();
    let swap = detect_swap();
    let desktop = detect_desktop();
    let plugins = detect_plugins();
    let cal = read_calibration();

    println!("{}", bold("mgd doctor — environment report"));
    println!();

    // ── Environment ───────────────────────────────────────────────────────────
    println!("{}", bold("Environment:"));

    match &gpu {
        Some(g) => println!("  {:12} {}", "GPU:", g.name),
        None => println!("  {:12} not detected", "GPU:"),
    }

    if swap.devices.is_empty() {
        println!("  {:12} none", "Swap:");
    } else {
        for dev in &swap.devices {
            println!("  {:12} {}", "Swap:", dev);
        }
    }

    println!("  {:12} {} ({})", "Desktop:", desktop.de, desktop.session);
    println!("  {:12} {}", "Compositor:", desktop.compositor);
    println!();

    // ── Core features ─────────────────────────────────────────────────────────
    println!("{}", bold("Core features:"));

    report_psi();

    let daemon_running = process_running("mgd");
    if daemon_running {
        println!("  {}", ok("mgd daemon running"));
    } else {
        println!(
            "  {}",
            warn("mgd daemon not running (start: systemctl --user start mgd)")
        );
    }
    println!();

    // ── Plugins ───────────────────────────────────────────────────────────────
    println!("{}", bold("Plugins:"));

    // Determine which plugins are relevant for this hardware
    let gpu_vendor_str = gpu
        .as_ref()
        .map(|g| match g.vendor {
            GpuVendor::Intel => "intel",
            GpuVendor::Amd => "amd",
            GpuVendor::Nvidia => "nvidia",
            GpuVendor::Unknown => "unknown",
        })
        .unwrap_or("unknown");

    let de_lower = desktop.de.to_lowercase();

    let mut gpu_plugin_applicable = false;
    for p in &plugins {
        // Determine if this plugin is applicable to this system
        let applicable = match p.binary {
            "mgd-gpu-intel" => gpu_vendor_str == "intel",
            "mgd-gpu-amd" => gpu_vendor_str == "amd",
            "mgd-kde" => de_lower.contains("kde") || de_lower.contains("plasma"),
            "mgd-gnome" => de_lower.contains("gnome"),
            "mgd-cosmic" => de_lower.contains("cosmic"),
            "mgd-zram" => swap.has_zram,
            _ => true,
        };

        if applicable && (p.binary == "mgd-gpu-intel" || p.binary == "mgd-gpu-amd") && p.running {
            gpu_plugin_applicable = true;
        }

        let line = if !applicable {
            skip(&format!("{:<18} (not applicable on this system)", p.name))
        } else if p.running {
            ok(&format!("{:<18} running", p.name))
        } else if p.installed {
            warn(&format!("{:<18} installed but not running", p.name))
        } else {
            warn(&format!("{:<18} not installed (run ./install.sh)", p.name))
        };
        println!("  {line}");
    }
    report_gpu_cache(daemon_running, gpu_plugin_applicable);
    println!();

    // ── Thresholds / calibration ──────────────────────────────────────────────
    println!("{}", bold("Thresholds:"));

    if let Some(ref ts) = cal.calibrated_at {
        println!("  Calibration recorded at {ts}");
        if let Some(pct) = cal.target_available_pct {
            println!("  {:30} {}%", "target_available_pct:", pct);
        }
        let unvalidated = cal.swap_onset_mb.is_some_and(sweep_looks_invalid);
        let tag = if unvalidated {
            "  (unvalidated: the sweep never reached pressure; ignore)"
        } else {
            ""
        };
        if let Some(mb) = cal.swap_onset_mb {
            println!("  {:30} {} MB{tag}", "swap_onset_mb:", mb);
        }
        if let Some(secs) = cal.psi_recovery_secs {
            println!("  {:30} {}s{tag}", "psi_recovery_secs:", secs);
        }
    } else {
        println!(
            "  {}",
            warn("No calibration record. Check the configured target or RAM scaling.")
        );
        println!("  Run: mgctl calibrate");
    }
    if let Some(v) = crate::inspect::live()
        && let Some(w) = calibration_warning(&v["target"])
    {
        println!("  {}", warn(&w));
    }
    println!(
        "  Check effective values with mgctl config explain thresholds.target_available_pct and mgctl config effective --diff"
    );
    report_passive_calibration();
    println!();

    // ── Privilege / caps ──────────────────────────────────────────────────────
    println!("{}", bold("Privileges:"));

    check_cap("criu", "CRIU checkpoint/restore");
    check_cap("mgd-zram-reclaim", "zram proactive reclaim (CAP_SYS_ADMIN)");
    if crate::inspect::live()
        .is_some_and(|v| v["values"]["reclaim"]["proactive_swap_reclaim"] == true)
        && let Some(w) = reclaim_helper_warning(getcap_of("mgd-zram-reclaim").as_deref())
    {
        println!("  {}", warn(&w));
    }

    println!();
    println!("{}", bold("To re-run after changes:  mgctl doctor"));

    0
}

/// `getcap` text for the first existing copy of `binary` in the places the install
/// scripts and the daemon use. `None` = not installed anywhere.
fn getcap_of(binary: &str) -> Option<String> {
    let home = mgd_common::util::home_dir();
    [
        std::path::PathBuf::from("/usr/local/bin").join(binary),
        std::path::PathBuf::from("/usr/bin").join(binary),
        home.join(".local/bin").join(binary),
    ]
    .into_iter()
    .find(|p| p.exists())
    .map(|p| {
        std::process::Command::new("getcap")
            .arg(&p)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    })
}

fn check_cap(binary: &str, label: &str) {
    match getcap_of(binary) {
        None => println!("  {}", skip(&format!("{binary} not found"))),
        Some(caps) if caps.is_empty() => {
            println!("  {}", warn(&format!("{label} — no capabilities set")))
        }
        Some(caps) => println!(
            "  {}",
            ok(&format!(
                "{label} — {}",
                caps.split_whitespace().last().unwrap_or("?")
            ))
        ),
    }
}

/// Warning when `[reclaim] proactive_swap_reclaim` is on but the helper cannot work.
fn reclaim_helper_warning(getcap: Option<&str>) -> Option<String> {
    match getcap {
        None => Some(
            "[reclaim] proactive_swap_reclaim = true but mgd-zram-reclaim is not installed; the daemon disables the feature for the session".into(),
        ),
        Some(caps) if !caps.contains("cap_sys_admin") => Some(
            "[reclaim] proactive_swap_reclaim = true but mgd-zram-reclaim lacks cap_sys_admin (run install.sh --privileged)".into(),
        ),
        Some(_) => None,
    }
}

#[cfg(test)]
mod calibration_warning_tests {
    use super::*;
    #[test]
    fn warns_when_applied_or_ignored() {
        let applied = serde_json::json!({"calibrated":35.0,"applied":true,"effective":35.0,"sweep_target":true});
        assert!(
            calibration_warning(&applied)
                .unwrap()
                .contains("uses the calibrated")
        );
        let ignored = serde_json::json!({"calibrated":35.0,"applied":false,"effective":15.0,"sweep_target":false});
        assert!(calibration_warning(&ignored).unwrap().contains("ignored"));
        let old_daemon = serde_json::json!({"calibrated":35.0,"applied":true,"effective":35.0});
        assert!(
            calibration_warning(&old_daemon)
                .unwrap()
                .contains("mgctl reload")
        );
        let none = serde_json::json!({"calibrated":null,"applied":false,"effective":15.0,"sweep_target":false});
        assert!(calibration_warning(&none).is_none());
        // Opted in but an explicit target overrides it: nothing to warn about.
        let explicit = serde_json::json!({"calibrated":35.0,"applied":false,"effective":20.0,"sweep_target":true});
        assert!(calibration_warning(&explicit).is_none());
    }
}

#[cfg(test)]
mod reclaim_helper_tests {
    use super::*;
    #[test]
    fn helper_needs_to_exist_with_cap_sys_admin() {
        assert!(
            reclaim_helper_warning(None)
                .unwrap()
                .contains("not installed")
        );
        assert!(
            reclaim_helper_warning(Some(""))
                .unwrap()
                .contains("lacks cap_sys_admin")
        );
        assert!(
            reclaim_helper_warning(Some("/usr/local/bin/mgd-zram-reclaim cap_sys_admin=ep"))
                .is_none()
        );
    }
}

#[cfg(test)]
mod sweep_validity_tests {
    use super::*;
    #[test]
    fn a_sweep_that_hit_its_cap_is_unvalidated() {
        assert!(sweep_looks_invalid(6000));
        assert!(!sweep_looks_invalid(3200));
    }
}
