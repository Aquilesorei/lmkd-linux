// ── RAM-scaling helpers ───────────────────────────────────────────────────────

/// Returns the appropriate free-RAM target percentage for this machine's total RAM.
/// Larger machines need less proportional headroom; smaller machines need more.
///
/// Scaling table:
///   < 8 GB   → 20%   (tight machines — compositor takes a big share)
///   8–16 GB  → 15%   (typical laptop — original conservative default)
///   16–32 GB → 12%   (workstation — comfortable headroom without waste)
///   > 32 GB  → 10%   (server/high-RAM — proportional guard is still ample)
pub fn ram_scaled_target_pct() -> f64 {
    let total_kb = crate::meminfo::read_total_kb();
    let total_gb = total_kb as f64 / (1024.0 * 1024.0);
    if total_gb < 8.0 {
        20.0
    } else if total_gb < 16.0 {
        15.0
    } else if total_gb < 32.0 {
        12.0
    } else {
        10.0
    }
}

/// Try to load target_available_pct from `mgctl calibrate` output.
/// Returns None if no calibration file exists or it cannot be parsed.
pub fn load_calibrated_target_pct() -> Option<f64> {
    if cfg!(test) {
        return None;
    }
    let path = crate::util::home_dir().join(".config/mgd/calibration.toml");
    let content = std::fs::read_to_string(&path).ok()?;
    parse_calibrated_target_pct(&content)
}

fn parse_calibrated_target_pct(content: &str) -> Option<f64> {
    let doc = content.parse::<toml::Value>().ok()?;
    let value = doc
        .get("thresholds")
        .unwrap_or(&doc)
        .get("target_available_pct")?;
    let n = value
        .as_float()
        .or_else(|| value.as_integer().map(|v| v as f64))?;
    n.is_finite().then(|| n.clamp(5.0, 50.0))
}

/// Record the target selected at load time, including its provenance.
pub fn resolve_target(raw: &mut crate::settings::RawConfig) -> serde_json::Value {
    use crate::settings::CalibrationMode;
    let configured = raw.thresholds.target_available_pct;
    let calibrated = load_calibrated_target_pct();
    let applied = configured.is_none()
        && raw.calibration.mode != CalibrationMode::Manual
        && calibrated.is_some();
    let effective = configured
        .or(calibrated.filter(|_| applied))
        .unwrap_or_else(ram_scaled_target_pct);
    raw.thresholds.target_available_pct = Some(effective);
    serde_json::json!({"configured":configured,"calibrated":calibrated,"applied":applied,"effective":effective})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_calibrated_target_pct() {
        let content = "\
[thresholds]
target_available_pct = 35      # swap onset was at 6000MB
psi_recovery_secs    = 5
";
        assert_eq!(parse_calibrated_target_pct(content), Some(35.0));

        let content_no_space = "target_available_pct=22.5";
        assert_eq!(parse_calibrated_target_pct(content_no_space), Some(22.5));

        let content_invalid = "target_available_pct = invalid";
        assert_eq!(parse_calibrated_target_pct(content_invalid), None);
    }
}
