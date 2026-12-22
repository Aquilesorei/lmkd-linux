use mgd_common::meminfo::parse_kb;
use mgd_common::types::Kb;

pub struct MemInfo {
    pub available_kb: Kb,
    pub total_kb: Kb,
    pub swap_free_kb: Kb,
    pub swap_total_kb: Kb,
}

impl MemInfo {
    pub fn swap_used_pct(&self) -> f64 {
        if self.swap_total_kb.0 == 0 {
            return 0.0;
        }
        self.swap_total_kb.saturating_sub(self.swap_free_kb).0 as f64 / self.swap_total_kb.0 as f64
            * 100.0
    }
}

/// Parses /proc/meminfo text. The flag is true only when every essential field
/// was present and consistent; a lenient caller may still use the zero-filled
/// values, a pressure controller must not.
pub fn parse_meminfo(content: &str) -> (MemInfo, bool) {
    let mut total = 0u64;
    let mut available = 0u64;
    let mut swap_total = 0u64;
    let mut swap_free = 0u64;
    let mut seen = [false; 4];
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("MemTotal:") {
            total = parse_kb(v);
            seen[0] = true;
        } else if let Some(v) = line.strip_prefix("MemAvailable:") {
            available = parse_kb(v);
            seen[1] = true;
        } else if let Some(v) = line.strip_prefix("SwapTotal:") {
            swap_total = parse_kb(v);
            seen[2] = true;
        } else if let Some(v) = line.strip_prefix("SwapFree:") {
            swap_free = parse_kb(v);
            seen[3] = true;
        }
    }
    let complete = seen.iter().all(|s| *s) && total > 0 && swap_free <= swap_total;
    (
        MemInfo {
            available_kb: Kb(available),
            total_kb: Kb(total),
            swap_free_kb: Kb(swap_free),
            swap_total_kb: Kb(swap_total),
        },
        complete,
    )
}

/// Strict read: `None` when /proc/meminfo is unreadable or incomplete (e.g. a
/// missing SwapFree next to a valid SwapTotal would look like exhausted swap).
pub fn try_read_meminfo() -> Option<MemInfo> {
    let content = std::fs::read_to_string("/proc/meminfo").ok()?;
    let (info, complete) = parse_meminfo(&content);
    complete.then_some(info)
}

/// Lenient read for advisory callers: unavailable fields read as zero, which
/// those callers treat conservatively (nothing is restored or reclaimed).
pub fn read_meminfo() -> MemInfo {
    std::fs::read_to_string("/proc/meminfo")
        .map(|c| parse_meminfo(&c).0)
        .unwrap_or(MemInfo {
            available_kb: Kb(0),
            total_kb: Kb(0),
            swap_free_kb: Kb(0),
            swap_total_kb: Kb(0),
        })
}

/// Strict variant: `None` unless BOTH counters are present and numeric.
pub fn parse_vmstat_swap_checked(content: &str) -> Option<(u64, u64)> {
    let (mut pswpin, mut pswpout) = (None, None);
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("pswpin ") {
            pswpin = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("pswpout ") {
            pswpout = v.trim().parse().ok();
        }
    }
    Some((pswpin?, pswpout?))
}

/// Strict read of the cumulative swap counters (`None` when unavailable).
pub fn read_vmstat_swap_counters_checked() -> Option<(u64, u64)> {
    parse_vmstat_swap_checked(&std::fs::read_to_string("/proc/vmstat").ok()?)
}

#[cfg(test)]
pub fn parse_vmstat_swap(content: &str) -> (u64, u64) {
    let mut pswpin = 0u64;
    let mut pswpout = 0u64;
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("pswpin ") {
            pswpin = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("pswpout ") {
            pswpout = v.trim().parse().unwrap_or(0);
        }
        if pswpin > 0 && pswpout > 0 {
            break;
        }
    }
    (pswpin, pswpout)
}

#[cfg(test)]
mod tests {
    use super::{parse_meminfo, parse_vmstat_swap, parse_vmstat_swap_checked};

    /// E3: SwapTotal without SwapFree must not read as "swap fully used".
    #[test]
    fn incomplete_meminfo_is_not_usable() {
        let full = "MemTotal: 100 kB\nMemAvailable: 50 kB\nSwapTotal: 10 kB\nSwapFree: 10 kB\n";
        assert!(parse_meminfo(full).1);
        assert!(!parse_meminfo("MemTotal: 100 kB\nMemAvailable: 50 kB\nSwapTotal: 10 kB\n").1);
        assert!(!parse_meminfo("").1);
        assert!(!parse_meminfo("MemTotal: 100 kB\nSwapTotal: 10 kB\nSwapFree: 10 kB\n").1);
    }

    #[test]
    fn checked_vmstat_needs_both_counters() {
        assert_eq!(
            parse_vmstat_swap_checked("pswpin 1\npswpout 2\n"),
            Some((1, 2))
        );
        assert_eq!(parse_vmstat_swap_checked("pswpin 1\n"), None);
        assert_eq!(parse_vmstat_swap_checked(""), None);
        assert_eq!(
            parse_vmstat_swap_checked("pswpin 0\npswpout 0\n"),
            Some((0, 0))
        );
    }

    #[test]
    fn test_parse_vmstat_swap_normal() {
        let content = "pgfault 12345\npswpin 100\npswpout 200\npgmajfault 5\n";
        assert_eq!(parse_vmstat_swap(content), (100, 200));
    }

    #[test]
    fn test_parse_vmstat_swap_missing_fields() {
        let content = "pgfault 12345\npgmajfault 5\n";
        assert_eq!(parse_vmstat_swap(content), (0, 0));
    }

    #[test]
    fn test_parse_vmstat_swap_partial() {
        let content = "pswpin 42\npgfault 99\n";
        assert_eq!(parse_vmstat_swap(content), (42, 0));
    }
}
