//! `mgctl metrics export --from DATE --to DATE`: print the daemon's metric lines
//! (`~/.local/share/mgd/metrics/YYYY-MM-DD.jsonl`, UTC days), oldest first.

use std::fs;

fn is_date(s: &str) -> bool {
    s.len() == 10
        && s.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
}

/// File stems (dates) within `from..=to`, sorted. Lexicographic order is date order.
fn select(mut stems: Vec<String>, from: &str, to: &str) -> Vec<String> {
    stems.retain(|s| is_date(s) && s.as_str() >= from && s.as_str() <= to);
    stems.sort();
    stems
}

pub fn run(args: &[String]) -> i32 {
    let opt = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .map(String::as_str)
    };
    if args.first().map(String::as_str) != Some("export") {
        eprintln!("usage: mgctl metrics export [--from YYYY-MM-DD] [--to YYYY-MM-DD]");
        return 1;
    }
    let (from, to) = (
        opt("--from").unwrap_or("0000-00-00"),
        opt("--to").unwrap_or("9999-99-99"),
    );
    if [from, to] != [from, to].map(|d| if is_date(d) { d } else { "" }) {
        eprintln!("mgctl metrics: dates must look like YYYY-MM-DD");
        return 1;
    }
    let dir = mgd_common::util::home_dir().join(".local/share/mgd/metrics");
    let stems = fs::read_dir(&dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .strip_suffix(".jsonl")
                        .map(String::from)
                })
                .collect()
        })
        .unwrap_or_default();
    for stem in select(stems, from, to) {
        match fs::read_to_string(dir.join(format!("{stem}.jsonl"))) {
            Ok(text) => print!("{text}"),
            Err(e) => eprintln!("mgctl metrics: {stem}: {e}"),
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_inclusive_range_in_date_order() {
        let stems = [
            "2026-12-03",
            "2026-12-01",
            "notes",
            "2026-12-02",
            "2027-01-01",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(
            select(stems, "2026-12-01", "2026-12-02"),
            ["2026-12-01", "2026-12-02"]
        );
        assert!(is_date("2026-12-23") && !is_date("2026-1-23"));
    }
}
