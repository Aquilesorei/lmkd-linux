//! Static analysis runs only in mgctl. A concrete witness proves overlap,
//! while shadowing requires identical expressions or a finite language.
use mgd_common::settings::*;
use regex::Regex;
use serde_json::{Value, json};
use toml_edit::{ImDocument, Item};

pub fn literals(pattern: &str) -> Vec<&str> {
    let Some(body) = pattern.strip_prefix('^').and_then(|p| p.strip_suffix('$')) else {
        return vec![];
    };
    let body = if let Some(b) = body.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        b
    } else if body.contains('|') {
        return vec![];
    } else {
        body
    };
    let terms: Vec<_> = body.split('|').collect();
    if terms.iter().all(|s| {
        !s.is_empty()
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b" _-/:".contains(&c))
    }) {
        terms
    } else {
        vec![]
    }
}
/// Plain names in a `^(a|b\\+\\+|c)$`-style pattern, unescaped. Alternatives with
/// regex operators are skipped (their reach cannot be listed).
fn literal_terms(pattern: &str) -> Vec<String> {
    let Some(body) = pattern.strip_prefix('^').and_then(|p| p.strip_suffix('$')) else {
        return vec![];
    };
    let body = body
        .strip_prefix('(')
        .and_then(|b| b.strip_suffix(')'))
        .unwrap_or(body);
    body.split('|')
        .filter_map(|alt| {
            let mut out = String::new();
            let mut chars = alt.chars();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => out.push(chars.next().filter(|n| !n.is_ascii_alphanumeric())?),
                    '.' | '*' | '+' | '?' | '[' | ']' | '(' | ')' | '{' | '}' | '^' | '$' => {
                        return None;
                    }
                    c => out.push(c),
                }
            }
            (!out.is_empty()).then_some(out)
        })
        .collect()
}

pub fn analyze(text: &str, suggestion: &str) -> Vec<Value> {
    let mut out = vec![];
    let starts: Vec<_> = text.match_indices('\n').map(|(i, _)| i + 1).collect();
    let mut emit = |severity: &str,
                    id: &str,
                    section: &str,
                    offset: Option<usize>,
                    message: &str,
                    fix: &str| {
        if out.len() < 4096 {
            out.push(json!({"severity":severity,"id":id,"section":section,"line":offset.map(|n|1+starts.partition_point(|&line|line<=n)),"explanation":message,"correction":fix}));
        } else if out.len() == 4096 {
            out.push(json!({"severity":"ERROR","id":"ANALYSIS_LIMIT","section":"root","line":null,"explanation":"More than 4096 findings","correction":"Resolve earlier findings and retry"}));
        }
    };
    let doc = match ImDocument::parse(text) {
        Ok(d) => d,
        Err(e) => {
            emit(
                "ERROR",
                "INVALID_TOML",
                "root",
                e.span().map(|s| s.start),
                "Malformed TOML",
                "Check syntax and repeated keys",
            );
            return out;
        }
    };
    let schema = json!(parse("").unwrap());
    for (section, item) in doc.iter() {
        let pos = item.span().map(|s| s.start);
        match section {
            "firefox" => {
                emit(
                    "WARNING",
                    "LEGACY_FIREFOX",
                    section,
                    pos,
                    "This legacy watcher is inactive. Firefox application rules still apply.",
                    "Keep for compatibility or archive after review",
                );
                continue;
            }
            "gnome" | "cosmic" | "gpu" | "gpu_intel" | "gpu_amd" | "kde" => {
                emit(
                    "WARNING",
                    "UNSUPPORTED_PLUGIN",
                    section,
                    pos,
                    "No plugin consumes this table",
                    "Use plasma and plasma_discover for KDE. GPU observers have no configurable fields",
                );
                continue;
            }
            "generated" | "category_priorities" => continue,
            _ if schema.get(section).is_none() => {
                emit(
                    "ERROR",
                    "UNKNOWN_SECTION",
                    section,
                    pos,
                    "Unknown table or root key",
                    "Check the spelling against the template",
                );
                continue;
            }
            _ => {}
        }
        let tables: Vec<_> = if let Some(a) = item.as_array_of_tables() {
            a.iter().map(|t| t as &dyn toml_edit::TableLike).collect()
        } else if let Some(a) = item.as_array() {
            a.iter()
                .filter_map(|v| v.as_inline_table().map(|t| t as &dyn toml_edit::TableLike))
                .collect()
        } else {
            item.as_table_like().into_iter().collect()
        };
        for (i, t) in tables.iter().enumerate() {
            for (key, v) in t.iter() {
                let offset = v.span().map(|s| s.start);
                if section == "thresholds" && key == "psi_recovery_secs" {
                    emit(
                        "WARNING",
                        "CALIBRATION_METADATA",
                        "thresholds.psi_recovery_secs",
                        offset,
                        "Measured recovery time is informational",
                        "Keep it in calibration.toml only",
                    );
                    continue;
                }
                if matches!(section, "apps" | "protect")
                    && key == "pattern"
                    && v.as_str().is_some_and(|pat| Regex::new(pat).is_err())
                {
                    emit(
                        "ERROR",
                        "INVALID_REGEX",
                        &format!("{section}[{}].pattern", i + 1),
                        offset,
                        "Invalid Rust regular expression",
                        "Correct the pattern",
                    );
                }
                if key == "priority" && v.as_integer().is_some_and(|n| !(0..=100).contains(&n)) {
                    emit(
                        "ERROR",
                        "INVALID_PRIORITY",
                        section,
                        offset,
                        "Priority out of range",
                        "Choose a priority between 0 and 100",
                    );
                }
                let known = match section {
                    "apps" => matches!(
                        key,
                        "name"
                            | "pattern"
                            | "priority"
                            | "checkpoint"
                            | "auto_kill_idle_after"
                            | "cleanup_mode"
                            | "min_gain_mb"
                            | "cooldown_sec"
                            | "ignore_foreground"
                    ),
                    "protect" => matches!(key, "name" | "pattern"),
                    "clean_paths" => matches!(
                        key,
                        "root"
                            | "kind"
                            | "min_size_mb"
                            | "idle_after"
                            | "action"
                            | "cleanup_mode"
                            | "min_gain_mb"
                            | "cooldown_sec"
                    ),
                    _ => schema[section].get(key).is_some(),
                };
                if !known {
                    let path = if item.is_array_of_tables() || item.is_array() {
                        format!("{section}[{}].{key}", i + 1)
                    } else {
                        format!("{section}.{key}")
                    };
                    emit(
                        "ERROR",
                        "UNKNOWN_FIELD",
                        &path,
                        v.span().map(|s| s.start),
                        "Unknown configuration field",
                        "Check the field name",
                    );
                }
            }
        }
    }
    let loc = |section: &str, key: &str| doc.get(section)?.get(key)?.span().map(|s| s.start);
    if let Ok(raw) = parse(text) {
        let psi = raw.psi;
        let mut previous = 0.;
        for (key, value) in [
            ("elevated_pct", psi.elevated_pct),
            ("high_pct", psi.high_pct),
            ("critical_pct", psi.critical_pct),
            ("emergency_pct", psi.emergency_pct),
        ] {
            if !(value > previous && value <= 100.) {
                emit(
                    "ERROR",
                    "PSI_ORDER",
                    &format!("psi.{key}"),
                    loc("psi", key).or_else(|| doc.get("psi")?.span().map(|s| s.start)),
                    "PSI tiers must increase strictly, including implicit defaults",
                    "Use 0 < elevated < high < critical < emergency <= 100",
                );
            }
            previous = value;
        }
    }
    let Ok(mut r) = validate(text) else {
        emit(
            "ERROR",
            "INVALID_VALUE",
            "configuration",
            None,
            "Invalid field type, mode, expression, priority or threshold",
            "Run mgctl validate FILE for parser details",
        );
        return out;
    };
    let overlay = is_generated_overlay(text);
    if overlay {
        // Only inherited rules participate in conflict checks. Their locations
        // are in the embedded template, never in this user file.
        let base = validate(TEMPLATE).expect("validated template");
        r.protect = base.protect;
        r.apps = base.apps;
    }
    if loc("policy", "mode").is_none() && !overlay {
        emit(
            "WARNING",
            "IMPLICIT_POLICY",
            "policy.mode",
            None,
            "Missing policy defaults to observe and blocks interventions",
            "Choose observe or apply explicitly. A mode change requires restart",
        );
    }
    if r.policy.mode == Mode::Observe && !overlay {
        emit(
            "INFO",
            "POLICY_BLOCK",
            "policy.mode",
            loc("policy", "mode"),
            "Interventions are blocked",
            "Restart after an intentional switch to apply",
        );
    }
    let report = resolve_psi(&mut r, text, suggestion);
    if r.calibration.mode == CalibrationMode::Auto && !overlay {
        emit(
            "INFO",
            "AUTO_PSI",
            "calibration.mode",
            loc("calibration", "mode"),
            "Valid passive suggestions can override explicit PSI thresholds at load",
            "Select prefer_manual to keep explicit values",
        );
    }
    for (k, v) in report.as_object().unwrap() {
        let path = format!("psi.{k}");
        if v["invalid"] == true {
            emit(
                "WARNING",
                "INVALID_SUGGESTION",
                &path,
                loc("psi", k),
                "Invalid calibration suggestion ignored",
                "Review calibration_suggestion.toml",
            );
        }
        if !v["configured"].is_null()
            && !v["calibrated"].is_null()
            && v["configured"] != v["calibrated"]
        {
            let auto = v["applied"] == true;
            emit(
                if auto { "WARNING" } else { "INFO" },
                if auto {
                    "CALIBRATION_OVERRIDE"
                } else {
                    "CALIBRATION_DIFFERENCE"
                },
                &path,
                loc("psi", k),
                &format!(
                    "Configured {}, suggested {}, effective {}",
                    v["configured"], v["calibrated"], v["effective"]
                ),
                "Choose calibration.mode = manual, prefer_manual or auto",
            );
        }
    }
    for (sec, key, bad) in [
        ("psi", "full_critical_pct", r.psi.full_critical_pct > 100.),
        (
            "thresholds",
            "target_available_pct",
            r.thresholds.target_available_pct == Some(0.),
        ),
        (
            "spike_mode",
            "cpu_threshold_pct",
            !(0.0..=100.).contains(&r.spike_mode.cpu_threshold_pct),
        ),
        (
            "spike_mode",
            "idle_cpu_threshold_pct",
            !(0.0..=100.).contains(&r.spike_mode.idle_cpu_threshold_pct),
        ),
        ("spike_mode", "min_samples", r.spike_mode.min_samples == 0),
        (
            "spike_mode",
            "idle_ticks_required",
            r.spike_mode.idle_ticks_required == 0,
        ),
        (
            "process_leak_guard",
            "min_group_count",
            r.process_leak_guard.min_group_count == 0,
        ),
        (
            "reclaim",
            "threshold_pct",
            !(0.0..=100.).contains(&r.reclaim.threshold_pct),
        ),
        (
            "reclaim",
            "decompressed_headroom_mult",
            !r.reclaim.decompressed_headroom_mult.is_finite()
                || r.reclaim.decompressed_headroom_mult < 1.,
        ),
        (
            "idle_reclaim",
            "max_swap_occupancy_pct",
            !(0.0..=100.).contains(&r.idle_reclaim.max_swap_occupancy_pct),
        ),
        (
            "idle_reclaim",
            "important_min_priority",
            r.idle_reclaim.important_enabled
                && !(20..50).contains(&r.idle_reclaim.important_min_priority),
        ),
        (
            "spike_mode",
            "oscillation_drop_factor",
            !(0.0..1.).contains(&r.spike_mode.oscillation_drop_factor),
        ),
        (
            "spike_mode",
            "headroom_factor",
            !r.spike_mode.headroom_factor.is_finite() || r.spike_mode.headroom_factor <= 0.,
        ),
        (
            "spike_mode",
            "throttled_cpu_weight",
            !(1..=10000).contains(&r.spike_mode.throttled_cpu_weight),
        ),
        (
            "process_leak_guard",
            "min_samples",
            r.process_leak_guard.min_samples == 0,
        ),
    ] {
        if bad {
            emit(
                "ERROR",
                "THRESHOLD_RANGE",
                &format!("{sec}.{key}"),
                loc(sec, key),
                "Unsafe or unreachable threshold",
                "Use a finite value within the documented range",
            );
        }
    }
    // Older templates shipped `log_keep` under [category_priorities], where the
    // daemon never reads it (it is parsed as a desktop category named "log_keep").
    if r.category_priorities.contains_key("log_keep") {
        emit(
            "WARN",
            "MISPLACED_LOG_KEEP",
            "category_priorities.log_keep",
            loc("category_priorities", "log_keep"),
            "log_keep under [category_priorities] has no effect",
            "Move it to [defaults] (log_keep = N)",
        );
    }
    if r.cache_drop.enabled && r.cache_drop.paths.is_empty() {
        emit(
            "INFO",
            "EMPTY_CACHE_PATHS",
            "cache_drop.paths",
            loc("cache_drop", "paths"),
            "Cache drop has no target",
            "Specify eligible directories to enable cache dropping",
        );
    }
    if !r.idle_reclaim.enabled && r.idle_reclaim.important_enabled {
        emit(
            "WARNING",
            "INACTIVE_SETTING",
            "idle_reclaim.important_enabled",
            loc("idle_reclaim", "important_enabled"),
            "Idle reclaim is disabled",
            "Review idle_reclaim.enabled",
        );
    }
    for (section, key, off) in [
        ("plasma", "watch_gpu_leak", !r.plasma.watch_gpu_leak),
        (
            "plasma_discover",
            "watch_memory",
            !r.plasma_discover.watch_memory,
        ),
        ("spike_mode", "enabled", !r.spike_mode.enabled),
        (
            "process_leak_guard",
            "enabled",
            !r.process_leak_guard.enabled,
        ),
        (
            "reclaim",
            "proactive_swap_reclaim",
            !r.reclaim.proactive_swap_reclaim,
        ),
        ("behavior", "mode", r.behavior.mode == BehaviorMode::Off),
    ] {
        if off
            && doc
                .get(section)
                .and_then(Item::as_table_like)
                .is_some_and(|t| t.len() > 1)
        {
            emit(
                "INFO",
                "FEATURE_DISABLED",
                section,
                loc(section, key),
                "Related parameters are dormant while disabled",
                "Keep disabled if intentional",
            );
        }
    }
    let patterns: Vec<_> = r.apps.iter().map(|a| a.priority_regex().unwrap()).collect();
    for (i, a) in r.apps.iter().enumerate().filter(|_| !overlay) {
        // Idle-only rules take no part in priority selection.
        let Some(priority) = a.priority else {
            continue;
        };
        let path = format!("apps[{}]", i + 1);
        let pos = doc
            .get("apps")
            .and_then(|a| a.get(i))
            .and_then(|t| t.get("pattern"))
            .and_then(Item::span)
            .map(|s| s.start);
        let prior = &patterns[..i];
        let terms = literals(&a.pattern);
        let duplicate = prior.iter().position(|p| p.as_str() == a.pattern);
        let mut covered = 0;
        let current = &patterns[i];
        for term in &terms {
            if term.len() > 15 && !current.is_match(&term[..15]) {
                let prefix = &term[..15];
                let mask = patterns
                    .iter()
                    .position(|p| p.is_match(prefix))
                    .map(|j| (j, &r.apps[j]));
                let masked = mask.is_some();
                if let Some((index, rule)) = mask
                    && let Some(winning) = rule.priority
                    && winning != priority
                {
                    emit(
                        "WARNING",
                        "COMM_PRIORITY_RISK",
                        &path,
                        pos,
                        &format!(
                            "If comm is {prefix}, rule {} at {} wins over the full name at {}",
                            index + 1,
                            winning,
                            priority
                        ),
                        "Check a live PID. Keep the existing protection unless intentional",
                    );
                }
                emit(
                    "WARNING",
                    "COMM_TRUNCATION",
                    &path,
                    pos,
                    &format!(
                        "Possible 15-byte comm truncation for {term}. Priority prefix match: {masked}."
                    ),
                    "Check config explain-app with a live PID before editing",
                );
            }
            if let Some(j) = prior.iter().position(|p| p.is_match(term)) {
                covered += 1;
                let earlier = r.apps[j].priority.unwrap_or(priority);
                if earlier != priority {
                    emit(
                        "WARNING",
                        "PRIORITY_CONFLICT",
                        &path,
                        pos,
                        &format!(
                            "{term} matches earlier rule {} at {} and this rule at {}",
                            j + 1,
                            earlier,
                            priority
                        ),
                        "Review first-match order. No automatic resolution",
                    );
                }
            }
        }
        if let Some(j) = duplicate {
            let earlier = r.apps[j].priority.unwrap_or(priority);
            emit(
                "WARNING",
                "DUPLICATE_RULE",
                &path,
                pos,
                &format!(
                    "Same pattern as rule {}, priorities {} and {}",
                    j + 1,
                    earlier,
                    priority
                ),
                "Review duplicate and idle actions",
            );
            if terms.is_empty() && earlier != priority {
                emit(
                    "WARNING",
                    "PRIORITY_CONFLICT",
                    &path,
                    pos,
                    "Identical patterns assign different priorities",
                    "Review rule order",
                );
            }
        }
        if duplicate.is_some() || (!terms.is_empty() && covered == terms.len()) {
            emit(
                "WARNING",
                "SHADOWED_RULE",
                &path,
                pos,
                "Earlier rules cover this entire priority pattern",
                "Review ordering and any independent idle action",
            );
        }
    }
    let protections: Vec<_> = r
        .protect
        .iter()
        .map(|p| Regex::new(&p.pattern).unwrap())
        .collect();
    // S7: spike victim_exclude / throttle.exclude do not protect from the planner.
    let scopes = [
        ("spike_mode.victim_exclude", &r.spike_mode.victim_exclude),
        ("throttle.exclude", &r.throttle.exclude),
    ];
    for (i, a) in r.apps.iter().enumerate().filter(|_| !overlay) {
        let Some(priority) = a.priority.filter(|p| *p >= 60) else {
            continue;
        };
        let terms = literal_terms(&a.pattern);
        for (scope, excludes) in scopes {
            let excludes: Vec<_> = excludes.iter().filter_map(|e| Regex::new(e).ok()).collect();
            let hit: Vec<&str> = terms
                .iter()
                .map(String::as_str)
                .filter(|t| excludes.iter().any(|e| e.is_match(t)))
                .filter(|t| !protections.iter().any(|p| p.is_match(t)))
                .collect();
            if hit.is_empty() {
                continue;
            }
            emit(
                "WARNING",
                "PROTECTION_SCOPE",
                &format!("apps[{}]", i + 1),
                doc.get("apps")
                    .and_then(|x| x.get(i))
                    .and_then(|t| t.get("pattern"))
                    .and_then(Item::span)
                    .map(|s| s.start),
                &format!(
                    "{} (priority {}) is protected only from Spike Mode/throttle via {scope}; the planner still freezes (>=60) / terminates (>=80) it",
                    hit.join(", "),
                    priority
                ),
                "Lower the priority below 60 or add a [[protect]] entry if it must never be touched",
            );
        }
    }
    let mut ids: Vec<_> = r.generated.keys().collect();
    ids.sort();
    for id in ids {
        let names = [id.as_str(), &id[..id.len().min(15)]];
        if shared_runtime(id)
            || patterns
                .iter()
                .any(|re| names.iter().any(|n| re.is_match(n)))
            || protections
                .iter()
                .any(|re| names.iter().any(|n| re.is_match(n)))
        {
            emit(
                "WARNING",
                "GENERATED_CONFLICT",
                &format!("generated.{id}"),
                loc("generated", id),
                "A generated identity is shared or has a manual match for its expected name",
                "Check the actual process name with explain-app",
            );
        }
    }
    out.sort_by_key(|d| d["line"].as_u64().unwrap_or(u64::MAX));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generated_overlay_checks_inherited_manual_protections() {
        let findings = analyze("[generated]\nfirefox=35", "");
        assert!(
            findings
                .iter()
                .any(|v| v["id"] == "GENERATED_CONFLICT" && v["line"] == 2)
        );
        assert!(!findings.iter().any(|v| v["id"] == "COMM_TRUNCATION"));
    }

    #[test]
    fn spike_and_throttle_exclusions_do_not_pass_for_planner_protection() {
        let base = "[policy]\nmode='apply'\n[spike_mode]\nvictim_exclude=['^(rustc|c\\+\\+|cargo)$']\n[throttle]\nexclude=['^ld$']\n";
        let app = |prio: u32, pat: &str| {
            format!("[[apps]]\nname='b'\npattern='{pat}'\npriority={prio}\n")
        };
        let ids = |text: &str| -> Vec<String> {
            analyze(text, "")
                .iter()
                .filter(|v| v["id"] == "PROTECTION_SCOPE")
                .map(|v| v["explanation"].as_str().unwrap().to_string())
                .collect()
        };
        let hits = ids(&format!("{base}{}", app(85, "^(rustc|c\\+\\+|ld|gcc)$")));
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert!(hits[0].contains("rustc, c++") && hits[0].contains("spike_mode.victim_exclude"));
        assert!(hits[1].contains("ld") && hits[1].contains("throttle.exclude"));
        // Below 60 the planner never freezes it; a [[protect]] really protects it.
        assert!(ids(&format!("{base}{}", app(50, "^rustc$"))).is_empty());
        let protected = format!(
            "{base}{}[[protect]]\nname='p'\npattern='^rustc$'\n",
            app(85, "^rustc$")
        );
        assert!(ids(&protected).is_empty());
    }

    #[test]
    fn legacy_calibration_and_plugin_support_are_explicit() {
        let findings = analyze(
            "[calibration]\nmode='auto'\n[psi]\nfull_critical_pct=11.0\n[gnome]\nwatch_memory=true",
            "[psi]\nfull_critical_pct=7.0",
        );
        for id in ["AUTO_PSI", "CALIBRATION_OVERRIDE", "UNSUPPORTED_PLUGIN"] {
            assert!(findings.iter().any(|v| v["id"] == id));
        }
    }

    #[test]
    fn strict_findings_are_located_and_conservative() {
        let text = "[firefox]\n[defaults]\nunknown=1\n[generated]\neditor=40\n[[apps]]\nname='A'\npattern='^(editor|WebExtensions)$'\npriority=68\n[[apps]]\nname='B'\npattern='^WebExtensions$'\npriority=80\n[[apps]]\nname='C'\npattern='^WebExtensions$'\npriority=80";
        let findings = analyze(text, "");
        for id in [
            "LEGACY_FIREFOX",
            "UNKNOWN_FIELD",
            "GENERATED_CONFLICT",
            "PRIORITY_CONFLICT",
            "DUPLICATE_RULE",
            "SHADOWED_RULE",
        ] {
            assert!(
                findings
                    .iter()
                    .any(|d| d["id"] == id && d["line"].is_number()),
                "{id}: {findings:?}"
            );
        }
        assert!(literals("^foo|bar$").is_empty());
        assert!(literals("^(foo.*|bar)$").is_empty());
        assert!(
            analyze("[psi]\nfull_critical_pct=101.0", "")
                .iter()
                .any(|d| d["severity"] == "ERROR")
        );
    }
}
