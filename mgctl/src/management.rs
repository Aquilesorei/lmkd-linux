use crate::{
    discovery, profile,
    transaction::{self, Store, activate, diff, read},
};
use mgd_common::{settings::validate, util::home_dir};
use serde_json::Value;
use std::{
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub fn confirm(action: &str) -> Result<()> {
    eprint!("{action}? Type yes to confirm: ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if line.trim() != "yes" {
        return Err("cancelled".into());
    }
    Ok(())
}
pub fn option<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == key).map(|w| w[1].as_str())
}
pub fn flag(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}
fn print(v: &Value, args: &[String]) -> Result<()> {
    if flag(args, "--json") {
        println!("{v}")
    } else {
        println!("{}", serde_json::to_string_pretty(v)?)
    }
    Ok(())
}
fn telemetry(args: &[String]) -> Result<()> {
    let words: Vec<_> = args
        .iter()
        .map(String::as_str)
        .filter(|s| *s != "--json")
        .collect();
    let query = match words.as_slice() {
        ["behavior"] | ["behavior", "stats"] => "stats",
        ["behavior", s @ ("list" | "history")] => s,
        ["behavior", "inspect" | "explain", pid] => {
            pid.parse::<u32>()?;
            pid
        }
        ["usage"] | ["usage", "list"] | ["usage", "show", _] => "usage",
        ["usage", "reset"] => {
            confirm("Erase local usage history")?;
            "reset-confirmed"
        }
        _ => return Err("invalid behavior or usage command".into()),
    };
    let mut v: Value = match crate::query_socket(&format!("behavior {query}"), 5) {
        Ok(s) => serde_json::from_str(&s)?,
        Err(_) if query == "usage" => serde_json::to_value(mgd_common::usage::load()?)?,
        Err(e) => return Err(e.into()),
    };
    if query == "usage"
        && let Some(rows) = v.as_object_mut()
    {
        for u in rows.values_mut() {
            u["legacy_launches"] = Value::from(
                u["launches"]
                    .as_u64()
                    .unwrap_or(0)
                    .saturating_sub(u["confirmed_launches"].as_u64().unwrap_or(0)),
            );
            u["foreground_observed"] = Value::from(!u["foreground_secs"].is_null());
            u["ai_excluded"] = serde_json::json!([
                "launches",
                "uncertain_observations",
                "protection_votes",
                "protected_samples",
                "assessed_samples",
                "growing_samples"
            ]);
        }
    }
    if let ["usage", "show", id] = words.as_slice() {
        v = v.get(*id).ok_or("unknown application")?.clone()
    }
    if let ["behavior", "explain", _] = words.as_slice() {
        v["explanation"] = Value::from(if v["target_reason"] == "sample_budget" {
            "This group is outside the current sampling budget. Lower-ranked groups rotate."
        } else if v["target_reason"] == "read_failed" {
            "The cgroup could not be sampled."
        } else if v["expired"] == true || v["assessment"].is_null() {
            "Insufficient fresh samples. Existing policy applies."
        } else if v["mode"] == "observe" {
            "Observation only. See protection_reasons for group evidence. No behavioral adjustment is applied."
        } else if v["protect"] == true {
            "Reuse, growth, interactivity, limits or contention veto discretionary assistance."
        } else {
            "Assist considers persistent clean cache and eligible inactive anonymous memory, subject to swap headroom and cooldown."
        });
    }
    print(&v, args)
}
/// Before an error about a provider's response, show it. A file needs no copy.
fn received(imported: bool, text: &str) {
    if !imported {
        eprint!("Response received, not applied:\n{}", profile::quoted(text));
    }
}
pub fn run(args: &[String]) -> Result<()> {
    if args[0] == "config" || (args[0] == "validate" && flag(args, "--strict")) {
        return crate::inspect::run(args);
    }
    for (i, key) in args.iter().enumerate() {
        if matches!(
            key.as_str(),
            "--only" | "--exclude" | "--provider" | "--model" | "--output"
        ) && args
            .get(i + 1)
            .is_none_or(|v| v.starts_with("--") || v.is_empty())
        {
            return Err(format!("missing value for {key}").into());
        }
        if key.starts_with("--")
            && !matches!(
                key.as_str(),
                "--only"
                    | "--exclude"
                    | "--provider"
                    | "--model"
                    | "--output"
                    | "--json"
                    | "--unknown"
                    | "--obsolete"
                    | "--dry-run"
                    | "--no-usage"
                    | "--ai"
            )
        {
            return Err("unknown option".into());
        }
    }
    let cmd = args[0].as_str();
    let arg = args.get(1).map(String::as_str);
    if matches!(cmd, "usage" | "behavior") {
        return telemetry(args);
    }
    if cmd == "ai"
        && matches!(
            arg,
            Some("providers" | "status" | "login" | "logout" | "models")
        )
    {
        return crate::ai::admin(args);
    }
    let store = Store::new(&home_dir());
    match cmd {
        "backup" => {
            println!("{}", store.backup()?);
            return Ok(());
        }
        "backups" => {
            for id in store.ids()? {
                println!(
                    "{} {}",
                    id,
                    if store.load(&id).is_ok() {
                        "verified"
                    } else {
                        "CORRUPT"
                    }
                )
            }
            return Ok(());
        }
        "recover" => return store.recover(activate),
        "validate" if arg.is_some() => {
            let text = read(Path::new(arg.unwrap()))?;
            validate(&text)?;
            println!("valid");
            crate::inspect::show_matches(&text);
            return Ok(());
        }
        _ => {}
    }
    let old = store.current()?;
    // Provenance-preserving rollback target: Some(inherited) = realise by removing
    // the user file; the daemon-visible result is identical, but later system
    // upgrades stay visible.
    let mut remove_user = false;
    let mut before_live: Option<Value> = None;
    let effective = mgd_common::settings::effective_config(&old, transaction::BUILTIN)?;
    let cfg = validate(&effective)?;
    let next = match cmd {
        "validate" => {
            println!("valid");
            crate::inspect::show_matches(&old);
            return Ok(());
        }
        "diff" => {
            let proposal = read(Path::new(arg.ok_or("expected file")?))?;
            validate(&proposal)?;
            diff(&old, &proposal);
            return Ok(());
        }
        "rollback" => {
            let ids = store.ids()?;
            let id = arg
                .filter(|a| !a.starts_with('-'))
                .or_else(|| ids.first().map(String::as_str))
                .ok_or("no backups")?;
            let next = store.load(id)?;
            validate(&next)?;
            match store.inherits(id)? {
                Some(inherited) if inherited == next => remove_user = true,
                _ => {}
            }
            next
        }
        _ => {
            let snapshot = crate::inspect::live();
            before_live = snapshot.clone();
            let drift = snapshot
                .as_ref()
                .is_some_and(|s| s["digest"] != mgd_common::settings::digest(&old));
            if drift && cmd != "discover" {
                return Err(
                    "running priorities differ from disk; review config effective --diff first"
                        .into(),
                );
            }
            let mut inv = discovery::collect(&cfg);
            if cmd == "discover" {
                let mut value = discovery::diagnostics(&cfg, &inv);
                value["priority_source"] = Value::from(if drift {
                    "disk_drift"
                } else if snapshot.is_some() {
                    "matching_snapshot"
                } else {
                    "offline_estimate"
                });
                if flag(args, "--unknown") {
                    inv.retain(|_, a| a.classification == "default")
                }
                if flag(args, "--obsolete") {
                    inv.retain(|_, a| a.obsolete)
                }
                value["applications"] = serde_json::to_value(&inv)?;
                return print(&value, args);
            }
            for (i, k) in args.iter().enumerate() {
                if k == "--exclude" {
                    let id = args.get(i + 1).ok_or("expected ID after --exclude")?;
                    inv.remove(id).ok_or("redaction ID not found")?;
                }
            }
            if let Some(id) = option(args, "--only") {
                inv.retain(|k, _| k == id);
                if inv.is_empty() {
                    return Err("unknown ID".into());
                }
            }
            if flag(args, "--no-usage") {
                inv.retain(|_, a| {
                    a.usage = None;
                    a.local_protection = None;
                    a.sources.remove("history");
                    !a.sources.is_empty()
                })
            }
            let imported = cmd == "import-profile";
            let text = if imported {
                read(Path::new(arg.ok_or("expected JSON profile")?))?
            } else {
                let task = match (cmd, arg) {
                    ("export-prompt", _)
                    | ("configure", Some("--ai"))
                    | ("ai", Some("configure")) => "Propose safe priority changes.",
                    ("ai", Some("analyze")) => "Analyze behavioral evidence for protection.",
                    ("ai", Some("suggest")) => {
                        "Suggest initial priorities for unclassified applications."
                    }
                    ("ai", Some("review")) => {
                        "Review existing generated rules, including possible obsolescence."
                    }
                    ("ai", Some("explain")) => {
                        let id = args.get(2).ok_or("expected application ID")?;
                        inv.retain(|k, _| k == id);
                        if inv.is_empty() {
                            return Err("unknown ID".into());
                        }
                        "Explain the evidence for a recommendation for this application."
                    }
                    _ => return Err(
                        "expected configure --ai or ai analyze|suggest|review|configure|explain ID"
                            .into(),
                    ),
                };
                if arg == Some("explain") {
                    println!("{}", serde_json::to_string_pretty(&inv)?)
                }
                let prompt = profile::prompt(
                    &inv,
                    &cfg,
                    task,
                    mgd_common::meminfo::read_total_kb() / 1024,
                );
                if cmd == "export-prompt" {
                    if let Some(path) = option(args, "--output") {
                        let mut f = std::fs::File::options()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(path)?;
                        f.write_all(prompt.as_bytes())?;
                        f.sync_all()?
                    } else {
                        print!("{prompt}")
                    }
                    return Ok(());
                }
                crate::ai::generate(args, &prompt)?
            };
            let (plan, warnings) =
                profile::parse(&text).inspect_err(|_| received(imported, &text))?;
            for warning in warnings {
                eprintln!("Warning: {warning}");
            }
            let next =
                profile::propose(&old, &inv, &plan).inspect_err(|_| received(imported, &text))?;
            println!("{}", serde_json::to_string_pretty(&plan)?);
            if cmd == "ai" && arg != Some("configure") {
                return Ok(());
            }
            next
        }
    };
    if old == next {
        println!("No changes");
        return Ok(());
    }
    diff(&old, &next);
    if flag(args, "--dry-run") {
        return Ok(());
    }
    confirm("Apply configuration and reload MGD")?;
    if crate::query_socket("config-protocol", 5)? != "verified-v1" {
        return Err("verified reload requires MGD 2.0".into());
    }
    // The review (and any AI interaction) may have taken minutes. Everything the
    // activation will bring live must be exactly what the reviewer saw: a FRESH,
    // compatible live snapshot is mandatory (an unavailable one is not "no drift"),
    // the running configuration must still be the on-disk `old`, and the effective
    // calibration must be unchanged. Otherwise reloading would also activate
    // unrelated pending edits or a different calibration.
    let fresh = crate::inspect::live()
        .ok_or("a live daemon snapshot is required to apply a configuration; is MGD running?")?;
    ensure_unchanged(&old, before_live.as_ref(), &fresh)?;
    store.commit_with(&old, &next, remove_user, transaction::activate)?;
    println!("Configuration activated");
    Ok(())
}

/// Refuse to commit unless activation would bring live exactly the reviewed change.
pub(crate) fn ensure_unchanged(old: &str, before: Option<&Value>, fresh: &Value) -> Result<()> {
    if fresh["digest"] != mgd_common::settings::digest(old) {
        return Err(
            "running configuration differs from disk (pending edit or concurrent reload); \
             reload or revert it first, then repeat"
                .into(),
        );
    }
    if let Some(b) = before
        && (b["digest"] != fresh["digest"]
            || b["calibration"] != fresh["calibration"]
            || b["target"] != fresh["target"])
    {
        return Err("effective configuration changed while reviewing; repeat".into());
    }
    Ok(())
}

#[cfg(test)]
mod isolation_tests {
    use super::*;
    use serde_json::json;
    const OLD: &str = "[defaults]\npriority=50\n";
    /// H2: a pending on-disk edit (runtime digest differs) is never activated as a
    /// side effect, even when the first snapshot was unavailable (`before` = None).
    #[test]
    fn pending_disk_edit_blocks_commit_even_without_initial_snapshot() {
        let live = json!({"digest": mgd_common::settings::digest("[emergency]\nhibernate_after_sec=1\n"), "calibration": {}, "target": {}});
        assert!(ensure_unchanged(OLD, None, &live).is_err());
        let ok =
            json!({"digest": mgd_common::settings::digest(OLD), "calibration": {}, "target": {}});
        assert!(ensure_unchanged(OLD, None, &ok).is_ok());
        assert!(ensure_unchanged(OLD, Some(&ok), &ok).is_ok());
    }
    #[test]
    fn calibration_change_during_review_blocks_commit() {
        let d = mgd_common::settings::digest(OLD);
        let before = json!({"digest": d, "calibration": {"elevated_pct": 5}, "target": {}});
        let fresh = json!({"digest": d, "calibration": {"elevated_pct": 7}, "target": {}});
        assert!(ensure_unchanged(OLD, Some(&before), &fresh).is_err());
    }
}
