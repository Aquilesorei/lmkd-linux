use crate::{
    diagnostics,
    management::{Result, confirm, flag},
    transaction::{self, Store},
};
use mgd_common::{
    calibration,
    settings::*,
    util::{home_dir, printable},
};
use serde_json::{Value, json};
use std::{os::unix::fs::MetadataExt, path::Path};

/// The user's processes each `[[apps]]` rule names right now. Rules with an idle
/// delay are listed even when nothing matches.
fn matches_now(text: &str) -> Vec<Value> {
    let Ok(raw) = effective_config(text, TEMPLATE).and_then(|t| validate(&t)) else {
        return Vec::new();
    };
    // SAFETY: no preconditions.
    let me = unsafe { libc::geteuid() };
    let procs: Vec<_> = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.metadata().is_ok_and(|m| m.uid() == me))
        .filter_map(|e| {
            let pid: u32 = e.file_name().to_str()?.parse().ok()?;
            let (_, name, exe) = mgd_common::settings::identity(pid)?;
            Some((pid, name, exe))
        })
        .collect();
    matches_among(&raw, &procs)
}

fn matches_among(
    raw: &mgd_common::settings::RawConfig,
    procs: &[(u32, String, Option<String>)],
) -> Vec<Value> {
    let regex = |p: &str| regex::Regex::new(p).unwrap();
    let protect: Vec<_> = raw.protect.iter().map(|p| regex(&p.pattern)).collect();
    raw.apps
        .iter()
        .filter_map(|a| {
            let re = regex(&a.pattern);
            let found: Vec<Value> = procs
                .iter()
                .filter(|(_, name, exe)| matches_process(&re, name, exe.as_deref()))
                .map(|(pid, name, exe)| {
                    let safe = protect.iter().any(|p| matches_process(p, name, exe.as_deref()));
                    json!({"pid":pid,"name":printable(name),"protected":safe})
                })
                .collect();
            let mode = a
                .auto_kill_idle_after
                .map(|_| a.cleanup_mode.unwrap_or(raw.cleanup.mode));
            (mode.is_some() || !found.is_empty()).then(|| {
                json!({"rule":a.name,"auto_kill_idle_after":a.auto_kill_idle_after,"cleanup_mode":mode,"ignore_foreground":a.ignore_foreground,"processes":found})
            })
        })
        .collect()
}

fn print_matches(rules: &[Value]) {
    println!("Processes matching each rule now:");
    for r in rules {
        let idle = match (
            r["auto_kill_idle_after"].as_u64(),
            r["cleanup_mode"].as_str(),
        ) {
            (Some(s), Some(mode)) => {
                let focus = if r["ignore_foreground"] == true {
                    ", ignore_foreground"
                } else {
                    ""
                };
                format!(" [idle {s}s, {mode}{focus}]")
            }
            _ => String::new(),
        };
        let found: Vec<String> = r["processes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| {
                let mark = if p["protected"] == true {
                    ", protected"
                } else {
                    ""
                };
                format!("{} ({}{mark})", p["name"].as_str().unwrap_or("?"), p["pid"])
            })
            .collect();
        let found = if found.is_empty() {
            "none".to_owned()
        } else {
            found.join(", ")
        };
        println!(
            "  {}{idle}: {found}",
            printable(r["rule"].as_str().unwrap_or("?"))
        );
    }
}

/// For the plain `mgctl validate`.
pub fn show_matches(text: &str) {
    print_matches(&matches_now(text));
}

fn print(v: Value, machine: bool) {
    if machine {
        println!("{v}")
    } else if let Some(list) = v["diagnostics"].as_array() {
        for d in list {
            println!(
                "{} {} {} (line {}) — {}. {}",
                d["severity"].as_str().unwrap_or("?"),
                d["id"].as_str().unwrap_or("?"),
                d["section"].as_str().unwrap_or("?"),
                d["line"],
                d["explanation"].as_str().unwrap_or(""),
                d["correction"].as_str().unwrap_or("")
            );
        }
        println!("{} findings", list.len());
        if let Some(rules) = v["matches"].as_array() {
            print_matches(rules);
        }
    } else {
        println!("{}", serde_json::to_string_pretty(&v).unwrap())
    }
}
pub fn live() -> Option<Value> {
    let v: Value = serde_json::from_str(&crate::query_socket("config-effective", 2).ok()?).ok()?;
    (v["schema_version"] == 1 && v["values"].is_object()).then_some(v)
}
fn proposed(old: &str, calibration: &str) -> Result<String> {
    if !matches!(calibration, "auto" | "prefer_manual" | "manual") {
        return Err("unsupported calibration mode".into());
    }
    validate(old)?;
    let doc = old.parse::<toml_edit::DocumentMut>()?;
    if is_generated_overlay(old) {
        return Ok(old.into());
    }
    let mut next = old.to_owned();
    for (section, value) in [("policy", "observe"), ("calibration", calibration)] {
        if !doc.contains_key(section) {
            next.push_str(
                &format!("\n[{section}]\nmode = \"{value}\"\n")
                    .replace('\n', if old.contains("\r\n") { "\r\n" } else { "\n" }),
            );
        }
    }
    validate(&next)?;
    Ok(next)
}
fn migrate(store: &Store, old: &str, dry: bool, machine: bool, calibration: &str) -> Result<()> {
    if machine && !dry {
        return Err("--json requires --dry-run for migration".into());
    }
    if !store.path.try_exists()? {
        return Err("no user file to migrate; inherited defaults retained".into());
    }
    let next = match proposed(old, calibration) {
        Ok(n) => n,
        Err(_) => {
            print(
                json!({"schema_version":1,"changed":false,"diff":"","diagnostics":diagnostics::analyze(old,&read_suggestion()),"restart_required":null}),
                machine,
            );
            return Err("invalid migration source".into());
        }
    };
    let runtime = live();
    let cfg = validate(&next)?;
    let restart = runtime.as_ref().map(|v| {
        v["values"]["policy"]["mode"] != cfg.policy.mode.as_str()
            || v["values"]["defaults"]["log_keep"] != cfg.defaults.log_keep
    });
    let diagnostics = diagnostics::analyze(&next, &read_suggestion());
    let invalid = diagnostics.iter().any(|d| d["severity"] == "ERROR");
    let diff = if old == next {
        String::new()
    } else {
        transaction::render_diff(old, &next)
    };
    if machine {
        print(
            json!({"schema_version":1,"diff":diff,"restart_required":restart,"diagnostics":diagnostics,"changed":old!=next}),
            true,
        );
    } else {
        println!(
            "Legacy PSI behavior uses auto. Missing global policy stays observe. Changing global policy or defaults.log_keep requires a restart. Restart required against running daemon: {}",
            json!(restart)
        );
        print(json!({"diagnostics":diagnostics}), false);
        println!("{diff}");
    }
    if invalid {
        return Err("strict errors block migration".into());
    }
    if dry || old == next {
        return Ok(());
    }
    if restart != Some(false) || runtime.as_ref().is_none_or(|v| v["digest"] != digest(old)) {
        return Err("migration blocked: check strict errors, daemon support, restart requirements and disk drift".into());
    }
    confirm("Apply displayed migration and reload MGD")?;
    store.commit(old, &next, transaction::activate)?;
    println!("Migration activated and verified");
    Ok(())
}
fn estimate(text: &str) -> Result<Value> {
    let mut raw = validate(text)?;
    let report = resolve_psi(&mut raw, text, &read_suggestion());
    let target = calibration::resolve_target(&mut raw);
    Ok(json!({"values":public_values(&raw),"calibration":report,"target":target}))
}
fn effective(
    old: &str,
    text: &str,
    runtime: Option<Value>,
    source: &str,
    only: Option<&str>,
    diff: bool,
) -> Result<Value> {
    let disk = match estimate(text) {
        Ok(v) => v,
        Err(_) if runtime.is_some() => Value::Null,
        Err(_) => return Err("invalid disk configuration, run validate --strict".into()),
    };
    let current = runtime.as_ref().unwrap_or(&disk);
    let base = public_values(&parse("").unwrap());
    let configured = validate(text)
        .ok()
        .map(|r| public_values(&r))
        .unwrap_or_default();
    let doc = text.parse::<toml_edit::DocumentMut>().unwrap_or_default();
    let mut rows = json!({});
    let hash = digest(old);
    let is_overlay = is_generated_overlay(old);
    for (sec, fields) in current["values"].as_object().ok_or("invalid snapshot")? {
        let keys: Vec<_> = fields
            .as_object()
            .map(|o| o.keys().map(String::as_str).collect())
            .unwrap_or_else(|| vec![""]);
        for key in keys {
            let path = if key.is_empty() {
                sec.clone()
            } else {
                format!("{sec}.{key}")
            };
            if only.is_some_and(|v| v != path) {
                continue;
            }
            let read = |v: &Value| {
                if key.is_empty() {
                    v[sec].clone()
                } else {
                    v[sec][key].clone()
                }
            };
            let present = doc
                .get(sec)
                .is_some_and(|v| key.is_empty() || v.get(key).is_some());
            let configured_value = if present {
                read(&configured)
            } else {
                Value::Null
            };
            let actual = read(&current["values"]);
            let projected = read(&disk["values"]);
            let default = read(&base);
            let cal = if path == "thresholds.target_available_pct" {
                &current["target"]
            } else if sec == "psi" {
                &current["calibration"][key]
            } else {
                &Value::Null
            };
            if diff && actual == default && actual == projected && cal["applied"] != true {
                continue;
            }
            let origin = if cal["applied"] == true {
                "automatic calibration"
            } else if runtime.is_some() && current["digest"] != hash {
                "running snapshot (disk changed)"
            } else if present && sec != "generated" && is_overlay {
                "builtin"
            } else if present {
                source
            } else if sec == "thresholds" {
                "RAM scaling"
            } else {
                "schema default"
            };
            let state = match sec.as_str() {
                "zram" if current["values"][sec]["compact_on_elevated"] == false => "disabled",
                "emergency" if current["values"][sec]["hibernate_after_sec"] == 0 => "disabled",
                "plasma" | "plasma_discover" if runtime.is_none() => "plugin_unknown",
                "plasma" | "plasma_discover"
                    if !current["plugins"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|p| p == "mgd-kde")) =>
                {
                    "plugin_unavailable"
                }
                "plasma" if current["values"][sec]["watch_gpu_leak"] == false => "disabled",
                "plasma"
                    if !current["plugins"].as_array().is_some_and(|a| {
                        a.iter().any(|p| p == "mgd-gpu-amd" || p == "mgd-gpu-intel")
                    }) =>
                {
                    "gpu_telemetry_unavailable"
                }
                "plasma_discover" if current["values"][sec]["watch_memory"] == false => "disabled",
                "reclaim" if current["values"][sec]["proactive_swap_reclaim"] == false => {
                    "disabled"
                }
                "behavior" if current["values"][sec]["mode"] == "off" => "disabled",
                _ if current["values"][sec]["enabled"] == false => "disabled",
                _ => "configured",
            };
            let note = if path == "thresholds.target_available_pct"
                && !cal["calibrated"].is_null()
                && cal["applied"] != true
            {
                Some(format!(
                    "calibration.toml value {} is available, not applied (set [calibration] sweep_target = true to use it)",
                    cal["calibrated"]
                ))
            } else if path == "psi.elevated_pct" {
                Some("also the kernel PSI trigger threshold: the evictor re-arms the trigger within one cycle after `mgctl reload` (no restart needed); a low value enters Elevated, where priority >= 60 is frozen, more often".to_string())
            } else {
                None
            };
            rows[path] = json!({"note":note,"state":state,"built_in":default,"configured":configured_value,"calibrated":cal["calibrated"],"effective":actual,"next_load":projected,"source":origin,"restart_on_change":sec=="policy" || path=="defaults.log_keep"});
        }
    }
    if only.is_some() && rows.as_object().unwrap().is_empty() {
        return Err("unknown setting".into());
    }
    Ok(
        json!({"schema_version":1,"inspection":if runtime.is_some(){"live"}else{"offline_estimate"},"disk_valid":!disk.is_null(),"disk_source":source,"loaded_source":current["source"],"disk_changed":runtime.as_ref().map(|v|v["digest"]!=hash),"plugins":current["plugins"],"policy_blocks_actions":current["values"]["policy"]["mode"]=="observe","pressure":"PSI tiers for status, maintenance and recovery; eviction uses composite score and swap safeguards","settings":rows}),
    )
}
fn explain_app(input: &str, text: &str, old: &str) -> Result<Value> {
    let pid = input.parse::<u32>().ok();
    let (start, name, exe) = if let Some(p) = pid {
        if std::fs::metadata(format!("/proc/{p}"))?.uid() != mgd_common::util::current_uid() {
            return Err("process unavailable".into());
        }
        let (t, n, e) = identity(p).ok_or("process disappeared")?;
        (Some(t), n, e)
    } else {
        if input.len() > 128
            || input.is_empty()
            || input.contains('/')
            || !input.is_ascii()
            || input.chars().any(char::is_control)
        {
            return Err("expected process basename or PID".into());
        }
        (
            None,
            input[..input.len().min(15)].into(),
            Some(input.into()),
        )
    };
    let id = exe.as_deref();
    let response = crate::query_socket(&format!("config-app {input}"), 2)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .filter(|v| v["priority"].is_number());
    let live = response.is_some();
    let mut report = if let Some(v) = response {
        v
    } else {
        let r = validate(text)?;
        let rules: Vec<_> = r
            .apps
            .iter()
            .map(|a| (regex::Regex::new(&a.pattern).unwrap(), a.priority))
            .collect();
        let categories = mgd_common::desktop::scan_desktop_files(&r.category_priorities);
        let protected = r.protect.iter().any(|p| {
            let re = regex::Regex::new(&p.pattern).unwrap();
            matches_process(&re, &name, id)
        });
        app_report(
            rule_matches(rules.iter().map(|(re, p)| (re, *p)), &name, id),
            protected,
            id.and_then(|e| categories.get(e)).copied(),
            id.filter(|e| !shared_runtime(e))
                .and_then(|e| r.generated.get(e))
                .copied(),
            r.defaults.priority,
            None,
            r.behavior.mode,
        )
    };
    if (!live || report["digest"] == digest(old))
        && let Ok(r) = validate(text)
    {
        if !live {
            report["auto_kill_idle_after"] = json!(r.apps.iter().find_map(|a| {
                a.auto_kill_idle_after
                    .filter(|_| matches_process(&regex::Regex::new(&a.pattern).unwrap(), &name, id))
            }));
            let idle = r.apps.iter().find(|a| {
                a.auto_kill_idle_after.is_some()
                    && matches_process(&regex::Regex::new(&a.pattern).unwrap(), &name, id)
            });
            report["cleanup_mode"] = json!(idle.map(|a| a.cleanup_mode.unwrap_or(r.cleanup.mode)));
            report["checkpoint"] = json!(
                report["matching_rule"][0]
                    .as_u64()
                    .and_then(|i| r.apps.get(i as usize - 1))
                    .and_then(|a| a.checkpoint)
            );
        }
        report["policy"] = json!(r.policy.mode);
    }
    report["rule_format"] = json!(["one_based_index", "priority"]);
    report["inspection"] = json!(if live { "live" } else { "offline_estimate" });
    report["schema_version"] = 1.into();
    report["disk_changed"] = json!(live.then(|| report["digest"] != digest(old)));
    report["identity"] = json!({"pid":pid,"comm":name,"legacy_name":legacy_name(&name),"executable":id,"shared_runtime":id.map(shared_runtime),"assumed_basename":pid.is_none()});
    if let Some(p) = pid {
        let stats = crate::query_socket(&format!("behavior {p}"), 2)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .unwrap_or_default();
        report["behavior_evidence"] = json!({"protect":stats["protect"],"expired":stats["expired"],"cooldown_seconds":stats["cooldown_seconds"],"reasons":stats["protection_reasons"],"target_reason":stats["target_reason"],"foreground_status":stats["foreground_status"],"attribution":stats["attribution"]});
        if identity(p).is_none_or(|(t, n, e)| Some(t) != start || n != name || e != exe) {
            return Err("process changed during inspection".into());
        }
    }
    Ok(report)
}
pub fn run(args: &[String]) -> Result<()> {
    let machine = flag(args, "--json");
    let words: Vec<_> = args
        .iter()
        .map(String::as_str)
        .filter(|s| *s != "--json" && !(args[0] == "validate" && *s == "--strict"))
        .collect();
    let store = Store::new(&home_dir());
    if words[0] == "validate" {
        let text = match &words[..] {
            [_] => store.current()?,
            [_, file] if !file.starts_with('-') => transaction::read(Path::new(file))?,
            _ => return Err("expected validate --strict [FILE]".into()),
        };
        let mut findings = diagnostics::analyze(&text, &read_suggestion());
        if words.len() == 1
            && let Some(snapshot) = live()
        {
            if snapshot["digest"] != digest(&text) {
                findings.push(json!({"severity":"WARNING","id":"DISK_DRIFT","section":"root","line":null,"explanation":"Running configuration differs from disk","correction":"Review config effective --diff before reload"}));
            }
            if let Ok(raw) = effective_config(&text, TEMPLATE).and_then(|t| validate(&t)) {
                for (section, key, disk) in [
                    ("policy", "mode", json!(raw.policy.mode)),
                    ("defaults", "log_keep", json!(raw.defaults.log_keep)),
                ] {
                    if snapshot["values"][section][key] != disk {
                        findings.push(json!({"severity":"WARNING","id":"RESTART_REQUIRED","section":format!("{section}.{key}"),"line":null,"explanation":"Running value differs from startup setting","correction":"Restart after reviewing changes"}));
                    }
                }
            }
            if !snapshot["plugins"]
                .as_array()
                .is_some_and(|a| a.iter().any(|s| s == "mgd-kde"))
                && text.contains("[plasma")
            {
                findings.push(json!({"severity":"INFO","id":"KDE_UNAVAILABLE","section":"plasma","line":null,"explanation":"KDE plugin is disconnected","correction":"Check the desktop session and installed plugin"}));
            }
        }
        let valid = !findings.iter().any(|v| v["severity"] == "ERROR");
        print(
            json!({"schema_version":1,"valid":valid,"diagnostics":findings,"matches":matches_now(&text)}),
            machine,
        );
        return if valid {
            Ok(())
        } else {
            Err("strict validation failed".into())
        };
    }
    let old = store.current()?;
    let text = effective_config(&old, TEMPLATE).unwrap_or_else(|_| old.clone());
    let source = if store.path.try_exists()? {
        "user"
    } else if Path::new("/etc/mgd/priorities.toml").exists() {
        "system"
    } else {
        "builtin"
    };
    let v = match words.as_slice() {
        [_, "migrate", rest @ ..] => {
            let mut dry=false;
            let mut mode=None;
            let mut flags=rest.iter().copied();
            while let Some(flag)=flags.next(){
                match flag {
                    "--dry-run" if !dry => dry=true,
                    "--calibration" if mode.is_none()=>match flags.next(){
                        Some(m @ ("manual" | "prefer_manual" | "auto"))=> mode=Some(m),
                        _=>return Err("expected manual, prefer_manual or auto".into())
                    },
                    _=>return Err("invalid migration option".into())
                }
            }
            if mode.is_some() && old.parse::<toml_edit::DocumentMut>().is_ok_and(|doc|doc.contains_key("calibration")){
                return Err("existing calibration settings are preserved, edit them explicitly".into())
            }
            return migrate(&store,&old,dry,machine,mode.unwrap_or("auto"));
        }
        [_, "effective"] | [_, "effective", "--diff"] =>
            effective(&old,&text,live(),source,None,words.len()==3)?,
        [_, "explain", key]=>effective(&old,&text,live(),source,Some(key),false)?,
        [_, "explain-app", name]=>explain_app(name,&text,&old)?,
        _=>return Err("expected config effective [--diff], explain SETTING, explain-app NAME_OR_PID or migrate [--dry-run]".into())
    };
    print(v, machine);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validate_shows_what_each_rule_names() {
        let raw = validate(
            "[[protect]]\nname='p'\npattern='^foo-kept$'\n\
             [[apps]]\nname='idle'\npattern='^foo-'\nauto_kill_idle_after=600\n\
             [[apps]]\nname='unused idle'\npattern='^bar-app$'\nauto_kill_idle_after=600\ncleanup_mode='observe'\n\
             [[apps]]\nname='absent'\npattern='^baz-app$'\npriority=50",
        )
        .unwrap();
        let procs = [(1, "foo-app"), (2, "foo-kept"), (3, "other")]
            .map(|(pid, n)| (pid, n.to_owned(), None));
        let rules = matches_among(&raw, &procs);
        assert_eq!(
            rules.len(),
            2,
            "a priority rule without a match is left out"
        );
        assert_eq!(rules[0]["cleanup_mode"], "auto");
        assert_eq!(
            rules[0]["processes"],
            json!([{"pid":1,"name":"foo-app","protected":false},{"pid":2,"name":"foo-kept","protected":true}])
        );
        assert_eq!(rules[1]["cleanup_mode"], "observe");
        assert_eq!(rules[1]["processes"], json!([]));
    }

    #[test]
    fn invalid_disk_keeps_live_snapshot_and_drift_visible() {
        let runtime =
            json!({"schema_version":1,"digest":"previous","values":{"policy":{"mode":"apply"}}});
        let view = effective("[", "[", Some(runtime), "user", Some("policy.mode"), true).unwrap();
        assert_eq!(view["disk_changed"], true);
        assert_eq!(view["disk_valid"], false);
        assert_eq!(view["settings"]["policy.mode"]["effective"], "apply");
        assert!(view["settings"]["policy.mode"]["next_load"].is_null());
    }
    #[test]
    fn migration_preserves_bytes_and_refuses_invalid() {
        let old = "# retained\r\n[policy]\r\nmode='apply'\r\n[[protect]]\r\nname='app'\r\npattern='^app$'";
        assert!(
            proposed(old, "prefer_manual")
                .unwrap()
                .contains("prefer_manual")
        );
        let next = proposed(old, "auto").unwrap();
        assert_eq!(
            next,
            format!("{old}\r\n[calibration]\r\nmode = \"auto\"\r\n")
        );
        assert_eq!(proposed(&next, "auto").unwrap(), next);
        assert!(proposed("[policy]\nmode='typo'", "auto").is_err());
        assert!(
            proposed("[defaults]", "auto")
                .unwrap()
                .contains("mode = \"observe\"")
        );
        assert_eq!(proposed("[generated]", "auto").unwrap(), "[generated]");
    }
}
