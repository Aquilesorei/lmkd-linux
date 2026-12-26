//! `mgctl clean`: list what looks forgotten, then act on one confirmed target at
//! a time. The daemon checks everything again before acting.

use mgd_common::util::printable;
use serde_json::Value;

fn duration(secs: u64) -> String {
    match (secs / 3600, secs / 60 % 60) {
        (0, m) => format!("{m} min"),
        (h, m) => format!("{h} h {m:02}"),
    }
}

fn describe(item: &Value) -> String {
    let n = |k: &str| item[k].as_u64().unwrap_or(0);
    let s = |k: &str| printable(item[k].as_str().unwrap_or("?"));
    let memory = if item["ram_mb"].is_u64() {
        format!("{} MB RAM + {} MB swap", n("ram_mb"), n("swap_mb"))
    } else {
        // The kernel does not say which part of a file was swapped out.
        format!("{} MB, RAM and swap together", n("total_mb"))
    };
    format!(
        "{}\n    recoverable: {memory}\n    idle: {}\n    reason: {}",
        s("target"),
        duration(n("idle_sec")),
        s("reason")
    )
}

pub fn run(args: &[String]) -> i32 {
    let list_only = match args {
        [] => false,
        [a] if a == "--list" => true,
        _ => {
            eprintln!("Usage: mgctl clean [--list]");
            return 1;
        }
    };
    let items: Vec<Value> = match crate::query_socket("clean-list", 10)
        .and_then(|r| serde_json::from_str(&r).map_err(|e| format!("mgctl: {e}")))
    {
        Ok(items) => items,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if items.is_empty() {
        println!("Nothing to clean.");
        return 0;
    }
    let mut failed = false;
    for item in &items {
        println!("{}", describe(item));
        if let Some(why) = item["blocked"].as_str() {
            println!("    no action: {}\n", printable(why));
            continue;
        }
        if list_only {
            println!();
            continue;
        }
        let (Some(id), Some(action)) = (item["id"].as_str(), item["action"].as_str()) else {
            continue;
        };
        let what = format!(
            "    {action} {}",
            printable(item["target"].as_str().unwrap_or_default())
        );
        if crate::management::confirm(&what).is_err() {
            println!("    skipped\n");
            continue;
        }
        match crate::query_socket(&format!("clean-run {id}"), 60) {
            Ok(done) => println!("    {}\n", printable(&done)),
            Err(e) => {
                failed = true;
                println!("    not cleaned: {}\n", printable(&e));
            }
        }
    }
    failed.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_kinds_are_described() {
        let app = serde_json::json!({"target":"rust-analyzer (pid 7)","ram_mb":700,"swap_mb":1900,"total_mb":2600,"idle_sec":7500,"reason":"r"});
        let text = describe(&app);
        assert!(text.contains("700 MB RAM + 1900 MB swap") && text.contains("2 h 05"));
        let trap = serde_json::json!({"target":"/tmp/a\u{202e}b\u{1b}[2J","total_mb":1,"idle_sec":0,"reason":"r"});
        assert!(describe(&trap).starts_with("/tmp/a\\u{202e}b\\u{1b}[2J\n"));
        let file =
            serde_json::json!({"target":"/tmp/t","total_mb":764,"idle_sec":600,"reason":"r"});
        let text = describe(&file);
        assert!(text.contains("764 MB, RAM and swap together") && text.contains("10 min"));
    }
}
