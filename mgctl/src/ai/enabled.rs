use super::{PROVIDERS, Result};
use crate::{
    management::{confirm, option},
    profile::{INSTRUCTIONS, schema},
};
use ai_bridge::{
    Availability, Capabilities, Client, FileStore, ModelInfo, Provider, ProviderId as Id, Request,
    Response, SecretString,
    providers::{
        chatgpt::{ChatGpt, ChatGptSettings},
        claude::Claude,
        codex::Codex,
        gemini::Gemini,
        ollama::Ollama,
        openai::OpenAi,
        openrouter::OpenRouter,
    },
};
use mgd_common::util::printable;
use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
const IDS: [Id; 7] = [
    Id::ChatGpt,
    Id::Claude,
    Id::Codex,
    Id::Ollama,
    Id::OpenAi,
    Id::Gemini,
    Id::OpenRouter,
];
fn id(name: &str) -> Result<Id> {
    IDS.into_iter()
        .find(|p| p.as_str() == name)
        .ok_or("unknown provider".into())
}
fn oauth() -> Result<ChatGpt> {
    let home = std::env::var_os("HOME").ok_or("HOME required")?;
    let store = FileStore::new(
        PathBuf::from(home).join(".local/share/mgd/credentials"),
        "mgd",
    )?;
    Ok(ChatGpt::new(ChatGptSettings::new(
        "mgd",
        "MGD Priority Assistant",
        Arc::new(store),
    ))?)
}
/// Adds the response schema on the way to the provider. ai-bridge refuses any schema
/// that contains `pattern` when it validates the answer itself, so its client never
/// sees ours: `profile` checks every rule instead.
struct WithSchema(Arc<dyn Provider>);
#[async_trait::async_trait]
impl Provider for WithSchema {
    fn id(&self) -> Id {
        self.0.id()
    }
    fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
    }
    async fn availability(&self) -> Availability {
        self.0.availability().await
    }
    async fn models(&self) -> ai_bridge::Result<Vec<ModelInfo>> {
        self.0.models().await
    }
    async fn generate(&self, request: &Request) -> ai_bridge::Result<Response> {
        self.0.generate(&request.clone().schema(schema())).await
    }
}
fn client(p: Id) -> Result<Client> {
    let key =
        |s| SecretString::from_env(s).ok_or_else(|| format!("sign-in failed: {s} is not set"));
    let provider: Arc<dyn Provider> = match p {
        Id::ChatGpt => Arc::new(oauth()?),
        Id::Claude => Arc::new(Claude::new(Default::default())),
        Id::Codex => Arc::new(Codex::new(Default::default())),
        Id::Ollama => Arc::new(Ollama::new(Default::default())?),
        Id::OpenAi => Arc::new(OpenAi::new(key("OPENAI_API_KEY")?)?),
        Id::Gemini => Arc::new(Gemini::new(key("GEMINI_API_KEY")?)?),
        Id::OpenRouter => Arc::new(OpenRouter::new(key("OPENROUTER_API_KEY")?)?),
    };
    Ok(Client::builder().provider(WithSchema(provider)).build())
}
async fn status() {
    println!("{PROVIDERS}");
    for p in IDS {
        let available = match client(p) {
            Ok(c) => c.availability(p).await.is_ok_and(|a| a.is_available()),
            Err(_) => false,
        };
        println!(
            "{p}: {}",
            if available {
                "available (credentials may still require verification)"
            } else {
                "unavailable"
            }
        );
    }
}
#[tokio::main(flavor = "current_thread")]
pub async fn admin(args: &[String]) -> Result<()> {
    let op = args[1].as_str();
    if op == "providers" {
        println!("{PROVIDERS}");
        return Ok(());
    }
    if op == "status" {
        status().await;
        return Ok(());
    }
    let p = id(args.get(2).ok_or("provider required")?)?;
    println!("{p} ({:?})", p.billing());
    if op == "models" {
        if matches!(p, Id::Claude | Id::Codex) {
            return Err("CLI model listing unsupported, use --model".into());
        }
        confirm("Contact provider for its model catalog without inventory")?;
        for model in client(p)?
            .models(p)
            .await
            .map_err(|_| "model discovery failed")?
        {
            println!("{:?}", model.id)
        }
    } else if p == Id::ChatGpt {
        let c = oauth()?;
        if op == "login" {
            confirm("Authorize the dedicated MGD OAuth account")?;
            c.sign_in(None).await.map_err(|_| "authorization failed")?;
            println!("Signed in")
        } else {
            let accounts = c.accounts().await?;
            confirm("Sign out all MGD ChatGPT accounts")?;
            for a in accounts {
                println!(
                    "{:?}",
                    c.sign_out(&a.id).await.map_err(|_| "sign out failed")?
                )
            }
        }
    } else {
        println!("{PROVIDERS}");
        println!(
            "Authentication is external. Use your CLI's login/logout or set/unset the listed key. Ollama needs no login."
        );
    }
    Ok(())
}
fn safe_memory() -> bool {
    use mgd_common::meminfo::{read_available_kb, read_total_kb};
    let available = read_available_kb();
    let total = read_total_kb();
    if total == 0 || available < 2 * 1024 * 1024 || available < total / 4 {
        return false;
    }
    let Ok(s) = std::fs::read_to_string(mgd_common::psi::resolve_pressure_source()) else {
        return false;
    };
    ["some ", "full "].iter().all(|kind| {
        s.lines()
            .find(|l| l.starts_with(kind))
            .and_then(|l| {
                l.split_whitespace()
                    .find_map(|w| w.strip_prefix("avg10=")?.parse::<f64>().ok())
            })
            .is_some_and(|v| v < 1.)
    })
}
/// Say what kind of failure it is, then what the bridge knows about it.
fn failure(e: &ai_bridge::Error) -> String {
    use ai_bridge::Error as E;
    let kind = match e {
        E::QuotaExceeded { .. } | E::RateLimited { .. } => "quota or rate limit reached",
        E::Auth { .. } | E::Credential(_) => "sign-in failed",
        E::Unavailable { .. } | E::Network { .. } | E::Timeout { .. } => "connection failed",
        // The CLIs report a network failure as plain text.
        E::Process { message, .. } if message.to_ascii_lowercase().contains("connect") => {
            "connection failed"
        }
        E::Protocol { .. } | E::SchemaViolation { .. } => "unreadable response",
        E::TooLarge { what, .. } if what.contains("output") || what.contains("response") => {
            "unreadable response"
        }
        _ => "provider request failed",
    };
    format!("{kind}: {}", printable(&e.to_string()))
}
/// Output of a short local CLI command, run like ai-bridge runs that CLI: same program,
/// empty directory, no API key that would change the account. `None` if it fails.
fn cli(binary: &str, args: &[&str]) -> Option<String> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut dirs: Vec<_> = std::env::split_paths(&std::env::var_os("PATH")?).collect();
    dirs.extend(
        home.iter()
            .flat_map(|h| [h.join(".local/bin"), h.join(".cargo/bin")]),
    );
    let program = dirs.iter().map(|d| d.join(binary)).find(|f| f.is_file())?;
    let scratch = tempfile::tempdir().ok()?;
    let mut command = Command::new(program);
    for key in [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "OPENAI_API_KEY",
        "CODEX_API_KEY",
    ] {
        command.env_remove(key);
    }
    let mut child = command
        .args(args)
        .current_dir(scratch.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let start = Instant::now();
    while child.try_wait().ok()?.is_none() {
        if start.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().ok()?;
    // Codex answers on stderr.
    let text = if out.stdout.is_empty() {
        out.stderr
    } else {
        out.stdout
    };
    Some(String::from_utf8_lossy(&text).trim().to_owned())
}
fn claude_account(status: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(status).ok()?;
    if v["loggedIn"] == false {
        return Some("not signed in".into());
    }
    let email = v["email"].as_str()?;
    Some(match v["subscriptionType"].as_str() {
        Some(plan) => format!("{email} ({plan} plan)"),
        None => email.into(),
    })
}
/// The account the request will use, as far as it can be known without the network.
async fn account(p: Id) -> String {
    let known = match p {
        Id::Claude => cli("claude", &["auth", "status", "--json"])
            .as_deref()
            .and_then(claude_account),
        Id::Codex => {
            cli("codex", &["login", "status"]).and_then(|s| s.lines().next().map(str::to_owned))
        }
        Id::ChatGpt => match oauth() {
            Ok(c) => c.accounts().await.ok().map(|accounts| {
                let names: Vec<_> = accounts
                    .into_iter()
                    .filter(|a| a.signed_in)
                    .map(|a| a.email.unwrap_or(a.label))
                    .collect();
                if names.is_empty() {
                    "not signed in".into()
                } else {
                    names.join(", ")
                }
            }),
            Err(_) => None,
        },
        Id::Ollama => Some("none, local server".into()),
        Id::OpenAi => Some("API key in OPENAI_API_KEY".into()),
        Id::Gemini => Some("API key in GEMINI_API_KEY".into()),
        Id::OpenRouter => Some("API key in OPENROUTER_API_KEY".into()),
    };
    known.unwrap_or_else(|| "unknown".into())
}
fn summary(p: Id, model: Option<&str>, account: &str, apps: usize, bytes: usize) -> String {
    let billing = match p.billing() {
        ai_bridge::Billing::Local => "local, free",
        ai_bridge::Billing::Subscription => "subscription quota",
        ai_bridge::Billing::Metered => "metered, may be charged",
    };
    format!(
        "Provider:     {p} ({billing}), model {}\nAccount:      {}\nApplications: {apps}\nSize:         {:.1} KiB\nTo send less: --only ID, --exclude ID or --no-usage\n",
        model.map_or("chosen by the provider".into(), printable),
        printable(account),
        bytes as f64 / 1024.
    )
}
/// Only `yes` sends. `show` prints the whole prompt, then asks again.
fn approve(input: &mut impl BufRead, prompt: &str) -> Result<()> {
    loop {
        eprint!("Send? Type yes to send, show to read the full prompt: ");
        io::stderr().flush()?;
        let mut line = String::new();
        input.read_line(&mut line)?;
        match line.trim() {
            "yes" => return Ok(()),
            "show" => println!("{prompt}"),
            _ => return Err("cancelled".into()),
        }
    }
}
async fn request(c: &Client, p: Id, prompt: &str, model: Option<&str>) -> Result<String> {
    let mut req = Request::new(prompt).system(INSTRUCTIONS);
    if let Some(model) = model {
        req = req.model(model)
    }
    let response = c.generate(p, &req).await.map_err(|e| failure(&e))?;
    Ok(response.text)
}
#[tokio::main(flavor = "current_thread")]
pub async fn generate(args: &[String], prompt: &str, apps: usize) -> Result<String> {
    let p = if let Some(name) = option(args, "--provider") {
        id(name)?
    } else {
        status().await;
        eprint!("Select provider by name: ");
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        id(line.trim())?
    };
    let mut typed = String::new();
    let mut model = option(args, "--model");
    if matches!(p, Id::Ollama | Id::OpenAi | Id::ChatGpt | Id::OpenRouter) && model.is_none() {
        eprint!("Model ID (use mgctl ai models {p} to list): ");
        io::stdin().read_line(&mut typed)?;
        model = Some(typed.trim());
    }
    if model.is_some_and(|s| {
        s.is_empty() || s.starts_with('-') || s.len() > 200 || s.chars().any(char::is_control)
    }) {
        return Err("invalid model ID".into());
    }
    eprint!(
        "{}",
        summary(p, model, &account(p).await, apps, prompt.len())
    );
    approve(&mut io::stdin().lock(), prompt)?;
    if p == Id::Ollama && !safe_memory() {
        return Err("memory pressure or insufficient telemetry, local inference refused".into());
    }
    request(&client(p)?, p, prompt, model).await
}
#[cfg(test)]
mod tests {
    use super::*;
    use ai_bridge::{Billing, Support};
    struct Canned(&'static str);
    #[async_trait::async_trait]
    impl Provider for Canned {
        fn id(&self) -> Id {
            Id::Ollama
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities {
                structured_output: Support::Native,
                system_prompt: Support::Native,
                ..Capabilities::none(Billing::Local)
            }
        }
        async fn availability(&self) -> Availability {
            Availability::Available { detail: None }
        }
        async fn generate(&self, request: &Request) -> ai_bridge::Result<Response> {
            // The provider must still receive the complete schema.
            assert_eq!(request.schema, Some(schema()));
            Ok(Response::new(Id::Ollama, self.0.to_string()))
        }
    }
    #[tokio::test]
    async fn mock_schema() {
        for (text, valid) in [
            (include_str!("../../../config/example-profile.json"), true),
            ("{}", false),
        ] {
            let client = Client::builder()
                .provider(WithSchema(Arc::new(Canned(text))))
                .build();
            // Even an unusable answer comes back whole, to be shown with its error.
            let received = request(&client, Id::Ollama, "fixture", None).await.unwrap();
            assert_eq!(received, text);
            assert_eq!(crate::profile::parse(&received).is_ok(), valid);
        }
    }
    #[test]
    fn summary_is_short_and_names_the_account() {
        let account =
            claude_account(r#"{"loggedIn":true,"email":"a@example.org","subscriptionType":"pro"}"#);
        let text = summary(Id::Claude, None, account.as_deref().unwrap(), 3, 5120);
        for part in [
            "claude (subscription quota)",
            "a@example.org (pro plan)",
            "Applications: 3",
            "5.0 KiB",
        ] {
            assert!(text.contains(part), "{text}");
        }
        assert!(text.lines().count() <= 5);
        assert_eq!(
            claude_account(r#"{"loggedIn":false}"#).unwrap(),
            "not signed in"
        );
        assert!(claude_account("garbage").is_none());
    }
    #[test]
    fn only_yes_sends() {
        for (typed, sent) in [
            ("yes\n", true),
            ("show\nyes\n", true),
            ("show\n", false),
            ("y\n", false),
            ("", false),
        ] {
            assert_eq!(
                approve(&mut typed.as_bytes(), "p").is_ok(),
                sent,
                "{typed:?}"
            );
        }
    }
    #[test]
    fn failures_are_told_apart() {
        use ai_bridge::Error as E;
        let provider = Id::Claude;
        let process = |s: &str| E::Process {
            provider,
            message: s.into(),
        };
        let quota = E::QuotaExceeded {
            provider,
            message: "usage limit".into(),
        };
        let auth = E::Auth {
            provider,
            message: "not signed in".into(),
        };
        let protocol = E::Protocol {
            provider,
            message: "answer is empty".into(),
        };
        for (error, kind) in [
            (quota, "quota"),
            (auth, "sign-in"),
            (E::Timeout { provider }, "connection failed"),
            (process("API Error: Unable to connect"), "connection failed"),
            (process("crash \u{1b}[2J"), "provider request failed"),
            (protocol, "unreadable response"),
        ] {
            let shown = failure(&error);
            assert!(shown.starts_with(kind), "{shown}");
            assert!(!shown.contains('\u{1b}'));
        }
    }
}
