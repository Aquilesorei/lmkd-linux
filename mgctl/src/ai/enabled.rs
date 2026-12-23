use super::{PROVIDERS, Plan, Result};
use crate::{
    management::{confirm, option},
    profile::{INSTRUCTIONS, schema},
};
use ai_bridge::{
    Client, FileStore, ProviderId as Id, Request, SecretString,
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
use std::{io, sync::Arc};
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
        std::path::PathBuf::from(home).join(".local/share/mgd/credentials"),
        "mgd",
    )?;
    Ok(ChatGpt::new(ChatGptSettings::new(
        "mgd",
        "MGD Priority Assistant",
        Arc::new(store),
    ))?)
}
fn client(p: Id) -> Result<Client> {
    let b = Client::builder();
    let key = |s| SecretString::from_env(s).ok_or("missing provider API key");
    Ok(match p {
        Id::ChatGpt => b.provider(oauth()?),
        Id::Claude => b.provider(Claude::new(Default::default())),
        Id::Codex => b.provider(Codex::new(Default::default())),
        Id::Ollama => b.provider(Ollama::new(Default::default())?),
        Id::OpenAi => b.provider(OpenAi::new(key("OPENAI_API_KEY")?)?),
        Id::Gemini => b.provider(Gemini::new(key("GEMINI_API_KEY")?)?),
        Id::OpenRouter => b.provider(OpenRouter::new(key("OPENROUTER_API_KEY")?)?),
    }
    .build())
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
async fn request(c: &Client, p: Id, prompt: &str, model: Option<&str>) -> Result<Plan> {
    let mut req = Request::new(prompt).system(INSTRUCTIONS).schema(schema());
    if let Some(model) = model {
        req = req.model(model)
    }
    let (plan, _) = c
        .generate_json::<Plan>(p, &req)
        .await
        .map_err(|_| "provider request or schema validation failed")?;
    Ok(plan)
}
#[tokio::main(flavor = "current_thread")]
pub async fn generate(args: &[String], prompt: &str) -> Result<Plan> {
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
    println!(
        "Provider {p}, model {model:?}, {:?}. Subscription quota or metered charges may apply. Sending the displayed IDs, classifications, usage aggregates and RAM. Cancel and rerun with --exclude ID or --no-usage to redact.\n{prompt}",
        p.billing()
    );
    confirm("Send this prompt and request structured recommendations")?;
    if p == Id::Ollama && !safe_memory() {
        return Err("memory pressure or insufficient telemetry, local inference refused".into());
    }
    request(&client(p)?, p, prompt, model).await
}
#[cfg(test)]
mod tests {
    use super::*;
    use ai_bridge::{Availability, Billing, Capabilities, Provider, Response, Support};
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
        async fn generate(&self, _: &Request) -> ai_bridge::Result<Response> {
            Ok(Response::new(Id::Ollama, self.0.to_string()))
        }
    }
    #[tokio::test]
    async fn mock_schema() {
        for (text, valid) in [
            (include_str!("../../../config/example-profile.json"), true),
            ("{}", false),
        ] {
            let client = Client::builder().provider(Canned(text)).build();
            assert_eq!(
                request(&client, Id::Ollama, "fixture", None).await.is_ok(),
                valid
            )
        }
    }
}
