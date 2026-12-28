use crate::{management::Result, profile::Plan};
/// The plan and the warnings to show with it.
type Answer = (Plan, Vec<String>);
const PROVIDERS: &str = "chatgpt   OAuth subscription (MGD only)
claude    Claude Code login, subscription quota
codex     Codex CLI login, subscription quota
ollama    local server, installed model required
openai    OPENAI_API_KEY, metered
gemini    GEMINI_API_KEY, metered
openrouter OPENROUTER_API_KEY, potentially metered
manual    export-prompt / import-profile, offline";
#[cfg(not(feature = "ai"))]
pub fn admin(args: &[String]) -> Result<()> {
    println!("{PROVIDERS}\nThis build supports manual exchange only.");
    if matches!(args[1].as_str(), "providers" | "status") {
        Ok(())
    } else {
        Err("build mgctl-ai for provider access".into())
    }
}
#[cfg(not(feature = "ai"))]
pub fn generate(_: &[String], _: &str) -> Result<Answer> {
    Err("provider support disabled. Use export-prompt or build mgctl-ai".into())
}
#[cfg(feature = "ai")]
pub use enabled::{admin, generate};
#[cfg(feature = "ai")]
mod enabled;
