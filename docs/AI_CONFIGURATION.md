# Priority management

The normal workspace and release package work offline. No API, account,
network connection or neighboring source checkout is required to run MGD.
The daemon never invokes a model. Only the optional mgctl build can call
providers.

## Manual workflow

```sh
mgctl validate
mgctl discover --unknown
mgctl export-prompt
mgctl export-prompt --output mgd-prompt.md --no-usage
mgctl export-prompt --only editor
mgctl import-profile profile.json --dry-run
mgctl import-profile profile.json
```

Preview the Markdown, remove unwanted entries, then share only what you
approve with an assistant of your choice. The output file must be new.
Ask for bare JSON and save the result locally. The importer resolves against
the current inventory. For the same restrictions on import, repeat any
`--only ID`, `--exclude ID` or `--no-usage` flags. The file size limit is
4 MiB. Dry-run prints a proposal without locking, backing up or reloading.
See the [example prompt](../config/example-prompt.md), [response](../config/example-profile.json)
and [schema](../config/recommendations.schema.json). The example assumes
an executable named editor with a fallback priority of 50.

## Optional client

`ai-bridge` is an optional Git dependency pinned to the `v0.1.0` tag of
<https://github.com/Aquilesorei/ai-bridge-rs>, declared only in
`mgctl-ai/Cargo.toml` and resolved by its dedicated `mgctl-ai/Cargo.lock`
(which also fixes the commit). No sibling checkout is needed; the first AI
build needs network access to fetch it. MGD and ordinary mgctl builds do not depend
on provider, OAuth, HTTP or async runtime code. `ai-bridge` supplies the shared
provider implementation; MGD does not duplicate authentication or transport.

```sh
cargo build --locked --release --manifest-path mgctl-ai/Cargo.toml --features ai
mgctl-ai/target/release/mgctl ai providers
cargo test --locked --manifest-path mgctl-ai/Cargo.toml --features ai
cargo test --locked --manifest-path mgctl-ai/Cargo.toml --no-default-features
```

The optional binary is also named mgctl. Use that path for these examples.
The source installer accepts `./install.sh --ai` for a full installation.
That installer replaces binaries and manages the service. Building the CLI
alone requires neither operation. Prebuilt releases use the offline client.

Upgrading an AI-enabled installation is a **source-only** route: run
`./install.sh --ai` (or `--full`) from a source checkout (Cargo fetches `ai-bridge` from GitHub).
A release tarball cannot provide AI support, so running its installer without
`--ai` over an AI-enabled `mgctl` is refused (nothing is stopped or replaced),
and `--ai` from a tarball is refused too. After installation the installer
checks that the installed `mgctl ai providers` reports provider support.

```sh
mgctl ai providers
mgctl ai status
mgctl ai login chatgpt
mgctl ai models chatgpt
mgctl ai analyze --provider claude
mgctl ai suggest --provider codex
mgctl ai explain editor --provider gemini
mgctl ai review --provider openrouter --model MODEL
mgctl ai configure --provider openai --model MODEL --dry-run
mgctl configure --ai --provider ollama --model MODEL
mgctl configure --ai --provider chatgpt --model MODEL
mgctl configure --ai
mgctl ai logout chatgpt
```

Without a provider the client presents a selection menu. Specify a model
or enter its ID when requested. Analyze, suggest, explain and review are
read-only recommendation tasks. Configure can import a proposal after a
separate review. The alias `configure --ai` follows the same path. AI
dry-run still requests inference after consent. Use export-prompt for a
fully offline preview.

| Provider | Authentication and cost |
|---|---|
| chatgpt | Browser OAuth, subscription quota, dedicated mgd namespace in ~/.local/share/mgd/credentials/mgd. Logout affects MGD accounts only. |
| claude, codex | Installed CLI login and subscription quota. The bridge restricts tools or sandbox access. Model listing is unavailable. |
| ollama | Existing local server and installed model. No model download or server startup. |
| openai | OPENAI_API_KEY, metered |
| gemini | GEMINI_API_KEY, metered |
| openrouter | OPENROUTER_API_KEY, potentially metered |
| manual | Local export and import. Any sharing is up to you. |

Login and logout for external CLIs and environment keys give instructions.
The bridge owns OAuth, provider detection, model catalogs and structured
generation. Status may probe local programs and the local server. Availability
does not guarantee plan authorization. Model listing asks permission before
contacting a provider. There is no provider fallback. CLI billing ultimately
depends on the external CLI's account and configuration.

Before sending, a short summary shows the provider, billing class, account, number
of applications and prompt size. The account comes from a local command of the CLI
(`claude auth status`, `codex login status`) or from the saved ChatGPT login. Type
`show` to read the full prompt: RAM, effective priority data, inventory and optional
usage aggregates. Cancel to redact and repeat with `--only ID`, repeatable `--exclude ID` or `--no-usage`.
Only an explicit yes authorizes generation. The Ollama guard requires at least
2 GiB and 25% RAM available and both global memory PSI averages below 1% over
10 seconds. Unknown pressure blocks inference. This cannot guarantee a model
fits the machine.

## Validation and precedence

Version 1 accepts up to 256 unique recommendations. The integrated workflow
gives the provider the response schema and validates the answer locally in
mgctl. Both workflows use the same typed response and local policy checks. Unknown fields, unknown IDs,
ambiguous shared runtimes, confidence outside 0–1 and unsupported operations fail
closed. Evidence is only displayed: a malformed tag is dropped with a warning.
A rejection names the application, field, value and rule, and shows the response
received, escaped. Failures before that are reported as connection, sign-in, quota
or unreadable response. Reasons and confidence never become TOML
or executable operations. IDs become exact quoted keys when necessary.

An update may only lower the existing numeric fallback into 20–59. This
conservative first version cannot assign critical status or increase exposure
to eviction. Protected apps and matching manual rules are excluded. A remove
proposal must match an obsolete generated entry and its stored priority.
Confirm the entire diff to apply. Local protection votes remain separate
evidence. See [backup and recovery](BACKUP_AND_RECOVERY.md).

## Effective priorities

Discovery checks manual matches, protection, known shadowing, differing priorities,
category fallback, generated rules and local usage evidence. Ambiguous executable
identities and manual matches are excluded from changes. A known mismatch between
the running priorities digest and disk blocks profile operations. Offline inventory
estimates static priorities. Use [live inspection](CONFIGURATION.md) for runtime
foreground adjustments. AI edits only exact generated entries.
