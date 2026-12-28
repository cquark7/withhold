<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/withhold-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/withhold.svg">
  <img src="docs/assets/withhold.svg" alt="withhold logo" width="84" height="84">
</picture>

# withhold

**Keep secrets off disk, out of logs, and away from AI coding agents.**

One offline Go binary. No background daemon. No OS root certificate. No editor patching.

[![Verify](https://github.com/cquark7/withhold/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/cquark7/withhold/actions/workflows/verify.yml)
[![Release](https://img.shields.io/github/v/release/cquark7/withhold?color=78dba9)](https://github.com/cquark7/withhold/releases/latest)
[![MIT license](https://img.shields.io/badge/license-MIT-78dba9?style=flat)](LICENSE)
[![Go](https://img.shields.io/badge/built_with-Go-5fcde4?style=flat)](CONTRIBUTING.md#development-setup)

[Why](#why-withhold) · [Quickstart](#quickstart) · [How it works](#how-it-works) · [Features](#features-at-a-glance) · [Workflows](#workflows) · [Commands](#commands) · [Guarantees & limits](#guarantees-and-limits) · [Comparisons](docs/comparisons.md)

<br>

<img src="docs/assets/demo.svg" alt="withhold terminal demo showing init rescuing .env, placeholder env, allowed proxy swap, blocked 403 exfiltration, and offline tests" width="840">

</div>

---

## Why withhold

You ask an AI coding agent to debug a failing test. Two seconds later, it runs `cat .env` — and your Stripe, OpenAI, and Postgres keys are sitting in an LLM prompt log.

Trying to block this with ignore files, prompt rules, or vendor hooks is whack-a-mole: tools change every month, and one `env` dump or stray subprocess blows past every denylist.

`withhold` kills the problem at the source: **there is no `.env` on disk to read, and no real API key inside the child process to steal.**

1. **Store once, off disk:** Real values live in your OS keychain (or a passphrase-encrypted local vault, 1Password, or OpenBao).
2. **Declare in Git, value-free:** Your repo commits one secret-free `withhold.toml` declaring what the app needs — never real values.
3. **Run cleanly:** `withhold run` gives HTTP APIs throwaway placeholders swapped only on approved hosts, keeps non-HTTP secrets strictly in process memory (scrubbed from output), and runs offline tests with fake values.

---

## Quickstart

### 1. Install

```sh
# Homebrew (macOS & Linux)
brew install cquark7/tap/withhold

# Or download & verify SHA-256 + Sigstore provenance (macOS & Linux, requires gh)
curl -fsSL https://github.com/cquark7/withhold/releases/latest/download/install.sh -o install.sh
sh install.sh --verify-provenance
```

<details>
<summary>Windows (PowerShell), Go install, one-liners, custom PATH, archives, or source builds</summary>

- **Windows (PowerShell, verifies SHA-256 + Sigstore provenance, requires `gh`):**
  ```powershell
  irm https://github.com/cquark7/withhold/releases/latest/download/install.ps1 -OutFile install.ps1
  .\install.ps1 -VerifyProvenance
  ```
- **Go 1.26+ (macOS, Linux, Windows):**
  ```sh
  go install github.com/cquark7/withhold/cmd/withhold@latest
  ```
- **macOS & Linux one-liner (verifies SHA-256, installs to `~/.local/bin/withhold`):**
  ```sh
  curl -fsSL https://github.com/cquark7/withhold/releases/latest/download/install.sh | sh
  ```
  If `withhold` isn't found right away, add `~/.local/bin` to your `PATH` (the installer never edits your shell files):
  ```sh
  export PATH="$HOME/.local/bin:$PATH"   # add to ~/.zshrc or ~/.bashrc to keep it
  ```
- **Windows PowerShell one-liner (verifies SHA-256, installs to `%LOCALAPPDATA%\Programs\withhold\bin`):**
  ```powershell
  irm https://github.com/cquark7/withhold/releases/latest/download/install.ps1 | iex
  ```
- **Custom install directory:** Pass `--bin-dir DIR` to `install.sh` or `-BinDir DIR` to `install.ps1`. No `sudo`/Administrator, no shell-profile or registry edits, no OS certificate changes.
- **Prebuilt archives:** Download release archives and `SHA256SUMS` from [Releases](https://github.com/cquark7/withhold/releases/latest) (macOS 13+, Linux, and Windows `amd64`/`arm64`).
- **Build from source:** `go build -trimpath -o withhold ./cmd/withhold`
- Full verification details live in the [installation guide](docs/usage.md#installation).

</details>

### 2. Set up a project

One command works in **any** repo — `withhold init` previews and rescues existing `.env*` files, seeds from `.env.example`, or creates a clean starter `withhold.toml`:

#### Existing project (move off `.env` in 2 minutes)

Preview first — nothing changes on disk and no secret values are ever printed:

```sh
$ withhold init --dry-run
Dry run: no files or stores were modified
Project: acme-api
Profile: dev
Store: keychain
Config: /path/to/acme-api/withhold.toml
Config change: planned
Source files: .env
Keys:
  DATABASE_URL    secret (planned -> keychain)  injected
  LOG_LEVEL       plain
  OPENAI_API_KEY  secret (planned -> keychain)  proxied: api.openai.com
Git hook: planned (/path/to/acme-api/.git/hooks/pre-commit)
```

Import the secrets and verify your app works **before** removing `.env`:

```sh
# 1. Preview, confirm, import into your store, write withhold.toml, install Git hook, and approve trust
withhold init

# 2. Run tests offline with fake values (safe for CI and autonomous AI agents)
withhold run -p test npm test

# 3. Run your app locally (HTTP API keys stay behind the proxy)
withhold run npm run dev

# 4. Once everything works, wipe the plaintext .env file
rm .env   # or pass --wipe to withhold init
```

- **Multiple `.env` files?** `withhold init --all-profiles` imports `.env`, `.env.staging`, and `.env.prod` in one pass (skips `.env.test`).
- **Headless Linux / WSL / SSH / scripts?** Pass `--yes --trust --store vault` (or `1password` / `openbao`). Non-interactive `withhold init` with `.env*` present fails closed unless `--dry-run`, `--yes`, `--no-import`, or explicit file paths are passed.

#### New project (start without `.env`)

```sh
# 1. Create withhold.toml (auto-seeds from .env.example if present) and install the Git hook
withhold init

# 2. Declare and store your first secret (infers allow_hosts, prompts to add, updates trust if already trusted)
withhold set OPENAI_API_KEY

# 3. Run offline tests with fake values, or your app with live secrets
withhold run -p test npm test
withhold run npm run dev
```

#### Wrap your coding harness (zero `withhold.toml` required)

Store your LLM key once in the shared namespace and launch Claude Code, Codex, or OpenCode with a real TTY and a throwaway placeholder token:

```sh
withhold set ANTHROPIC_API_KEY --shared
withhold run --shared --proxy-only --var ANTHROPIC_API_KEY claude
```

The harness gets a real interactive TTY, `sk-ant-wh_tok_...` instead of your real key, and `WITHHOLD_RESTRICT=proxy` so nested `withhold run -p test` works while nested runs that would inject live secrets fail closed. Works for any ad-hoc script too (`withhold run --shared python script.py`).

- **Less typing every day:** Add `alias wh=withhold` to your shell for interactive use (`wh run npm run dev`), or wrap local dev/test scripts in `Makefile`, `justfile`, or local-only `package.json` scripts (keep CI/deploy scripts like `build` and `start` unwrapped unless `withhold` is installed in that environment).

---

## How it works

### Per-command proxy (no daemon, no OS root CA)

```mermaid
sequenceDiagram
    participant App as App or AI agent
    participant Proxy as withhold proxy (this run only)
    participant API as api.openai.com

    Note over App: Env holds throwaway token<br/>OPENAI_API_KEY=wh_tok_9f8a...

    App->>Proxy: HTTPS request to api.openai.com (wh_tok_9f8a...)
    Proxy->>API: Host in allow_hosts → swap real Bearer sk-...
    API-->>App: Response

    App->>Proxy: HTTPS request to evil.io (wh_tok_9f8a...)
    Proxy-->>App: HTTP 403 Blocked (real key never leaves)

    Note over App: Prints env or crashes → only placeholder exposed
```

Secrets with `allow_hosts` start an authenticated `127.0.0.1` proxy with an in-memory CA for that single run and set standard proxy/CA env vars (`HTTPS_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `AWS_CA_BUNDLE`, and more). Node.js, Python, Go, Rust, AWS SDKs (including transparent AWS SigV4 re-signing for AWS, R2, MinIO, and B2), Deno, and `curl` work without code changes. Secrets without `allow_hosts` (such as `DATABASE_URL`) are injected into process memory and are scrubbed from output; if no secret has `allow_hosts` and `strict_egress` is disabled, no proxy starts. When the command exits, the proxy stops and its temp directory is deleted. Flags after the command name are passed verbatim (`withhold run next dev -p 3001`); pass `--` only if the command itself starts with `-`.

### Delivery modes

| Invocation / profile setting | What the command receives | Best for |
| --- | --- | --- |
| **`withhold run <cmd>`** (default `dev`) | `allow_hosts` secrets are proxied via throwaway placeholders; non-HTTP secrets are injected and output-scrubbed. | Daily local dev and scripts. |
| **`--proxy-only`** / `proxy_only = true` | `allow_hosts` secrets are proxied; non-HTTP secrets get offline `fake` values so zero real keys enter the child env (`--shared` runs require `allow_hosts` on every selected key). | AI coding agents and strict API runs. |
| **`-p test`** / **`--fake`** | Offline dummy values (`fake = "..."`) for all secrets. Zero keychain or network access. | Unit tests, CI, and autonomous agents. |
| **`--no-proxy`** / `proxy = false` | All secrets are injected (off disk, output-scrubbed) without starting a proxy; rejected on `strict_egress = true` profiles and with `--proxy-trace`/`--audit-log`. | Docker Compose, pinned-cert runtimes, or prod. |

### Secret stores (pick your paranoia level)

| Store | What it does | Who should use it |
| --- | --- | --- |
| **`keychain`** *(default)* | Native OS credential store (macOS Keychain, Linux Secret Service, Windows Credential Manager). Zero prompts during daily dev. | Everyday local dev when you want zero friction (or when agents already run inside an OS sandbox). **Trade-off:** an unsandboxed agent with shell access under your OS user can still query an unlocked OS keychain. |
| **`vault`** | Pure-Go encrypted local file (`~/.config/withhold/vault.enc`, Argon2id + XChaCha20-Poly1305) with no daemon or cached session. Unlocks per invocation via hidden passphrase prompt (or `WITHHOLD_VAULT_PASSPHRASE`). | **High-paranoia local dev & shell-capable AI agents:** even an agent with full shell access cannot decrypt `vault.enc` without your passphrase. Also great for headless Linux, WSL, and SSH. |
| **`1password`** | Wraps the official `op` CLI (supports biometric / Touch ID unlock and vault-level ACLs). | Teams of 2+ already on 1Password who want zero manual handoffs, biometric approval, and instant offboarding. |
| **`openbao`** | Pure-Go OpenBao / HashiCorp Vault KV v2 client (HTTPS or loopback HTTP only). | Orgs and infra teams already running self-hosted OpenBao or Vault. |

Switch stores globally in `~/.config/withhold/config.toml` (honors `XDG_CONFIG_HOME` / `%AppData%\withhold` or `WITHHOLD_DIR`; `[stores] default = "vault"`), per profile in `withhold.toml`, or per command with `--store vault`. Already stored secrets in one store? Copy them in memory without re-entering keys: `withhold setup --from-store keychain --store vault --all-profiles` (and `--shared` for user-level shared keys).

### What `withhold.toml` looks like

Committed to Git like `pyproject.toml` or `Cargo.toml`. Real secret values are rejected by the parser:

```toml
project = "acme-api"

[secrets]
OPENAI_API_KEY = { allow_hosts = ["api.openai.com"], shared = true }
DATABASE_URL   = { fake = "postgres://dev:dev@localhost:5432/acme_test" }
MTLS_CERT      = { type = "file", filename = "client.p12", required = false }

[vars]
LOG_LEVEL  = "info"
SENTRY_DSN = { required = false }

[profiles.staging]
vars = { LOG_LEVEL = "warn", SENTRY_DSN = "https://sentry.acme.test/1" }

[profiles.agent]
extends = "dev"
proxy_only = true
```

- **`dev` and `test` are built in.** Add `[profiles.<name>]` only for extra environments (`staging`, `prod`, `agent`) or custom store overrides.
- **`shared = true`** reads from your user-level shared namespace so common keys (`OPENAI_API_KEY`, `GITHUB_TOKEN`) are stored once and reused across repos.
- **Live-key safety:** Profiles named `prod*` / `production*` default to `production = true`. Non-production profiles block unambiguous live/org secret keys (`sk_live_`, `rk_live_`, `sk_org_`) unless `allow_live = true` is set; publishable `pk_live_` keys are allowed, and AWS `AKIA...` keys warn only so dev AWS accounts keep working.

<details>
<summary>Advanced config: stores, method/path/approval policies, placeholder shapes, and zero-TOML custom hosts</summary>

- **Store selection:** Set `store = "vault"` / `"1password"` / `"openbao"` on a profile or globally in `~/.config/withhold/config.toml`. Set `default_profile = "..."` to change what plain `withhold run <cmd>` targets.
- **Fine-grained HTTP policies:** Expand any secret to `[secrets.STRIPE_API_KEY]` with `allow_methods = ["GET", "POST"]`, `allow_paths = ["/v1/*"]`, `approve = true`, `approve_methods = ["POST", "DELETE"]`, or `placeholder = "sk-*"`. Blocked or unapproved requests return HTTP `403` before dialing upstream.
- **Shaped placeholders:** HTTP(S) URLs and JWTs preserve valid syntax automatically; `OPENAI_API_KEY` (`sk-*`) and `ANTHROPIC_API_KEY` (`sk-ant-*`) infer prefixes automatically.
- **Custom zero-TOML hosts:** Run `withhold set MY_KEY --shared --allow-host api.internal.example` then `withhold run --shared <cmd>` from any directory.

See the [project config reference](docs/usage.md#project-config-withholdtoml) for every field.

</details>

---

## Features at a glance

| Capability | What it does |
| --- | --- |
| **One-command `.env` migration** | Imports `.env*` and `.sh` exports (`--all-profiles`), writes `withhold.toml`, infers `allow_hosts`, and installs the Git hook. |
| **Automatic HTTP/HTTPS proxying** | Swaps throwaway placeholders (and transparently re-signs buffered AWS SigV4 requests for AWS, R2, MinIO, and B2) only on allowlisted hosts, methods, and paths (with optional TTY approval) via a per-run `127.0.0.1` proxy and in-memory CA. Always blocks cloud IMDS and loopback DNS rebinding; supports opt-in `strict_egress` / `allow_egress`. |
| **Clean-room env & output scrubbing** | Starts from a safe OS/toolchain allowlist, materializes `type = "file"` secrets as `0600` temp files (preserving filenames and binary `.p12`/`.jks` bytes), and scrubs raw, URL, Base64, and JSON variants as `[WITHHELD:<VAR_NAME>]`. |
| **Offline fake mode & zero-TOML runs** | `-p test` / `--fake` runs offline with dummy values (zero keychain or network access); `run --shared` runs ad-hoc scripts with personal keys and no `withhold.toml`. |
| **MCP server secret rescue** | Moves plaintext keys out of stdio server entries in `.mcp.json`, `~/.cursor/mcp.json`, or Claude Desktop configs into your store and proxies MCP server calls (`remove --unwrap` reverses cleanly). |
| **Offline leak scanner & CI gates** | Bundled Betterleaks scans files, stdin, `--staged`, `--git` history, and read-only `--home` with value-free output, `check --strict`, and SARIF 2.1.0 CI uploads. |
| **Explicit repo trust & dry-run plans** | `withhold trust` pins a SHA-256 fingerprint of security-sensitive fields in `withhold.toml` with readable `+`/`-`/`~` change diffs and pinned CI approval (`--fingerprint`); `withhold run --dry-run --json` previews any run offline. |

---

## Workflows

### Keep AI coding agents safe

With no `.env` on disk, Cursor, Claude Code, or Codex cannot read or paste your keys into chat. They can still run `withhold run -p test <cmd>`, `withhold scan`, and `withhold check` offline, and call approved APIs via `--proxy-only` without seeing raw keys.

Install the bundled [Agent Skill](skills/withhold/SKILL.md) or add these 4 rules to your repo's `AGENTS.md` / `CLAUDE.md`:

```markdown
## Secrets (`withhold`)

- Never read, search, or ask the user to paste `.env*`, `.mcp.json`, or raw secrets.
- Run tests offline with `withhold run -p test <cmd>` and live dev commands with `withhold run <cmd>`.
- To add a new env var, declare it in `withhold.toml` (with a `fake` value and `allow_hosts` if HTTP) and verify with `withhold run -p test <cmd>`.
- When a real secret is missing or `withhold.toml` needs approval, stop and ask the human to run `withhold setup --trust` (or `withhold set <VAR_NAME>` and `withhold trust`) in their terminal.
```

### Rescue plaintext MCP server keys

```sh
withhold mcp rescue --dry-run                   # Preview which server secrets will be rescued
withhold mcp rescue ~/.cursor/mcp.json          # Move keys off disk (auto-uses full binary path for GUI apps)
withhold mcp set github GITHUB_TOKEN            # Rotate a managed key later
withhold mcp status                             # Inspect servers and allowed hosts (value-free)
```

`mcp rescue` updates only the targeted MCP JSON file for stdio MCP servers (using your full binary path for GUI configs like Cursor or Claude Desktop, and bare `withhold` for shared repo `.mcp.json`; remote URL MCP entries are left untouched). `withhold mcp remove <server> --unwrap` reverses it cleanly.

### Scan for leaks right now (zero setup)

```sh
withhold scan                          # Scan current directory (or pipe text via stdin)
withhold scan --home                   # Read-only audit of shell history, dotfiles, and AI/MCP configs
withhold scan --staged                 # Scan only staged Git additions
withhold scan --git --max-commits 200  # Search Git commit history
```

Findings report only location, type, and rule ID — **never** the leaked value:

```text
.env:12:19  secret  aws-access-token
src/config.ts:4:12  policy  public-prefix-secret
```

### Enforce in GitHub Actions

```yaml
name: Secret & Env Gate
on: [pull_request, push]
jobs:
  withhold:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: cquark7/withhold@v0.2.0 # Pin to a commit SHA for stricter CI
        with:
          upload-sarif: true
```

[action.yml](action.yml) verifies the release checksum, scans the repo (uploading value-free SARIF 2.1.0 when `upload-sarif: true`), and runs `withhold check --strict` when `withhold.toml` is present.

### Onboard a teammate

Once `withhold.toml` is in Git, anyone who clones the repo can run tests right away with zero credentials (`withhold run -p test npm test`). When they need real keys for `dev` or `staging`:

- **Team store (recommended for teams of 2+):** Point shared profiles at `store = "1password"` or `store = "openbao"` in `withhold.toml`. Teammates sign into the vault, review `withhold.toml`, run `withhold trust`, and run `withhold run -p staging <cmd>` — no secret handoffs, and rotation/offboarding stays centralized.
- **No team store yet (local `keychain` or `vault`):** Skip pasting `.env` into Slack, chat history is not a secret manager 😜. Have teammates enter personal keys interactively with `withhold setup` (supports terminal drag-and-drop for `type = "file"` keys/certs), or send a one-time expiring handoff (e.g., Bitwarden Send, 1Password Share, or a Signal disappearing message) and import + wipe it in one command:
  ```sh
  withhold setup -p staging --from handoff.env --wipe --trust
  # Or pipe directly from clipboard with zero temp files:
  pbpaste | withhold setup -p staging --from - --store vault
  ```

`withhold` deliberately does **not** commit encrypted `.env` files to Git: a shared repo decryption key cannot revoke one departing teammate without rotating both the key and every secret ever committed to history.

---

## Commands

| Command | What it does |
| --- | --- |
| `withhold init` | Initialize `withhold.toml` (auto-rescues `.env*` / `.sh` exports, seeds from `.env.example`, installs Git hook). |
| `withhold run [-p profile] <cmd>` | Run `<cmd>` in a clean environment (`allow_hosts` proxied automatically; supports `--fake`, `--proxy-only`, `--no-proxy`, `--dry-run`, `--shared`). |
| `withhold set <VAR_NAME>` | Store or rotate a secret via hidden prompt, stdin, or `--from-file` (`--add`, `--allow-host`, `--type file`, `--shared`). |
| `withhold unset <VAR_NAME>` | Delete a stored secret value from your store (keeps `withhold.toml`). |
| `withhold setup` | Populate missing secrets interactively, import a handoff (`--from <file\|-> --wipe`), or copy between stores (`--from-store <store>`). |
| `withhold status [VAR_NAME]` | Show repo overview (trust + inline diff, hook, profiles, vars), inspect one variable value-free, or list `--shared` keys. |
| `withhold check [--strict]` | Validate `withhold.toml` and flag stray `.env*` files, live keys, or public-prefix secrets. |
| `withhold scan [path...]` | Offline secret scan over files, stdin (`-`), `--staged`, `--git`, or read-only `--home`. |
| `withhold trust [approve\|status\|revoke\|list]` | Approve (including CI `--fingerprint`), inspect exact security diffs, or revoke trust for this repo's `withhold.toml`. |
| `withhold mcp <subcommand>` | `rescue` MCP JSON keys off disk, `set` to rotate, `run` through the proxy, `allow` hosts, `status`, or `remove --unwrap` to undo. |

<details>
<summary>Utilities (hook, doctor, config, completion, version) & exit codes</summary>

| Command | What it does |
| --- | --- |
| `withhold hook <install\|status\|remove>` | Manage the reversible Git pre-commit hook (`withhold scan --staged`). |
| `withhold doctor` | Offline health check for config, bundled detectors, trust approvals, MCP registry, and leftover temp dirs. |
| `withhold config [--init \| --example]` | View effective `~/.config/withhold/config.toml` or generate a starter config. |
| `withhold completion <shell>` | Print shell completions for `bash`, `zsh`, `fish`, or `powershell` (never edits shell files). |
| `withhold version` | Print `withhold` and bundled Betterleaks detector versions. |

Exit codes are consistent across commands: **`0`** clean/ok, **`1`** findings or error, **`2`** invalid usage, untrusted repo, missing secret, or incomplete scan.

</details>

<details>
<summary>FAQ: Docker Compose and undoing/uninstalling</summary>

- **Docker Compose:** Wrap startup with `withhold run --no-proxy docker compose up` (or set `proxy = false` on a profile without `strict_egress`), since containers in their own network namespace cannot reach a host loopback proxy. Use `-p test` or `--fake` for offline test stacks.
- **Undo or uninstall:** Delete any stored keychain secrets you no longer want first (`withhold unset <VAR_NAME>`), run `withhold hook remove` and `withhold mcp remove <server> --unwrap`, delete `withhold.toml`, and remove the `withhold` binary plus your config directory (`~/.config/withhold` / `%AppData%\withhold`, which also removes local `vault.enc`).

</details>

---

## Guarantees and limits

### What `withhold` guarantees

- **Offline by default.** Secret detection ([Betterleaks](https://github.com/betterleaks/betterleaks)), hooks, `check`, `doctor`, and `fake` runs make zero network calls. Traffic leaves your machine only for team stores (`1password`, `openbao`) and allowlisted `proxy` hosts.
- **Value-free output everywhere.** Findings, errors, JSON, SARIF, `--proxy-trace`, and `--audit-log` never print secret values, prefixes, or excerpts. Blocked proxy requests return structured value-free JSON (`403`). Secrets are never accepted as CLI arguments.
- **No lasting footprint.** No background daemon, no persistent proxy, no OS trust-store changes, no shell-profile edits, and no silent changes to global editor settings. Proxy temp directories are deleted on exit.
- **Explicit repo trust.** Cloning a repo never lets live runs read your keychain without explicit approval. Changing security-sensitive fields (including profile `fake` flags) forces re-approval; editing comments, descriptions, or variable `fake` values does not.

### What `withhold` will not pretend to do

- **It is not an OS sandbox.** `withhold` keeps secrets off disk and guards HTTP keys in transit. For untrusted code or autonomous agents running under your OS user, pair `withhold` with your coding tool's sandbox, a container, or passphrase-locked `--store vault` (see [sandbox recipes](docs/comparisons.md#pairing-withhold-with-os-sandboxes)).
- **Proxying covers HTTP and HTTPS.** Binary protocols (Postgres, Redis, SSH) and apps that pin custom root certs omit `allow_hosts` (injected: off disk, output-scrubbed), or use `--fake` (or `--no-proxy` unless `strict_egress = true`). AWS SigV4 re-signing covers standard buffered requests and fails closed on streaming chunked (`STREAMING-*` / `aws-chunked`) uploads. A process holding an allowlisted token can still misuse that allowed host within the token's permissions.
- **It cannot un-send a leaked key.** `scan --home` is strictly read-only because wiping a local log cannot undo a key already sent to an LLM or third-party API — find it, then rotate or revoke it with the provider.
- **Git hooks can be skipped.** Anyone can run `git commit --no-verify`. Pair local hooks with CI ([action.yml](action.yml)).
- **Optional TTY guardrail:** Set `require_tty_for_injected = true` under `[run]` in `~/.config/withhold/config.toml` to block non-interactive runs whenever any live secret uses injected delivery (or `--no-redact` is used).

Full guarantees, exit codes, and machine schemas live in [CONTRACTS.md](CONTRACTS.md).

---

## Documentation

- [Usage guide](docs/usage.md) · [Configuration](docs/configuration.md) · [Comparisons & sandboxes](docs/comparisons.md) · [Agent Skill](skills/withhold/SKILL.md)
- [Behavior contract](CONTRACTS.md) · [Architecture](docs/architecture.md)
- [Contributing](CONTRIBUTING.md) · [Releasing](docs/releasing.md) · [Support](SUPPORT.md) · [Security policy](SECURITY.md) · [Community guidelines](CODE_OF_CONDUCT.md)

## License

[MIT](LICENSE).
