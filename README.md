<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/withhold-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/withhold.svg">
  <img src="docs/assets/withhold.svg" alt="withhold logo" width="84" height="84">
</picture>

# withhold

**Keep secrets off disk, out of logs, and away from AI coding agents.**

One offline Go binary. No background daemon. No OS root certificate. No harness patching.

[![Verify](https://github.com/cquark7/withhold/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/cquark7/withhold/actions/workflows/verify.yml)
[![Release](https://img.shields.io/github/v/release/cquark7/withhold?color=78dba9)](https://github.com/cquark7/withhold/releases/latest)
[![MIT license](https://img.shields.io/badge/license-MIT-78dba9?style=flat)](LICENSE)
[![Go](https://img.shields.io/badge/built_with-Go-5fcde4?style=flat)](CONTRIBUTING.md#development-setup)

[Why](#why-withhold) · [Quickstart](#quickstart) · [How it works](#how-it-works) · [Workflows](#workflows) · [Commands](#commands) · [Guarantees & limits](#guarantees-and-limits) · [Comparisons](docs/comparisons.md)

<br>

<img src="docs/assets/demo.svg" alt="withhold terminal demo showing init rescuing .env, placeholder env, allowed proxy swap, blocked 403 exfiltration, and offline tests" width="840">

</div>

---

## Why withhold

You ask an AI coding agent to debug a failing test. Two seconds later it runs `cat .env`, and your Stripe, OpenAI, and Postgres keys are no longer files on your laptop; they've been sent to a model provider, copied into session logs, and retained under someone else's data policy. Harness specific prompts, rules, and hooks are whack-a-mole — they vanish when developers switch agents or providers ship updates. So one `env` dump, stray subprocess, or prompt-injected dependency turns a routine debug session into a leaked-key incident.

`withhold` removes the exposure at the source: **no secrets on disk to read, and no real API key inside the child process to steal.**

1. **Stored off disk:** Real values live in your secret store (OS keychain, local vault, 1Password, or OpenBao).
2. **Declared in Git, value-free:** A single `withhold.toml` declares what the app needs, never real values.
3. **Scoped at runtime:** HTTP API keys become host-locked placeholders; non-HTTP secrets stay in memory (scrubbed from output); tests run offline with fakes.

---

## Quickstart

### 1. Install

```sh
# Homebrew (macOS & Linux)
brew install cquark7/tap/withhold

# Or one-liner (macOS & Linux, verifies SHA-256, installs to ~/.local/bin/withhold)
curl -fsSL https://github.com/cquark7/withhold/releases/latest/download/install.sh | sh
```

<details>
<summary>Windows, Sigstore verification, Go install, custom PATH, archives, or source builds</summary>

- **Windows (PowerShell, verifies SHA-256, installs to `%LOCALAPPDATA%\Programs\withhold\bin`):**
  ```powershell
  irm https://github.com/cquark7/withhold/releases/latest/download/install.ps1 | iex
  ```
- **Verify SHA-256 + Sigstore provenance (requires `gh`):**
  ```sh
  # macOS & Linux
  curl -fsSL https://github.com/cquark7/withhold/releases/latest/download/install.sh -o install.sh
  sh install.sh --verify-provenance
  ```
  ```powershell
  # Windows (PowerShell)
  irm https://github.com/cquark7/withhold/releases/latest/download/install.ps1 -OutFile install.ps1
  .\install.ps1 -VerifyProvenance
  ```
- **Go 1.26+ (macOS, Linux, Windows):**
  ```sh
  go install github.com/cquark7/withhold/cmd/withhold@latest
  ```
- **PATH & custom install dir:** If `withhold` isn't on your `PATH`, add `export PATH="$HOME/.local/bin:$PATH"` to `~/.zshrc` or `~/.bashrc` (the installer never edits shell files). Pass `--bin-dir DIR` (`install.sh`) or `-BinDir DIR` (`install.ps1`) to choose a custom directory. No `sudo`, no registry edits, no OS cert changes.
- **Archives / source:** Download binaries + `SHA256SUMS` from [Releases](https://github.com/cquark7/withhold/releases/latest), or run `go build -trimpath -o withhold ./cmd/withhold`. See the [installation guide](docs/usage.md#installation).

</details>

> [!TIP]
> **First command to try (zero setup, read-only):** Run `withhold scan --home` right after installing to audit your shell histories, profiles, AI/MCP configs, dotfiles, and active shell environment for leaked keys.

### 2. Move a repo off `.env`

One command rescues existing `.env*` files, writes `withhold.toml`, installs the Git pre-commit hook, and approves repo trust. Verify your app works before deleting `.env`:

```sh
withhold init                  # Preview, confirm, import .env, write withhold.toml, install hook
withhold run -p test npm test  # Run tests offline with fake values
withhold run npm run dev       # Run locally (HTTP API keys stay behind the proxy)
rm .env                        # Delete plaintext .env once verified (or pass --wipe to init)
```

<details>
<summary>Preview first without changing anything (<code>withhold init --dry-run</code>)</summary>

Nothing changes on disk and no secret values are ever printed:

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

</details>

<details>
<summary>Starting without <code>.env</code>, multi-profile repos, headless setups, or shell aliases</summary>

- **New project (no `.env`):**
  ```sh
  withhold init                 # Creates withhold.toml (auto-seeds from .env.example) + Git hook
  withhold set OPENAI_API_KEY   # Infers allow_hosts, prompts to add, updates trust if trusted
  withhold run npm run dev
  ```
- **Multiple `.env` files:** Run `withhold init --all-profiles` to import `.env`, `.env.staging`, and `.env.prod` in one pass (skips `.env.test`).
- **Headless Linux, WSL, SSH, or scripts:** Pass `--yes --trust --store vault` (or `1password` / `openbao`).
- **Less typing daily:** Add `alias wh=withhold` to your shell, or wrap dev/test commands in a `Makefile`, `justfile`, or `package.json` (leave production `build`/`start` entrypoints unwrapped if your hosting runtime injects env vars without `withhold`).

</details>

### 3. Wrap an AI coding harness (zero config)

Store your LLM key once in the shared namespace and launch Claude Code, Codex, or OpenCode without any `withhold.toml`:

```sh
withhold set ANTHROPIC_API_KEY --shared
withhold run --shared --proxy-only --var ANTHROPIC_API_KEY claude
```

The harness gets an interactive terminal and a throwaway token (`sk-ant-wh_tok_...`) instead of your real key. Nested offline tests (`withhold run -p test`) still work, while nested runs that would expose live secrets are blocked. Works for any ad-hoc script too (`withhold run --shared python script.py`).

---

## How it works

### Per-command proxy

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

- **Automatic for HTTP/HTTPS:** Any secret with `allow_hosts` starts an authenticated `127.0.0.1` proxy with an ephemeral in-memory CA and configures standard proxy/CA env vars automatically. Node.js, Python, Go, Rust, Deno, `curl`, and AWS SDKs (including transparent AWS SigV4 re-signing for AWS, R2, MinIO, and B2) work with zero code changes. Always blocks cloud IMDS and loopback DNS rebinding, with opt-in `strict_egress`.
- **Memory-only for non-HTTP:** Secrets without `allow_hosts` (like `DATABASE_URL`) stay in process memory and are scrubbed from stdout/stderr as `[WITHHELD:<VAR>]`. File secrets (`type = "file"`) materialize as `0600` temp files. If nothing needs proxying, no proxy starts.
- **Zero residue:** When the command exits, the proxy stops and its temp directory is deleted. Flags after the command name pass straight through (`withhold run next dev -p 3001`).

### Delivery modes

| Mode                                     | What the child receives                                                               | Best for                           |
| ---------------------------------------- | ------------------------------------------------------------------------------------- | ---------------------------------- |
| **`withhold run <cmd>`** _(default)_     | `allow_hosts` secrets proxied via placeholders; non-HTTP secrets injected & scrubbed. | Daily local dev and scripts        |
| **`--proxy-only`** / `proxy_only = true` | `allow_hosts` secrets proxied; non-HTTP secrets get offline fakes.                    | AI coding agents & strict API runs |
| **`-p test`** / **`--fake`**             | Offline dummy values for all secrets. Zero store or network access.                   | Unit tests, CI, autonomous agents  |
| **`--no-proxy`** / `proxy = false`       | All secrets injected (off disk, scrubbed) with no proxy.                              | Docker Compose, pinned certs, prod |

### Secret stores

| Store                      | How it works                                                                                                                             | Best for                                                                                                                          |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| **`keychain`** _(default)_ | Native OS credential store (macOS Keychain, Linux Secret Service, Windows Credential Manager). Zero prompts.                             | Frictionless local dev or sandboxed agents. _Note: an unsandboxed shell agent under your OS user can query an unlocked keychain._ |
| **`vault`**                | Pure-Go encrypted file (`vault.enc`, Argon2id + XChaCha20-Poly1305). No daemon or cached session; unlocks per run via passphrase prompt. | **Shell-capable AI agents**, high-paranoia local dev, headless Linux, WSL, and SSH.                                               |
| **`1password`**            | Official `op` CLI with biometric / Touch ID unlock and vault ACLs.                                                                       | Teams of 2+ on 1Password wanting zero handoffs and instant offboarding.                                                           |
| **`openbao`**              | Pure-Go OpenBao / HashiCorp Vault KV v2 client (HTTPS or loopback HTTP only).                                                            | Orgs running self-hosted OpenBao or Vault.                                                                                        |

> [!TIP]
> Switch stores globally in `~/.config/withhold/config.toml`, per profile in `withhold.toml`, or per command with `--store vault`. Migrate existing secrets in memory without retyping them: `withhold setup --from-store keychain --store vault --all-profiles` (add `--shared` for shared keys).

### Project config (`withhold.toml`)

Committed to Git like `pyproject.toml` or `Cargo.toml`. The config file may look something like this for a full-stack app:

```toml
project = "acme"

[vars]
NEXT_PUBLIC_API_URL = "http://localhost:8080"   # Frontend
LOG_LEVEL           = "info"                    # Backend
AWS_REGION          = "us-east-1"               # Infra (Terraform / AWS SDK)
SENTRY_DSN          = { required = false }      # Optional

[secrets]
# Backend & AI
DATABASE_URL      = { fake = "postgres://dev:dev@localhost:5432/acme_test" }
OPENAI_API_KEY    = { allow_hosts = ["api.openai.com"], shared = true }
STRIPE_SECRET_KEY = { allow_hosts = ["api.stripe.com"], allow_methods = ["GET", "POST"] }

# Infra / IaC (optional locally; only needed for terraform / deploy commands)
AWS_ACCESS_KEY_ID     = { allow_hosts = ["*.amazonaws.com"], required = false }
AWS_SECRET_ACCESS_KEY = { allow_hosts = ["*.amazonaws.com"], required = false }
GCP_SA_KEY            = { type = "file", filename = "sa.json", required = false }

# Built-in `dev` and `test` need no block. Add extra profiles as needed:
[profiles.agent]
extends = "dev"
proxy_only = true      # Proxy HTTP APIs; fake DB & non-HTTP secrets

[profiles.staging]
extends = "dev"
store = "1password"
vars = { NEXT_PUBLIC_API_URL = "https://api.staging.acme.dev", LOG_LEVEL = "debug" }

[profiles.prod]
extends = "staging"    # Inherits store = "1password"; prod* allows live keys automatically
vars = { NEXT_PUBLIC_API_URL = "https://api.acme.dev", LOG_LEVEL = "warn" }
```

- **`dev` and `test` are built in.** Add `[profiles.<name>]` only for extra environments or store overrides, and chain them with `extends`.
- **`shared = true`** reuses user-level keys (`OPENAI_API_KEY`, `GITHUB_TOKEN`) across repos; **`required = false`** keeps optional or infra-only secrets from blocking daily dev.
- **Live-key guard:** Non-production profiles block live keys (`sk_live_`, `rk_live_`, `sk_org_`) unless `allow_live = true` is set; `prod*` profiles allow them automatically.

<details>
<summary>Recommended repo layouts (single app, full-stack, monorepo, or zero-TOML)</summary>

`withhold` walks upward from your working directory to find the nearest `withhold.toml` (stopping at `.git`).

**1. Single app or small full-stack repo** _(one file at repo root)_

```text
acme/
├── withhold.toml        # project = "acme" (picked up from web/, api/, or infra/)
├── web/                 # Next.js / Vite frontend
├── api/                 # Go / Node / Python backend
└── infra/               # Terraform / Pulumi
```

Run `withhold run ...` from any subdirectory; it automatically resolves the root `withhold.toml`.

**2. Monorepo with isolated services** _(one `withhold.toml` per service or domain)_

```text
acme-monorepo/
├── apps/
│   ├── web/
│   │   └── withhold.toml    # project = "acme-web" (frontend vars only)
│   └── api/
│       └── withhold.toml    # project = "acme-api" (DB, Stripe, OpenAI)
└── infra/
    └── withhold.toml        # project = "acme-infra" (AWS/GCP, deploy secrets)
```

Running inside `apps/api/` loads only `apps/api/withhold.toml`, so frontend builds never see backend or infra secrets. Personal keys (`OPENAI_API_KEY`, `GITHUB_TOKEN`) stay deduplicated via `shared = true`.

**3. Multi-repo microservices** _(one `withhold.toml` per repo)_

```text
billing-service/withhold.toml   # project = "billing-service"
auth-service/withhold.toml      # project = "auth-service"
```

Use a distinct `project` per repo (and point shared profiles at `1password` or `openbao` for centralized team access).

**4. Ad-hoc scripts & coding harnesses** _(no `withhold.toml` needed)_

Store keys once with `withhold set <KEY> --shared` and run `withhold run --shared <cmd>` from any directory.

</details>

<details>
<summary>Advanced config: method/path/approval policies, placeholder shapes, and zero-TOML hosts</summary>

- **Store & default profile:** Set `store = "vault"` / `"1password"` / `"openbao"` on a profile or in `config.toml`; set `default_profile = "..."` to change what plain `withhold run <cmd>` targets.
- **Fine-grained HTTP policies:** Expand `[secrets.STRIPE_API_KEY]` with `allow_methods`, `allow_paths`, `approve = true`, `approve_methods`, or `placeholder = "sk-*"`. Blocked or unapproved requests return HTTP `403` before dialing upstream.
- **Shaped placeholders:** HTTP(S) URLs and JWTs preserve valid syntax automatically; `OPENAI_API_KEY` (`sk-*`) and `ANTHROPIC_API_KEY` (`sk-ant-*`) infer prefixes automatically.
- **Zero-TOML custom hosts:** Run `withhold set MY_KEY --shared --allow-host api.internal.example`, then `withhold run --shared <cmd>` from any directory.

Full field reference: [project config (`withhold.toml`)](docs/usage.md#project-config-withholdtoml).

</details>

---

## Workflows

### AI coding agents

Safety comes from structure, not prompt rules. With no `.env` on disk and API keys behind the proxy, Cursor, Claude Code, and Codex cannot read or leak your real keys.

To make agents productive out of the box without bloating `AGENTS.md`:

- **Wrap dev/test scripts** (e.g. `package.json`, `Makefile`, or `justfile`) so agents pick up `withhold` automatically when running tests (leave production `build`/`start` entrypoints unwrapped if your hosting runtime does not install `withhold`):
  ```json
  {
    "scripts": {
      "dev": "withhold run next dev",
      "test": "withhold run -p test vitest run"
    }
  }
  ```
  Same pattern for Python, Go, or Rust task runners (`withhold run -p test pytest`, `withhold run -p test go test ./...`).
- **Use a `proxy_only` profile for live APIs:** `withhold run -p agent <cmd>` proxies approved HTTP endpoints while keeping databases and non-HTTP secrets on fake values.
- **Install the bundled [Agent Skill](skills/withhold/SKILL.md):** Loads on demand so agents know how to declare new vars in `withhold.toml`, handle `[WITHHELD]` / `403` proxy errors, and hand off `withhold set` / `withhold trust` to you.

### MCP server secret rescue

```sh
withhold mcp rescue --dry-run            # Preview which stdio server secrets will be rescued
withhold mcp rescue ~/.cursor/mcp.json   # Move keys off disk into your store
withhold mcp set github GITHUB_TOKEN     # Rotate a managed key later
withhold mcp status                      # Inspect servers and allowed hosts (value-free)
```

Updates only the targeted MCP JSON file (works with Cursor, Claude Desktop, and repo `.mcp.json`; remote URL servers are untouched). Run `withhold mcp remove <server>` to unwrap cleanly.

### Offline leak scanning

```sh
withhold scan --home                   # Read-only audit of your machine & active shell env
withhold scan                          # Scan current directory (or pipe via stdin)
withhold scan --staged                 # Scan staged Git additions
withhold scan --git --max-commits 200  # Scan Git commit history
```

`withhold scan --home` audits OS-aware shell histories, profiles, AI & MCP configs, dev dotfiles, stale backups, and your active shell environment in one offline pass. It skips intentional login stores (like `~/.ssh`, `~/.aws`, and `~/.codex/auth.json`) to stay high-signal, flags loose file permissions and expired JWTs, prints exact fix commands, and **never** emits secret values:

```text
Home audit — 14 files scanned

  Shell histories   2 files  clean
  Shell profiles    3 files  clean
  AI & MCP configs  6 files  1 finding (2 protected by withhold)
  Dev dotfiles      3 files  1 finding

Findings

  AI & MCP configs
    ~/.cursor/mcp.json
      :8:17  secret  github-pat
      Fix: withhold mcp rescue ~/.cursor/mcp.json

  Dev dotfiles
    ~/.env (mode 0644 — run chmod 600 ~/.env)
      :3:15  secret  openai-api-key
      Fix: rotate exposed credentials or move to your secret store / credential helper

Active shell environment (not counted as file leaks)
  OPENAI_API_KEY  openai-api-key
  Tip: Exported keys are visible to every AI agent launched from this shell.
       Store with 'withhold set <VAR> --shared' and run via 'withhold run --shared <cmd>'.

2 findings in 2 files (14 files scanned).
```

Directory, stdin, `--staged`, and `--git` scans emit concise value-free `path:line:col  type  rule` lines (plus `--json` and `--format sarif` for CI). See the [scan reference](docs/usage.md#scan-local-text) for full `--home` details and options.

### GitHub Actions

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

[action.yml](action.yml) verifies the release checksum, scans the repo (uploading value-free SARIF 2.1.0 alerts to GitHub Code Scanning), and runs `withhold check --strict` when `withhold.toml` is present.

### Team onboarding

Anyone cloning the repo can run offline tests immediately (`withhold run -p test npm test`). For live credentials:

- **Team store _(recommended for 2+)_:** Point shared profiles at `store = "1password"` or `store = "openbao"` in `withhold.toml`. Teammates sign in, run `withhold trust`, and go: zero manual handoffs, with centralized rotation and offboarding.
- **No team store yet:** Skip pasting `.env` into Slack. Have teammates enter personal keys interactively with `withhold setup`, or import and wipe an expiring handoff (Bitwarden Send, 1Password Share, disappearing message):
  ```sh
  withhold setup -p staging --from handoff.env --wipe --trust
  pbpaste | withhold setup -p staging --from - --store vault   # Direct from clipboard, zero temp files
  ```

`withhold` deliberately does not commit encrypted `.env` files to Git: a shared repo key cannot revoke one departing teammate without rotating both the key and every historical secret.

---

## Commands

| Command                           | Purpose                                                                                             |
| --------------------------------- | --------------------------------------------------------------------------------------------------- |
| `withhold init`                   | Create `withhold.toml`, rescue `.env*` files, and install the Git pre-commit hook                   |
| `withhold run [-p profile] <cmd>` | Run a command with proxied HTTP keys, scrubbed memory-only secrets, or offline fakes                |
| `withhold set <VAR>`              | Store or rotate a secret via hidden prompt, stdin, or file                                          |
| `withhold unset <VAR>`            | Delete a stored secret from your store (keeps `withhold.toml`)                                      |
| `withhold setup`                  | Fill missing secrets interactively, import a handoff file, or migrate between stores                |
| `withhold status [VAR]`           | Inspect trust status, config diffs, profiles, or a single variable (value-free)                     |
| `withhold check [--strict]`       | Validate `withhold.toml` and flag stray `.env*` files or live-key leaks                             |
| `withhold scan [path...]`         | Audit your home directory (`--home`), or scan files, stdin, staged changes, and Git history offline |
| `withhold trust [subcommand]`     | Approve, diff, list, or revoke repo trust for `withhold.toml`                                       |
| `withhold mcp <subcommand>`       | Rescue, rotate, proxy, inspect, or unwrap MCP server secrets                                        |

<details>
<summary>Utilities (<code>hook</code>, <code>doctor</code>, <code>config</code>, <code>completion</code>, <code>version</code>) &amp; exit codes</summary>

| Command                                   | Purpose                                                                                 |
| ----------------------------------------- | --------------------------------------------------------------------------------------- |
| `withhold hook <install\|status\|remove>` | Manage the reversible Git `pre-commit` hook (`withhold scan --staged`)                  |
| `withhold doctor`                         | Offline health check for config, detectors, trust, MCP registry, and leftover temp dirs |
| `withhold config [--init \| --example]`   | View effective `config.toml` or generate a starter config                               |
| `withhold completion <shell>`             | Print completions for `bash`, `zsh`, `fish`, or `powershell` (never edits shell files)  |
| `withhold version`                        | Print `withhold` and bundled Betterleaks versions                                       |

**Exit codes:** `0` ok/clean · `1` findings or operational error · `2` usage, untrusted repo, missing secret, policy denial, or incomplete scan · `127` command failed to start · `130` interrupted (SIGINT).

</details>

<details>
<summary>FAQ: Docker Compose &amp; uninstalling</summary>

- **Docker Compose:** Wrap startup with `withhold run --no-proxy docker compose up` (or set `proxy = false` on a profile without `strict_egress`), since containers in their own network namespace cannot reach a host loopback proxy. Use `-p test` / `--fake` for offline test stacks.
- **Undo / uninstall:** Delete stored keychain secrets (`withhold unset <VAR_NAME>`), run `withhold hook remove` and `withhold mcp remove <server>`, delete `withhold.toml`, and remove the `withhold` binary plus your config directory (`~/.config/withhold` / `%AppData%\withhold`, which also removes `vault.enc`).

</details>

---

## Guarantees and limits

### Guarantees

- **Offline by default:** Detection ([Betterleaks](https://github.com/betterleaks/betterleaks)), hooks, `check`, `doctor`, and fake runs make zero network calls. Network traffic occurs only for team stores (`1password`, `openbao`) and allowlisted proxy hosts.
- **Value-free everywhere:** Findings, errors, logs, JSON/SARIF, and `403`/`400` responses never emit secret values, prefixes, or excerpts. Secrets are never accepted as CLI arguments.
- **Zero lasting footprint:** No daemon, no persistent proxy, no OS root CA, no shell-profile edits, no global editor patching. Proxy temp directories are deleted on exit.
- **Explicit repo trust:** Cloning a repo never reads your store without approval. Security-sensitive changes in `withhold.toml` show readable diffs and require re-approval; preview any run offline with `withhold run --dry-run --json`.

### Limits

- **Not an OS sandbox:** Pair `withhold` with your harness sandbox, a container, or passphrase-locked `--store vault` for untrusted code or autonomous shell agents ([sandbox recipes](docs/usage.md#pairing-with-os-sandboxes)).
- **HTTP/HTTPS proxy scope:** Binary protocols (Postgres, Redis, SSH) and cert-pinned apps omit `allow_hosts` (injected + output-scrubbed) or use `--fake` / `--no-proxy`. A process holding an allowed token can still misuse that allowed host within its permissions.
- **Cannot un-send leaked keys:** `scan --home` is strictly read-only because deleting a local log doesn't revoke an already-sent key; rotate or revoke it with the provider.
- **Git hooks can be skipped:** `git commit --no-verify` bypasses local hooks; pair with CI ([action.yml](action.yml)).

Full guarantees, edge-case limits, exit codes, and schemas live in [CONTRACTS.md](CONTRACTS.md); optional strict guardrails (such as requiring a TTY for injected live secrets) live in [docs/configuration.md](docs/configuration.md).

---

## Documentation

- [Usage guide](docs/usage.md) · [Configuration](docs/configuration.md) · [Comparisons](docs/comparisons.md) · [Agent Skill](skills/withhold/SKILL.md)
- [Behavior contract](CONTRACTS.md) · [Architecture](docs/architecture.md)
- [Contributing](CONTRIBUTING.md) · [Releasing](docs/releasing.md) · [Support](SUPPORT.md) · [Security policy](SECURITY.md) · [Community guidelines](CODE_OF_CONDUCT.md)

## License

[MIT](LICENSE)
