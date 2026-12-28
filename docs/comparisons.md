# Comparisons and companion sandboxes

`withhold` is a single, offline Go binary built around a simple premise: keep
real secrets off disk, commit one value-free `withhold.toml` pinned by `trust`,
run offline tests with zero credentials (`-p test`), and proxy HTTP API keys
through an ephemeral per-run loopback proxy with zero background services.

## Where `withhold` stands out

- **Zero footprint, cross-platform.** One static Go binary for macOS, Linux,
  and Windows—no background daemon, no OS root CA install, no editor patching,
  no language runtime, and no telemetry. When a command exits, the proxy and
  temp files disappear.
- **Built-in offline `fake` runs.** `-p test` and `--fake` are first-class
  modes that never touch a secret store or the network, making CI and
  autonomous coding-agent test loops safe by default.
- **Cryptographic repo `trust` with readable diffs.** Cloning a repo never lets
  its `withhold.toml` read your keychain or expand `allow_hosts`. Security
  changes show a clean `+`/`-`/`~` diff before approval, and CI/containers can
  pin exact digests via `trust approve --fingerprint`.
- **Automatic per-run HTTP proxying (including AWS SigV4).** Adding
  `allow_hosts` turns on a per-run placeholder proxy automatically—with
  transparent AWS SigV4 re-signing for AWS and S3-compatible stores (R2, MinIO,
  B2), method/path rules, optional interactive TTY approvals, always-on
  IMDS/loopback-rebind protection, and opt-in `strict_egress`.
- **One workflow for the whole local secret surface.** `.env` rescue and
  setup (`init`), clean-room runs (`run`), MCP config rescue (`mcp rescue`), and
  offline Betterleaks scanning/hooks/SARIF (`scan`, `hook`) share one CLI and
  four focused stores (`keychain`, passphrase-locked `vault`, `1password`,
  `openbao`).

**Deliberate trade-offs:** `withhold` is not an OS sandbox, does not wrap 25+
cloud secret providers, does not generate TypeScript types, does not run a
central fleet web UI, and will not commit encrypted `.env` files to Git.

## How peers compare

Each tool below makes a different architectural bet:

| Tool | Primary model | Where it shines | Footprint & trade-offs |
| --- | --- | --- | --- |
| **`withhold`** | Value-free `withhold.toml` + per-run HTTP proxy + offline `fake` + scan/MCP | End-to-end secretless local/agent/CI workflow with `trust` pinning and zero background services | Single Go binary (Mac/Linux/Win); 4 focused stores, no OS sandbox |
| **`fnox`** | Multi-provider secret manager (`mise` ecosystem) with built-in credential proxy, sandboxed proxy mode, MCP, and `fnox scan` | 30 provider types (AWS/GCP/Azure, `age`, 1Password, Bitwarden, KeePass, Vault, etc.), leases, and deep `mise` integration | Rust binary (optional memory-cache daemon); no offline `fake` mode or cryptographic repo trust pin; includes `fnox scan` and a macOS/Linux sandboxed proxy mode |
| **`varlock`** | `@env-spec` `.env.schema` + JS/TS validation & credential proxy (preview) | Rich TypeScript typing, coercion, framework plugins, and `varlock scan` | Standalone binary, Docker, or Node 22+ package (optional proxy daemon); strongest JS/TS integrations |
| **`nono`** | Kernel OS sandbox (Seatbelt / Landlock) + phantom-token proxy | True filesystem and network kernel isolation for untrusted agent processes | Rust binary (Mac/Linux/WSL2; no native Windows); project-level signed `trust-policy.json` and version-controlled profiles, but no offline `fake` mode or secret-leak scanner |
| **`dotenvx`** | Encrypted `.env` files committed in Git | Zero external secret store needed—one decryption key works anywhere in CI or deploys | Single binary; encrypted secrets stay in Git history and real values inject directly |
| **`OneCLI`** | Central credential vault/gateway + web dashboard | Agent sessions, per-tool approvals, activity/audit UI, and central rules (team sharing, roles, and SSO on OneCLI Cloud) | Open-source single-user Docker/Kubernetes stack (dashboard, gateway, API, PostgreSQL) or hosted OneCLI Cloud; hosted requires no self-run infrastructure |
| **`keypaste`** | KeePass (`.kdbx`) desktop vault + CLI/MCP bridge | Portable `.kdbx` vault with request-level approvals (Ask/Allow/Block rules) and sealed `.env.keypaste` project references | Desktop app required for MCP/agent approvals; no HTTP placeholder proxy; supports headless CI via `keypaste run --no-session <project>` with a pipeline vault and master password |
| **`1Password Environments`** | Desktop-managed FIFO `.env` mounts + official MCP | Biometric GUI approvals and zero-wrapper `.env` mounts for 1Password teams | Proprietary desktop app on Mac/Windows/Linux (local `.env` mounts only Mac/Linux); no native HTTP placeholder proxy or offline `fake` mode |

### When a peer is a better fit (or pairs well)

- **`fnox`** — Best if your team already lives in `mise` or pulls secrets from
  many cloud vaults (AWS Secrets Manager, GCP Secret Manager, Azure Key Vault,
  Bitwarden) and wants one multi-backend CLI.
- **`varlock`** — Best if you are primarily in TypeScript/Node and want rich
  schema validation, coercion, and framework integrations tied directly to your
  app code.
- **`nono`** — Best when you need kernel-level filesystem and network
  sandboxing on macOS or Linux. Pair them when you want `withhold` to own
  `withhold.toml`, offline `-p test` runs, team stores, and scanning while
  `nono` locks down the OS boundary.
- **`dotenvx`** — Best if you want encrypted `.env` files to travel directly
  with the repo without setting up 1Password, OpenBao, or local keychains (and
  you are comfortable rotating both keys and secrets if access changes).
- **`OneCLI`** — Best if you run a fleet of cloud agents and want a hosted or
  self-hosted gateway with a central web dashboard.
- **`keypaste`** — Best if you standardize on KeePass `.kdbx` vaults and want
  local-first approvals with project and CLI workflows (including headless CI
  runs) around a portable vault.
- **`1Password Environments`** — Best if your team is all-in on 1Password and
  wants biometrically approved, zero-wrapper `.env` mounts. Environments runs on
  Mac/Windows/Linux, with local `.env` mounts on Mac/Linux; pairing with
  `withhold --store 1password` adds a local placeholder HTTP proxy, offline
  `fake` runs, and headless/Windows workflows. For other paths, 1Password for
  NVIDIA OpenShell (beta) adds placeholder substitution through OpenShell, and
  Credential Broker covers OIDC-based CI delivery.

> **Coding harness built-ins (Claude Code / Codex):** Vendor sandboxes and
> output masking help inside one tool, but do not follow your repo into other
> editors, local scripts, MCP servers, or CI. `withhold` gives you one
> portable contract (`withhold.toml`), offline `fake` tests, `--dry-run`
> previews, and leak scanning everywhere.

## Pairing `withhold` with OS sandboxes

`withhold` keeps secrets off disk and guards HTTP API keys in transit, **but it
is not an OS sandbox**. For untrusted code or autonomous coding agents, pair an
OS or container sandbox with `withhold run --proxy-only` (and set
`strict_egress = true` on `[profiles.agent]` to block non-secret proxy
pass-through), or run tests completely offline with `-p test`.

### 1. Offline agent test loops (zero secrets, zero network)

The safest default for local and cloud coding agents—no proxy, no store access,
and no real credentials anywhere:

```sh
withhold run -p test npm test
withhold run --fake -p staging pytest
```

### 2. Pairing with Docker / Docker Compose

Containers run in their own network namespace and cannot reach a host
`127.0.0.1` proxy without host networking:

- **Offline test stacks (CI & agents):**
  ```sh
  withhold run -p test docker compose up --abort-on-container-exit
  ```
- **Local dev stacks needing real env vars (no `.env` on disk):**
  ```sh
  withhold run --no-proxy docker compose up   # profile must not enable strict_egress
  ```
- **Linux host-networked sandbox container with proxied HTTP keys:**
  ```sh
  withhold run --proxy-only -- sh -c '
    cert_dir=$(dirname "$SSL_CERT_FILE")
    exec docker run --rm --network=host \
      -e OPENAI_API_KEY -e HTTPS_PROXY -e HTTP_PROXY \
      -e SSL_CERT_FILE -e REQUESTS_CA_BUNDLE -e NODE_EXTRA_CA_CERTS -e NODE_USE_ENV_PROXY \
      -v "$cert_dir:$cert_dir:ro" \
      my-agent-image
  '
  ```

### 3. Pairing with `@anthropic-ai/sandbox-runtime` (`srt`)

`srt` enforces filesystem and network isolation via macOS Seatbelt, Linux
`bubblewrap`, or native Windows isolation (a dedicated sandbox account with
WFP/ACL controls), and runs its own local HTTP/SOCKS proxy inside the sandbox.

- **Offline tests inside `srt` (no proxy chaining needed):**
  ```sh
  withhold run -p test -- srt npm test
  ```
  (`srt` treats positional arguments as argv; use `srt -c "npm test"` when
  shell-string semantics are needed.)
- **Proxied HTTP API keys inside `srt`:** Run `srt` inside
  `withhold run --proxy-only` so `srt` inherits `withhold`'s `HTTP_PROXY` /
  `HTTPS_PROXY` as its upstream parent proxy. When `filesystem.denyRead` is
  configured in `srt`, add `dirname($SSL_CERT_FILE)` to `filesystem.allowRead`
  in your `srt` config so sandboxed runtimes trust the ephemeral CA:
  ```sh
  withhold run --proxy-only -- srt node scripts/run-eval.mjs
  ```
  (or `srt -c "node scripts/run-eval.mjs"`).
  - HTTP secrets enter as shaped placeholders (`sk-wh_tok_…`) and swap only on
    `allow_hosts`; IMDS/link-local targets are blocked automatically.
  - Non-HTTP secrets (like `DATABASE_URL`) receive offline `fake` values.
  - `WITHHOLD_RESTRICT=proxy` prevents nested `withhold run --no-proxy` calls.

See [usage](usage.md) and the [behavior contract](../CONTRACTS.md) for full
proxy, trust, and `WITHHOLD_RESTRICT` details.
