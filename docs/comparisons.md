# Comparisons

`withhold` is a single, offline Go binary built around a simple premise: keep
real secrets off disk, commit one value-free `withhold.toml` pinned by `trust`,
run offline tests with zero credentials (`-p test`), and proxy HTTP API keys
through an ephemeral per-run loopback proxy with zero background services.

## Where `withhold` stands out

- **Zero footprint, cross-platform.** One static Go binary for macOS, Linux,
  and Windows: no background daemon, no OS root CA install, no editor patching,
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
  `allow_hosts` turns on a per-run placeholder proxy automatically, with
  transparent AWS SigV4 re-signing for AWS and S3-compatible stores (R2, MinIO,
  B2), method/path rules, optional interactive TTY approvals, always-on
  IMDS/loopback-rebind protection, and opt-in `strict_egress`.
- **One workflow for the whole local secret surface.** `.env` rescue and
  setup (`init`), clean-room runs (`run`), MCP config rescue (`mcp rescue`), and
  offline Betterleaks scanning/hooks/SARIF (`scan`, `hook`) share one CLI and
  four focused stores (`keychain`, passphrase-locked `vault`, `1password`,
  `openbao`).

**Deliberate trade-offs:** `withhold` is not an OS sandbox, does not wrap dozens
of cloud secret providers, does not generate TypeScript types, does not run a
central fleet web UI, and will not commit encrypted `.env` files to Git.

## Architectural comparison

Each tool below makes a different core bet:

| Tool | Primary architecture | Where it shines | Trade-offs |
| --- | --- | --- | --- |
| **`withhold`** | Value-free `withhold.toml` + per-run HTTP proxy + offline `fake` + scan/MCP | End-to-end secretless local/agent/CI workflow with `trust` pinning and zero background services | 4 focused stores; not an OS sandbox |
| **`fnox`** | Multi-provider secret manager (`mise` ecosystem) with credential proxy, sandboxed proxy mode, MCP, and scanning | Broad cloud/local provider catalog (AWS/GCP/Azure, `age`, 1Password, Bitwarden, KeePass, Vault, etc.) and deep `mise` integration | Optional cache daemon; no offline `fake` mode or repo trust fingerprint |
| **`varlock`** | `.env.schema` + JS/TS validation, framework integrations, and credential proxy | Rich TypeScript typing, coercion, and framework-native env validation | Centered on the JS/TS ecosystem; optional proxy daemon |
| **`nono`** | Kernel OS sandbox (Seatbelt / Landlock) + phantom-token proxy | True kernel filesystem and network isolation for untrusted agent processes | macOS/Linux/WSL2 (no native Windows); no offline `fake` mode or leak scanner |
| **`dotenvx`** | Encrypted `.env` files committed in Git | Zero external secret store needed: one decryption key works anywhere in CI or deploys | Encrypted secrets stay in Git history; real values inject directly without an HTTP proxy |
| **`OneCLI`** | Central credential gateway + web dashboard | Fleet-wide agent sessions, centralized approval UI, and team audit/SSO | Requires a hosted service or self-hosted server stack (gateway, API, database) |
| **`keypaste`** | KeePass (`.kdbx`) desktop vault + CLI/MCP bridge | Portable `.kdbx` vault with desktop request-level approvals and headless CI mode | Desktop app required for interactive agent approvals; no HTTP placeholder proxy |
| **`1Password Environments`** | Desktop-managed FIFO `.env` mounts + official MCP | Biometric GUI approvals and zero-wrapper local `.env` mounts for 1Password teams | Proprietary desktop app; local `.env` mounts are macOS/Linux only; no built-in HTTP placeholder proxy or offline `fake` mode |

### When another tool fits better (or pairs well)

- **`fnox`:** Best if your team already lives in `mise` or pulls from many
  cloud secret managers and wants one multi-backend CLI.
- **`varlock`:** Best if you work primarily in TypeScript/Node and want rich
  schema validation, coercion, and framework plugins tied directly to app code.
- **`nono`:** Best when you need kernel-level filesystem and network sandboxing
  on macOS or Linux. Pairs well with `withhold`: `withhold` owns `withhold.toml`,
  offline `-p test` runs, team stores, and scanning while `nono` enforces OS
  isolation.
- **`dotenvx`:** Best if you want encrypted `.env` files to travel inside the
  repo without setting up an external store, and you are comfortable rotating
  both keys and historical secrets when access changes.
- **`OneCLI`:** Best if you operate a fleet of cloud agents and want a central
  hosted or self-hosted gateway and web dashboard.
- **`keypaste`:** Best if you standardize on KeePass `.kdbx` vaults and want
  local-first desktop approvals around a portable vault.
- **`1Password Environments`:** Best if your team is all-in on 1Password and
  wants biometrically approved, zero-wrapper `.env` mounts. Pairing with
  `withhold --store 1password` adds a per-run placeholder HTTP proxy, offline
  `fake` runs, and headless/Windows workflows.

> **Coding harness built-ins (Claude Code / Codex):** Vendor sandboxes and
> output masking help inside one tool, but do not follow your repo into other
> editors, local scripts, MCP servers, or CI. `withhold` gives you one portable
> contract (`withhold.toml`), offline `fake` tests, `--dry-run` previews, and
> leak scanning everywhere.

For Docker, Docker Compose, and `@anthropic-ai/sandbox-runtime` (`srt`) pairing
recipes, see [pairing with OS sandboxes](usage.md#pairing-with-os-sandboxes)
and the [behavior contract](../CONTRACTS.md).
