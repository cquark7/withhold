# Architecture

`withhold` is a single pure-Go executable (no CGO, no Python, no daemon, no OS
root CA, no editor patching). Detection, `withhold.toml` handling, local stores,
trust, clean-room execution, Git hooks, and reporting are local and
offline. Network access is strictly opt-in: team secret stores (`1password`,
`openbao`) and the per-run loopback proxy dialing declared `allow_hosts`.

```text
CLI (cmd/withhold)
  ├─ user config (internal/config) ────────── localstate (0600 / DACL)
  ├─ project contract (internal/contract) ─── policy · detector
  ├─ repo trust (internal/trust) ──────────── withhold.toml SHA-256 fingerprint
  ├─ secret stores (internal/secretstore) ─── keychain · localvault · onepass · openbao
  ├─ dotenv rescue (internal/migrate) ─────── contract · secretstore · detector
  ├─ scan pipeline (internal/inspect) ─────── detector · git · home
  ├─ clean-room run (internal/runner) ─────── ephemeral files · output scrub · restriction
  │    └─ proxy broker (internal/broker) ──── certstore · host/method/path policy · approval
  ├─ MCP protection (internal/mcp) ────────── localstate (mcp.json) · secretstore · broker
  └─ Git hooks (internal/hooks) ───────────── reversible pre-commit block
```

## Package boundaries

| Package | Responsibility |
| --- | --- |
| `cmd/withhold` | Thin CLI dispatch, flag parsing, help/completion/version, command composition, `WITHHOLD_RESTRICT` enforcement/propagation, controlling-terminal approval prompt, and compiled-binary acceptance tests. No detection rules or filesystem policy. |
| `internal/contract` | Strict schema-1 `withhold.toml` parser, built-in `test`/`dev` profiles, profile inheritance (`extends`), `*bool` flags (`fake`, `proxy`, `proxy_only`, `strict_egress`, `production`), `allow_egress`, `[secrets]`/`[vars]` validation, single-host `allow_hosts` inference, fake synthesis, `status`/`check`, starter rendering, and comment-preserving appends (`--add`). |
| `internal/policy` | Shared validation and matching across `broker`, `contract`, `config`, and `mcp`: exact and anchored `*.` `allow_hosts`, HTTP methods/paths, `placeholder` templates, and restricted system/runtime variables. |
| `internal/secretstore` | Store interface, `Ref` validation, zero-CGO OS `keychain` adapters (macOS `security`, Linux `secret-tool`, Windows `advapi32.dll` + value-free key index), and pure-Go `localvault` (Argon2id + XChaCha20-Poly1305). |
| `internal/secretstore/onepass` | 1Password team store adapter over the `op` CLI using stdin JSON templates (never CLI argv). |
| `internal/secretstore/openbao` | Pure-Go OpenBao / HashiCorp Vault KV v2 client enforcing HTTPS or loopback HTTP only. |
| `internal/trust` | Deterministic SHA-256 fingerprinting of security-sensitive `withhold.toml` fields and private `trust.json` approval storage. |
| `internal/migrate` | Guided `.env*` / `.sh` export rescue: Betterleaks classification, secret-store import, `withhold.toml` generation/merge, Git exposure checks, hook install, and `--wipe` zero-overwrite removal. |
| `internal/runner` | Clean-room child env construction (OS base allowlist + user `pass_env` + `--pass-env`), direct exec (no shell), signal forwarding, `0700`/`0600` ephemeral `type = "file"` materialization (`<runDir>/<VAR>/<filename>`), and named streaming output scrubbing (`[WITHHELD:<VAR_NAME>]`). |
| `internal/scrub` | Zero-dependency secret variant generator shared by `internal/runner` and `internal/broker` (literal, URL-escaped, Base64, JSON-escaped, and guarded URL userinfo variants). |
| `internal/broker` | Per-run loopback credential-swapping proxy: ephemeral auth, host/method/path enforcement, interactive approval callback, URL/JWT/template placeholders, transparent buffered AWS SigV4 re-signing (`sigv4.go`), HTTP/HTTPS request swapping, bounded streaming response scrubbing (SSE, `gzip`/`deflate`/`br`/`zstd`), `--proxy-trace`, `--audit-log` JSONL, and value-free 403/400 JSON responses. |
| `internal/certstore` | In-memory ephemeral ECDSA P-256 CA and leaf issuance for `internal/broker`. Private key stays in memory; never touches OS certificate stores. |
| `internal/mcp` | Private `mcp.json` registry (`0600`/DACL + advisory locking), lossless MCP JSON config parsing/rewriting, `allow_hosts` inference, and secret-free unwrapping on `mcp remove`. |
| `internal/inspect` | Bounded file/dir/stdin discovery, exclusion/skip accounting, human/JSON/SARIF 2.1.0 rendering, `--staged` diff, `--git` history streaming, read-only `--home` audit, and `PublicPrefixScanner`. |
| `internal/detector` | Bundled Betterleaks v2.0.3 engine, confidence filtering, UTF-8/line location mapping, default path prefilter, and startup self-test canaries. |
| `internal/hooks` | Reversible marker-delimited Git `pre-commit` hook install/status/remove via Git-resolved hook paths. |
| `internal/config` | Strict schema-1 user `config.toml` loader, precedence resolution (`flags → env → file → defaults`), validation, and example/snapshot rendering. |
| `internal/localstate` | Private file creation (`0600` POSIX / current-user DACL Windows), atomic writes, symlink rejection, and cross-platform advisory locking (`flock`/`LockFileEx`). |

Dependency flow is strictly one-way: `cmd/withhold` composes internal packages;
core packages never import CLI code; the detector package knows nothing
about filesystems, config files, or report formatting.

## Where to look (file map)

For focused edits and audits, jump straight to the owning file inside the
largest packages:

| Subsystem | Files | Tests |
| --- | --- | --- |
| **CLI daily verbs (`set`, `unset`, `setup`, `status`, `check`)** | `cmd/withhold/env.go` (shared helpers), `env_set.go`, `env_status.go`, `env_inspect.go`, `env_setup.go`, `env_from_store.go`, `env_check.go`, `env_hygiene.go` | `cmd/withhold/env_*_test.go`, `onboarding_workflows_test.go` |
| **CLI `init`, `run`, `mcp`, stores & utilities** | `cmd/withhold/main.go`, `init.go`, `init_import.go`, `run.go`, `run_broker.go`, `run_shared.go`, `run_dryrun.go`, `mcp.go`, `trust.go`, `scan.go`, `hook.go`, `config.go`, `doctor.go`, `store.go`, `help.go`, `completion.go`, `terminal_*.go` | `cmd/withhold/run_*_test.go`, `proxy_test.go`, `mcp_test.go`, `cli_test.go` |
| **Proxy broker (`internal/broker`)** | `broker.go` (lifecycle/Start/Close), `tunnel.go` (HTTP/CONNECT), `request.go` (staged `serveRequest`), `policy_eval.go` (host/method/path/egress), `response.go` (403/400 JSON & scrub reader), `placeholder.go`, `sigv4.go`, `dial.go` (IMDS/rebind), `cabundle.go`, `audit.go`, `env.go` | `broker_core_test.go`, `broker_policy_test.go`, `broker_encoding_scrub_test.go`, `broker_shaping_test.go`, `broker_approval_audit_test.go`, `sigv4_test.go`, `dial_test.go`, `fuzz_test.go` |
| **Project contract (`internal/contract`)** | `contract.go` (types/parse/profiles), `validate.go` (rules/fakes/live-key checks), `template.go` (`.env.example`), `render.go` (TOML output), `edit.go` (`--add`/merge), `check.go`, `providers.go` | `contract_test.go`, `starter_test.go`, `check_test.go`, `providers_test.go`, `fuzz_test.go` |
| **Migration & MCP rescue** | `internal/migrate/migrate.go`, `discover.go`, `gitindex.go`, `dotenv.go`; `internal/mcp/rescue.go`, `configfile.go`, `manifest.go` | `migrate_test.go`, `migrate/fuzz_test.go`, `mcp_test.go`, `configfile_test.go` |
| **Stores, trust & policy** | `internal/secretstore/localvault/vault.go`, `keychain/`, `onepass/`, `openbao/`; `internal/trust/trust.go`, `diff.go`; `internal/policy/policy.go`, `loopback.go`; `internal/scrub/variants.go`, `patterns.go`, `stream.go` | Matching `*_test.go` + `localvault/fuzz_test.go` |

## Core execution flows

### Scan pipeline

1. **Resolve settings** (`internal/config`): flags > env > single TOML file > defaults.
2. **Discover inputs** (`internal/inspect`): files/dirs/stdin, `--staged` diff,
   `--git` history stream, or read-only `--home` sinks; prunes `.git` and skips
   symlinks/binaries/excluded paths with accounting.
3. **Scan under bounds**: per-input byte cap, deadline, finding limit, and
   bounded worker concurrency; literal UTF-8 only.
4. **Normalize & render**: merge Betterleaks and `PublicPrefixScanner`
   findings into value-free human, JSON, or SARIF 2.1.0 output. Any
   read/limit/detector error marks the run incomplete (exit `2`).

### Clean-room run and per-secret proxying

1. **Resolve & verify** (`cmd/withhold`, `internal/contract`, `internal/trust`):
   select profile (`-p`, `default_profile`, or built-in `dev`). Fake runs
   (`-p test`, `fake = true`, `--fake`) resolve offline without trust or stores.
   Live runs require a trusted `withhold.toml` fingerprint, enforce
   non-production live-key rules (`sk_live_`/`rk_live_`/`sk_org_` blocked unless
   `allow_live = true`; `AKIA...` warn-only), and enforce `WITHHOLD_RESTRICT`
   and `[run].require_tty_for_injected`.
2. **Partition secrets**:
   - Secrets with `allow_hosts` (when proxy is enabled) go to `internal/broker`
     and enter the child as per-run placeholders (opaque `wh_tok_<hex>`,
     auto-shaped URL/JWT, or `placeholder` template) alongside per-process
     proxy/CA env vars.
   - Secrets without `allow_hosts` are injected into the child env (or
     ephemeral `0600` files for `type = "file"`), unless `--proxy-only` /
     `proxy_only = true` substitutes their `fake` values offline.
   - If zero secrets are proxied and `strict_egress` is not enabled, no broker or ephemeral CA starts.
3. **Execute & scrub** (`internal/runner`): launch directly without a shell,
   forward signals, stream-scrub live secret values from child stdout/stderr
   (unless `--no-redact`), wipe ephemeral directories on exit, and propagate
   the child's exact exit code.

## State and trust boundaries

| Surface | Behavior |
| --- | --- |
| Network | Offline by default. Outbound calls happen only for selected team stores (`1password`, `openbao`) and allowlisted proxy upstreams. |
| User state (`<configDir>`) | `config.toml`, `trust.json`, `keychain-index.json`, `mcp.json`, and `vault.enc`—all `0600` (POSIX) or current-user DACL (Windows). |
| Ephemeral run dirs | `0700` temp dirs (`withhold-run-*` for zero-overwritten `0600` file secrets; `withhold-broker-*` for public CA PEMs only), wiped on exit or signal. |
| Repo files | `withhold.toml` (value-free), optional marker-delimited Git `pre-commit` hook block, and optional MCP config rewrites. |
| Never touched | OS certificate trust stores, editor settings, shell profiles, scanned files, and home-directory logs/histories. |

## Design principles

- **Offline by construction:** Core packages carry no network client; network
  adapters are isolated and explicitly opted into.
- **Value-free data boundaries:** Renderers, audit logs, and error types never
  hold raw secret material.
- **Separate repo config from user policy:** Untrusted `withhold.toml` files
  cannot pull ambient env vars, run live commands against secret stores without
  `trust`, or override user-owned `[shared]` / `[run]` / `mcp.json` policy.
- **Thin adapters, shared core:** Store and protocol specifics live in leaf
  packages while policy matching (`internal/policy`), detection, bounds, and
  reporting stay shared. Earn each abstraction with real reuse—no speculative
  plugin frameworks.
