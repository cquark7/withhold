# Behavior contract

Durable security invariants, trust and proxy boundaries, exit-code classes, and
machine-readable schema guarantees of `withhold`.

> **Maintenance rule:** Do not update this file for routine UX improvements,
> flag validation rules, error wording, command walkthroughs, or implementation
> details—those belong in [docs/usage.md](docs/usage.md),
> [docs/configuration.md](docs/configuration.md), and tests. Edit this file only
> when intentionally changing a long-lived guarantee below, and keep entries
> concise.

For commands and workflows, see [usage](docs/usage.md); for `config.toml`, see
[configuration](docs/configuration.md); for package ownership, see
[architecture](docs/architecture.md).

## Core guarantees

- **Value-free everywhere.** Secret values, prefixes, excerpts, raw detector
  errors, and vault passphrases never appear in human output, `--json`, SARIF,
  `--audit-log`, `--proxy-trace`, HTTP 403/400 bodies, local state files, error
  messages, or CLI arguments.
- **Offline by default.** Core commands (`scan`, `check`, `doctor`, `hook`,
  `--dry-run`, and fake runs) make zero network requests. Network access occurs
  strictly in:
  1. explicit team secret stores (`1password`, `openbao`) when selected;
  2. the per-run loopback proxy dialing declared `allow_hosts` (or `allow_egress`
     under `strict_egress`).
- **Untrusted repo files vs. user policy.** Repository `withhold.toml` files
  never read ambient parent env vars, allow live runs to access secret stores
  without explicit `trust`, execute hooks, or override user-owned policy
  (`config.toml`, `trust.json`, `mcp.json` in `<configDir>`).
- **Zero machine mutation.** `withhold` installs no background daemon, no OS
  root CA, and no persistent proxy, and never edits shell profiles, editor
  settings, or scanned files. User state files use `0600` (POSIX) or
  current-user DACLs (Windows). Ephemeral `0700` run directories are wiped on
  exit or signal, and `type = "file"` secrets are zero-overwritten before
  removal.
- **Interactive safety.** Prompts never save partial input on EOF, read error,
  or interrupt, restore terminal state on exit, and exit `130` on SIGINT.
- **Honest limits.** Secret injection is not an OS sandbox. Per-secret
  proxying covers HTTP/HTTPS for proxy-aware runtimes (not raw binary protocols
  or pinned certs). `strict_egress` constrains proxied HTTP/HTTPS traffic only
  (blocking raw-socket bypass belongs to an OS/container sandbox).
  `WITHHOLD_RESTRICT` and `require_tty_for_injected` are nested-session accident
  guards, not OS sandboxes. Detection and redaction are heuristic.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success; clean `scan`; `check` with warnings only (no `--strict`); trusted repo; or `run` child exited `0`. |
| `1` | Findings or operational failure (`scan` findings, `check` errors or `--strict` warnings, `trust status` untrusted/changed, incomplete store copy leaving required keys missing, or store/I/O failure). |
| `2` | Usage, config, store-availability, trust, or security/guardrail denial (invalid flags or config, unavailable/locked store, incomplete `scan`, untrusted/changed repo, blocked non-interactive mutation, or policy/restriction denial). |
| `127` | Child command could not be started (`run` / `mcp run`). |
| `130` | Interrupted by top-level SIGINT (Ctrl-C). |

`run` and `mcp run` propagate the child's exact exit code. Errors take
precedence over findings; an incomplete scan is never reported clean.

## Trust and execution boundaries

- **Project contract (`withhold.toml`) and user config (`config.toml`):**
  Regular UTF-8 TOML files ≤ 1 MiB (symlinks rejected). `withhold.toml`
  discovery stops at `.git` or filesystem root; `[secrets]` forbids literal or
  default secret values, and `type = "file"` cannot combine with `allow_hosts`.
  User `config.toml` rejects embedded credentials/URL userinfo, uses
  `flags → env → file → defaults` precedence with no project-level discovery,
  and never allows an env override for `require_tty_for_injected`.
- **Repository trust (`trust.json`):** Pins a SHA-256 fingerprint over all
  security- and execution-affecting fields of `withhold.toml` (excluding
  non-security metadata such as `description`, variable `fake` placeholder
  values, and enum `values`). Live runs fail closed unless trusted. Trust is
  never silently granted for an `untrusted` or `changed` repo or in
  non-interactive invocations, and has no env-var bypass (`trust approve
  --fingerprint` fails closed on mismatch).
- **Clean-room environment:** Child environments start empty and receive only
  an OS-specific safe base allowlist, user-owned `pass_env`, explicit
  `--pass-env`, and resolved contract/shared variables. Commands execute
  directly (no shell). Restricted system/runtime env names and NUL bytes in
  env-var secrets are rejected; `type = "file"` preserves binary bytes via
  transparent `withhold:b64:` framing.
- **Delivery and anti-escalation:** Fake runs stay offline and set
  `WITHHOLD_RESTRICT=fake`. Runs injecting zero live secrets
  (`--proxy-only` or all-proxied live/shared/MCP runs) set
  `WITHHOLD_RESTRICT=proxy`. Nested runs cannot escalate past
  `WITHHOLD_RESTRICT`, and nested live project runs fail closed. Injected live
  secrets scrub child stdout/stderr to `[WITHHELD:<VAR_NAME>]` (across literal
  and encoded variants, unless `--no-redact`); proxy response scrubbing uses
  anonymous `[WITHHELD]` to avoid variable-name oracles. Non-production
  profiles block unambiguous live/org secret prefixes (`sk_live_`, `rk_live_`,
  `sk_org_`) unless `allow_live = true`.
- **Local proxy invariants:** Ephemeral in-memory ECDSA P-256 CA (private key
  never written to disk); random per-run `Proxy-Authorization`; `allow_hosts`
  permits only exact hostnames or anchored `*.` subdomains with ≥ 2 labels
  (never `*`, `*.com`, scheme/port/path, wildcard IPs, or apex match);
  credential swaps occur only over HTTPS (or loopback HTTP) matching declared
  host/method/path policy; always-on SSRF/IMDS/loopback-rebind dial guard
  validates resolved IPs before dialing directly while preserving literal
  loopback and RFC1918; opt-in `strict_egress` fails closed (`403`) on
  unapproved hosts; request body inspection is capped at 10 MiB (`413`);
  responses stream-scrub across common encodings; interactive approval fails
  closed (`403`) on deny, timeout, or non-TTY; AWS SigV4 re-signing supports
  standard buffered `AWS4-HMAC-SHA256` and fails closed (`400`) on streaming
  chunked, SigV4a, presigned, or modified-checksum requests.
- **MCP and shared boundaries:** MCP server definitions and policies live
  strictly in user-owned `mcp.json`; `mcp run` executes only stored
  command/args and rejects extra arguments. `--proxy-only` on `mcp` and
  `run --shared` fails closed if any selected secret lacks `allow_hosts` (never
  synthesizing fake values).
- **Safe rescue, scanning, and Git hooks:** `--wipe` deletes a source file only
  when every parsed assignment was safely persisted. Scans are strictly
  read-only, bounded (size, timeout, findings), skip discovered
  symlinks/binaries, always prune `.git`, and flag secrets in public client env
  prefixes (`public-prefix-secret`); `--home` skips `.ssh`, `.aws`, `.kube`,
  `.gnupg`, and symlinks. Git `pre-commit` hooks use a reversible
  marker-delimited block preserving existing custom hook code.

## Machine schemas and value-free reporting

- **JSON (`--json` / `--format json`):** Every JSON command emits `"schema": 1`
  and never includes secret values. `run --dry-run` variables report `"mode"`
  as `proxied`, `injected`, `fake`, `plain`, or `omitted`.
- **Findings:** Deterministic ordering; `start`/`end` are 0-based half-open
  UTF-8 byte offsets; lines and columns are 1-based with exclusive end
  positions.
- **SARIF 2.1.0 (`--format sarif`):** Value-free with
  `columnKind: "unicodeCodePoints"`, deterministic commit-free
  `partialFingerprints["withhold/v1"]`, `snippet` and `primaryLocationLineHash`
  omitted (secret bytes are never hashed), and
  `executionSuccessful == summary.Complete`.
- **Proxy telemetry:** `--audit-log` JSONL events and HTTP 403/400 JSON error
  bodies include metadata only (never secret values, headers, bodies, or query
  strings).
