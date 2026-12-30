---
name: withhold
description: Use when working in repos with withhold.toml, running withhold commands, adding env vars/secrets, or debugging [WITHHELD] output, withhold_broker_* 403/400 errors, trust errors, or missing-secret failures. Keeps plaintext secrets out of agent context.
---

# withhold (Agent Reference)

Repo secrets live off disk in a secret store, declared value-free in `withhold.toml`.

## Hard Rules

- **NEVER** read, search, or ask the user to paste `.env`, `.env.*` (except value-free `.env.example`), `.mcp.json`, or `~/.config/withhold/*`.
- **NEVER** pass secret values as CLI args or write literal secret values in `[secrets]` (`withhold` rejects both).
- **NEVER** bypass controls with `--no-proxy` or `--no-redact`.
- **NEVER** run interactive human-only commands (`withhold set`, `withhold setup`, `withhold trust`) to enter secrets or approve trust yourself. Stop and give the user the exact command.

## Commands

| Goal | Command | Notes |
| --- | --- | --- |
| Offline tests (default) | `withhold run -p test <cmd>` | Offline `fake` values; works on untrusted repos |
| Offline run on custom profile | `withhold run --fake -p <profile> <cmd>` | Zero store/network access |
| Live HTTP APIs (agent-safe) | `withhold run --proxy-only <cmd>` | `allow_hosts` secrets → placeholders; non-HTTP → fakes |
| Shared ad-hoc API run | `withhold run --shared --proxy-only --var <KEY> <cmd>` | No `withhold.toml`; requires `allow_hosts` |
| Preview run plan (JSON) | `withhold run --dry-run --json [-p <profile>] <cmd>` | Offline, value-free; shows `mode` per var |
| Inspect repo/var status | `withhold status [--json]` / `withhold status <VAR> -p dev` | Value-free (trust, diff, delivery mode) |
| Validate config & repo | `withhold check --strict [--json]` | Flags stray `.env*`, live keys, public-prefix leaks |
| Scan for secret leaks | `withhold scan [--staged] [--json]` | Value-free locations & rule IDs only |

Flags after `<cmd>` pass directly to `<cmd>`; pass `--` only if `<cmd>` starts with `-`.

## Adding or Changing Env Vars

1. Edit `withhold.toml`:
   ```toml
   [vars]
   LOG_LEVEL = "info"

   [secrets]
   OPENAI_API_KEY = { allow_hosts = ["api.openai.com"], placeholder = "sk-*", fake = "sk-test" }
   DATABASE_URL   = { fake = "postgres://dev:dev@localhost:5432/test" }
   APPLE_KEY      = { type = "file", filename = "AuthKey.p8" } # cannot combine with allow_hosts
   ```
   - Put non-secrets in `[vars]`; secrets in `[secrets]` as tables (never literal values).
   - Set `allow_hosts` for HTTP API keys (enables automatic proxying); `placeholder` only if the SDK validates a prefix (OpenAI `sk-*`, Anthropic `sk-ant-*`, URLs, JWTs, and paired AWS SigV4 keys are inferred automatically).
2. Verify offline:
   ```sh
   withhold check --strict
   withhold run -p test <test-cmd>
   ```
3. Hand off to the human (exact command to run in their terminal):
   - New/changed secret: `withhold set <VAR_NAME> && withhold trust`
   - Fresh checkout / multiple missing secrets: `withhold setup --trust`

## Exit Codes

- `0`: Success / clean scan / child exited `0`.
- `1`: Scan findings, `check --strict` warnings/errors, untrusted `trust status`, or operational/store failure.
- `2`: Usage/config error, untrusted/changed repo, missing required secret, incomplete scan, or `WITHHOLD_RESTRICT` / policy denial.
- `127`: Child command failed to start. (`run` propagates child exit codes.)

## Error & Output Recovery

| Signal | Cause | Action |
| --- | --- | --- |
| `[WITHHELD:<VAR>]` / `[WITHHELD]` | Intentional output/response scrubbing | Expected; do not retry with `--no-redact`. |
| `403 withhold_broker_blocked` | Placeholder sent to host not in `allow_hosts` | Check target host; if legitimate, add to `allow_hosts` and ask human to run `withhold trust`. |
| `403 withhold_broker_policy_blocked` | Blocked by `allow_methods` or `allow_paths` | Fix request or propose `withhold.toml` update + human `withhold trust`. |
| `403 withhold_broker_egress_blocked` | Blocked by `strict_egress` / `allow_egress` or SSRF/IMDS guard | Use allowed host or ask human to review `allow_egress` + `withhold trust`. |
| `403 withhold_broker_approval_denied` | `approve`/`approve_methods` denied or non-TTY | Non-TTY approval fails closed; ask human to run in an interactive terminal. |
| `400 withhold_broker_sigv4_unsupported` | Streaming chunked SigV4, SigV4a, presigned URL, or checksummed body with placeholder | Set `AWS_REQUEST_CHECKSUM_CALCULATION=when_required` for streaming checksums, use buffered `AWS4-HMAC-SHA256`, or hand off to human. |
| `413 withhold_broker_body_too_large` | Proxied request body > 10 MiB | Reduce payload or hand off to human. |
| `WITHHOLD_RESTRICT` denial (exit `2`) | Nested run tried to escalate past `fake` or `proxy` | Stay in `-p test` / `--fake` (or `--proxy-only` under `proxy`). |
| `not trusted` / `security-sensitive fields ... changed` | Repo untrusted or `withhold.toml` changed | Stop; ask human to run `withhold trust status` then `withhold trust`. |
| `missing required secrets` | Live store lacks a required key | Use `-p test` if offline suffices; otherwise ask human to run `withhold setup` or `withhold set <VAR>`. |
