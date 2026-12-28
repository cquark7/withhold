---
name: withhold
description: Safely run commands, tests, and secret scans in repositories managed by withhold without reading plaintext secrets or .env files.
---

# Using `withhold` safely as an AI coding agent

This repository uses [`withhold`](https://github.com/cquark7/withhold) to keep
real secrets off disk, out of logs, and out of agent context.

## Hard rules

1. **Never read, search, or ask the user to paste secret files.** Do not open
   `.env`, `.env.*` (except value-free templates like `.env.example`),
   `.mcp.json`, or ask the user to paste API keys, tokens, or vault passphrases
   into chat.
2. **Never pass secret values as CLI arguments.** `withhold` rejects secret
   values on the command line by design.
3. **Never try to bypass `withhold`.** Do not pass `--no-proxy`, `--no-redact`,
   or inspect `~/.config/withhold` to extract credentials.

## Safe daily commands

### Run tests offline (default for coding & CI loops)

```sh
withhold run -p test <test-command>
# Or with any other declared profile from withhold.toml:
withhold run --fake -p <profile> <test-command>
```

- Uses value-free `fake` values from `withhold.toml` with zero keychain or
  network access.
- Works even if the repo has not been trusted yet.

### Run commands that need approved HTTP APIs

```sh
withhold run --proxy-only <command>
```

- Secrets with `allow_hosts` enter the process as throwaway placeholders
  (`wh_tok_...`, `sk-wh_tok_...`, `sk-ant-wh_tok_...`, or `AKIAWH...`/`ASIAWH...`
  for paired AWS/S3-compatible SigV4 keys) swapped or re-signed only on
  approved HTTPS hosts.
- Non-HTTP secrets (like `DATABASE_URL`) automatically receive their offline
  `fake` values so zero raw credentials enter the process environment.

### Inspect project environment & scan for leaks (read-only, value-free)

```sh
withhold status
withhold status <VAR_NAME> -p dev
withhold check --strict
withhold run --dry-run --json -p agent
withhold scan
withhold scan --staged
```

- All output is value-free (rule IDs, delivery plan, locations, and status only).

## Adding a new environment variable

1. Edit `withhold.toml`:
   - Put non-secret configuration in `[vars]` (e.g. `LOG_LEVEL = "info"`).
   - Put secrets in `[secrets]` as a table (never a real value), with
     `allow_hosts` if it is an HTTP API key, `placeholder` if the SDK validates
     a prefix (e.g. `"sk-*"`), and a `fake` value if tests need a specific
     format:
     ```toml
     [secrets]
     OPENAI_API_KEY = { allow_hosts = ["api.openai.com"], placeholder = "sk-*" }
     ```
   - For file-backed credentials (`.p8`, `.pem`, `.json`, `.p12`), declare
     `type = "file"` (and optional `filename = "AuthKey.p8"`).
2. Verify offline:
   ```sh
   withhold check --strict
   withhold run -p test <test-command>
   ```
3. **Hand off to the human** to store the real secret and approve the updated
   `withhold.toml` in their own terminal:
   ```sh
   withhold set <VAR_NAME>
   withhold trust
   ```
   Or for a fresh checkout:
   ```sh
   withhold setup --trust
   ```

## Understanding `withhold` output and errors

- **`[WITHHELD:<VAR_NAME>]` or `[WITHHELD]` in stdout/stderr or HTTP
  responses:** `withhold` intentionally scrubbed a live secret or echoed
  credential. Do not retry with `--no-redact`.
- **HTTP `403` with `withhold_broker_blocked` / `withhold_broker_policy_blocked` / `withhold_broker_egress_blocked`:**
  The request sent a secret placeholder to an unapproved host, method, or path,
  or violated `strict_egress` / SSRF/IMDS protection. Check `withhold.toml`'s
  `allow_hosts` / `allow_methods` / `allow_paths` / `allow_egress` and ask the
  human to review `withhold trust status` and re-approve with `withhold trust`
  if the endpoint is genuinely required.
- **HTTP `400` with `withhold_broker_sigv4_unsupported`:** The request used
  an unsupported AWS SigV4 form—streaming/chunked signing (`STREAMING-*` /
  `aws-chunked`), SigV4a (`AWS4-ECDSA-*`), presigned query-string
  (`X-Amz-Credential`), or a checksummed body (`Content-MD5` /
  `x-amz-checksum-*`) modified by placeholder substitution. For streaming
  checksums set `AWS_REQUEST_CHECKSUM_CALCULATION=when_required`; otherwise use
  standard buffered `AWS4-HMAC-SHA256`, or ask the human to run with
  `--no-proxy` if the profile does not enable `strict_egress`.
- **`repository ... is not trusted` or `security-sensitive fields ... changed`:**
  Stop and ask the human to review `withhold trust status` (which shows exact
  security changes) and run `withhold trust`.
- **`missing required secrets`:** Stop and ask the human to run
  `withhold setup` (or `withhold set <VAR_NAME>`) in their terminal.
