# Using withhold

Complete CLI and `withhold.toml` reference for macOS, Linux, and Windows (x64
and ARM64). For a quick overview, see [README](../README.md); for `config.toml`
and store environment variables, see [configuration](configuration.md); for
normative schemas and exit codes, see [CONTRACTS.md](../CONTRACTS.md).

**Contents:** [Installation](#installation) · [Project config (`withhold.toml`)](#project-config-withholdtoml) · [Secret stores](#secret-stores) · [Repository trust](#repository-trust) · [Rescuing plaintext `.env` files](#rescuing-plaintext-env-files) · [Clean-room run](#clean-room-run) · [Protecting MCP servers](#protecting-mcp-servers) · [Scan local text](#scan-local-text) · [Git hooks](#git-hooks) · [Configuration and diagnostics](#configuration-and-diagnostics) · [Recovery and removal](#recovery-and-removal)

## Installation

- **Homebrew (macOS & Linux):** `brew install cquark7/tap/withhold` (includes
  `bash`, `zsh`, and `fish` completions). Homebrew 6.0+ trusts only this formula
  for the fully qualified command and verifies its SHA-256 from the tap formula;
  use `install.sh --verify-provenance` if you also want install-time Sigstore
  provenance verification.
- **Installer script (macOS & Linux):** downloads to `~/.local/bin/withhold`
  and verifies `SHA256SUMS` without `sudo` or shell edits:
  ```sh
  curl -fsSL https://github.com/cquark7/withhold/releases/latest/download/install.sh -o install.sh
  sh install.sh --verify-provenance --bin-dir "$HOME/.local/bin"   # --verify-provenance requires gh >= 2.102.0
  ```
- **Installer script (Windows PowerShell):** installs to
  `%LOCALAPPDATA%\Programs\withhold\bin\withhold.exe` without Administrator
  privileges:
  ```powershell
  irm https://github.com/cquark7/withhold/releases/latest/download/install.ps1 -OutFile install.ps1
  .\install.ps1 -VerifyProvenance
  ```
- **Manual archive / Go / source:** Download an archive and `SHA256SUMS` from
  [Releases](https://github.com/cquark7/withhold/releases/latest) (prebuilt
  macOS binaries require macOS 13+) and verify
  with `shasum -a 256` / `sha256sum`, run
  `go install github.com/cquark7/withhold/cmd/withhold@latest` (Go 1.26+), or
  build with `go build -trimpath -o withhold ./cmd/withhold`.

**Tip:** Add `alias wh=withhold` to your shell for interactive use; keep
scripts, `package.json`, and CI on `withhold`.

## Project config (`withhold.toml`)

`withhold.toml` is a value-free file committed to Git. `project` is required and
groups repositories that share stored secrets; if it is missing, the error
suggests a name based on the repository directory, and approving the same
project for another repository prints a non-blocking warning. Built-in `test`
(offline fake) and `dev` (live)
work out of the box; secrets with `allow_hosts` are proxied automatically and secrets
without `allow_hosts` are injected with output scrubbing.

**Minimal starter (90% of repos):**

```toml
project = "my-app"

[secrets]
OPENAI_API_KEY = { allow_hosts = ["api.openai.com"], shared = true }
DATABASE_URL   = { type = "url", fake = "postgres://fake:fake@localhost:5432/app_test" }

[vars]
LOG_LEVEL = "info"
```

**Multi-profile and policy example:**

```toml
project = "my-app"

[secrets]
OPENAI_API_KEY = { allow_hosts = ["api.openai.com"], shared = true }
STRIPE_SECRET_KEY = { allow_hosts = ["api.stripe.com"], allow_methods = ["GET", "POST"] }
DATABASE_URL = { type = "url", fake = "postgres://fake:fake@localhost:5432/app_test" }
TLS_CERT = { type = "file", filename = "client.p12", required = false }

[vars]
LOG_LEVEL = "info"
API_BASE = { type = "url", default = "http://localhost:3000" }

[profiles.agent]
extends = "dev"
proxy_only = true      # Proxy HTTP keys; swap non-HTTP secrets to fake values

[profiles.staging]
vars = { LOG_LEVEL = "debug", API_BASE = "https://staging.example.com" }

[profiles.prod]
# prod, production, prod-*, prod_*, production-*, production_* default to production = true
vars = { LOG_LEVEL = "warn", API_BASE = "https://api.example.com" }
```

### Profile options (`[profiles.<name>]`)

All fields are optional; unset flags inherit through `extends` (max depth 5):

| Field | Default | Meaning |
| --- | --- | --- |
| `extends` | — | Parent profile to inherit flags, `store`, `vars`, and live secret fallbacks from. |
| `store` | user default | Override store for this profile (`keychain`, `vault`, `1password`, `openbao`). |
| `fake` | `true` for `test`, else `false` | Run offline using fake secrets and this profile's `[vars]` (no trust or store). |
| `proxy` | `true` | Set `proxy = false` to inject all secrets without starting a proxy. |
| `proxy_only` | `false` | Proxy `allow_hosts` secrets; substitute `fake` values for non-HTTP secrets (omit optional ones without explicit `fake`). |
| `strict_egress` | `false` | Opt-in fail-closed egress allowlist: block any proxied HTTP or HTTPS `CONNECT` host outside active secret `allow_hosts` ∪ `allow_egress` (starts proxy even with zero `allow_hosts` secrets). |
| `allow_egress` | `[]` | Extra non-secret host patterns (e.g. `registry.npmjs.org`, `*.github.com`) allowed when `strict_egress = true`. |
| `production` | `true` for `prod*` / `production*` | Allow unambiguous live/org secret keys (`sk_live_`, `rk_live_`, `sk_org_`). Set `production = false` to opt out (e.g. `prod-sandbox`). |
| `vars` | `{}` | Per-profile string overrides for keys declared in `[vars]`. |

### Variable options (`[secrets]` and `[vars]`)

`[secrets]` forbids bare string values and defaults. `[vars]` accepts string
shorthand (`LOG_LEVEL = "info"`) or a table with `default`.

| Field | Table | Meaning |
| --- | --- | --- |
| `description` | both | Human-readable note shown in `status` and `setup`. |
| `required` | both | Default `true`. Set `false` for optional variables. |
| `type` | both | `string` (default), `url`, `enum` (requires `values = [...]`), or `file` (`[secrets]` only; materializes a `0600` temp file at `<runDir>/<VAR>/<filename>`; cannot combine with `allow_hosts`). |
| `filename` | `[secrets]` | Optional basename for `type = "file"` secrets (e.g. `AuthKey.p8`, `client.p12`) when SDKs inspect the file name or extension. Binary files are framed automatically. |
| `fake` | both | Value used on fake runs (and for non-HTTP secrets under `--proxy-only`). Required secrets auto-synthesize a safe fake if omitted. |
| `default` | `[vars]` | Shared non-secret fallback across profiles. |
| `shared` | `[secrets]` | Resolve from user-level `_shared/default/<VAR_NAME>` instead of per-project storage. |
| `allow_live` | `[secrets]` | Allow `sk_live_`/`rk_live_`/`sk_org_` on non-production profiles. |
| `allow_hosts` | `[secrets]` | Exact hostnames (`api.openai.com`) or anchored `*.` wildcards (`*.supabase.co`, ≥ 2 labels after `*.`). Enables automatic proxying. |
| `allow_methods` | `[secrets]` | Allowed uppercase HTTP methods (`GET`, `POST`, …). Requires `allow_hosts`. |
| `allow_paths` | `[secrets]` | Exact paths (`/v1/models`) or trailing `/*` prefixes (`/repos/acme/*`). Requires `allow_hosts`. |
| `placeholder` | `[secrets]` | Shaped placeholder template (`"sk-*"` → `sk-wh_tok_<hex>`). Requires `allow_hosts`. |
| `approve` / `approve_methods` | `[secrets]` | Prompt on the controlling terminal (`[y]es / [s]ession / [n]o`, 45s timeout) before proxying matching requests. Requires `allow_hosts`. |

### Create, check, and manage secrets

```sh
withhold init                                    # Smart start: previews/rescues .env* or seeds from .env.example
withhold init --template .env.template --profiles agent,staging,prod
withhold init --template .env.example --add      # Append missing vars/profiles without overwriting comments

withhold status                                  # Value-free overview (trust + inline diff, hook, profiles, vars)
withhold status -p dev                           # Also check store presence (value-free)
withhold status --shared                         # Inspect user-level _shared/default keys
withhold status DATABASE_URL -p dev              # Value-free single-key check (store ref, length, shape, hygiene)
withhold status OPENAI_API_KEY --shared          # Inspect a user-level shared secret without withhold.toml

withhold check                                   # Validate withhold.toml, stray .env*, live/public-prefix leaks
withhold check --strict                          # Fail on warnings too (CI)

withhold setup                                   # Interactive setup for missing required secrets
withhold setup --from handoff.env --wipe --trust # Import from a one-time .env file
pbpaste | withhold setup --from - --store vault  # Import directly from clipboard/stdin (zero temp files)
withhold setup --from-store keychain --store vault --all-profiles  # Copy all live profiles in memory
withhold setup --from-store keychain --store vault --shared        # Copy shared secrets in memory (no withhold.toml)
withhold set <VAR_NAME>                          # Hidden prompt (defaults to default_profile or dev)
withhold set <VAR_NAME> -p staging
withhold set <VAR_NAME> --shared                 # User-level shared secret (no withhold.toml required)
withhold set <VAR_NAME> --shared --allow-host api.internal.example
withhold set APPLE_KEY --add --type file --from-file ./AuthKey.p8 --trust
withhold set <VAR_NAME> --add --trust            # Non-interactive: declare in withhold.toml, approve trust, and store
withhold unset <VAR_NAME> -p dev                 # Delete stored secret value (keeps withhold.toml)
```

Secret values are never accepted as CLI arguments and never echoed. When storing
a secret, `set` reports whether it is `(new)`, `(value changed)`, or
`unchanged (identical to stored value)`, emits value-free paste-hygiene warnings
(leading/trailing whitespace, wrapping quotes, accidental `KEY=` prefix, or
newlines), and echoes a safe masked structure (`host`, `port`, database name,
and query param names only) for database connection URLs. String and shared
secrets cannot contain NUL (0x00) bytes (use `--type file` for binary data; piped file
input keeps the exact bytes, while string stdin trims one trailing newline).
Fake profiles do not store secrets, so `set` rejects them before prompting or
opening a store. In an interactive TTY,
`set` on an undeclared key infers `allow_hosts` (or accepts `--allow-host` /
`--type`), confirms adding `[secrets.<VAR>]` to `withhold.toml`, and
auto-updates trust when the repo was already trusted (never silently approving
an untrusted or changed repo). On non-production profiles, `set`, `setup`, and
`run` block unambiguous live prefixes (`sk_live_`, `rk_live_`, `sk_org_`)
unless `allow_live = true`, and warn (without blocking) on AWS `AKIA...` keys.
If a prompt is interrupted (Ctrl-C), runs out of input, or fails, no partial
value is saved; Ctrl-C exits with status `130`.

### Which command when?

- `withhold status -p dev` — Are my secrets stored, trusted, and wired up?
- `withhold status <VAR_NAME>` — Why isn't this specific secret working (store ref, origin, length, DB URL shape, whitespace/quote warnings)?
- `withhold run --dry-run -p agent` — What exact env, files, and proxy rules will this command get?
- `withhold run --proxy-trace <cmd>` — Which HTTP requests fired, injected, or got blocked with `403`?

## Secret stores

Override the store globally in `config.toml` (`[stores] default`), per profile
(`store = "..."`), or per command (`--store NAME`):

| Store | Best for |
| --- | --- |
| `keychain` (default) | Daily local dev on macOS, desktop Linux, and Windows. |
| `vault` | Headless Linux, WSL, SSH, and CI (encrypted local file). |
| `1password` | Teams already on 1Password (`op` CLI). |
| `openbao` | Teams running OpenBao or HashiCorp Vault (KV v2). |

See [configuration: stores & environment variables](configuration.md#stores) for
store details and `WITHHOLD_*` environment variables.

### Migrating between stores

Move existing secrets from one store to another (for example `keychain` →
`vault`, `1password`, or `openbao`) strictly in memory without re-entering
keys or writing temp files:

```sh
# Copy one profile (plus any declared shared = true keys)
withhold setup -p dev --from-store keychain --store vault

# Copy every live profile in withhold.toml (preserving extends inheritance)
withhold setup --from-store keychain --store vault --all-profiles

# Copy user-level shared secrets (_shared/default) without withhold.toml
withhold setup --from-store keychain --store vault --shared
```

`--from-store` is non-destructive (source keys are never deleted), skips keys
already present in the destination unless `--all` is passed, and copies both
required and optional secrets (including binary `type = "file"` blobs). The
keychain key list (`keychain-index.json`) is only a cache: named project
secrets can still be found when it is missing or out of date, but listing
shared secrets for `setup --from-store --shared` or `run --shared` without
`--var` fails with a clear message until the keychain key list is restored.
Copies that leave required keys absent from both source and destination exit
`1` with exact `withhold set ... --store ...` follow-ups; optional-only
omissions stay `0`. Permission errors for the keychain key list include a
`chmod 600 <path>` hint.

### Viewing stored secrets in your store's native GUI

`withhold` never prints stored secret values. To verify or test a secret without
revealing it, run a live connectivity check (such as
`withhold run sh -c 'psql "$DATABASE_URL" -c "select 1"'` or
`withhold run --proxy-trace <cmd>`). When you genuinely need to inspect a raw
value as a human, open your store's native app:

- **macOS Keychain:** Run `open -a "Keychain Access"` (on macOS Sequoia+, click
  *Open Keychain Access* if prompted), search for `withhold:<project>` (or
  `withhold:_shared`), double-click `<profile>/<VAR_NAME>`, and unlock *Show
  password* with Touch ID or your macOS password. Values containing spaces,
  quotes, newlines, or `;` are stored base64-encoded with a `withhold-b64:`
  prefix so `/usr/bin/security` preserves exact bytes.
- **Windows Credential Manager:** Open *Credential Manager* → *Windows
  Credentials* → *Generic Credentials* and look up
  `withhold/<project>/<profile>/<VAR_NAME>`.
- **Linux Secret Service:** Open *Seahorse* (*Passwords and Keys*) or
  *KWalletManager* and search for `withhold:<project>` / `<profile>/<VAR_NAME>`.
- **1Password / OpenBao:** Open the item `withhold/<project>/<profile>` in
  1Password (default vault `withhold`) or the KV v2 path
  `secret/withhold/<project>/<profile>` in OpenBao.

## Repository trust

Live runs require explicit per-repo approval recorded in user-owned
`trust.json` so a malicious commit in `withhold.toml` cannot read your store or
redirect `allow_hosts`:

```sh
withhold trust approve       # Pin security-sensitive fields in withhold.toml
withhold trust approve --fingerprint sha256:<64-hex>  # Pinned non-interactive CI/container approval
withhold trust status        # Check trusted / untrusted / changed (shows exact +/-/~ security diffs)
withhold trust list          # List all approved repos
withhold trust revoke        # Revoke approval for the current repo
```

Editing `description`, variable `fake` placeholder values, or enum `values`
never invalidates trust; changing stores, profile flags (`fake`, `proxy`,
`proxy_only`, `strict_egress`, `production`), `allow_hosts`, access rules, or
plain defaults shows an exact value-free diff and requires re-approval.
Approving a project name already approved for a different repository produces
a non-blocking warning that both repositories share the same stored secrets.
In CI or cloud containers, pass `--fingerprint sha256:<hex>` during setup to fail closed on
any unreviewed `withhold.toml` drift.

## Rescuing plaintext `.env` files

```sh
withhold init --dry-run                          # Preview planned import or withhold.toml scaffold
withhold init --template .env.example --dry-run  # Preview scaffolding from a template without writing files
withhold init                                    # Interactive: preview, confirm [Y/n], import; auto-trusts new or already-trusted config
withhold init --yes --trust --wipe               # Non-interactive: import, approve trust, and wipe .env
withhold init --all-profiles --yes --trust --wipe # Non-interactive: import .env, .env.staging, .env.prod (skips .env.test)
withhold init -p staging .env.staging            # Import one specific environment file
withhold init -p dev .env.sh                     # Also parses shell export scripts
withhold init --no-import                        # Ignore discovered .env* and create withhold.toml offline
withhold init --force --no-import                # Overwrite withhold.toml while explicitly leaving .env* untouched
```

`init` classifies keys with Betterleaks, infers `allow_hosts` (and universal
`sk-*`/`sk-ant-*` placeholders) for known HTTP APIs, warns if kept source files
are tracked or not ignored by Git (without modifying `.gitignore`), and
installs the Git pre-commit hook. `--dry-run` works for both `.env*` imports
and starter/template modes (`--template`, `--add`, `--force --no-import`,
`--profiles`) without writing files, hooks, trust, or stores. Auto-discovery
skips `.env.test*` when `test` uses fake values (`fake = true`), and importing
into a fake profile fails closed (exit `2`). Passing `--profiles` without `dev`
and with a single standalone non-production live profile sets `default_profile`
to that profile so `setup`, `set`, and `run` agree. In an interactive TTY
(without `--yes` or `--json`) with `.env*` files on disk, it previews the
value-free plan and asks `[Y/n]` before writing, auto-approving trust only for
a brand-new or already-trusted `withhold.toml`. `--force` refuses while
plaintext `.env*` files exist unless `--no-import` is passed, and never trusts
a replacement automatically (explicit `--trust` still refuses an already-changed
contract).
`--wipe` and `setup --from FILE --wipe` delete the file only when every value
was stored or already present; if a wiped file is still in the Git index,
withhold warns with the exact `git rm --cached -- <file>` command (and notes to
rotate secrets that were ever committed). `init` stops before changing anything
(exit `2`) if input contains only malformed lines or has an unclosed quote;
empty or comment-only files are left in place (while `setup --from FILE` rejects
empty or comment-only input with exit `2`). Non-regular `.env*` entries
(symlinks or directories) are refused with exit `2` when no importable regular
file exists. Duplicate keys, skipped lines, input warnings, empty secrets, or
values that were not stored keep the file and print a warning (partial imports
still exit `0` when no required secret is missing). If `setup` finishes with
required secrets still missing (interactive or `--from`), it names each one
with exact `withhold set` commands, skips the run next-step, and exits `1`.
Invalid `init --project` names are rejected.
In non-TTY / piped environments, bare `withhold init` with `.env*` present
fails closed (exit `2`) unless `--dry-run`, `--yes`, `--no-import`, or explicit
file arguments are passed.

**Recommended migration checklist:**
1. Preview and rescue `.env*` (`withhold init --dry-run`, then `withhold init --wipe`).
2. Rescue any plaintext MCP JSON files (`withhold mcp rescue --dry-run`, then `withhold mcp rescue`).
3. Verify offline and live runs (`withhold check --strict`, `withhold run -p test <test-cmd>`, `withhold run <dev-cmd>`).
4. Commit `withhold.toml`, and point coding agents at [skills/withhold/SKILL.md](../skills/withhold/SKILL.md).

## Clean-room run

`withhold run` starts from a safe OS/toolchain allowlist plus user-owned
`[run].pass_env`, `--pass-env`, and resolved `withhold.toml` variables—never
invoking a shell and always returning the child's exact exit code.

```sh
withhold run npm run dev                         # Default profile (default_profile or dev)
withhold run -p staging pytest                   # Named profile
withhold run --fake -p staging pytest            # Offline fake run using staging's [vars]
withhold run -p test npm test                    # Built-in offline fake profile
withhold run --proxy-only npm run agent          # Proxy HTTP keys; fake non-HTTP secrets
withhold run --no-proxy docker compose up        # Inject all secrets (no proxy; non-strict_egress profile)
withhold run --dry-run -p agent                  # Offline, value-free pre-flight plan (--json supported)
withhold run --shared --var OPENAI_API_KEY python script.py   # Zero-TOML shared run
```

**Shell expansion (`$VAR`) and chained commands (`&&`):** Because `withhold run`
executes `<command>` directly without a shell, writing
`withhold run psql "$DATABASE_URL"` expands `$DATABASE_URL` in your *outer*
shell (where it is empty), and `withhold run cmd1 && cmd2` only injects secrets
into `cmd1`. Wrap shell expressions in single quotes with `sh -c`:

```sh
withhold run sh -c 'psql "$DATABASE_URL" -c "select 1"'
withhold run sh -c 'curl -H "Authorization: Bearer $OPENAI_API_KEY" https://api.openai.com/v1/models'
withhold run sh -c 'npm run migrate && npm run dev'
```

**Passing extra workstation env vars:** The clean-room environment strips
non-allowlisted parent variables (such as `DISPLAY`, `WAYLAND_DISPLAY`,
`NODE_OPTIONS`, or `PLAYWRIGHT_BROWSERS_PATH`). Pass non-secret workstation
variables explicitly with `--pass-env VAR` or persist them under `[run]`
`pass_env = [...]` in `~/.config/withhold/config.toml`.

**Delivery labels:** `status`, `run --dry-run`, and `mcp status` use two labels for
how each secret reaches the command:

- `injected` — the command gets the real secret in its environment (or a `0600`
  temp file for `type = "file"`); output is scrubbed (best-effort).
- `proxied: <host>` (`proxied` with `hosts=...` in `run --dry-run`) — the
  command sees only a placeholder; the local proxy swaps in the real secret for
  allowed hosts.

Useful flags:

- `--fake`, `--proxy-only`, `--no-proxy` — delivery overrides (mutually exclusive).
- `--dry-run` (and `--json`) — print an offline, value-free execution plan without opening stores, starting the proxy, or running `<cmd>`.
- `--strict` — fail closed (exit `2`) if stray `.env*` files exist in the repo.
- `--pass-env VAR` — pass one extra non-secret parent env var (repeatable).
- `--store NAME` — override the secret store for this run.
- `--proxy-trace` — print one value-free stderr line per proxied request (prints a stderr note if no secrets declare `allow_hosts` and `strict_egress` is off).
- `--audit-log PATH` — append value-free JSONL proxy events.
- `--no-redact` — disable best-effort stdout/stderr scrubbing of live secrets.

`--proxy-only` with `--shared` fails closed unless every selected key has
`allow_hosts` (or select specific keys with `--var`). `--no-proxy` (and
`proxy = false` profiles) cannot be combined with `--proxy-trace`/`--audit-log`
and is rejected (exit `2`) when `strict_egress = true`. `--shared` cannot be
combined with `--fake`, `--strict`, or `-p`/`--profile`; `--var` requires
`--shared`. Shared secrets cannot contain
NUL (0x00) bytes or restricted system/runtime variables; if the keychain key
list is missing, pass `--var KEY` to load specific shared keys by name or
restore the keychain key list.

### Proxy, scrubbing, and sandbox layering

- **Per-run proxy:** Starts automatically when at least one live secret has
  `allow_hosts` (or when `strict_egress = true`), setting `HTTP_PROXY`/`HTTPS_PROXY`,
  `NODE_USE_ENV_PROXY=1`, and CA bundle env vars (`SSL_CERT_FILE`,
  `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `AWS_CA_BUNDLE`, `PIP_CERT`,
  `CARGO_HTTP_CAINFO`, `npm_config_cafile`, `pnpm_config_cafile`,
  `YARN_HTTPS_CA_FILE_PATH`, `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`,
  `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`, `COMPOSER_CAFILE`, `DENO_CERT`,
  `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`). Unapproved hosts, cleartext
  non-loopback HTTP, blocked methods/paths, cloud metadata/link-local targets
  (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, `fd00:ec2::23`,
  `fd20:ce::254`, `fd00:c1::a9fe:a9fe`, `fd00:a9fe:a9fe::1`, `fd00:42::42`,
  `fe80::/10`), and non-loopback DNS rebinding to loopback
  return HTTP `403` JSON without dialing upstream (while preserving literal
  `localhost` and RFC1918/Tailscale private IPs). Enable `strict_egress = true`
  with optional `allow_egress` on sandboxed agent profiles to block non-secret
  proxy egress to unapproved hosts as well.
- **AWS SigV4 re-signing:** Pair `<PREFIX>_ACCESS_KEY_ID` + `<PREFIX>_SECRET_ACCESS_KEY`
  (+ optional `<PREFIX>_SESSION_TOKEN`, such as `AWS_*`, `R2_*`, `S3_*`, or `MINIO_*`)
  with `allow_hosts` (for example `*.s3.us-east-1.amazonaws.com`,
  `bedrock-runtime.us-east-1.amazonaws.com`, or `*.r2.cloudflarestorage.com`).
  The proxy supplies AWS-shaped placeholders (`AKIAWH...`/`ASIAWH...`), sets
  `AWS_EC2_METADATA_DISABLED=true`, enforces all pair policies before dialing,
  and re-signs buffered `AWS4-HMAC-SHA256` requests in memory. Streaming chunked
  (`STREAMING-*` / `aws-chunked`) uploads, SigV4a (`AWS4-ECDSA-*`) headers,
  presigned query-string (`X-Amz-Credential`) requests, and modified-body
  checksum headers (`Content-MD5` / `x-amz-checksum-*`) fail closed (`400`).
  For newer AWS SDKs that default to streaming checksums (`boto3 >= 1.36`,
  AWS CLI v2, Go SDK S3 `>= v1.73`), set
  `AWS_REQUEST_CHECKSUM_CALCULATION=when_required` (or pass `--no-proxy` on a
  profile without `strict_egress` when streaming uploads are required).
- **Output scrubbing:** Injected-secret leaks in child stdout/stderr scrub to
  `[WITHHELD:<VAR_NAME>]` across raw, URL-encoded, Base64, JSON-escaped, and
  URL-password variants; echoed proxy responses scrub to `[WITHHELD]`.
- **Guardrails & sandboxes:** Fake runs set `WITHHOLD_RESTRICT=fake`;
  `--proxy-only` and any live project, `--shared`, or MCP run injecting zero
  live secrets set `WITHHOLD_RESTRICT=proxy` to block nested escalation;
  set `[run].require_tty_for_injected = true` in `config.toml` to block
  non-interactive runs that inject live secrets. For untrusted code or
  autonomous agents, pair
  with an OS sandbox—see [comparisons and sandbox recipes](comparisons.md#pairing-withhold-with-os-sandboxes)
  and [CONTRACTS.md](../CONTRACTS.md#trust-and-execution-boundaries).

## Protecting MCP servers

`withhold mcp` moves plaintext secrets out of stdio server entries in
editor/project strict-JSON MCP files (`mcpServers` and VS Code `servers`,
supporting string, numeric, and null `env` values; remote URL entries are left
untouched) into your secret store and stores server commands, args, non-secret
env, and broker policies (`allow_hosts`, `allow_methods`, `allow_paths`,
`placeholder`, `strict_egress`, `allow_egress`) in user-owned `mcp.json`:

```sh
withhold mcp rescue --dry-run                    # Preview without changing files
withhold mcp rescue                              # Rescue discovered repo MCP config
withhold mcp rescue ~/.cursor/mcp.json --cmd /opt/homebrew/bin/withhold
withhold mcp rescue --proxy-only                 # Fail closed if any secret lacks allow_hosts
withhold mcp set <server> <VAR_NAME>             # Rotate a managed secret without unwrapping
withhold mcp allow <server> <VAR_NAME> api.github.com
withhold mcp status                              # Value-free list of managed servers and policies
withhold mcp run <server> --proxy-trace          # Run via stored config (invoked by MCP clients)
withhold mcp remove <server>                     # Delete secrets and unwrap source config (no raw secrets; --no-unwrap keeps config)
```

Secrets with `allow_hosts` proxy automatically on `mcp run` (with
`allow_methods`, `allow_paths`, `placeholder`, and optional `strict_egress` /
`allow_egress` enforced by the same broker policy engine as `withhold.toml`);
`--proxy-only` fails closed rather than synthesizing fake values, and
`--no-proxy` fails closed when `strict_egress` is enabled. `mcp set` rejects NUL
(0x00) bytes in string secrets; skipped rescue entries with `url`, `headers`, `args`,
or `env` fields print warnings (never values) to review those fields manually.

## Scan local text

```sh
withhold scan                                    # Scan current directory (or stdin when piped)
withhold scan --staged                           # Scan added lines in Git index
withhold scan --git --max-commits 500            # Scan reachable Git commit history
withhold scan --home                             # Read-only audit of shell histories, profiles, AI/MCP configs
withhold scan --format sarif . > results.sarif   # Value-free SARIF 2.1.0 for CI / code scanning
```

- **Detectors:** Bundled Betterleaks v2.0.3 plus `public-prefix-secret` for
  client-exposed prefixes (`PLASMO_PUBLIC_`, `NEXT_PUBLIC_`, `NUXT_PUBLIC_`,
  `EXPO_PUBLIC_`, `REACT_APP_`, `STORYBOOK_`, `TAURI_ENV_`, `GATSBY_`,
  `PUBLIC_`, `VITE_`, `WXT_`).
- **Options:** `--confidence low|medium|high|any|off`, `--exclude PATH`
  (literal, repeatable), `--ignore-file PATH`, `--no-default-excludes`,
  `--git-range REV`, `--max-bytes SIZE`, `--scan-timeout DURATION`,
  `--format text|json|sarif`, `--json`.
- **SARIF 2.1.0:** `--format sarif` reports 1-based Unicode code-point columns
  (`columnKind: "unicodeCodePoints"`), omits `snippet` and
  `primaryLocationLineHash` so `withhold` never hashes or emits secret bytes,
  and works directly with `github/codeql-action/upload-sarif@v4` (which
  computes line hashes in CI; direct Code Scanning REST API uploaders should
  supply their own `primaryLocationLineHash` if cross-run alert tracking is
  needed).
- **Exit codes & schemas:** See [CONTRACTS.md](../CONTRACTS.md#machine-schemas-and-value-free-reporting).
- **Errors:** Incomplete-scan errors identify the ignore file or Git revision
  range without printing raw Git error output or file contents.

## Git hooks

```sh
withhold hook install                            # Reversible marker-delimited pre-commit hook
withhold hook status                             # Check install state (supports --json)
withhold hook remove                             # Strip only the withhold block; keeps custom hooks
```

Runs `withhold scan --staged` ahead of any existing custom `pre-commit` script.
Pass `--cmd PATH` if `withhold` is not on the hook's `PATH`. If no managed block
is present, `hook remove` reports that it is not installed (exit `0`). Pair with CI
([action.yml](../action.yml) + `withhold check --strict`) since local hooks
can be skipped with `--no-verify`.

## Configuration and diagnostics

```sh
withhold config --init           # Create starter ~/.config/withhold/config.toml if absent
withhold config                  # Print effective TOML settings (--json for JSON)
withhold config --example        # Print standalone commented example
withhold doctor                  # Offline checks: config, detector, trust, store, orphaned_runs (run + proxy temp dirs), mcp
withhold completion zsh          # Print completion script (bash, zsh, fish, powershell)
withhold version                 # Print binary and bundled detector versions
```

See [configuration](configuration.md) for every `config.toml` field, env var,
and state file.

## Recovery and removal

`withhold` leaves behind no daemon, OS CA, editor change, or shell edit. To
remove it completely:

1. In repos where you used it, run `withhold hook remove`, remove any MCP
   entries (`withhold mcp remove <server>`), and delete `withhold.toml`.
2. Delete the `withhold` binary (or `brew uninstall withhold`).
3. Optionally remove your config directory (`~/.config/withhold`,
   `$XDG_CONFIG_HOME/withhold`, or `%AppData%\withhold` — see
   [state files](configuration.md#state-files)) and delete OS keychain/team-store
   entries in their own tools if no longer needed.

### Troubleshooting

| Symptom | Fix |
| --- | --- |
| `run` says already inside a live session | You wrapped a script that already calls `withhold run` (e.g. `package.json`). Run the inner command directly, remove the outer wrapper, or use `-p test` / `--fake`. |
| Command sees empty `$VAR` or missing `DISPLAY` / `NODE_OPTIONS` | Quote shell expansion inside `withhold run sh -c '...'`; pass non-secret parent vars with `--pass-env VAR` or `[run].pass_env` in `config.toml`. |
| `run` says repo is untrusted or changed | Run `withhold trust status`, review `withhold.toml` diffs, then `withhold trust approve` (or use `-p test` offline). |
| `run` blocks an injected secret or `--no-redact` | Check `[run].require_tty_for_injected` in `config.toml`, nested `WITHHOLD_RESTRICT`, or switch to `--proxy-only` / add `allow_hosts`. |
| `set` or `run` blocks a live key (`sk_live_`…) | Use a `production = true` profile (`prod`, `prod-*`, etc.) or set `allow_live = true` on that secret. |
| Proxy returns HTTP `403` | Inspect the value-free JSON `error` and `hint`, or re-run with `--proxy-trace`. Update `allow_hosts`/`allow_methods`/`allow_paths`/`approve` and re-approve trust. |
| App uses binary protocol or pinned certs | Remove `allow_hosts` from that secret (injected delivery) or pass `--no-proxy` (not on `strict_egress` profiles). |
| `set` rejects an undeclared key | Run interactively to confirm adding it, or pass `--add` (and `--trust` in scripts) to append it to `withhold.toml` first. |
| `run` reports missing `withhold.toml` with `.env` present | Run `withhold init --dry-run` to preview rescuing `.env`. |
| Vault locked or team store unreachable | Unlock at the hidden prompt or set `WITHHOLD_VAULT_PASSPHRASE`; check `op` login or `WITHHOLD_OPENBAO_ADDR`/`TOKEN`. |
| Keychain cannot list stored secrets or the keychain key list has unsafe permissions | The keychain key list is only a cache: named project secrets still work, but listing shared secrets needs `--var KEY` or a restored keychain key list. Fix permission hints with `chmod 600 <path>`. |
| Scan returns exit `2` (incomplete) | Fix unreadable paths or adjust `--max-bytes` / `--scan-timeout` / `--exclude`. An incomplete scan is never reported clean. |
