# Using withhold

Complete CLI and `withhold.toml` reference for macOS, Linux, and Windows (x64
and ARM64). For a quick overview, see [README](../README.md); for `config.toml`
and store environment variables, see [configuration](configuration.md); for
normative schemas and exit codes, see [CONTRACTS.md](../CONTRACTS.md).

**Contents:** [Installation](#installation) · [Project config (`withhold.toml`)](#project-config-withholdtoml) · [Secret stores](#secret-stores) · [Repository trust](#repository-trust) · [Rescuing plaintext `.env` files](#rescuing-plaintext-env-files) · [Clean-room run](#clean-room-run) · [Pairing with OS sandboxes](#pairing-with-os-sandboxes) · [Protecting MCP servers](#protecting-mcp-servers) · [Scan local text](#scan-local-text) · [Git hooks](#git-hooks) · [Configuration and diagnostics](#configuration-and-diagnostics) · [Recovery and removal](#recovery-and-removal)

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
  sh install.sh --verify-provenance --bin-dir "$HOME/.local/bin"   # --verify-provenance requires GitHub CLI (gh)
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
  macOS binaries require macOS 13+) and verify with `shasum -a 256` or
  `sha256sum`, run `go install github.com/cquark7/withhold/cmd/withhold@latest`
  (Go 1.26+), or build with `go build -trimpath -o withhold ./cmd/withhold`.

**Tip:** Add `alias wh=withhold` to your shell for interactive use; keep
scripts, `package.json`, and CI on `withhold`.

## Project config (`withhold.toml`)

`withhold.toml` is a value-free file committed to Git. Built-in `test`
(offline fake) and `dev` (live) profiles work out of the box. Secrets with
`allow_hosts` are proxied automatically; secrets without `allow_hosts` are
injected with output scrubbing.

**Top-level fields:**

| Field | Required | Meaning |
| --- | --- | --- |
| `project` | yes | Namespace grouping repos that share stored secrets. Approving the same project name for another repo prints a non-blocking warning. |
| `default_profile` | no | Profile targeted when `-p`/`--profile` is omitted (defaults to `dev`). |
| `schema` | no | Schema version (defaults to `1`). |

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
| `extends` | *(none)* | Parent profile to inherit flags, `store`, `vars`, and live secret fallbacks from. |
| `store` | user default | Override store for this profile (`keychain`, `vault`, `1password`, `openbao`). |
| `fake` | `true` for `test`, else `false` | Run offline using fake secrets and this profile's `[vars]` (no trust or store). |
| `proxy` | `true` | Set `proxy = false` to inject all secrets without starting a proxy. |
| `proxy_only` | `false` | Proxy `allow_hosts` secrets; substitute `fake` values for non-HTTP secrets (omit optional ones without explicit `fake`). |
| `strict_egress` | `false` | Opt-in fail-closed egress allowlist: block any proxied HTTP or HTTPS `CONNECT` host outside active secret `allow_hosts` plus `allow_egress` (starts proxy even with zero `allow_hosts` secrets). |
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
| `values` | both | Allowed list of strings when `type = "enum"`. |
| `filename` | `[secrets]` | Optional basename for `type = "file"` secrets (e.g. `AuthKey.p8`, `client.p12`) when SDKs inspect the file name or extension. Binary files are framed automatically. |
| `fake` | both | Value used on fake runs (and for non-HTTP secrets under `--proxy-only`). Required secrets auto-synthesize a safe fake if omitted. |
| `default` | `[vars]` | Shared non-secret fallback across profiles. |
| `shared` | `[secrets]` | Resolve from user-level `_shared/default/<VAR_NAME>` instead of per-project storage. |
| `allow_live` | `[secrets]` | Allow `sk_live_`/`rk_live_`/`sk_org_` on non-production profiles. |
| `allow_hosts` | `[secrets]` | Exact hostnames (`api.openai.com`) or anchored `*.` wildcards (`*.supabase.co`, at least 2 labels after `*.`). Enables automatic proxying. |
| `allow_methods` | `[secrets]` | Allowed uppercase HTTP methods (`GET`, `POST`, ...). Requires `allow_hosts`. |
| `allow_paths` | `[secrets]` | Exact paths (`/v1/models`) or trailing `/*` prefixes (`/repos/acme/*`). Requires `allow_hosts`. |
| `placeholder` | `[secrets]` | Shaped placeholder template (`"sk-*"` -> `sk-wh_tok_<hex>`). Requires `allow_hosts`. |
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

How `set` handles input and safety:

- **No CLI args, no echo, no partial writes:** Secret values are read only from a hidden prompt, stdin, or `--from-file`. Fake profiles do not store secrets and are rejected before prompting. Interrupting a prompt (`Ctrl-C`, exit `130`), hitting EOF, or encountering a read error saves nothing.
- **Change status & paste hygiene:** `set` reports `(new)`, `(value changed)`, or `unchanged (identical to stored value)`, emits value-free warnings for leading/trailing whitespace, wrapping quotes, accidental `KEY=` prefixes, or newlines, and echoes a safe masked structure (`host`, `port`, database name, and query param names) for database URLs.
- **Binary vs. string values:** String and shared secrets reject NUL (`0x00`) bytes and trim one trailing newline on stdin. Use `--type file` for binary data (piped file input keeps exact bytes).
- **Auto-adding undeclared keys:** In an interactive TTY, `set` on an undeclared key infers `allow_hosts` (or accepts `--allow-host` / `--type`), confirms adding `[secrets.<VAR>]` to `withhold.toml`, and updates trust only if the repo was already trusted.
- **Live-key guard:** On non-production profiles, `set`, `setup`, and `run` block unambiguous live prefixes (`sk_live_`, `rk_live_`, `sk_org_`) unless `allow_live = true`, and warn (without blocking) on AWS `AKIA...` keys.

### Which command when?

| Command | Question it answers |
| --- | --- |
| `withhold status -p dev` | Are my secrets stored, trusted, and wired up? |
| `withhold status <VAR_NAME>` | Why isn't this specific secret working (store ref, origin, length, DB URL shape, whitespace/quote warnings)? |
| `withhold run --dry-run -p agent` | What exact env, files, and proxy rules will this command get? |
| `withhold run --proxy-trace <cmd>` | Which HTTP requests fired, swapped, or got blocked with `403`? |

## Secret stores

Override the store globally in `config.toml` (`[stores] default`), per profile
(`store = "..."`), or per command (`--store NAME`):

| Store | Best for |
| --- | --- |
| `keychain` (default) | Daily local dev on macOS, desktop Linux, and Windows. |
| `vault` | Headless Linux, WSL, SSH, CI, and shell-capable AI agents (encrypted local file). |
| `1password` | Teams already on 1Password (`op` CLI). |
| `openbao` | Teams running OpenBao or HashiCorp Vault (KV v2). |

See [configuration: stores & environment variables](configuration.md#stores) for
store details and `WITHHOLD_*` environment variables.

### Migrating between stores

Move existing secrets from one store to another (for example `keychain` to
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
required and optional secrets (including binary `type = "file"` blobs). Copies
that leave required keys absent from both source and destination exit `1` with
exact `withhold set ... --store ...` follow-ups; optional-only omissions stay
`0`. If the keychain key list (`keychain-index.json`) is missing or out of date,
named project keys still copy normally, while `--from-store --shared` fails
with a clear message until the list is restored.

### Viewing stored secrets in your store's native GUI

`withhold` never prints stored secret values. To verify a secret without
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
- **Windows Credential Manager:** Open *Credential Manager* > *Windows
  Credentials* > *Generic Credentials* and look up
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
Approving a project name already approved for a different repository prints a
non-blocking warning that both repositories share the same stored secrets. In
CI or cloud containers, pass `--fingerprint sha256:<hex>` during setup to fail
closed on any unreviewed `withhold.toml` drift.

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

How `init` behaves:

- **Classification & preview:** Uses bundled Betterleaks to classify keys, infers `allow_hosts` (and standard `sk-*` / `sk-ant-*` placeholders) for known HTTP APIs, warns if kept source files are tracked or not ignored by Git (without editing `.gitignore`), and installs the Git pre-commit hook. `--dry-run` works across both `.env*` imports and starter/template modes without writing files, hooks, trust, or stores.
- **Profiles & `.env.test*`:** Auto-discovery skips `.env.test*` when `test` uses fake values (`fake = true`), and importing into a fake profile fails closed (exit `2`). Passing `--profiles` without `dev` and with one standalone non-production live profile sets `default_profile` to that profile.
- **Interactive vs. non-interactive safety:** In a TTY (without `--yes` or `--json`) with `.env*` present, `init` prints a value-free plan and asks `[Y/n]`, auto-approving trust only for a brand-new or already-trusted `withhold.toml`. In non-TTY/piped environments, bare `withhold init` with `.env*` present fails closed (exit `2`) unless `--dry-run`, `--yes`, `--no-import`, or explicit files are passed. `--force` refuses while `.env*` files exist unless `--no-import` is passed, and never trusts a replacement automatically.
- **Safe `--wipe` & error handling:** `--wipe` (and `setup --from FILE --wipe`) deletes a file only when every value was stored or already present; if a wiped file is still in the Git index, withhold prints the exact `git rm --cached -- <file>` command and reminds you to rotate committed secrets. Malformed lines, unclosed quotes, invalid `--project` names, or non-regular entries (symlinks/directories) stop before changing anything (exit `2`). Empty or comment-only files are left in place by `init` (and rejected with exit `2` by `setup --from FILE`). Partial imports with warnings or duplicate keys keep the file. If `setup` ends with required secrets still missing, it lists exact `withhold set` commands and exits `1`.

**Recommended migration checklist:**
1. Preview and rescue `.env*` (`withhold init --dry-run`, then `withhold init --wipe`).
2. Rescue any plaintext MCP JSON files (`withhold mcp rescue --dry-run`, then `withhold mcp rescue`).
3. Verify offline and live runs (`withhold check --strict`, `withhold run -p test <test-cmd>`, `withhold run <dev-cmd>`).
4. Commit `withhold.toml`, and point coding agents at [skills/withhold/SKILL.md](../skills/withhold/SKILL.md).

## Clean-room run

`withhold run` starts from a safe OS/toolchain allowlist plus user-owned
`[run].pass_env`, `--pass-env`, and resolved `withhold.toml` variables. It
never invokes a shell and always returns the child's exact exit code.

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

**Delivery labels:** `status`, `run --dry-run`, and `mcp status` use two labels
for how each secret reaches the command:

- `injected`: the command gets the real secret in its environment (or a `0600`
  temp file for `type = "file"`); output is scrubbed (best-effort).
- `proxied: <host>` (`proxied` with `hosts=...` in `run --dry-run`): the
  command sees only a placeholder; the local proxy swaps in the real secret for
  allowed hosts.

**Useful flags:**

| Flag | Behavior |
| --- | --- |
| `--fake`, `--proxy-only`, `--no-proxy` | Delivery overrides (mutually exclusive). |
| `--dry-run` (and `--json`) | Print an offline, value-free execution plan without opening stores, starting the proxy, or running `<cmd>`. |
| `--strict` | Fail closed (exit `2`) if stray `.env*` files exist in the repo. |
| `--pass-env VAR` | Pass one extra non-secret parent env var (repeatable). |
| `--store NAME` | Override the secret store for this run. |
| `--proxy-trace` | Print one value-free stderr line per proxied request (prints a stderr note if no secrets declare `allow_hosts` and `strict_egress` is off). |
| `--audit-log PATH` | Append value-free JSONL proxy events. |
| `--no-redact` | Disable best-effort stdout/stderr scrubbing of live secrets. |

Flag rules: `--proxy-only` with `--shared` fails closed unless every selected
key has `allow_hosts` (or select specific keys with `--var`). `--no-proxy` (and
`proxy = false` profiles) cannot be combined with `--proxy-trace` or
`--audit-log`, and is rejected (exit `2`) when `strict_egress = true`.
`--shared` cannot be combined with `--fake`, `--strict`, or `-p`/`--profile`;
`--var` requires `--shared`. Shared secrets cannot contain NUL (`0x00`) bytes or
restricted system/runtime variables.

### Proxy, scrubbing, and guardrails

- **Per-run proxy:** Starts automatically when at least one live secret has
  `allow_hosts` (or when `strict_egress = true`), setting `HTTP_PROXY`,
  `HTTPS_PROXY`, `NODE_USE_ENV_PROXY=1`, and standard CA bundle variables
  (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`,
  `CURL_CA_BUNDLE`, `AWS_CA_BUNDLE`, and runtime CA vars for Go, Rust, Python,
  Deno, Git, gRPC, and package managers). Unapproved hosts, cleartext
  non-loopback HTTP, blocked methods/paths, cloud metadata endpoints (AWS, GCP,
  Azure, Alibaba, Oracle, etc.), link-local ranges (`169.254.0.0/16`,
  `fe80::/10`), and non-loopback DNS rebinding to loopback return HTTP `403`
  JSON without dialing upstream (while preserving literal `localhost` and
  RFC1918/Tailscale private networks). Enable `strict_egress = true` with
  optional `allow_egress` on sandboxed agent profiles to block non-secret proxy
  egress to unapproved hosts as well.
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
- **Nested-run guardrails:** Fake runs set `WITHHOLD_RESTRICT=fake`;
  `--proxy-only` and any live project, `--shared`, or MCP run injecting zero
  live secrets set `WITHHOLD_RESTRICT=proxy` to block nested escalation. Set
  `[run].require_tty_for_injected = true` in `config.toml` to block
  non-interactive runs that inject live secrets. See
  [CONTRACTS.md](../CONTRACTS.md#trust-and-execution-boundaries) for the full
  invariant list.

## Pairing with OS sandboxes

`withhold` keeps secrets off disk and guards HTTP API keys in transit, **but it
is not an OS sandbox**. For untrusted code or autonomous coding agents, pair an
OS or container sandbox with `withhold run --proxy-only` (and set
`strict_egress = true` on `[profiles.agent]` to block non-secret proxy
pass-through), or run tests completely offline with `-p test`.

### 1. Offline agent test loops (zero secrets, zero network)

The safest default for local and cloud coding agents: no proxy, no store access,
and no real credentials anywhere.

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
`bubblewrap`, or native Windows isolation, and runs its own local HTTP/SOCKS
proxy inside the sandbox.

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
  - HTTP secrets enter as shaped placeholders (`sk-wh_tok_...`) and swap only on
    `allow_hosts`; IMDS/link-local targets are blocked automatically.
  - Non-HTTP secrets (like `DATABASE_URL`) receive offline `fake` values.
  - `WITHHOLD_RESTRICT=proxy` prevents nested `withhold run --no-proxy` calls.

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

Secrets with `allow_hosts` proxy automatically on `mcp run` (enforcing
`allow_methods`, `allow_paths`, `placeholder`, and optional `strict_egress` /
`allow_egress` via the same proxy engine as `withhold.toml`). `--proxy-only`
fails closed rather than synthesizing fake values, and `--no-proxy` fails
closed when `strict_egress` is enabled. `mcp set` rejects NUL (`0x00`) bytes in
string secrets; skipped rescue entries with `url`, `headers`, `args`, or `env`
fields print warnings (never values) so you can review them manually.

## Scan local text

```sh
withhold scan                                    # Scan current directory (or stdin when piped)
withhold scan --staged                           # Scan added lines in Git index
withhold scan --git --max-commits 500            # Scan reachable Git commit history
withhold scan --home                             # Read-only home audit (histories, profiles, dotfiles, AI/MCP configs, active env)
withhold scan --format sarif . > results.sarif   # Value-free SARIF 2.1.0 for CI / code scanning
```

- **Detectors:** Bundled Betterleaks (run `withhold version` to see the bundled
  release) plus `public-prefix-secret` for client-exposed prefixes (such as
  `NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, `NUXT_PUBLIC_`,
  `PUBLIC_`; run `withhold help scan` for the full list).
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

### Home directory audit (`--home`)

`withhold scan --home` runs a strictly read-only, offline audit of common
developer leak sinks across macOS, Linux, and Windows:

- **What it inspects:** Shell histories and profiles (Bash, Zsh, Fish,
  PowerShell, Nushell), AI tool & MCP configs (including pattern-discovered
  `mcp.json` / `.mcp.json` / `mcp_config.json` files under user config
  directories), developer dotfiles (`~/.env`, `.npmrc`, `.netrc`/`_netrc`,
  `.pypirc`, `pip.conf`/`pip.ini`, `.gradle/gradle.properties`,
  `.m2/settings.xml`, Docker config), stale `.bak` backups, and an in-memory
  check of your active shell environment. Respects standard directory overrides
  such as `XDG_CONFIG_HOME`, `ZDOTDIR`, `HISTFILE`, `APPDATA`, `CODEX_HOME`,
  `CLAUDE_CONFIG_DIR`, `OPENCLAW_CONFIG_PATH`, and `OPENCODE_CONFIG`.
- **What it skips:** Dedicated tool login and credential stores (`~/.ssh`,
  `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.codex/auth.json`,
  `~/.cline/data/secrets.json`, `~/.kiro/secrets.json`,
  `~/.cargo/credentials.toml`, `~/.gem/credentials`) and active `withhold`
  placeholders, so intentional logins do not create false positives.
- **Actionable report:** Text output groups files by category, shows how many
  MCP configs are already protected by `withhold`, marks expired JWTs with
  `(expired)`, warns on overly permissive POSIX file modes (e.g. `0644`),
  prints copy-pasteable `Fix:` hints, and lists leaked active shell variables
  separately without failing the file-scan exit code. `--json` and
  `--format sarif` emit the standard value-free file-scan schemas.

## Git hooks

```sh
withhold hook install                            # Reversible marker-delimited pre-commit hook
withhold hook status                             # Check install state (supports --json)
withhold hook remove                             # Strip only the withhold block; keeps custom hooks
```

Runs `withhold scan --staged` ahead of any existing custom `pre-commit` script.
Pass `--cmd PATH` if `withhold` is not on the hook's `PATH`. If no managed block
is present, `hook remove` reports that it is not installed (exit `0`). Pair
with CI ([action.yml](../action.yml) + `withhold check --strict`) since local
hooks can be skipped with `--no-verify`.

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
   `$XDG_CONFIG_HOME/withhold`, or `%AppData%\withhold`; see
   [state files](configuration.md#state-files)) and delete OS keychain or team
   store entries in their own tools if no longer needed.

### Troubleshooting

| Symptom | Fix |
| --- | --- |
| `run` says already inside a live session | You wrapped a script that already calls `withhold run` (e.g. `package.json`). Run the inner command directly, remove the outer wrapper, or use `-p test` / `--fake`. |
| Command sees empty `$VAR` or missing `DISPLAY` / `NODE_OPTIONS` | Quote shell expansion inside `withhold run sh -c '...'`; pass non-secret parent vars with `--pass-env VAR` or `[run].pass_env` in `config.toml`. |
| `run` says repo is untrusted or changed | Run `withhold trust status`, review `withhold.toml` diffs, then `withhold trust approve` (or use `-p test` offline). |
| `run` blocks an injected secret or `--no-redact` | Check `[run].require_tty_for_injected` in `config.toml`, nested `WITHHOLD_RESTRICT`, or switch to `--proxy-only` / add `allow_hosts`. |
| `set` or `run` blocks a live key (`sk_live_`...) | Use a `production = true` profile (`prod`, `prod-*`, etc.) or set `allow_live = true` on that secret. |
| Proxy returns HTTP `403` | Inspect the value-free JSON `error` and `hint`, or re-run with `--proxy-trace`. Update `allow_hosts`/`allow_methods`/`allow_paths`/`approve` and re-approve trust. |
| App uses binary protocol or pinned certs | Remove `allow_hosts` from that secret (injected delivery) or pass `--no-proxy` (not on `strict_egress` profiles). |
| `set` rejects an undeclared key | Run interactively to confirm adding it, or pass `--add` (and `--trust` in scripts) to append it to `withhold.toml` first. |
| `run` reports missing `withhold.toml` with `.env` present | Run `withhold init --dry-run` to preview rescuing `.env`. |
| Vault locked or team store unreachable | Unlock at the hidden prompt or set `WITHHOLD_VAULT_PASSPHRASE`; check `op` login or `WITHHOLD_OPENBAO_ADDR`/`TOKEN`. |
| Keychain cannot list stored secrets or the keychain key list has unsafe permissions | The keychain key list is only a cache: named project secrets still work, but listing shared secrets needs `--var KEY` or a restored keychain key list. Fix permission hints with `chmod 600 <path>`. |
| Scan returns exit `2` (incomplete) | Fix unreadable paths or adjust `--max-bytes` / `--scan-timeout` / `--exclude`. An incomplete scan is never reported clean. |
