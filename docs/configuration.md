# Configuration

`withhold` reads **one** strict schema-1 TOML user configuration file:
`~/.config/withhold/config.toml` by default (honoring `XDG_CONFIG_HOME/withhold`
on POSIX, `%AppData%\withhold` on Windows, or `WITHHOLD_DIR` when set). Pass
`--config FILE` or `WITHHOLD_CONFIG` to select an explicit file (which must
exist). No file is required: missing implicit files and omitted fields follow
built-in defaults. Project directories are never searched for `config.toml`, and
changes apply on the next invocation.

## Commands

```sh
withhold config --init     # Create a commented starter if absent (never overwrites).
withhold config            # Print effective TOML settings for a new invocation.
withhold config --json     # Print the same effective settings as JSON.
withhold config --example  # Print a standalone commented TOML example (reads no files).
```

## Schema 1 reference

```toml
schema = 1

[scan]
confidence = "medium"    # "", "any", "off", "low", "medium", or "high"
max_bytes = "32m"        # Per-input cap; positive bytes or k/m/g, max 128m.
timeout = "10s"          # Per-input read/scan deadline.
exclude = []             # Literal paths/subtrees excluded from filesystem scans.

[stores]
default = "keychain"     # Default store: keychain, vault, 1password, or openbao.

# Optional non-secret per-store routing settings (env vars override these;
# credentials/tokens are rejected here and must come from env vars or prompts).
# [stores.1password]
# vault = "withhold"
# account = ""
# bin = "op"
#
# [stores.openbao]
# addr = "https://bao.example.com"
# mount = "secret"
# prefix = "withhold"
# namespace = ""

[run]
pass_env = []                      # Extra non-secret workstation vars passed into `withhold run`.
require_tty_for_injected = false   # Require a TTY whenever any live secret uses injected delivery or --no-redact is used.

# User-owned shared secret rules for zero-TOML `withhold run --shared`.
# Secrets with allow_hosts are proxied automatically; others are injected.
# [shared.OPENAI_API_KEY]
# allow_hosts = ["api.openai.com"]
# allow_methods = ["GET", "POST"]
# allow_paths = ["/v1/*"]
# placeholder = "sk-*"
# approve = true
# approve_methods = ["POST", "DELETE"]
```

Validation rules: regular file up to 1 MiB (symlinks rejected), `schema = 1`
required, unknown/duplicate/uppercase keys rejected (except direct keys of
`[shared]`, which must be uppercase env var names not starting with
`WITHHOLD_` and not restricted system/runtime variables such as `PATH`,
`NODE_OPTIONS`, or `LD_PRELOAD`). Validation errors never echo configured
values.

### `[scan]`

| Field | Default | Values |
| --- | --- | --- |
| `confidence` | `"medium"` | `""`, `"any"`, `"off"` (no minimum), `"low"`, `"medium"`, `"high"`. |
| `max_bytes` | `"32m"` | Positive bytes with optional binary `k`/`m`/`g` suffix, max `"128m"`. Per-input cap. |
| `timeout` | `"10s"` | Positive Go duration per input. |
| `exclude` | `[]` | Literal paths/subtrees (not globs) excluded from filesystem scans. Ignored by `--staged`/`--git`. |

### `[stores]`

`stores.default` selects the default secret store (`keychain`, `vault`,
`1password`, or `openbao`); project profiles (`store`) and `--store NAME` can
override it.

- **`keychain`** (default): native OS credential storage (macOS Keychain, Linux
  Secret Service, Windows Credential Manager) plus a value-free key list
  (`keychain-index.json`) used to list stored keys without reading values.
  Named keys still work if that list is missing or stale, but full-list
  operations (`run --shared` without `--var`, `setup --from-store --shared`,
  `status` orphan checks) report the list as unavailable rather than empty. On
  POSIX, unsafe permissions on the key list print a `chmod 600 <path>` hint.
- **`vault`**: pure-Go encrypted file at `<configDir>/vault.enc` (Argon2id +
  XChaCha20-Poly1305); unlocks via hidden prompt or `WITHHOLD_VAULT_PASSPHRASE`
  (no CLI flag).
- **`1password`**: wraps the official `op` CLI using stdin JSON templates.
- **`openbao`**: pure-Go OpenBao / HashiCorp Vault KV v2 client (HTTPS or
  loopback HTTP only; set `SSL_CERT_FILE` for a custom CA). Authenticates via
  `WITHHOLD_OPENBAO_TOKEN`, `BAO_TOKEN`, `VAULT_TOKEN`, or `~/.vault-token`
  written by `bao login` / `bao server -dev`.

Team stores (`1password`, `openbao`) only contact their backend when selected
for secret-store commands or live runs. Non-secret routing fields can be saved
under `[stores.1password]` (`vault`, `account`, `bin`) or `[stores.openbao]`
(`addr`, `mount`, `prefix`, `namespace`); credentials (`WITHHOLD_VAULT_PASSPHRASE`,
`WITHHOLD_OPENBAO_TOKEN`, embedded URL userinfo) are strictly rejected in
`config.toml`.

### `[run]`

| Field | Default | Meaning |
| --- | --- | --- |
| `pass_env` | `[]` | Extra non-secret parent env vars forwarded into `withhold run` alongside built-in OS/toolchain defaults (`PATH`, `HOME`, `LC_*`, `XDG_*`, `VIRTUAL_ENV`, `DOCKER_HOST`, etc.). Never add credential vars (`SSH_AUTH_SOCK`, `KUBECONFIG`, `AWS_*`, `GITHUB_TOKEN`). Cannot start with `WITHHOLD_`. |
| `require_tty_for_injected` | `false` | Require an interactive TTY whenever any live secret uses injected delivery or `--no-redact` is used. Never overridable by environment variables. |

### `[shared.<KEY>]`

Optional user-owned policy overlay for zero-TOML `withhold run --shared [--var KEY]...`
(values live in `_shared/default/<KEY>` via `withhold set <KEY> --shared`).
When `--var` is omitted, `run --shared` loads all stored keys in
`_shared/default` and overlays `[shared.<KEY>]` if present, falling back to
runtime `allow_hosts` and universal `placeholder` inference when unconfigured.
Pass `--allow-host <host>` to `withhold set <KEY> --shared` to upsert
`[shared.<KEY>]` non-destructively without losing comments in `config.toml`.
Restricted runtime env names and NUL (`0x00`) bytes are rejected. Secrets with
`allow_hosts` are proxied automatically; others are injected unless
`--proxy-only` is passed (which fails closed). If the keychain key list is
unavailable, pass `--var <KEY>` to load specific shared keys by name.

| Field | Default | Accepted values |
| --- | --- | --- |
| `allow_hosts` | `[]` | Exact hostnames (`api.openai.com`) or anchored `*.` subdomain wildcards (`*.supabase.co`, at least 2 labels after `*.`; no scheme/port/path). |
| `allow_methods` | `[]` | Uppercase HTTP methods (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`). Requires `allow_hosts`. |
| `allow_paths` | `[]` | Exact paths or trailing `/*` prefixes starting with `/` (paths are normalized before matching, collapsing `..` and duplicate slashes). Requires `allow_hosts`. |
| `placeholder` | auto | Shaped placeholder template (up to 128 chars, one `*` -> `wh_tok_<hex>`, e.g. `"sk-*"`). Requires `allow_hosts`. |
| `approve` | `false` | Prompt on controlling terminal before proxied requests (45s timeout, fail-closed HTTP `403`). Requires `allow_hosts`. |
| `approve_methods` | `[]` | Uppercase HTTP methods requiring interactive approval. Requires `allow_hosts`. |

## Precedence and environment

Precedence is **explicit flags > environment > file > defaults**. Empty
environment variables count as unset (`WITHHOLD_CONFIDENCE=any|off` clears file
settings); empty flags like `--confidence=` clear configured values.

| Variable | Setting | Flag |
| --- | --- | --- |
| `WITHHOLD_DIR` | Config/state directory (default `XDG_CONFIG_HOME/withhold`, `~/.config/withhold`, or `%AppData%\withhold`). | `--dir` |
| `WITHHOLD_CONFIG` | Explicit config file path (must exist). | `--config` |
| `WITHHOLD_MAX_BYTES` | Per-input scan cap (`k`/`m`/`g`). | `--max-bytes` |
| `WITHHOLD_SCAN_TIMEOUT` | Per-input scan deadline (e.g. `10s`). | `--scan-timeout` |
| `WITHHOLD_CONFIDENCE` | `low`, `medium`, `high`, `any`, or `off`. | `--confidence` |
| `WITHHOLD_VAULT_PASSPHRASE` | Non-interactive local vault passphrase (headless/CI). | *(env only)* |
| `WITHHOLD_1PASSWORD_VAULT` | 1Password vault name (default `withhold`). | *(env only)* |
| `WITHHOLD_1PASSWORD_ACCOUNT` | Optional 1Password account shorthand or UUID. | *(env only)* |
| `WITHHOLD_1PASSWORD_BIN` | `op` executable path (default `op`). | *(env only)* |
| `WITHHOLD_OPENBAO_ADDR` | OpenBao address (fallback `BAO_ADDR`, `VAULT_ADDR`). | *(env only)* |
| `WITHHOLD_OPENBAO_TOKEN` | OpenBao token (fallback `BAO_TOKEN`, `VAULT_TOKEN`, then `~/.vault-token`). | *(env / file)* |
| `WITHHOLD_OPENBAO_NAMESPACE` | Optional namespace (fallback `BAO_NAMESPACE`, `VAULT_NAMESPACE`). | *(env only)* |
| `WITHHOLD_OPENBAO_MOUNT` | KV v2 mount path (default `secret`). | *(env only)* |
| `WITHHOLD_OPENBAO_PREFIX` | Key prefix (default `withhold`). | *(env only)* |

## State files

All user state lives under `WITHHOLD_DIR` (default `XDG_CONFIG_HOME/withhold`,
`~/.config/withhold`, or `%AppData%\withhold`) with `0600` permissions on POSIX
or current-user DACLs on Windows:

- `config.toml`: user configuration (`config --init` creates it once).
- `trust.json`: approved repository `withhold.toml` fingerprints.
- `keychain-index.json`: value-free cache of OS keychain keys (see `[stores]` above).
- `mcp.json`: rescued MCP server commands, args, non-secret env, and broker policies (`allow_hosts`, `allow_methods`, `allow_paths`, `placeholder`, `strict_egress`, `allow_egress`).
- `vault.enc`: encrypted local vault (created only when using `--store vault`).

Ephemeral `0700` temp dirs (`withhold-run-*` for `type = "file"` secrets and
`withhold-broker-*` for public proxy CA bundles) are created per run and wiped
on exit or signal. `withhold` never modifies OS certificate stores, editor
configs, or shell profiles.
