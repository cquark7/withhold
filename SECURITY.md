# Security policy

## Supported versions

Security fixes target `main` and the latest release.

## Reporting a vulnerability

Report vulnerabilities privately via
[GitHub private vulnerability reporting](https://github.com/cquark7/withhold/security/advisories/new).
If unavailable, open a public issue asking for a private contact **without
describing the issue**.

Include:
- `withhold` version or commit, OS/CPU, and affected command or store.
- Expected vs. observed behavior, likely impact, and a minimal reproduction
  using **synthetic data only**.

Never attach real credentials, private keys, local state files (`vault.enc`,
`trust.json`, `mcp.json`), finding logs, or raw captures. Keep exploit details
private until disclosure is coordinated.

## Scope

Normative security invariants live in [CONTRACTS.md](CONTRACTS.md).

**In scope:**
- Secret value, prefix, or excerpt leakage in CLI output, JSON, SARIF,
  `--audit-log`, `--proxy-trace`, HTTP 403 bodies, local state, or errors.
- Proxy policy bypasses (`allow_hosts`, `allow_methods`, `allow_paths`,
  `strict_egress`, cleartext non-loopback swap, SSRF/IMDS/loopback-rebind).
- Repository trust (`trust.json`) or `WITHHOLD_RESTRICT` bypasses from an
  untrusted `withhold.toml`.
- Cryptographic, locking, permission (`0600`/DACL), or symlink vulnerabilities
  in `localvault`, `localstate`, or ephemeral `type = "file"` cleanup.
- Release installer or GitHub Action integrity/verification flaws.

**Out of scope (explicit design limits):**
- Same-user OS-level attacks when running unsandboxed (for example, reading an
  unlocked OS keychain or bypassing `HTTPS_PROXY` via raw sockets); `withhold`
  is not an OS sandbox; pair with `--store vault` or a container/OS sandbox.
- Misuse of an allowlisted token within its permissions on an approved host.
- Bypassing local Git hooks (`git commit --no-verify`) or heuristic detection
  and output-redaction gaps.
