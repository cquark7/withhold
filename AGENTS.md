# AGENTS.md

Contributor and coding-agent guide for `withhold`—a single pure-Go CLI that
keeps secrets off disk, out of logs, and away from AI coding agents.

## Start here

Read what applies to your task before editing:

- **Durable security invariants, exit codes, and machine schemas:** [CONTRACTS.md](CONTRACTS.md) (read before changing behavior; update *only* when deliberately changing a security boundary, exit-code class, or machine schema—never for routine UX, flag, or implementation changes).
- **Package boundaries, execution flows, and file map:** [docs/architecture.md](docs/architecture.md) (check the file map before searching or moving code).
- **User-facing CLI and config docs:** [docs/usage.md](docs/usage.md), [docs/configuration.md](docs/configuration.md).
- **Local maintainer overrides:** `AGENTS.local.md` (if present, gitignored).

Dependencies flow strictly one way: `cmd/withhold` composes `internal/*`, and
internal packages never import CLI code.

## Verification commands

```sh
# Fast local loop while developing (gofmt, vet, test, build — no -race)
make check

# Targeted race check on touched packages
go test -race ./internal/contract ./cmd/withhold

# Full gate (required before finishing code, test, or tooling changes)
make verify

# Optional static analysis (also enforced in CI) and short fuzz smoke pass
make staticcheck
make fuzz-smoke

# Docs-only changes
go test -race -count=1 ./docs && go vet ./docs && git diff --check

# Installer changes
sh -n install.sh
```

`make verify` runs `gofmt`, `go vet ./...`, `go test -race ./...`, and a
`CGO_ENABLED=0` build.

## Scope boundaries (non-goals)

Keep `withhold` focused; decline changes that drift into these areas:

- **Machine mutation & per-tool policing:** No editor/agent hooks, global editor
  patching, OS root CA installs, persistent proxies, background daemons, or
  proprietary chat-database parsers.
- **General-purpose PII or prose redaction:** `withhold` protects credentials,
  not arbitrary documents or natural-language prose (no NER/ML redaction models).
- **Live provider validation or revocation:** Do not integrate vendor-specific
  credential verification or revocation APIs.
- **Custom sync or encrypted secrets in Git:** No custom sync services or
  encrypted `.env` blobs committed to Git; delegate team sharing to thin store
  adapters (`1password`, `openbao`).
- **Custom secret-rule catalogs:** Let bundled Betterleaks own provider
  detection rules rather than maintaining a parallel regex catalog.
- **Ambient shell pollution & log mutation:** No shell-export injection patterns,
  no replacing clean-room env allowlists with parent-env denylists, and no
  in-place rewriting of shell histories, shell profiles, or tool logs.
- **Surface sprawl:** Sharpen existing commands before adding new top-level
  commands, aliases, compatibility shims, or speculative plugin frameworks.

## Engineering & testing discipline

- **Pure Go, minimal dependencies.** No CGO, Python, or external runtimes.
  Prefer the standard library; every third-party dependency must justify its
  binary size, license, and maintenance cost.
- **Single source of truth.** Centralize defaults in `internal/config`, private
  file/locking invariants in `internal/localstate`, and policy matching in
  `internal/policy`. Keep CLI help, shell completion, and user docs
  ([docs/usage.md](docs/usage.md), [docs/configuration.md](docs/configuration.md))
  aligned with behavior without duplicating prose across files. Do not add flag
  rules, UX wording, or implementation details to [CONTRACTS.md](CONTRACTS.md);
  keep it strictly for durable invariants.
- **Inspect before editing.** Check existing commands, flags, and callers first
  so changes fit existing abstractions rather than layering parallel paths.
- **Test observable contracts safely.** Cover security boundaries, realistic
  regressions, and failure/recovery paths (for example, assert actual upstream
  bytes on proxy egress and non-destructive rollback on partial failure). Use
  synthetic fixtures, isolated temp dirs, in-memory CAs, and loopback fakes—never
  live provider APIs, real credentials, or real OS keychains/trust stores/editor
  configs. Never emit secret fixtures in test logs or errors.
- **Clear UX and durable docs.** Describe current behavior directly in code,
  comments, and docs (no ephemeral issue, PR, or planning references). Keep
  human CLI errors plain English with an exact next command.
- **Clean delivery.** Inspect `git diff`, preserve unrelated edits, keep
  disposable binaries/logs outside the repo, and report only observed
  verification results. Commit, push, or release only when asked; use focused
  Conventional Commits with no attribution trailers.
