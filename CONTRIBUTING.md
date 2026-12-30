# Contributing

Focused changes with a clear reproduction are easiest to review. Please follow
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and report security issues through
[SECURITY.md](SECURITY.md).

For small fixes, open a pull request directly. For new commands, schema
changes, or dependencies, open an issue first to align on scope. Never include
real credentials, private captures, or personal data in issues, PRs, or test
fixtures.

## Development setup

`withhold` is 100% pure Go (Go 1.26+ and Git; no CGO or Python).

```sh
git clone https://github.com/cquark7/withhold.git
cd withhold
go test ./...
```

See [architecture](docs/architecture.md) for package ownership and boundaries,
[AGENTS.md](AGENTS.md) for design principles, and [CONTRACTS.md](CONTRACTS.md)
for normative invariants and schemas.

## Verify changes

Run the full gate before opening or finishing a PR:

```sh
make verify
```

This checks `gofmt`, `go vet ./...`, `go test -race ./...`, and a clean
`CGO_ENABLED=0` build. While iterating, run focused package tests instead:

```sh
go test -race ./internal/contract ./cmd/withhold
```

For documentation-only edits, run the link and anchor check:

```sh
go test -race -count=1 ./docs && go vet ./docs
```

Routine tests use synthetic values, isolated temp directories, and local
loopback fakes only, never live providers, real credentials, or real OS
keychains/trust stores.

## Pull request guidelines

- Keep changes aligned with `withhold`'s core boundaries: pure Go, offline by
  default, value-free output, strict schemas, and no persistent proxies, OS CA
  installs, daemons, or editor mutations.
- Update [CONTRACTS.md](CONTRACTS.md), [docs/usage.md](docs/usage.md), or
  [docs/configuration.md](docs/configuration.md) alongside matching tests when
  behavior changes. Keep help, completion, JSON schemas, and exit codes in sync.
- Add tests only for observable contracts, realistic regressions, security
  boundaries, and consequential failure/recovery paths.
- Keep disposable binaries, captures, and logs outside the repository.

For maintainer build, verification, and release steps, see
[releasing](docs/releasing.md).
