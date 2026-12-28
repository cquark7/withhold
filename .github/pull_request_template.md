## What changes for users?

Describe the problem and resulting behavior in plain English. Use synthetic
examples only.

## How was this checked?

List the relevant commands and observed results, including any skips or
limitations. The local verification gate is `make verify` (or
`go test -race -count=1 ./docs && go vet ./docs` for documentation-only
changes).

## Review notes

Mention breaking changes, recovery steps, or security/privacy boundaries when
relevant.

- [ ] Fits `withhold`'s structural, harness-agnostic, pure-Go, offline-by-default philosophy (see `CONTRIBUTING.md`).
- [ ] Examples, errors, logs, and tests contain no real credentials or private data.
- [ ] Help text, contracts (`CONTRACTS.md`), docs, and tests match the final behavior.
- [ ] Checks used isolated temp dirs and loopback fakes; no real keychains, trust stores, shell profiles, or live providers were touched.
