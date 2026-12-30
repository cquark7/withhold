# Releasing

Build reproducible pure-Go binaries and archives, verify their contents, and
publish them with checksums and signed provenance where configured.

## Review before publication

- Run `make verify` (`gofmt`, `go vet ./...`, `go test -race ./...`, clean
  `CGO_ENABLED=0` build).
- Verify modules and check reachable vulnerabilities:

  ```sh
  go mod verify
  go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
  ```

  Resolve or explicitly assess findings before tagging.
- Review source, fixtures, and archives for credentials, personal paths, and
  private data, plus dependency licenses.
- Record commit, date, Go toolchain, OS/CPU, commands, and any skipped checks.

## Release notes

Commit `docs/releases/<tag>.md` before tagging (published as the GitHub Release
body):

- Add **Before upgrading** at the top only when a release introduces breaking
  changes to CLI syntax, config schema, or state for existing users, with exact
  migration steps.
- Use **What's new** for concise user-facing changes, naming tested platforms
  for new support claims.
- Close with absolute GitHub links to installation and docs (plus a compare
  link for subsequent releases).

## Local builds

Build with CGO disabled and trimmed paths (Go 1.26+; hosted releases build with
Go 1.27 and target macOS 13+):

```sh
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -o dist/withhold ./cmd/withhold
```

Repeat for `darwin`, `linux`, and `windows` (`amd64` and `arm64`). Each archive
bundles the binary, `LICENSE`, and `README.md`.
Publish a `SHA256SUMS` manifest covering every archive; verify reproducibility
by repeating the build into a fresh directory and comparing hashes.

## Hosted builds and publication

Release automation builds all six targets from a reviewed commit, runs
`govulncheck`, verifies archive contents, packages `install.sh` and
`install.ps1`, renders and syntax-checks `Formula/withhold.rb`, and publishes
checksums plus signed Sigstore provenance/attestations. On stable tags
(`vX.Y.Z`), the post-publish `homebrew` job updates `cquark7/homebrew-tap` when
`HOMEBREW_TAP_DEPLOY_KEY` is configured on the `release` environment
(otherwise copy the `homebrew-formula` workflow artifact manually).

### One-time Homebrew tap setup

1. Create the public `cquark7/homebrew-tap` repository with a `main` branch
   (a README commit is enough; the release workflow adds `Formula/withhold.rb`).
2. Add a write-enabled SSH deploy key to `homebrew-tap` and store its private
   key as `HOMEBREW_TAP_DEPLOY_KEY` on the `release` environment in
   `cquark7/withhold`.

Before tagging:

1. Ensure release immutability, tag protection, and release environment review
   are enabled.
2. Confirm `docs/releases/<tag>.md` exists and is non-empty.
3. Tag and push only as an explicit release action.

Manual workflow dispatch produces a workflow artifact without publishing a
GitHub Release. A failed vulnerability scan, build, or attestation stops
distribution.

## Verify a published release

Verify the published archive as a consumer following the
[installation instructions](usage.md#installation), exercising both SHA-256
checksums and signed provenance. Signed provenance establishes origin and
integrity, not detection completeness or OS sandboxing.

## Evidence for support claims

| Area | Required evidence |
| --- | --- |
| Platforms | Execution on matching macOS (13+), Linux, and Windows `amd64`/`arm64` targets. |
| Detection | Synthetic positive/negative fixtures for secret rules, confidence, encoding, location mapping, and value-free output. |
| Limits and failures | Tests for byte caps, deadlines, finding limits, unreadable inputs, symlinks, skips, and incomplete exit codes. |
| Compatibility | Schema validation and behavior guarantees documented in `CONTRACTS.md`. |
| Maintenance | Private vulnerability reporting and consumer verification steps. |
