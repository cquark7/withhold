#!/bin/sh
# Download, verify, and install withhold into ~/.local/bin (or --bin-dir).
set -eu

main() (
    repo=cquark7/withhold
    version=
    commit=
    provenance=false
    bin_dir=${HOME:?HOME must be set}/.local/bin
    usage() {
        cat <<'EOF'
Install withhold on macOS or Linux (no sudo).
Usage: sh install.sh [--version vX.Y.Z] [--bin-dir DIR] [--verify-provenance] [--commit FULL_SHA]

Requires curl, tar, gzip, and sha256sum or shasum. GitHub CLI >= 2.102.0 is optional for provenance.
Defaults to the latest non-prerelease; pin --version for release candidates.
Checks SHA-256 before installing the binary; checksums alone do not prove origin.
--verify-provenance also checks the signed release record using GitHub CLI.
--commit FULL_SHA implies --verify-provenance and pins the source commit.
Does not change shell files, certificate trust, or editor settings.
EOF
    }
    fail() { printf 'withhold installer: %s\n' "$*" >&2; exit 1; }
    fetch() (
        label=$1; shift
        printf '%s…\n' "$label" >&2
        progress=--silent
        if [ -t 2 ]; then progress=--progress-bar; fi
        # curl shares the connection budget across resolved addresses, so a
        # stalled address does not consume the default multi-minute timeout.
        # Always write to a file: curl can then discard partial data on retry.
        if response=$(curl "$progress" --show-error --fail --fail-early --location \
            --proto '=https' --proto-redir '=https' \
            --connect-timeout 10 --max-time 600 \
            --retry 2 --retry-max-time 60 \
            --speed-limit 1024 --speed-time 30 \
            --write-out '%{http_code} %{url_effective}\n' "$@"); then
            printf '%s' "$response"
            return 0
        else
            status=$?
        fi
        http=$(printf '%s\n' "$response" | awk 'END { print $1 }')
        case "$status" in
            5|6) fail "$label: DNS lookup failed; check your connection and proxy settings; nothing was installed" ;;
            7) fail "$label: connection failed; check your connection and proxy settings; nothing was installed" ;;
            28) fail "$label: connection or download timed out after limited retries; check your connection and try again; nothing was installed" ;;
            22)
                case "$http" in
                    404) fail "$label: release file not found (HTTP 404); check the version and platform; nothing was installed" ;;
                    429) fail "$label: GitHub rate limit reached (HTTP 429); try again later; nothing was installed" ;;
                    *) fail "$label: server returned HTTP $http after limited retries; try again later; nothing was installed" ;;
                esac ;;
            35|51|60) fail "$label: HTTPS verification or TLS handshake failed; check your CA and proxy configuration; nothing was installed" ;;
            23) fail "$label: cannot write the download; check free space and permissions; nothing was installed" ;;
            *) fail "$label: download failed (curl exit $status); nothing was installed" ;;
        esac
    )
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --version|--commit|--bin-dir)
                [ "$#" -ge 2 ] && [ -n "$2" ] || fail "$1 requires a value"
                case "$1" in
                    --version) version=$2 ;;
                    --commit) commit=$2 ;;
                    --bin-dir) bin_dir=$2 ;;
                esac
                shift 2 ;;
            --verify-provenance) provenance=true; shift ;;
            -h|--help) usage; exit 0 ;;
            *) fail "unknown option $1; use --help" ;;
        esac
    done
    case "$bin_dir" in /*) ;; *) fail '--bin-dir must be an absolute path' ;; esac
    if [ -n "$commit" ]; then
        [ "${#commit}" -eq 40 ] || fail '--commit must be a full lowercase Git commit SHA'
        case "$commit" in *[!0-9a-f]*) fail '--commit must be a full lowercase Git commit SHA' ;; esac
        provenance=true
    fi
    case "$(uname -s)" in
        Darwin) os=darwin ;;
        Linux) os=linux ;;
        *) fail 'only macOS and Linux use this installer; see the Windows guide' ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64) arch=amd64 ;;
        arm64|aarch64) arch=arm64 ;;
        *) fail 'unsupported CPU; use an amd64 or arm64 build' ;;
    esac
    command -v curl >/dev/null 2>&1 || fail 'curl is required'
    command -v tar >/dev/null 2>&1 || fail 'tar is required'
    command -v gzip >/dev/null 2>&1 || fail 'gzip is required'
    if [ "$provenance" = true ]; then
        command -v gh >/dev/null 2>&1 || fail 'provenance verification requires GitHub CLI >= 2.102.0: https://cli.github.com/'
        gh_version=$(gh --version 2>/dev/null | awk 'NR==1 && $1=="gh" && $2=="version" { print $3 }')
        gh_version=${gh_version#v}
        if ! printf '%s\n' "$gh_version" | awk '
            /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/ {
                ver = $0
                sub(/\+.*$/, "", ver)
                pre = ""
                if (index(ver, "-") > 0) {
                    pre = substr(ver, index(ver, "-") + 1)
                    ver = substr(ver, 1, index(ver, "-") - 1)
                }
                split(ver, p, ".")
                if (p[1] > 2 || (p[1] == 2 && p[2] > 102) || (p[1] == 2 && p[2] == 102 && (p[3] > 0 || (p[3] == 0 && pre == "")))) exit 0
            }
            { exit 1 }
        '; then
            fail "provenance verification requires GitHub CLI >= 2.102.0 (found '${gh_version:-unknown}'); upgrade gh and retry"
        fi
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        hash=sha256sum
    elif command -v shasum >/dev/null 2>&1; then
        hash=shasum
    else
        fail 'sha256sum or shasum is required'
    fi
    temporary=$(mktemp -d "${TMPDIR:-/tmp}/withhold-install.XXXXXXXX") || fail 'cannot create a private temporary directory'
    staged=
    trap 'if [ -n "$staged" ]; then rm -f "$staged"; fi; rm -rf "$temporary"' EXIT
    trap 'exit 1' HUP INT TERM
    if [ -z "$version" ]; then
        latest=$(fetch 'Finding latest release' --head --output /dev/null "https://github.com/$repo/releases/latest") || exit 1
        latest=${latest#* }
        case "$latest" in
            "https://github.com/$repo/releases/tag/"*)
                version=${latest#"https://github.com/$repo/releases/tag/"}
                # GitHub may percent-encode the SemVer build metadata separator.
                version=$(printf '%s' "$version" | sed 's/%2[Bb]/+/g') ;;
            *) fail 'unexpected latest release URL; pin --version vX.Y.Z' ;;
        esac
    fi
    [ "${#version}" -le 128 ] || fail 'version exceeds 128 characters'
    number='(0|[1-9][0-9]*)'
    identifier="($number|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
    printf '%s\n' "$version" | grep -Eq "^v$number\.$number\.$number(-$identifier(\.$identifier)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$" ||
        fail '--version must be a v-prefixed SemVer tag (for example v0.2.0)'
    # Validate the entire value, including embedded newlines, before using it as a path.
    case "$version" in *[!0-9A-Za-z.+-]*) fail 'invalid version characters' ;; esac
    target=$os-$arch
    archive=withhold-$version-$target.tar.gz
    base="https://github.com/$repo/releases/download/$version"
    # One curl process reuses connections across files and release redirects.
    set -- --output "$temporary/$archive" "$base/$archive" \
        --output "$temporary/SHA256SUMS" "$base/SHA256SUMS"
    if [ "$provenance" = true ]; then
        set -- "$@" --output "$temporary/native-release.sigstore.json" "$base/native-release.sigstore.json"
    fi
    fetch "Downloading withhold $version for $target" "$@" >/dev/null || exit 1
    if [ "$provenance" = true ]; then
        printf 'Verifying signed provenance…\n' >&2
        for subject in "$archive" SHA256SUMS; do
            if [ -n "$commit" ]; then
                set -- --source-digest "$commit"
            else
                set --
            fi
            gh attestation verify "$temporary/$subject" --repo "$repo" \
                --signer-workflow "$repo/.github/workflows/native-artifacts.yml" \
                --source-ref "refs/tags/$version" --deny-self-hosted-runners \
                --bundle "$temporary/native-release.sigstore.json" "$@" ||
                fail 'provenance verification failed; nothing was installed (update gh if flags are unsupported)'
        done
    else
        printf 'Checking SHA-256 checksums; these do not verify the publisher.\n' >&2
    fi
    printf 'Verifying SHA-256 checksums…\n' >&2
    expected=$(awk -v name="$archive" '$2 == name { count++; digest=$1 } END { if (count == 1) print digest }' "$temporary/SHA256SUMS")
    [ "${#expected}" -eq 64 ] || fail "missing or duplicate checksum for $archive"
    case "$expected" in *[!0-9a-f]*) fail "invalid checksum for $archive" ;; esac
    if [ "$hash" = sha256sum ]; then
        actual=$(sha256sum < "$temporary/$archive")
    else
        actual=$(shasum -a 256 < "$temporary/$archive")
    fi
    [ "${actual%% *}" = "$expected" ] || fail "checksum mismatch for $archive; nothing was installed"
    # Read fixed archive members into files we create, without extracting paths or links.
    for file in withhold LICENSE; do
        tar -xzOf "$temporary/$archive" "$file" > "$temporary/$file" ||
            fail "could not read $file from the archive; nothing was installed"
        [ -s "$temporary/$file" ] || fail "empty $file in the archive; nothing was installed"
    done
    if tar -tzf "$temporary/$archive" THIRD_PARTY_NOTICES.txt >/dev/null 2>&1; then
        tar -xzOf "$temporary/$archive" THIRD_PARTY_NOTICES.txt > "$temporary/THIRD_PARTY_NOTICES.txt" ||
            fail "could not read THIRD_PARTY_NOTICES.txt from the archive; nothing was installed"
    fi
    chmod 700 "$temporary/withhold"
    # Install atomically so an in-use binary is never corrupted.
    if [ -d "$bin_dir/withhold" ]; then
        fail "$bin_dir/withhold is an existing directory; nothing was installed"
    fi
    printf 'Installing to %s/withhold…\n' "$bin_dir" >&2
    mkdir -p "$bin_dir" || fail "cannot create $bin_dir; nothing was installed"
    staged=$(mktemp "$bin_dir/.withhold-install.XXXXXXXX") ||
        fail "cannot create a temporary file in $bin_dir; nothing was installed"
    if ! cp "$temporary/withhold" "$staged" ||
        ! chmod 755 "$staged" ||
        ! mv -f "$staged" "$bin_dir/withhold"; then
        fail "cannot install withhold to $bin_dir/withhold; nothing was installed"
    fi
    staged=
    docs="$HOME/.local/share/withhold/$version/$target"
    mkdir -p "$docs"
    for file in LICENSE SHA256SUMS; do
        cp "$temporary/$file" "$docs/$file"
    done
    if [ -s "$temporary/THIRD_PARTY_NOTICES.txt" ]; then
        cp "$temporary/THIRD_PARTY_NOTICES.txt" "$docs/THIRD_PARTY_NOTICES.txt"
    fi
    if [ "$provenance" = true ]; then
        cp "$temporary/native-release.sigstore.json" "$docs/native-release.sigstore.json"
    fi
    printf '\nInstalled withhold to %s/withhold.\nRelease documentation and verification evidence: %s\n' "$bin_dir" "$docs"
    case ":${PATH:-}:" in
        *":$bin_dir:"*)
            printf '\nNext:\n  withhold doctor\n  withhold init --dry-run   # preview moving .env off disk (or: withhold init)\n  withhold scan .\n  withhold hook install\n' ;;
        *)
            printf '\nAdd the install directory to PATH (no shell files were edited):\n  export PATH="%s:$PATH"   # for this shell; add to ~/.zshrc or ~/.bashrc to keep it\n' "$bin_dir"
            printf '\nNext (after updating PATH, or run %s/withhold directly):\n  withhold doctor\n  withhold init --dry-run   # preview moving .env off disk (or: withhold init)\n  withhold scan .\n  withhold hook install\n' "$bin_dir" ;;
    esac
)

# Keep execution last so a truncated bootstrap download cannot start installation.
main "$@"
