package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/secretstore/localvault"
)

func TestEncodeDecodeFileSecretInjectiveRoundTrip(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		raw          []byte
		wantPrefixed bool
		wantBinary   bool
	}{
		{
			name:         "plain utf8 json stays verbatim",
			raw:          []byte(`{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"}`),
			wantPrefixed: false,
			wantBinary:   false,
		},
		{
			name:         "binary p12 uses base64 framing",
			raw:          []byte{0x30, 0x82, 0x00, 0xff, 0xfe, 0x01, 0x02, 0x03},
			wantPrefixed: true,
			wantBinary:   true,
		},
		{
			name:         "utf8 file literally starting with withhold:b64: round-trips injectively",
			raw:          []byte("withhold:b64:not-actually-base64-payload\n"),
			wantPrefixed: true,
			wantBinary:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded := encodeFileSecret(tc.raw)
			if got := strings.HasPrefix(encoded, binaryFileSecretPrefix); got != tc.wantPrefixed {
				t.Fatalf("prefixed = %v, want %v (encoded=%q)", got, tc.wantPrefixed, encoded)
			}
			decoded, isBinary, err := decodeFileSecret(encoded)
			if err != nil {
				t.Fatalf("decodeFileSecret: %v", err)
			}
			if isBinary != tc.wantBinary {
				t.Fatalf("isBinary = %v, want %v", isBinary, tc.wantBinary)
			}
			if !bytes.Equal(decoded, tc.raw) {
				t.Fatalf("decoded = %x, want %x", decoded, tc.raw)
			}
		})
	}
}

func TestEnvSetFileSecretsFilenameAndBinaryRoundTrip(t *testing.T) {
	t.Parallel()
	requireSh(t)
	dir := t.TempDir()
	state := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "withhold.toml"), "project = \"file-demo\"\n\n[secrets]\n")

	// 1. Plain single-line --from-file for a known HTTP API provider stays a proxied string secret.
	tokenFile := filepath.Join(t.TempDir(), "token.txt")
	writeTestFile(t, tokenFile, "ghp_synthetic_token_0123456789abcdef\n")
	if _, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "set", "GITHUB_TOKEN", "-p", "dev", "--store", "vault", "--dir", state, "--add", "--trust", "--from-file", tokenFile); code != 0 {
		t.Fatalf("set GITHUB_TOKEN --from-file: code=%d stderr=%q", code, stderr)
	}

	// 2. Explicit --type file --from-file AuthKey.p8 sets type = "file", filename = "AuthKey.p8", and clears allow_hosts.
	p8File := filepath.Join(t.TempDir(), "AuthKey.p8")
	p8Content := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----\n"
	writeTestFile(t, p8File, p8Content)
	if _, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "set", "APPLE_KEY", "-p", "dev", "--store", "vault", "--dir", state, "--add", "--trust", "--type", "file", "--from-file", p8File); code != 0 {
		t.Fatalf("set APPLE_KEY --type file: code=%d stderr=%q", code, stderr)
	}

	// 3. Binary .p12 file auto-detects as type = "file" with filename and frames with withhold:b64:.
	p12File := filepath.Join(t.TempDir(), "client.p12")
	p12Bytes := []byte{0x30, 0x82, 0x00, 0xff, 0xfe, 0x10, 0x20, 0x30}
	if err := os.WriteFile(p12File, p12Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "set", "CLIENT_CERT", "-p", "dev", "--store", "vault", "--dir", state, "--add", "--trust", "--from-file", p12File); code != 0 {
		t.Fatalf("set CLIENT_CERT binary --from-file: code=%d stderr=%q", code, stderr)
	}

	c, err := contract.Load(filepath.Join(dir, "withhold.toml"))
	if err != nil {
		t.Fatalf("load withhold.toml: %v", err)
	}
	gh, ok := c.Secrets["GITHUB_TOKEN"]
	if !ok || gh.Type != "" || len(gh.AllowHosts) == 0 {
		t.Fatalf("GITHUB_TOKEN = %+v, want proxied string secret", gh)
	}
	ak, ok := c.Secrets["APPLE_KEY"]
	if !ok || ak.Type != "file" || ak.Filename != "AuthKey.p8" || len(ak.AllowHosts) != 0 {
		t.Fatalf("APPLE_KEY = %+v, want file secret with filename AuthKey.p8", ak)
	}
	cc, ok := c.Secrets["CLIENT_CERT"]
	if !ok || cc.Type != "file" || cc.Filename != "client.p12" || len(cc.AllowHosts) != 0 {
		t.Fatalf("CLIENT_CERT = %+v, want file secret with filename client.p12", cc)
	}

	// Verify runtime materialization preserves exact basenames and binary bytes.
	outP12 := filepath.Join(t.TempDir(), "copied.p12")
	stdout, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "run", "-p", "dev", "--store", "vault", "--dir", state, "--",
		"/bin/sh", "-c", `printf "P8_BASE=%s\nP12_BASE=%s\n" "$(basename "$APPLE_KEY")" "$(basename "$CLIENT_CERT")"; cp "$CLIENT_CERT" "$1"`, "--", outP12)
	if code != 0 {
		t.Fatalf("run with file secrets: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "P8_BASE=AuthKey.p8\n") || !strings.Contains(stdout, "P12_BASE=client.p12\n") {
		t.Fatalf("unexpected basenames in stdout: %q", stdout)
	}
	copied, err := os.ReadFile(outP12)
	if err != nil {
		t.Fatalf("read copied p12: %v", err)
	}
	if !bytes.Equal(copied, p12Bytes) {
		t.Fatalf("materialized binary mismatch: got %x want %x", copied, p12Bytes)
	}
}

func TestEnvSetInteractiveFileSecretReadsFileContents(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	state := t.TempDir()
	t.Chdir(repo)

	certContent := "-----BEGIN CERTIFICATE-----\nINTERACTIVE_FILE_SECRET_BODY\n-----END CERTIFICATE-----\n"
	certPath := filepath.Join(home, "client.pem")
	writeTestFile(t, certPath, certContent)
	writeTestFile(t, filepath.Join(repo, "withhold.toml"), `project = "interactive-file"

[secrets.CLIENT_CERT]
type = "file"
filename = "client.pem"
`)

	prevIsTerm := envIsTerminal
	envIsTerminal = func(*os.File) bool { return true }
	t.Cleanup(func() { envIsTerminal = prevIsTerm })

	getenv := func(k string) string {
		switch k {
		case "HOME":
			return home
		case "WITHHOLD_VAULT_PASSPHRASE":
			return vaultTestPassphrase
		default:
			return ""
		}
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString("'~/client.pem'\n"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	defer r.Close()

	var out, diag bytes.Buffer
	code := envSetCommand(&out, &diag, r, []string{"CLIENT_CERT", "-p", "dev", "--store", "vault", "--dir", state}, getenv)
	if code != 0 {
		t.Fatalf("interactive set file secret: code=%d out=%q diag=%q", code, out.String(), diag.String())
	}
	if !strings.Contains(diag.String(), "File path for CLIENT_CERT (client.pem):") {
		t.Fatalf("expected file-path prompt, got diag=%q", diag.String())
	}

	v, err := localvault.Open(localvault.Options{Path: filepath.Join(state, "vault.enc"), Passphrase: []byte(vaultTestPassphrase)})
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	defer v.Close()
	got, err := v.Get(context.Background(), secretstore.Ref{Project: "interactive-file", Profile: "dev", Key: "CLIENT_CERT"})
	if err != nil {
		t.Fatalf("get CLIENT_CERT: %v", err)
	}
	if got != certContent {
		t.Fatalf("stored value was not file contents (got %q)", got)
	}

	// Non-TTY piped stdin must still store raw bytes verbatim.
	envIsTerminal = func(*os.File) bool { return false }
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rawStdin := "raw-piped-bytes-without-newline"
	if _, err := pw.WriteString(rawStdin); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	defer pr.Close()

	out.Reset()
	diag.Reset()
	code = envSetCommand(&out, &diag, pr, []string{"CLIENT_CERT", "-p", "dev", "--store", "vault", "--dir", state}, getenv)
	if code != 0 {
		t.Fatalf("piped set file secret: code=%d out=%q diag=%q", code, out.String(), diag.String())
	}
	v2, err := localvault.Open(localvault.Options{Path: filepath.Join(state, "vault.enc"), Passphrase: []byte(vaultTestPassphrase)})
	if err != nil {
		t.Fatalf("reopen vault: %v", err)
	}
	defer v2.Close()
	got2, err := v2.Get(context.Background(), secretstore.Ref{Project: "interactive-file", Profile: "dev", Key: "CLIENT_CERT"})
	if err != nil {
		t.Fatalf("get piped CLIENT_CERT: %v", err)
	}
	if got2 != rawStdin {
		t.Fatalf("piped stdin value = %q, want %q", got2, rawStdin)
	}
}
