package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnvHygieneWarnings(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		key       string
		varType   string
		value     string
		wantWarns []string
		forbid    []string
	}{
		{
			name:    "clean token",
			key:     "API_TOKEN",
			varType: "string",
			value:   "tok_clean_secret_value_1234",
		},
		{
			name:      "leading and trailing spaces",
			key:       "API_TOKEN",
			varType:   "string",
			value:     "  tok_padded_secret_1234  ",
			wantWarns: []string{"leading or trailing whitespace"},
			forbid:    []string{"tok_padded_secret_1234"},
		},
		{
			name:      "wrapping double quotes",
			key:       "API_TOKEN",
			varType:   "string",
			value:     `"tok_quoted_secret_1234"`,
			wantWarns: []string{"wrapped in matching quotes"},
			forbid:    []string{"tok_quoted_secret_1234"},
		},
		{
			name:      "wrapping single quotes",
			key:       "API_TOKEN",
			varType:   "string",
			value:     `'tok_single_quoted_1234'`,
			wantWarns: []string{"wrapped in matching quotes"},
			forbid:    []string{"tok_single_quoted_1234"},
		},
		{
			name:      "KEY= prefix",
			key:       "API_TOKEN",
			varType:   "string",
			value:     "API_TOKEN=tok_prefixed_secret_1234",
			wantWarns: []string{`starts with "API_TOKEN="`},
			forbid:    []string{"tok_prefixed_secret_1234"},
		},
		{
			name:      "export KEY= prefix",
			key:       "API_TOKEN",
			varType:   "string",
			value:     "export API_TOKEN=tok_exported_secret_1234",
			wantWarns: []string{`starts with "API_TOKEN="`},
			forbid:    []string{"tok_exported_secret_1234"},
		},
		{
			name:      "multiline secret",
			key:       "API_TOKEN",
			varType:   "string",
			value:     "line_one_secret\nline_two_secret",
			wantWarns: []string{"newline characters"},
			forbid:    []string{"line_one_secret", "line_two_secret"},
		},
		{
			name:    "file secret skipped",
			key:     "TLS_CERT",
			varType: "file",
			value:   "  \"TLS_CERT=line1\nline2\"  ",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := inspectSecretValue(tc.key, tc.varType, tc.value)
			if len(tc.wantWarns) == 0 && len(got.Warnings) != 0 {
				t.Fatalf("unexpected warnings: %v", got.Warnings)
			}
			joined := strings.Join(got.Warnings, "\n")
			for _, want := range tc.wantWarns {
				if !strings.Contains(joined, want) {
					t.Fatalf("warnings %v missing %q", got.Warnings, want)
				}
			}
			for _, bad := range tc.forbid {
				if strings.Contains(joined, bad) || strings.Contains(got.DBURLShape, bad) {
					t.Fatalf("hygiene output leaked %q: %+v", bad, got)
				}
			}
		})
	}
}

func TestSafeDBURL(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "postgres with user pass and query",
			input: "postgres://dbuser:topsecretpass@db.staging.internal:5432/orders?sslmode=require&sslpassword=certsecret",
			want:  "postgres://••••@db.staging.internal:5432/orders?sslmode=••••&sslpassword=••••",
		},
		{
			name:  "redis password only",
			input: "redis://:myredispass@cache.internal:6379/0",
			want:  "redis://••••@cache.internal:6379/0",
		},
		{
			name:  "valkeys with credentials",
			input: "valkeys://app:valkeysecret@cache.internal:6380/0",
			want:  "valkeys://••••@cache.internal:6380/0",
		},
		{
			name:  "psql scheme with credentials",
			input: "psql://app:pgsecret@db.internal:5432/orders",
			want:  "psql://••••@db.internal:5432/orders",
		},
		{
			name:  "mongodb+srv sorted deduped query",
			input: "mongodb+srv://admin:s3cr3t@cluster0.example.net/prod?w=majority&retryWrites=true&w=1",
			want:  "mongodb+srv://••••@cluster0.example.net/prod?retryWrites=••••&w=••••",
		},
		{
			name:  "unescaped question mark in password fails closed",
			input: "postgres://alice:1234?mysecret@db.internal:5432/app",
			want:  "",
		},
		{
			name:  "unescaped hash in password fails closed",
			input: "postgres://alice:1234#mysecret@db.internal:5432/app",
			want:  "",
		},
		{
			name:  "unescaped slash in password fails closed",
			input: "postgres://alice:foo/bar@db.internal:5432/app",
			want:  "",
		},
		{
			name:  "multi-segment path fails closed",
			input: "postgres://alice:pass@db.internal:5432/org/secretpath",
			want:  "",
		},
		{
			name:  "https token as username never formatted",
			input: "https://ghp_secret1234567890@github.com/org/repo",
			want:  "",
		},
		{
			name:  "slack webhook never formatted",
			input: "https://hooks.slack.com/services/T00000000/B00000000/SUPERSECRETWEBHOOK",
			want:  "",
		},
		{
			name:  "http query api key never formatted",
			input: "https://api.example.com/v1?api_key=supersecretkey",
			want:  "",
		},
		{
			name:  "unmasked redis url never echoed verbatim",
			input: "redis://localhost:6379/0",
			want:  "",
		},
		{
			name:  "query without equals fails closed",
			input: "postgres://user:pass@db.internal:5432/app?baresecret",
			want:  "",
		},
		{
			name:  "missing at-sign with numeric password and query fails closed",
			input: "postgres://secretuser:123456?sslmode=require",
			want:  "",
		},
		{
			name:  "out-of-range port fails closed",
			input: "postgres://user:pass@db.internal:99999/app",
			want:  "",
		},
		{
			name:  "valid ipv6 literal host succeeds",
			input: "postgres://user:pass@[::1]:5432/app?sslmode=disable",
			want:  "postgres://••••@[::1]:5432/app?sslmode=••••",
		},
		{
			name:  "invalid colon hostname fails closed",
			input: "postgres://user:pass@[not:valid:ip]:5432/app",
			want:  "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatSafeDBURL(tc.input)
			if got != tc.want {
				t.Fatalf("formatSafeDBURL() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEnvSetChangeStatusHygieneAndSharedAllowHost(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)
	writeContract(t, repo, `schema = 1
project = "hygiene-demo"

[profiles.dev]
store = "vault"

[secrets.DATABASE_URL]
type = "url"
description = "Primary database DSN"

[secrets.API_TOKEN]
description = "API token"
`)

	const dsn1 = "postgres://dbadmin:verysecretpw1@db.dev.internal:5432/orders?sslmode=require&sslpassword=certpw"
	stdout, stderr, code := runBinaryInDir(t, repo, env, dsn1+"\n", "set", "DATABASE_URL", "-p", "dev", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("set new: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "Stored DATABASE_URL for hygiene-demo/dev in vault (new)") {
		t.Fatalf("expected (new), got stdout=%q", stdout)
	}
	if !strings.Contains(stdout, "Shape: postgres://••••@db.dev.internal:5432/orders?sslmode=••••&sslpassword=••••") {
		t.Fatalf("expected safe DB URL shape, got stdout=%q", stdout)
	}
	for _, secret := range []string{"dbadmin", "verysecretpw1", "certpw", "require"} {
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("set leaked %q in stdout=%q stderr=%q", secret, stdout, stderr)
		}
	}

	// Re-setting identical value reports unchanged.
	stdout, stderr, code = runBinaryInDir(t, repo, env, dsn1+"\n", "set", "DATABASE_URL", "-p", "dev", "--store", "vault", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "DATABASE_URL for hygiene-demo/dev in vault unchanged (identical to stored value)") {
		t.Fatalf("set unchanged: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Updating with a different value reports Updated (value changed).
	const dsn2 = "postgres://dbadmin:verysecretpw2@db.dev.internal:5432/orders?sslmode=verify-full"
	stdout, stderr, code = runBinaryInDir(t, repo, env, dsn2+"\n", "set", "DATABASE_URL", "-p", "dev", "--store", "vault", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "Updated DATABASE_URL for hygiene-demo/dev in vault (value changed)") {
		t.Fatalf("set updated: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, "verysecretpw2") {
		t.Fatalf("set leaked updated secret: %q %q", stdout, stderr)
	}

	// Paste-hygiene warning on whitespace + quotes + KEY=.
	const messy = `  API_TOKEN=secret_messy_val_999  `
	stdout, stderr, code = runBinaryInDir(t, repo, env, messy+"\n", "set", "API_TOKEN", "-p", "dev", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("set messy: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "leading or trailing whitespace") || !strings.Contains(stderr, `starts with "API_TOKEN="`) {
		t.Fatalf("expected hygiene warnings, got stderr=%q", stderr)
	}
	if strings.Contains(stdout+stderr, "secret_messy_val_999") {
		t.Fatalf("hygiene warning leaked value: %q %q", stdout, stderr)
	}

	// --shared --allow-host with an unchanged value still upserts config.toml and prints (allow_hosts: ...).
	const sharedSecret = "shared-openai-secret-123456"
	stdout, stderr, code = runBinaryInDir(t, repo, env, sharedSecret+"\n", "set", "OPENAI_API_KEY", "--shared", "--store", "vault", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "Stored OPENAI_API_KEY in shared namespace in vault (new)") {
		t.Fatalf("set shared new: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, env, sharedSecret+"\n", "set", "OPENAI_API_KEY", "--shared", "--allow-host", "api.openai.com", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("env set shared unchanged + allow-host: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "unchanged (identical to stored value) (allow_hosts: api.openai.com)") {
		t.Fatalf("expected unchanged + allow_hosts suffix, got stdout=%q", stdout)
	}
	cfg, err := loadConfig(filepath.Join(state, "config.toml"), true, nil)
	if err != nil {
		t.Fatalf("load config.toml: %v", err)
	}
	if got := cfg.Shared["OPENAI_API_KEY"].AllowHosts; len(got) != 1 || got[0] != "api.openai.com" {
		t.Fatalf("shared allow_hosts not updated on unchanged value: %+v", cfg.Shared["OPENAI_API_KEY"])
	}
}

func TestEnvSetupInteractiveRetryAndEOF(t *testing.T) {
	setupRepo := func(t *testing.T) (string, string, func(string) string) {
		t.Helper()
		repo := t.TempDir()
		state := t.TempDir()
		writeContract(t, repo, `schema = 1
project = "retry-demo"

[profiles.dev]
store = "vault"

[secrets.DATABASE_URL]
type = "url"
description = "Database URL"
`)
		t.Chdir(repo)
		origTerm := setupIsTerminal
		origRead := setupReadPassword
		setupIsTerminal = func(*os.File) bool { return true }
		t.Cleanup(func() {
			setupIsTerminal = origTerm
			setupReadPassword = origRead
		})
		return repo, state, mapGetenv(map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase})
	}

	t.Run("retries invalid URL in place and succeeds", func(t *testing.T) {
		_, state, getenv := setupRepo(t)
		attempts := []string{
			"not-a-valid-url",
			"postgres://user:retrysecret99@db.local:5432/retryapp?sslmode=disable",
		}
		idx := 0
		setupReadPassword = func(*os.File) ([]byte, error) {
			if idx >= len(attempts) {
				return nil, io.EOF
			}
			v := attempts[idx]
			idx++
			return []byte(v), nil
		}
		devNull, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer devNull.Close()

		var outBuf, errBuf bytes.Buffer
		code := envSetupCommand(&outBuf, &errBuf, devNull, []string{"-p", "dev", "--trust", "--dir", state}, getenv)
		if code != 0 {
			t.Fatalf("setup retry: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		if idx != 2 {
			t.Fatalf("expected 2 prompt attempts, got %d", idx)
		}
		if !strings.Contains(errBuf.String(), "try again (or leave blank to skip)") {
			t.Fatalf("expected retry prompt in stderr=%q", errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "Shape (DATABASE_URL): postgres://••••@db.local:5432/retryapp?sslmode=••••") {
			t.Fatalf("expected safe DB URL shape in stderr=%q", errBuf.String())
		}
		if !strings.Contains(outBuf.String(), "Configured 1 secret(s) for retry-demo/dev in vault (0 already set, 0 skipped).") {
			t.Fatalf("unexpected stdout=%q", outBuf.String())
		}
		if strings.Contains(outBuf.String()+errBuf.String(), "retrysecret99") {
			t.Fatalf("env setup leaked secret in output")
		}
	})

	t.Run("handles io.EOF cleanly without looping", func(t *testing.T) {
		_, state, getenv := setupRepo(t)
		calls := 0
		setupReadPassword = func(*os.File) ([]byte, error) {
			calls++
			if calls == 1 {
				return []byte("not-a-url"), nil
			}
			return nil, io.EOF
		}
		devNull, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer devNull.Close()

		var outBuf, errBuf bytes.Buffer
		code := envSetupCommand(&outBuf, &errBuf, devNull, []string{"-p", "dev", "--dir", state}, getenv)
		if code != 1 || !strings.Contains(errBuf.String(), "withhold set DATABASE_URL -p dev --store vault") {
			t.Fatalf("setup EOF: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		if calls != 2 {
			t.Fatalf("expected exactly 2 reads before EOF break, got %d", calls)
		}
		if !strings.Contains(outBuf.String(), "Configured 0 secret(s) for retry-demo/dev in vault (0 already set, 1 skipped).") {
			t.Fatalf("unexpected stdout=%q", outBuf.String())
		}
	})
}
