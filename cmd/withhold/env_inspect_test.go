package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/config"
)

func TestEnvInspectAllModes(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)

	writeContract(t, repo, `schema = 1
project = "inspect-demo"

[profiles.dev]
store = "vault"

[profiles.agent]
extends = "dev"
proxy_only = true

[profiles.staging]
extends = "dev"
store = "vault"

[secrets.DATABASE_URL]
type = "url"
description = "Primary database DSN"

[secrets.OPENAI_API_KEY]
allow_hosts = ["api.openai.com"]
shared = true

[secrets.MESSY_TOKEN]
description = "Token with paste hygiene issues"

[secrets.UNESCAPED_DSN]
description = "DB URL with unescaped ? and # in password"

[secrets.WEBHOOK_URL]
type = "url"
description = "Slack webhook URL"

[secrets.TLS_TEXT]
type = "file"
filename = "cert.pem"
required = false

[secrets.TLS_BIN]
type = "file"
filename = "client.p12"
required = false

[secrets.MISSING_SECRET]
required = false

[vars.LOG_LEVEL]
default = "info"
`)

	const (
		dbDSN       = "postgres://dbuser:topsecret123@db.dev.local:5432/orders?sslmode=verify-full&sslpassword=certsecret"
		sharedKey   = "sk-proj-shared-inspect-secret-999"
		messyVal    = `  "MESSY_TOKEN=secret_messy_987654"  `
		unescapedDB = "postgres://alice:1234?mysecret#frag@db.internal:5432/app"
		webhookURL  = "https://hooks.slack.com/services/T00000000/B00000000/SUPERSECRETWEBHOOK"
		pemContent  = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n"
	)

	// Store test secrets in vault.
	setSecret := func(args ...string) func(string) {
		return func(val string) {
			t.Helper()
			stdout, stderr, code := runBinaryInDir(t, repo, env, val+"\n", args...)
			if code != 0 {
				t.Fatalf("env set %v: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
			}
		}
	}
	setSecret("set", "DATABASE_URL", "-p", "dev", "--store", "vault", "--dir", state)(dbDSN)
	setSecret("set", "OPENAI_API_KEY", "--shared", "--store", "vault", "--dir", state)(sharedKey)
	setSecret("set", "MESSY_TOKEN", "-p", "dev", "--store", "vault", "--dir", state)(messyVal)
	setSecret("set", "UNESCAPED_DSN", "-p", "dev", "--store", "vault", "--dir", state)(unescapedDB)
	setSecret("set", "WEBHOOK_URL", "-p", "dev", "--store", "vault", "--dir", state)(webhookURL)

	pemFile := filepath.Join(t.TempDir(), "cert.pem")
	writeTestFile(t, pemFile, pemContent)
	if _, stderr, code := runBinaryInDir(t, repo, env, "", "set", "TLS_TEXT", "-p", "dev", "--from-file", pemFile, "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("set TLS_TEXT: code=%d stderr=%q", code, stderr)
	}
	binBytes := []byte{0x30, 0x82, 0x00, 0x05, 0xff, 0x00, 0xfe, 0x01, 0x02}
	binFile := filepath.Join(t.TempDir(), "client.p12")
	if err := os.WriteFile(binFile, binBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runBinaryInDir(t, repo, env, "", "set", "TLS_BIN", "-p", "dev", "--from-file", binFile, "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("set TLS_BIN: code=%d stderr=%q", code, stderr)
	}

	t.Run("project DB URL secret human and json", func(t *testing.T) {
		stdout, stderr, code := runBinaryInDir(t, repo, env, "", "status", "DATABASE_URL", "-p", "dev", "--dir", state)
		if code != 0 {
			t.Fatalf("inspect DATABASE_URL: code=%d stderr=%q", code, stderr)
		}
		for _, want := range []string{
			"Variable: DATABASE_URL (secret, required, url)",
			"Project: inspect-demo",
			"Profile: dev",
			"Store: vault",
			"vault.enc (inspect-demo/dev/DATABASE_URL)",
			"Source: stored (dev)",
			"Delivery: injected",
			"Shape: postgres://••••@db.dev.local:5432/orders?sslmode=••••&sslpassword=••••",
		} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("stdout missing %q:\n%s", want, stdout)
			}
		}
		for _, bad := range []string{"dbuser", "topsecret123", "certsecret", "verify-full"} {
			if strings.Contains(stdout+stderr, bad) {
				t.Fatalf("inspect leaked %q", bad)
			}
		}

		jsonOut, stderr, code := runBinaryInDir(t, repo, env, "", "status", "DATABASE_URL", "-p", "dev", "--dir", state, "--json")
		if code != 0 {
			t.Fatalf("inspect --json: code=%d stderr=%q", code, stderr)
		}
		var rep envInspectReport
		if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
			t.Fatalf("unmarshal: %v\n%s", err, jsonOut)
		}
		if rep.Schema != 1 || !rep.Stored || rep.Source != "stored (dev)" || rep.Bytes == nil || *rep.Bytes != len(dbDSN) {
			t.Fatalf("unexpected report: %+v", rep)
		}
		if rep.DBURLShape != "postgres://••••@db.dev.local:5432/orders?sslmode=••••&sslpassword=••••" {
			t.Fatalf("db_url_shape = %q", rep.DBURLShape)
		}
	})

	t.Run("project shared=true secret resolves _shared/default without --shared", func(t *testing.T) {
		jsonOut, stderr, code := runBinaryInDir(t, repo, env, "", "status", "OPENAI_API_KEY", "-p", "dev", "--dir", state, "--json")
		if code != 0 {
			t.Fatalf("inspect shared project secret: code=%d stderr=%q", code, stderr)
		}
		if strings.Contains(jsonOut+stderr, sharedKey) {
			t.Fatalf("leaked shared secret")
		}
		var rep envInspectReport
		if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
			t.Fatal(err)
		}
		if !rep.Stored || !rep.Shared || rep.Source != "shared" || rep.Delivery != "proxied: api.openai.com" {
			t.Fatalf("unexpected shared project report: %+v", rep)
		}
		if !strings.Contains(rep.StoreRef, "(_shared/default/OPENAI_API_KEY)") {
			t.Fatalf("store_ref = %q, want _shared/default", rep.StoreRef)
		}
	})

	t.Run("inherited secret store_ref points to parent profile", func(t *testing.T) {
		jsonOut, stderr, code := runBinaryInDir(t, repo, env, "", "status", "DATABASE_URL", "-p", "staging", "--dir", state, "--json")
		if code != 0 {
			t.Fatalf("inspect inherited: code=%d stderr=%q", code, stderr)
		}
		var rep envInspectReport
		if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
			t.Fatal(err)
		}
		if !rep.Stored || rep.Profile != "staging" || rep.Source != "inherited (dev)" {
			t.Fatalf("unexpected inherited report: %+v", rep)
		}
		if !strings.Contains(rep.StoreRef, "(inspect-demo/dev/DATABASE_URL)") {
			t.Fatalf("store_ref should point to resolved parent dev, got %q", rep.StoreRef)
		}
	})

	t.Run("standalone --shared works without withhold.toml", func(t *testing.T) {
		empty := t.TempDir()
		jsonOut, stderr, code := runBinaryInDir(t, empty, env, "", "status", "OPENAI_API_KEY", "--shared", "--store", "vault", "--dir", state, "--json")
		if code != 0 {
			t.Fatalf("inspect --shared: code=%d stderr=%q", code, stderr)
		}
		if strings.Contains(jsonOut+stderr, sharedKey) {
			t.Fatalf("leaked shared secret")
		}
		var rep envInspectReport
		if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
			t.Fatal(err)
		}
		if !rep.Stored || rep.Source != "shared" || rep.Delivery != "proxied: api.openai.com" {
			t.Fatalf("unexpected standalone --shared report: %+v", rep)
		}
	})

	t.Run("fake profile and proxy_only-faked secret stay 100% offline", func(t *testing.T) {
		// Notice: NO vault passphrase in env; fake and proxy_only-faked secrets must
		// resolve offline without opening any store.
		noVaultEnv := map[string]string{}
		for _, tc := range []struct {
			profile string
			key     string
		}{
			{"test", "DATABASE_URL"},
			{"agent", "DATABASE_URL"},
		} {
			jsonOut, stderr, code := runBinaryInDir(t, repo, noVaultEnv, "", "status", tc.key, "-p", tc.profile, "--dir", state, "--json")
			if code != 0 {
				t.Fatalf("offline inspect %s/%s failed: code=%d stderr=%q", tc.profile, tc.key, code, stderr)
			}
			var rep envInspectReport
			if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
				t.Fatal(err)
			}
			if rep.Delivery != "fake" || rep.Source != "fake" || rep.Store != "" || rep.StoreRef != "" {
				t.Fatalf("offline inspect %s/%s unexpected report: %+v", tc.profile, tc.key, rep)
			}
		}
	})

	t.Run("file secrets report decoded bytes and encoding", func(t *testing.T) {
		outText, stderr, code := runBinaryInDir(t, repo, env, "", "status", "TLS_TEXT", "-p", "dev", "--dir", state, "--json")
		if code != 0 {
			t.Fatalf("inspect TLS_TEXT: code=%d stderr=%q", code, stderr)
		}
		if strings.Contains(outText+stderr, "MIIBIjAN") {
			t.Fatalf("leaked PEM contents")
		}
		var repText envInspectReport
		if err := json.Unmarshal([]byte(outText), &repText); err != nil {
			t.Fatal(err)
		}
		if !repText.Stored || repText.Encoding != "utf8" || repText.Bytes == nil || *repText.Bytes != len(pemContent) || repText.Delivery != "file (cert.pem)" {
			t.Fatalf("unexpected TLS_TEXT report: %+v", repText)
		}

		outBin, stderr, code := runBinaryInDir(t, repo, env, "", "status", "TLS_BIN", "-p", "dev", "--dir", state, "--json")
		if code != 0 {
			t.Fatalf("inspect TLS_BIN: code=%d stderr=%q", code, stderr)
		}
		var repBin envInspectReport
		if err := json.Unmarshal([]byte(outBin), &repBin); err != nil {
			t.Fatal(err)
		}
		if !repBin.Stored || repBin.Encoding != "binary" || repBin.Bytes == nil || *repBin.Bytes != len(binBytes) || repBin.Delivery != "file (client.p12)" {
			t.Fatalf("unexpected TLS_BIN report: %+v", repBin)
		}
	})

	t.Run("missing vault.enc exits 0 without passphrase prompt or creating file", func(t *testing.T) {
		freshState := t.TempDir()
		// Notice: NO WITHHOLD_VAULT_PASSPHRASE in env.
		stdout, stderr, code := runBinaryInDir(t, repo, map[string]string{}, "", "status", "MISSING_SECRET", "-p", "dev", "--dir", freshState)
		if code != 0 {
			t.Fatalf("inspect missing vault project: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "Source: missing") || !strings.Contains(stdout, "vault.enc (inspect-demo/dev/MISSING_SECRET)") || !strings.Contains(stdout, "withhold set MISSING_SECRET -p dev") {
			t.Fatalf("missing secret stdout:\n%s", stdout)
		}
		if strings.Contains(stderr, "passphrase") {
			t.Fatalf("inspect should not prompt for passphrase when vault.enc is absent: %q", stderr)
		}
		if _, err := os.Stat(filepath.Join(freshState, "vault.enc")); !os.IsNotExist(err) {
			t.Fatalf("inspect must not create vault.enc when absent")
		}

		// Same for standalone --shared without vault.enc or passphrase.
		sharedOut, sharedErr, sharedCode := runBinaryInDir(t, t.TempDir(), map[string]string{}, "", "status", "OPENAI_API_KEY", "--shared", "--store", "vault", "--dir", freshState)
		if sharedCode != 0 || !strings.Contains(sharedOut, "Source: missing") || !strings.Contains(sharedOut, "(_shared/default/OPENAI_API_KEY)") {
			t.Fatalf("inspect missing vault shared: code=%d stdout=%q stderr=%q", sharedCode, sharedOut, sharedErr)
		}
	})

	t.Run("unavailable 1password store exits 2", func(t *testing.T) {
		badOpEnv := map[string]string{"WITHHOLD_1PASSWORD_BIN": "/nonexistent/withhold-op-binary"}
		_, stderr, code := runBinaryInDir(t, repo, badOpEnv, "", "status", "DATABASE_URL", "-p", "dev", "--store", "1password", "--dir", state)
		if code != 2 {
			t.Fatalf("unavailable 1password inspect exit code = %d, want 2 (stderr=%q)", code, stderr)
		}
	})

	t.Run("default_profile prod is never silently inspected when -p is omitted", func(t *testing.T) {
		prodDefaultRepo := t.TempDir()
		writeContract(t, prodDefaultRepo, `schema = 1
project = "prod-default-demo"
default_profile = "prod"

[profiles.dev]
store = "vault"

[profiles.prod]
store = "vault"

[secrets.DATABASE_URL]
type = "url"
`)
		_, stderr, code := runBinaryInDir(t, prodDefaultRepo, map[string]string{}, "", "status", "DATABASE_URL", "--dir", t.TempDir(), "--json")
		if code != 2 || !strings.Contains(stderr, "--profile") {
			t.Fatalf("inspect with default_profile=prod must fail closed: code=%d stderr=%q", code, stderr)
		}

		prodOnlyRepo := t.TempDir()
		writeContract(t, prodOnlyRepo, `schema = 1
project = "prod-only-inspect"
default_profile = "prod"

[profiles.prod]
store = "vault"

[secrets.DATABASE_URL]
type = "url"
`)
		_, stderr, code = runBinaryInDir(t, prodOnlyRepo, map[string]string{}, "", "status", "DATABASE_URL", "--dir", t.TempDir())
		if code != 2 || !strings.Contains(stderr, "--profile") {
			t.Fatalf("prod-only repo without -p must fail closed: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("plain var stays offline", func(t *testing.T) {
		jsonOut, stderr, code := runBinaryInDir(t, repo, map[string]string{}, "", "status", "LOG_LEVEL", "-p", "dev", "--dir", state, "--json")
		if code != 0 {
			t.Fatalf("inspect plain var: code=%d stderr=%q", code, stderr)
		}
		var rep envInspectReport
		if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Kind != "plain" || rep.Source != "default" || rep.Delivery != "plain" || rep.Store != "" {
			t.Fatalf("unexpected plain report: %+v", rep)
		}
	})

	t.Run("hygiene warnings and fail-closed URLs never leak", func(t *testing.T) {
		jsonOut, stderr, code := runBinaryInDir(t, repo, env, "", "status", "MESSY_TOKEN", "-p", "dev", "--dir", state, "--json")
		if code != 0 {
			t.Fatalf("inspect MESSY_TOKEN: code=%d stderr=%q", code, stderr)
		}
		if strings.Contains(jsonOut+stderr, "secret_messy_987654") {
			t.Fatalf("leaked MESSY_TOKEN value")
		}
		var rep envInspectReport
		if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
			t.Fatal(err)
		}
		if len(rep.Warnings) < 2 {
			t.Fatalf("expected hygiene warnings, got %+v", rep.Warnings)
		}

		// Unescaped ?/# password DB URL & webhook URL emit zero shape and zero secret bytes.
		for _, tc := range []struct {
			key    string
			forbid []string
		}{
			{"UNESCAPED_DSN", []string{"alice", "1234", "mysecret", "frag"}},
			{"WEBHOOK_URL", []string{"SUPERSECRETWEBHOOK", "hooks.slack.com"}},
		} {
			out, errOut, c := runBinaryInDir(t, repo, env, "", "status", tc.key, "-p", "dev", "--dir", state, "--json")
			if c != 0 {
				t.Fatalf("inspect %s: code=%d stderr=%q", tc.key, c, errOut)
			}
			var r envInspectReport
			if err := json.Unmarshal([]byte(out), &r); err != nil {
				t.Fatal(err)
			}
			if r.DBURLShape != "" {
				t.Fatalf("inspect %s emitted unexpected db_url_shape: %q", tc.key, r.DBURLShape)
			}
			for _, bad := range tc.forbid {
				if strings.Contains(out+errOut, bad) {
					t.Fatalf("inspect %s leaked %q", tc.key, bad)
				}
			}
		}
	})

	t.Run("undeclared var exits 2", func(t *testing.T) {
		_, stderr, code := runBinaryInDir(t, repo, env, "", "status", "NO_SUCH_VAR", "-p", "dev", "--dir", state)
		if code != 2 || !strings.Contains(stderr, "not declared in withhold.toml") {
			t.Fatalf("undeclared inspect: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("overview validates explicit config", func(t *testing.T) {
		badConfig := filepath.Join(t.TempDir(), "bad.toml")
		writeTestFile(t, badConfig, "schema = 1\nunknown = \"value\"\n")
		_, stderr, code := runBinaryInDir(t, repo, env, "", "status", "--config", badConfig, "--dir", state)
		if code != 2 || !strings.Contains(stderr, "withhold: config contains unknown fields or invalid field types") {
			t.Fatalf("invalid explicit config: code=%d stderr=%q", code, stderr)
		}
		missingConfig := filepath.Join(t.TempDir(), "missing.toml")
		_, stderr, code = runBinaryInDir(t, repo, env, "", "status", "--config", missingConfig, "--dir", state)
		if code != 2 || !strings.Contains(stderr, "cannot read config") {
			t.Fatalf("missing explicit config: code=%d stderr=%q", code, stderr)
		}
		_, stderr, code = runBinaryInDir(t, repo, map[string]string{"WITHHOLD_CONFIG": badConfig}, "", "status", "--dir", state)
		if code != 2 || !strings.Contains(stderr, "withhold: config contains unknown fields or invalid field types") {
			t.Fatalf("WITHHOLD_CONFIG invalid: code=%d stderr=%q", code, stderr)
		}
	})
}

func TestEnvInspectStoreRefFormattingAndCompletion(t *testing.T) {
	t.Parallel()
	var emptyStores config.Stores
	if got := formatStoreRefForOS("keychain", "/tmp/st", "acme", "dev", "DB_URL", "darwin", emptyStores, nil); got != `service="withhold:acme", account="dev/DB_URL"` {
		t.Fatalf("darwin keychain ref = %q", got)
	}
	if got := formatStoreRefForOS("keychain", "/tmp/st", "acme", "dev", "DB_URL", "windows", emptyStores, nil); got != "withhold/acme/dev/DB_URL" {
		t.Fatalf("windows keychain ref = %q", got)
	}
	if got := formatStoreRefForOS("1password", "/tmp/st", "acme", "dev", "DB_URL", "darwin", emptyStores, mapGetenv(map[string]string{
		"WITHHOLD_1PASSWORD_VAULT": "Engineering",
	})); got != `vault "Engineering", item "withhold/acme/dev", field "DB_URL"` {
		t.Fatalf("1password ref = %q", got)
	}
	if got := formatStoreRefForOS("1password", "/tmp/st", "acme", "dev", "DB_URL", "darwin", config.Stores{
		OnePassword: &config.OnePasswordStore{Vault: "Employee"},
	}, nil); got != `vault "Employee", item "withhold/acme/dev", field "DB_URL"` {
		t.Fatalf("1password config ref = %q", got)
	}
	if got := formatStoreRefForOS("openbao", "/tmp/st", "acme", "dev", "DB_URL", "linux", emptyStores, mapGetenv(map[string]string{
		"WITHHOLD_OPENBAO_MOUNT":  "/kv/",
		"WITHHOLD_OPENBAO_PREFIX": "/apps/prod/",
	})); got != `kv/apps/prod/acme/dev (key "DB_URL")` {
		t.Fatalf("openbao custom ref = %q", got)
	}
	if got := formatStoreRefForOS("openbao", "/tmp/st", "acme", "dev", "DB_URL", "linux", config.Stores{
		OpenBao: &config.OpenBaoStore{Mount: "kv", Prefix: "team"},
	}, nil); got != `kv/team/acme/dev (key "DB_URL")` {
		t.Fatalf("openbao config ref = %q", got)
	}
	if got := formatStoreRefForOS("openbao", "/tmp/st", "acme", "dev", "DB_URL", "linux", emptyStores, mapGetenv(map[string]string{
		"WITHHOLD_OPENBAO_MOUNT":  "kv",
		"WITHHOLD_OPENBAO_PREFIX": "/",
	})); got != `kv/acme/dev (key "DB_URL")` {
		t.Fatalf("openbao empty-prefix ref = %q (must not have //)", got)
	}

	// Completion includes status at top-level and under help.
	for _, argv := range [][]string{
		{"_complete", ""},
		{"_complete", "help", ""},
	} {
		var out, diag bytes.Buffer
		if code := dispatch(argv, &out, &diag, os.Stdin, mapGetenv(nil)); code != 0 {
			t.Fatalf("%v failed: code=%d stderr=%q", argv, code, diag.String())
		}
		lines := strings.Fields(out.String())
		if !slices.Contains(lines, "status") {
			t.Fatalf("%v missing status in %v", argv, lines)
		}
	}
}
