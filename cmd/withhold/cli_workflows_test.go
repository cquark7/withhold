package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProxyOnlyFakeSubstitutionAndFakeFlag(t *testing.T) {
	t.Parallel()
	requireSh(t)
	dir := t.TempDir()
	state := t.TempDir()

	writeContract(t, dir, `schema = 1
project = "proxy-only-demo"

[profiles.dev]
store = "vault"
vars = { APP_ENV = "dev-env" }

[profiles.agent]
extends = "dev"
proxy_only = true

[profiles.staging]
store = "vault"
vars = { APP_ENV = "staging-env" }

[secrets.DATABASE_URL]
type = "url"
fake = "postgres://test:test@localhost:5432/app_test"

[secrets.LOCAL_FILE]
type = "file"
fake = "fake-file-payload"

[secrets.OPTIONAL_KEY]
required = false

[vars.APP_ENV]
default = "default-env"
`)

	const fileSecret = "real-file-secret-xyz987"
	const dbSecret = "postgres://real:realpass@db.internal:5432/prod"
	setTestSecret(t, dir, state, "dev", "LOCAL_FILE", fileSecret)
	setTestSecret(t, dir, state, "dev", "DATABASE_URL", dbSecret)

	// --fake on a live profile runs completely offline (before trust!) with that profile's [vars].
	stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "run", "--fake", "-p", "staging", "--dir", state, "--", "/bin/sh", "-c",
		`printf "MODE=%s\nRESTRICT=%s\nENV=%s\nDB=%s\nFILE=%s\nOPT=%s\n" "$WITHHOLD_MODE" "$WITHHOLD_RESTRICT" "$APP_ENV" "$DATABASE_URL" "$(cat "$LOCAL_FILE")" "${OPTIONAL_KEY:-unset}"`)
	if code != 0 {
		t.Fatalf("run --fake -p staging failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, want := range []string{
		"MODE=fake",
		"RESTRICT=fake",
		"ENV=staging-env",
		"DB=postgres://test:test@localhost:5432/app_test",
		"FILE=fake-file-payload",
		"OPT=unset",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("run --fake stdout missing %q:\n%s", want, stdout)
		}
	}

	if _, stderr, code := runBinaryInDir(t, dir, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust: code=%d stderr=%q", code, stderr)
	}

	// proxy_only = true substitutes fake values for all non-HTTP secrets (including type=file)
	// and omits optional non-HTTP secrets without fake, setting WITHHOLD_RESTRICT=proxy.
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "run", "-p", "agent", "--dir", state, "--", "/bin/sh", "-c",
		`printf "MODE=%s\nRESTRICT=%s\nENV=%s\nDB=%s\nOPT=%s\nFILE_CONTENT=%s\n" "$WITHHOLD_MODE" "$WITHHOLD_RESTRICT" "$APP_ENV" "$DATABASE_URL" "${OPTIONAL_KEY:-unset}" "$(cat "$LOCAL_FILE")"`)
	if code != 0 {
		t.Fatalf("proxy_only agent run failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, fileSecret) || strings.Contains(stdout+stderr, dbSecret) {
		t.Fatalf("proxy_only run leaked real secret: stdout=%q stderr=%q", stdout, stderr)
	}
	for _, want := range []string{
		"MODE=live",
		"RESTRICT=proxy",
		"ENV=dev-env",
		"DB=postgres://test:test@localhost:5432/app_test",
		"OPT=unset",
		"FILE_CONTENT=fake-file-payload",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("agent stdout missing %q:\n%s", want, stdout)
		}
	}

	// Normal dev run injects real DATABASE_URL and LOCAL_FILE directly and scrubs them from output.
	stdout, stderr, code = runBinaryInDir(t, dir, vaultTestEnv(nil), "", "run", "-p", "dev", "--dir", state, "--", "/bin/sh", "-c",
		`printf "MODE=%s\nRESTRICT=%s\nFILE_EXISTS=%s\nLEAK=%s\n" "$WITHHOLD_MODE" "${WITHHOLD_RESTRICT:-none}" "$(test -f "$LOCAL_FILE" && echo yes || echo no)" "$(cat "$LOCAL_FILE")"`)
	if code != 0 {
		t.Fatalf("dev run failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, fileSecret) {
		t.Fatalf("dev run leaked file secret: stdout=%q stderr=%q", stdout, stderr)
	}
	for _, want := range []string{"MODE=live", "RESTRICT=none", "FILE_EXISTS=yes", "LEAK=[WITHHELD:LOCAL_FILE]"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("dev stdout missing %q:\n%s", want, stdout)
		}
	}
}

func TestSharedSecretsAndAllAtOnceMissing(t *testing.T) {
	t.Parallel()
	requireSh(t)
	state := t.TempDir()
	noContractDir := t.TempDir()
	const sharedVal = "shared-openai-secret-abcdef123456"

	// Set a shared secret from a directory without withhold.toml.
	stdout, stderr, code := runBinaryInDir(t, noContractDir, vaultTestEnv(nil), sharedVal+"\n",
		"set", "OPENAI_API_KEY", "--shared", "--store", "vault", "--dir", state)
	if code != 0 || strings.Contains(stdout+stderr, sharedVal) {
		t.Fatalf("set --shared: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Repo A uses the shared secret + two project secrets.
	repoA := t.TempDir()
	writeContract(t, repoA, `schema = 1
project = "repo-a"

[profiles.dev]
store = "vault"

[secrets.OPENAI_API_KEY]
shared = true

[secrets.DB_PASSWORD]

[secrets.SESSION_SECRET]
`)
	if _, stderr, code := runBinaryInDir(t, repoA, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust repoA: code=%d stderr=%q", code, stderr)
	}

	// Setting a scope="shared" var with --profile must fail closed with guidance.
	_, stderr, code = runBinaryInDir(t, repoA, vaultTestEnv(nil), "ignored\n",
		"set", "OPENAI_API_KEY", "--profile", "dev", "--dir", state)
	if code != 2 {
		t.Fatalf("expected shared secret with --profile to fail closed, got code=%d stderr=%q", code, stderr)
	}

	// Missing multiple project secrets reports ALL missing keys at once.
	_, stderr, code = runBinaryInDir(t, repoA, vaultTestEnv(nil), "", "run", "-p", "dev", "--dir", state, "--", "/bin/sh", "-c", "echo ok")
	if code != 2 {
		t.Fatalf("expected exit 2 for missing secrets, got %d stderr=%q", code, stderr)
	}
	for _, want := range []string{"DB_PASSWORD", "SESSION_SECRET"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("missing-secret stderr lacks %q:\n%s", want, stderr)
		}
	}

	// Repo B uses only the shared secret and succeeds immediately with zero repo-B secrets set.
	repoB := t.TempDir()
	writeContract(t, repoB, `schema = 1
project = "repo-b"

[profiles.dev]
store = "vault"

[secrets.OPENAI_API_KEY]
shared = true
`)
	if stdout, stderr, code := runBinaryInDir(t, repoB, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust repoB: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repoB, vaultTestEnv(nil), "", "run", "-p", "dev", "--dir", state, "--",
		"/bin/sh", "-c", `test "$OPENAI_API_KEY" = "`+sharedVal+`" && echo SHARED_OK`)
	if code != 0 || !strings.Contains(stdout, "SHARED_OK") || strings.Contains(stdout+stderr, sharedVal) {
		t.Fatalf("repoB shared run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Remove the shared secret and verify repoB now reports OPENAI_API_KEY (shared) missing.
	if _, stderr, code := runBinaryInDir(t, noContractDir, vaultTestEnv(nil), "",
		"unset", "OPENAI_API_KEY", "--shared", "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("unset --shared: code=%d stderr=%q", code, stderr)
	}
	_, stderr, code = runBinaryInDir(t, repoB, vaultTestEnv(nil), "", "run", "-p", "dev", "--dir", state, "--", "/bin/sh", "-c", "echo ok")
	if code != 2 || !strings.Contains(stderr, "OPENAI_API_KEY (shared)") {
		t.Fatalf("expected missing shared secret error, code=%d stderr=%q", code, stderr)
	}
}

func TestEnvStatusStoreAware(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state := t.TempDir()
	writeContract(t, dir, `schema = 1
project = "status-demo"

[profiles.test]
fake = true

[profiles.dev]
store = "vault"

[secrets.OPENAI_API_KEY]
shared = true
fake = "wh_fake"

[secrets.DB_PASSWORD]
fake = "wh_fake"

[vars.APP_ENV]
default = "development"
`)

	// Set only OPENAI_API_KEY (--shared); leave DB_PASSWORD missing.
	if _, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "shared-val-123\n",
		"set", "OPENAI_API_KEY", "--shared", "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("set --shared: code=%d stderr=%q", code, stderr)
	}

	// 1. Without --profile: offline, no store check, no stored field.
	stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "status", "--dir", state, "--json")
	if code != 0 {
		t.Fatalf("status offline: code=%d stderr=%q", code, stderr)
	}
	var offlineReport envStatusReport
	if err := json.Unmarshal([]byte(stdout), &offlineReport); err != nil {
		t.Fatalf("decode offline report: %v\n%s", err, stdout)
	}
	if offlineReport.Store != "" || offlineReport.StoreError != "" {
		t.Fatalf("offline status should not check store: %+v", offlineReport)
	}
	for _, v := range offlineReport.Vars {
		if v.Stored != "" {
			t.Fatalf("offline status should omit stored field: %+v", v)
		}
	}

	// 2. With --profile dev and passphrase: shows yes / missing / ready.
	stdout, stderr, code = runBinaryInDir(t, dir, vaultTestEnv(nil), "", "status", "--profile", "dev", "--dir", state, "--json")
	if code != 0 {
		t.Fatalf("status --profile dev: code=%d stderr=%q", code, stderr)
	}
	var liveReport envStatusReport
	if err := json.Unmarshal([]byte(stdout), &liveReport); err != nil {
		t.Fatalf("decode live report: %v\n%s", err, stdout)
	}
	if liveReport.Store != "vault" || liveReport.StoreError != "" {
		t.Fatalf("unexpected store fields: store=%q err=%q", liveReport.Store, liveReport.StoreError)
	}
	gotStored := make(map[string]string)
	for _, v := range liveReport.Vars {
		gotStored[v.Name] = v.Stored
	}
	if gotStored["OPENAI_API_KEY"] != "yes" || gotStored["DB_PASSWORD"] != "missing" || gotStored["APP_ENV"] != "ready" {
		t.Fatalf("unexpected stored statuses: %#v", gotStored)
	}

	// 3. With --profile dev and NO passphrase: degrades gracefully to unknown.
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "status", "--profile", "dev", "--dir", state, "--json")
	if code != 0 {
		t.Fatalf("env status locked vault: code=%d stderr=%q", code, stderr)
	}
	var lockedReport envStatusReport
	if err := json.Unmarshal([]byte(stdout), &lockedReport); err != nil {
		t.Fatalf("decode locked report: %v", err)
	}
	if lockedReport.StoreError == "" {
		t.Fatal("expected store_error when vault passphrase is unavailable")
	}
	for _, v := range lockedReport.Vars {
		if v.Secret && v.Stored != "unknown" {
			t.Fatalf("expected secret %s stored=unknown, got %q", v.Name, v.Stored)
		}
	}
}

func TestEnvSetupInteractive(t *testing.T) {
	dir := t.TempDir()
	state := t.TempDir()
	writeContract(t, dir, `schema = 1
project = "setup-demo"

[profiles.test]
fake = true

[profiles.dev]
store = "vault"

[secrets.API_KEY]
description = "Project API key"

[secrets.OPENAI_API_KEY]
description = "Shared OpenAI key"
shared = true

[secrets.OPTIONAL_SECRET]
required = false
`)

	// Non-TTY stdin must fail with exit 2.
	_, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "setup", "--profile", "dev", "--dir", state)
	if code != 2 {
		t.Fatalf("non-TTY setup: code=%d stderr=%q", code, stderr)
	}

	// Fake profile must fail with exit 2.
	_, stderr, code = runBinaryInDir(t, dir, nil, "", "setup", "--profile", "test", "--dir", state)
	if code != 2 {
		t.Fatalf("fake env setup: code=%d stderr=%q", code, stderr)
	}

	// Interactive flow in-process using test hooks:
	// API_KEY receives a disallowed live key (rejected, then blank Enter to skip),
	// OPENAI_API_KEY receives a valid shared secret (stored).
	t.Chdir(dir)

	origIsTerm := setupIsTerminal
	origReadPass := setupReadPassword
	defer func() {
		setupIsTerminal = origIsTerm
		setupReadPassword = origReadPass
	}()

	const (
		disallowedLive = "sk_live_51hsetuprejected12345"
		validShared    = "sk-proj-setup-shared-valid-999"
	)
	answers := []string{disallowedLive, "", validShared}
	idx := 0
	setupIsTerminal = func(*os.File) bool { return true }
	setupReadPassword = func(*os.File) ([]byte, error) {
		val := answers[idx]
		idx++
		return []byte(val), nil
	}

	// Use a dummy readable *os.File as stdin (never directly read because hook handles passwords).
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()

	var stdoutBuf, stderrBuf bytes.Buffer
	getenv := func(k string) string {
		if k == "WITHHOLD_VAULT_PASSPHRASE" {
			return vaultTestPassphrase
		}
		return ""
	}
	exitCode := envSetupCommand(&stdoutBuf, &stderrBuf, devNull, []string{"--profile", "dev", "--dir", state}, getenv)
	if exitCode != 1 {
		t.Fatalf("interactive setup with missing required failed: code=%d stdout=%q stderr=%q", exitCode, stdoutBuf.String(), stderrBuf.String())
	}
	combined := stdoutBuf.String() + stderrBuf.String()
	if strings.Contains(combined, disallowedLive) || strings.Contains(combined, validShared) {
		t.Fatalf("setup echoed secret value: %q", combined)
	}

	// Verify via status --profile dev that OPENAI_API_KEY is stored and API_KEY is still missing.
	var statusOut, statusErr bytes.Buffer
	if code := statusCommand(&statusOut, &statusErr, nil, []string{"--profile", "dev", "--dir", state, "--json"}, getenv); code != 0 {
		t.Fatalf("status after setup: code=%d stderr=%q", code, statusErr.String())
	}
	var report envStatusReport
	if err := json.Unmarshal(statusOut.Bytes(), &report); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	got := make(map[string]string)
	for _, v := range report.Vars {
		got[v.Name] = v.Stored
	}
	if got["OPENAI_API_KEY"] != "yes" || got["API_KEY"] != "missing" {
		t.Fatalf("unexpected post-setup status: %#v", got)
	}
}

func TestEnvSetupTrustApproval(t *testing.T) {
	setupRepo := func(t *testing.T) (string, string, func(string) string) {
		t.Helper()
		dir := t.TempDir()
		state := t.TempDir()
		writeTestFile(t, filepath.Join(dir, "withhold.toml"), `schema = 1
project = "setup-trust"

[profiles.dev]
store = "vault"

[secrets.API_KEY]
required = true
`)
		t.Chdir(dir)
		getenv := func(k string) string {
			if k == "WITHHOLD_VAULT_PASSPHRASE" {
				return vaultTestPassphrase
			}
			return ""
		}
		return dir, state, getenv
	}

	withPipeInput := func(t *testing.T, input string) *os.File {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, input); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
		t.Cleanup(func() { _ = r.Close() })
		return r
	}

	origIsTerm := setupIsTerminal
	origReadPass := setupReadPassword
	t.Cleanup(func() {
		setupIsTerminal = origIsTerm
		setupReadPassword = origReadPass
	})
	setupIsTerminal = func(*os.File) bool { return true }

	t.Run("flag --trust approves without prompt", func(t *testing.T) {
		_, state, getenv := setupRepo(t)
		setupReadPassword = func(*os.File) ([]byte, error) { return []byte("tok-setup-trust-1"), nil }
		stdin := withPipeInput(t, "")
		var outBuf, errBuf bytes.Buffer
		if code := envSetupCommand(&outBuf, &errBuf, stdin, []string{"-p", "dev", "--trust", "--dir", state}, getenv); code != 0 {
			t.Fatalf("setup --trust failed: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		var tsOut, tsErr bytes.Buffer
		if code := trustCommand(&tsOut, &tsErr, []string{"status", "--dir", state}, getenv); code != 0 {
			t.Fatalf("expected repo to be trusted: code=%d stdout=%q stderr=%q", code, tsOut.String(), tsErr.String())
		}
	})

	t.Run("interactive prompt honors decline, approval, and skips when already trusted", func(t *testing.T) {
		_, state, getenv := setupRepo(t)
		setupReadPassword = func(*os.File) ([]byte, error) { return []byte("tok-setup-trust-2"), nil }

		// First run: decline trust prompt ("n").
		var outBuf, errBuf bytes.Buffer
		if code := envSetupCommand(&outBuf, &errBuf, withPipeInput(t, "n\n"), []string{"-p", "dev", "--dir", state}, getenv); code != 0 {
			t.Fatalf("setup decline failed: code=%d stderr=%q", code, errBuf.String())
		}
		var tsOut, tsErr bytes.Buffer
		if code := trustCommand(&tsOut, &tsErr, []string{"status", "--dir", state}, getenv); code != 1 {
			t.Fatalf("expected repo to remain untrusted after 'n', code=%d", code)
		}

		// Second run: secret already stored; accept prompt ("y").
		outBuf.Reset()
		errBuf.Reset()
		if code := envSetupCommand(&outBuf, &errBuf, withPipeInput(t, "y\n"), []string{"-p", "dev", "--dir", state}, getenv); code != 0 {
			t.Fatalf("setup accept failed: code=%d stderr=%q", code, errBuf.String())
		}
		tsOut.Reset()
		tsErr.Reset()
		if code := trustCommand(&tsOut, &tsErr, []string{"status", "--dir", state}, getenv); code != 0 {
			t.Fatalf("expected repo to be trusted after 'y', code=%d stderr=%q", code, tsErr.String())
		}

		// Third run: already trusted; should not re-prompt.
		outBuf.Reset()
		errBuf.Reset()
		if code := envSetupCommand(&outBuf, &errBuf, withPipeInput(t, ""), []string{"-p", "dev", "--dir", state}, getenv); code != 0 {
			t.Fatalf("setup already trusted failed: code=%d stderr=%q", code, errBuf.String())
		}
	})
}

func TestScanFormatSARIF(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := map[string]string{"WITHHOLD_DIR": t.TempDir()}
	const leakedToken = "ghp_SarifTestSecretValue0123456789abcdef"
	leakFile := filepath.Join(dir, "leak.env")
	writeTestFile(t, leakFile, "GITHUB_TOKEN="+leakedToken+"\n")
	cleanFile := filepath.Join(dir, "clean.txt")
	writeTestFile(t, cleanFile, "hello world\n")

	// Conflicting --json and --format sarif must fail with exit 2.
	_, stderr, code := runBinaryInDir(t, dir, env, "", "scan", "--json", "--format", "sarif", cleanFile)
	if code != 2 {
		t.Fatalf("conflicting format flags: code=%d stderr=%q", code, stderr)
	}

	// Unknown format must fail with exit 2.
	_, stderr, code = runBinaryInDir(t, dir, env, "", "scan", "--format", "xml", cleanFile)
	if code != 2 {
		t.Fatalf("unknown format: code=%d stderr=%q", code, stderr)
	}

	// Secret finding returns exit 1, valid SARIF 2.1.0, and NEVER echoes the secret value.
	stdout, stderr, code := runBinaryInDir(t, dir, env, "", "scan", "--format", "sarif", leakFile)
	if code != 1 {
		t.Fatalf("secret SARIF scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, leakedToken) {
		t.Fatalf("SARIF output leaked secret value:\n%s", stdout)
	}
	if !strings.Contains(stdout, `"github-pat"`) || !strings.Contains(stdout, `"withhold/v1"`) || !strings.Contains(stdout, `"executionSuccessful": true`) {
		t.Fatalf("SARIF output missing expected fields:\n%s", stdout)
	}
}

func TestProfileExtendsCLIWorkflow(t *testing.T) {
	t.Parallel()
	requireSh(t)
	dir := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)

	writeContract(t, dir, `schema = 1
project = "extends-cli"

[profiles.dev]
store = "vault"

[profiles.dev.vars]
LOG_LEVEL = "debug"

[profiles.staging]
extends = "dev"

[secrets.DATABASE_URL]

[secrets.API_TOKEN]

[vars]
LOG_LEVEL = {}
`)

	const (
		devDB     = "postgres://dev:devpass@localhost/devdb"
		stagingDB = "postgres://stg:stgpass@stg.internal/stgdb"
		sharedAPI = "dev-inherited-api-token-999"
	)
	setTestSecret(t, dir, state, "dev", "DATABASE_URL", devDB)
	setTestSecret(t, dir, state, "dev", "API_TOKEN", sharedAPI)
	setTestSecret(t, dir, state, "staging", "DATABASE_URL", stagingDB)
	trustOut, stderr, code := runBinaryInDir(t, dir, nil, "", "trust", "--dir", state)
	if code != 0 || !strings.Contains(trustOut, "staging: store=vault, extends=dev") {
		t.Fatalf("trust summary missing effective extends info: code=%d stdout=%q stderr=%q", code, trustOut, stderr)
	}

	// -p shorthand works identically to --profile on status.
	stdout, stderr, code := runBinaryInDir(t, dir, env, "", "status", "-p", "staging", "--dir", state, "--json")
	if code != 0 {
		t.Fatalf("env status staging: code=%d stderr=%q", code, stderr)
	}
	var report envStatusReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	gotStored := map[string]string{}
	for _, v := range report.Vars {
		gotStored[v.Name] = v.Stored
	}
	if gotStored["DATABASE_URL"] != "yes" || gotStored["API_TOKEN"] != "from dev" || gotStored["LOG_LEVEL"] != "ready" {
		t.Fatalf("unexpected staging stored map: %#v", gotStored)
	}

	// run staging inherits API_TOKEN + LOG_LEVEL from dev while overriding DATABASE_URL.
	stdout, stderr, code = runBinaryInDir(t, dir, env, "", "run", "-p", "staging", "--dir", state, "--no-redact", "--", "/bin/sh", "-c",
		`printf "DB=%s|API=%s|LOG=%s" "$DATABASE_URL" "$API_TOKEN" "$LOG_LEVEL"`)
	if code != 0 {
		t.Fatalf("run staging: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	want := "DB=" + stagingDB + "|API=" + sharedAPI + "|LOG=debug"
	if stdout != want {
		t.Fatalf("run staging output = %q, want %q", stdout, want)
	}
}

func TestConfigRunPassEnvProxyGuidanceAndDefaults(t *testing.T) {
	t.Parallel()
	requireSh(t)
	dir := t.TempDir()
	state := t.TempDir()
	writeTestFile(t, filepath.Join(state, "config.toml"), "schema = 1\n\n[run]\npass_env = [\"CUSTOM_WORKSTATION_VAR\"]\n")
	writeContract(t, dir, `schema = 1
project = "proxy-defaults"

[profiles.test]
fake = true

[profiles.dev]
store = "vault"

[secrets.DATABASE_URL]
fake = "postgres://test:test@localhost/test"
`)

	// [run].pass_env forwards CUSTOM_WORKSTATION_VAR into fake runs while stripping ambient secrets.
	env := vaultTestEnv(map[string]string{
		"CUSTOM_WORKSTATION_VAR": "from-user-config",
		"OPENAI_API_KEY":         "sk-ambient-must-not-pass",
	})
	stdout, stderr, code := runBinaryInDir(t, dir, env, "", "run", "-p", "test", "--dir", state, "--", "/bin/sh", "-c",
		`printf "CUSTOM=%s|AMBIENT=%s" "$CUSTOM_WORKSTATION_VAR" "${OPENAI_API_KEY:-unset}"`)
	if code != 0 || stdout != "CUSTOM=from-user-config|AMBIENT=unset" {
		t.Fatalf("config run.pass_env: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Default sole non-prod live profile works for set without --profile.
	const dbSecret = "postgres://dev:pw@localhost/devdb"
	stdout, stderr, code = runBinaryInDir(t, dir, env, dbSecret+"\n", "set", "DATABASE_URL", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "proxy-defaults/dev") {
		t.Fatalf("set default profile: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Undeclared var on set fails closed with exit 2.
	_, stderr, code = runBinaryInDir(t, dir, env, "val\n", "set", "REDIS_URL", "--dir", state)
	if code != 2 {
		t.Fatalf("undeclared var: code=%d stderr=%q", code, stderr)
	}

	// Omitting -p defaults to the built-in dev profile (and enforces trust before running).
	_, stderr, code = runBinaryInDir(t, dir, env, "", "run", "--dir", state, "--", "echo", "hi")
	if code != 2 || !strings.Contains(stderr, "withhold trust") {
		t.Fatalf("default built-in dev run before trust: code=%d stderr=%q", code, stderr)
	}

	// Running --proxy-only with DATABASE_URL substitutes its fake value (zero real DB credentials in child).
	if _, stderr, code := runBinaryInDir(t, dir, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust: code=%d stderr=%q", code, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, dir, env, "", "run", "-p", "dev", "--dir", state, "--proxy-only", "--", "/bin/sh", "-c", `printf '%s|%s' "$DATABASE_URL" "$WITHHOLD_RESTRICT"`)
	if code != 0 || stdout != "postgres://test:test@localhost/test|proxy" {
		t.Fatalf("--proxy-only fake substitution: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Default sole non-prod live profile works for unset too.
	stdout, stderr, code = runBinaryInDir(t, dir, env, "", "unset", "DATABASE_URL", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "Removed DATABASE_URL for proxy-defaults/dev") {
		t.Fatalf("unset default profile: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Prod default_profile refuses to auto-default profile for write commands.
	prodOnly := t.TempDir()
	writeContract(t, prodOnly, `project = "prod-only"
default_profile = "prod"

[profiles.prod]
store = "vault"

[secrets.API_KEY]
`)
	_, stderr, code = runBinaryInDir(t, prodOnly, env, "val\n", "set", "API_KEY", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "--profile") {
		t.Fatalf("prod-only default profile should fail closed: code=%d stderr=%q", code, stderr)
	}

	// Contract with explicit proxy_only child [profiles.agent] extending implicit
	// dev (e.g. `withhold init --profiles test,agent,dev`) defaults set to dev,
	// not agent.
	agentRepo := t.TempDir()
	writeContract(t, agentRepo, `project = "agent-init"

[profiles.agent]
extends = "dev"
proxy_only = true

[secrets.DATABASE_URL]
type = "url"
`)
	stdout, stderr, code = runBinaryInDir(t, agentRepo, env, dbSecret+"\n", "set", "DATABASE_URL", "--dir", state, "--store", "vault")
	if code != 0 || !strings.Contains(stdout, "agent-init/dev") {
		t.Fatalf("set with implicit dev + agent child: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestEnvCheckStrictAndDotEnvNudgesAndMigrateTrust(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)
	const secret = "migrate-trust-secret-value-12345"

	writeTestFile(t, filepath.Join(dir, ".env"), "OPENAI_API_KEY="+secret+"\n")
	writeTestFile(t, filepath.Join(dir, "package.json"), `{"name":"demo","scripts":{"test":"vitest"}}`+"\n")
	writeTestFile(t, filepath.Join(dir, ".mcp.json"), `{"mcpServers":{}}`+"\n")

	// Missing withhold.toml with .env present fails closed.
	_, stderr, code := runBinaryInDir(t, dir, nil, "", "status")
	if code != 2 {
		t.Fatalf("missing contract status: code=%d stderr=%q", code, stderr)
	}

	// Bare non-TTY init with .env present fails closed (exit 2).
	_, stderr, code = runBinaryInDir(t, dir, env, "", "init", "--dir", state, "--store", "vault", "--no-hook")
	if code != 2 {
		t.Fatalf("non-TTY bare init with .env: code=%d stderr=%q", code, stderr)
	}

	// init --yes --trust imports, approves trust, and keeps secrets out of output.
	stdout, stderr, code := runBinaryInDir(t, dir, env, "", "init", "--yes", "--dir", state, "--store", "vault", "--no-hook", "--trust")
	if code != 0 {
		t.Fatalf("init --yes --trust: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, secret) {
		t.Fatalf("init --yes --trust leaked secret")
	}

	// trust status confirms approval was recorded.
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "trust", "status", "--dir", state)
	if code != 0 {
		t.Fatalf("trust status after init --yes --trust: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// check with --strict exits 1 on stray .env warning and reports JSON ok=false.
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "check", "--strict")
	if code != 1 {
		t.Fatalf("check --strict: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "check", "--strict", "--json")
	if code != 1 {
		t.Fatalf("check --strict --json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var checkPayload struct {
		Schema int  `json:"schema"`
		OK     bool `json:"ok"`
		Issues []struct {
			Severity string `json:"severity"`
			Code     string `json:"code"`
		} `json:"issues"`
	}
	if err := json.Unmarshal([]byte(stdout), &checkPayload); err != nil || checkPayload.Schema != 1 || checkPayload.OK || len(checkPayload.Issues) == 0 || checkPayload.Issues[0].Severity != "warning" || checkPayload.Issues[0].Code != "stray-dotenv" {
		t.Fatalf("check --strict --json payload: %s (%v)", stdout, err)
	}

	// Bare mcp prints help and exits 0.
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "mcp")
	if code != 0 || stdout == "" {
		t.Fatalf("bare mcp: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// init --no-import in directory with .env creates withhold.toml offline.
	initDir := t.TempDir()
	writeTestFile(t, filepath.Join(initDir, ".env"), "FOO=bar\n")
	stdout, stderr, code = runBinaryInDir(t, initDir, nil, "", "init", "--no-import")
	if code != 0 {
		t.Fatalf("init --no-import: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(initDir, "withhold.toml")); err != nil {
		t.Fatalf("init --no-import did not create withhold.toml: %v", err)
	}
}

func TestScanHomeAndBareTTYDefault(t *testing.T) {
	home := t.TempDir()
	state := t.TempDir()
	const leakedAWS = "AKIA4X7Q2W3K7MNDZBXP"
	const sshSecret = "AKIAIOSFODNN7EXAMPLE"

	// Dedicated auth stores (.codex/auth.json, .ssh) must never trigger false positives.
	writeTestFile(t, filepath.Join(home, ".codex", "auth.json"), "{\"access_token\":\"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSIsImV4cCI6MTkwMDAwMDAwMH0.abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\"}\n")
	writeTestFile(t, filepath.Join(home, ".ssh", "id_rsa"), "token="+sshSecret+"\n")
	writeTestFile(t, filepath.Join(home, ".cursor", "mcp.json"), "{\"mcpServers\":{\"demo\":{\"command\":\"withhold\",\"args\":[\"mcp\",\"run\",\"demo\"]}}}\n")

	homeEnv := map[string]string{"HOME": home, "USERPROFILE": home}
	stdout, stderr, code := runBinaryInDir(t, t.TempDir(), homeEnv, "", "scan", "--home", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "protected by withhold") || strings.Contains(stdout+stderr, "auth.json") || strings.Contains(stdout+stderr, ".ssh") {
		t.Fatalf("clean scan --home with auth.json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Active shell environment secrets are surfaced without changing exit code or leaking values.
	ambientEnv := map[string]string{"HOME": home, "USERPROFILE": home, "LEAKED_AMBIENT_AWS": leakedAWS}
	stdout, stderr, code = runBinaryInDir(t, t.TempDir(), ambientEnv, "", "scan", "--home", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "LEAKED_AMBIENT_AWS") || strings.Contains(stdout+stderr, leakedAWS) {
		t.Fatalf("scan --home ambient env: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Adding real leaks across history, shell profile, MCP config, and stale backup exits 1 without leaking values.
	writeTestFile(t, filepath.Join(home, ".zsh_history"), "export AWS_ACCESS_KEY_ID="+leakedAWS+"\n")
	writeTestFile(t, filepath.Join(home, ".bashrc"), "export AWS_ACCESS_KEY_ID="+leakedAWS+"\n")
	writeTestFile(t, filepath.Join(home, ".claude", "backups", ".claude.json.backup.1700000000"), "{\"token\":\""+leakedAWS+"\"}\n")
	writeTestFile(t, filepath.Join(home, ".future-agent", "mcp.json"), "{\"mcpServers\":{\"demo\":{\"command\":\"node\",\"env\":{\"AWS_ACCESS_KEY_ID\":\""+leakedAWS+"\"}}}}\n")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(home, ".bashrc"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	stdout, stderr, code = runBinaryInDir(t, t.TempDir(), homeEnv, "", "scan", "--home", "--dir", state)
	if code != 1 || !strings.Contains(stdout, ".zsh_history") || !strings.Contains(stdout, ".bashrc") || !strings.Contains(stdout, ".future-agent") || !strings.Contains(stdout, "aws-access-token") {
		t.Fatalf("scan --home leaks: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if runtime.GOOS != "windows" && !strings.Contains(stdout, "chmod 600") {
		t.Fatalf("scan --home expected loose-permission warning for 0644 .bashrc: stdout=%q", stdout)
	}
	if strings.Contains(stdout+stderr, leakedAWS) || strings.Contains(stdout+stderr, ".ssh") || strings.Contains(stdout+stderr, "auth.json") {
		t.Fatalf("scan --home leaked secret or touched excluded store: stdout=%q stderr=%q", stdout, stderr)
	}

	// Machine-readable --json preserves schema 1 and never leaks secrets.
	jsonOut, jsonErr, jsonCode := runBinaryInDir(t, t.TempDir(), homeEnv, "", "scan", "--home", "--json", "--dir", state)
	if jsonCode != 1 || !strings.Contains(jsonOut, `"schema":1`) || strings.Contains(jsonOut+jsonErr, leakedAWS) {
		t.Fatalf("scan --home --json: code=%d stdout=%q stderr=%q", jsonCode, jsonOut, jsonErr)
	}

	// Conflicting flags with --home exit 2.
	for _, args := range [][]string{
		{"scan", "--home", "."},
		{"scan", "--home", "--staged"},
		{"scan", "--home", "--git"},
		{"scan", "--home", "--bogus"},
	} {
		if _, _, code := runBinaryInDir(t, t.TempDir(), homeEnv, "", args...); code != 2 {
			t.Fatalf("%v: code=%d, want 2", args, code)
		}
	}

	// Bare `withhold scan` on a TTY scans "." in-process using scanIsTerminal hook.
	work := t.TempDir()
	writeTestFile(t, filepath.Join(work, "leak.txt"), "aws_key = \""+leakedAWS+"\"\n")
	t.Chdir(work)

	origTerm := scanIsTerminal
	defer func() { scanIsTerminal = origTerm }()
	scanIsTerminal = func(*os.File) bool { return true }

	var outBuf, errBuf bytes.Buffer
	code = scanCommand(&outBuf, &errBuf, os.Stdin, []string{"--dir", state}, mapGetenv(nil))
	if code != 1 || !strings.Contains(outBuf.String(), "leak.txt") || !strings.Contains(outBuf.String(), "aws-access-token") || strings.Contains(outBuf.String()+errBuf.String(), leakedAWS) {
		t.Fatalf("bare TTY scan: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
	}
}

func TestQuoteHomeShellArg(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, shortPath, fullPath, goos, want string
	}{
		{"posix simple", "~/.cursor/mcp.json", "/Users/a/.cursor/mcp.json", "darwin", "~/.cursor/mcp.json"},
		{"posix space", "~/Library/Application Support/Claude/config.json", "/Users/a/Library/Application Support/Claude/config.json", "darwin", "~/'Library/Application Support/Claude/config.json'"},
		{"posix command sub", "~/.app$(id)/mcp.json", "/Users/a/.app$(id)/mcp.json", "linux", `~/'.app$(id)/mcp.json'`},
		{"posix single quote", "~/o'reilly/mcp.json", "/Users/a/o'reilly/mcp.json", "linux", `~/'o'\''reilly/mcp.json'`},
		{"windows simple", `%USERPROFILE%\.cursor\mcp.json`, `C:\Users\Alice\.cursor\mcp.json`, "windows", `C:\Users\Alice\.cursor\mcp.json`},
		{"windows space", `%USERPROFILE%\AppData\Roaming\My App\mcp.json`, `C:\Users\Alice Smith\AppData\Roaming\My App\mcp.json`, "windows", `"C:\Users\Alice Smith\AppData\Roaming\My App\mcp.json"`},
		{"windows dollar", `%USERPROFILE%\$app\mcp.json`, `C:\Users\Alice\$app\mcp.json`, "windows", `'C:\Users\Alice\$app\mcp.json'`},
	}
	for _, tc := range cases {
		if got := quoteHomeShellArgForOS(tc.shortPath, tc.fullPath, tc.goos); got != tc.want {
			t.Errorf("%s: quoteHomeShellArgForOS = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestScanHomeBehavioralInvariants(t *testing.T) {
	const leakedAWS = "AKIA4X7Q2W3K7MNDZBXP"

	// 1. config.toml [scan].exclude must never leak CWD-dependently into --home,
	//    and mixed MCP configs (wrapped + leaked) must not show a contradictory
	//    "(1 protected by withhold)" badge, and metafied .zsh_history decodes cleanly.
	home := t.TempDir()
	state := t.TempDir()
	writeTestFile(t, filepath.Join(state, "config.toml"), "schema = 1\n\n[scan]\nexclude = [\".env\"]\n")
	writeTestFile(t, filepath.Join(home, ".env"), "AWS_ACCESS_KEY_ID="+leakedAWS+"\n")
	writeTestFile(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers":{"ok":{"command":"withhold","args":["mcp","run","ok"]},"leak":{"command":"node","env":{"AWS_ACCESS_KEY_ID":"`+leakedAWS+`"}}}}`+"\n")
	metafiedHist := append([]byte(": 1700000000:0;echo "), 0xF0, 0x9F, 0x83, 0xB4, 0xA5)
	metafiedHist = append(metafiedHist, []byte("\n: 1700000001:0;export AWS_ACCESS_KEY_ID="+leakedAWS+"\n")...)
	if err := os.WriteFile(filepath.Join(home, ".zsh_history"), metafiedHist, 0o600); err != nil {
		t.Fatal(err)
	}

	homeEnv := map[string]string{"HOME": home, "USERPROFILE": home}
	stdout, stderr, code := runBinaryInDir(t, home, homeEnv, "", "scan", "--home", "--dir", state)
	if code != 1 {
		t.Fatalf("scan --home from ~ with config exclude: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "~/.env") && !strings.Contains(stdout, ".env") {
		t.Fatalf("expected ~/.env to be scanned despite config.toml exclude, stdout=%q", stdout)
	}
	if !strings.Contains(stdout, ".zsh_history") {
		t.Fatalf("expected metafied .zsh_history finding, stdout=%q", stdout)
	}
	if strings.Contains(stdout, "protected by withhold") {
		t.Fatalf("mixed MCP file with findings must not claim protected badge, stdout=%q", stdout)
	}

	// 2. Incomplete scan (unreadable discovered file) must exit 2 and never
	//    mark the failing category as clean.
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return
	}
	incHome := t.TempDir()
	unreadable := filepath.Join(incHome, ".zshrc")
	writeTestFile(t, unreadable, "export FOO=bar\n")
	if err := os.Chmod(unreadable, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })
	if f, err := os.Open(unreadable); err == nil {
		_ = f.Close()
		t.Skip("filesystem ignored chmod 000")
	}
	incEnv := map[string]string{"HOME": incHome, "USERPROFILE": incHome}
	stdout, stderr, code = runBinaryInDir(t, t.TempDir(), incEnv, "", "scan", "--home", "--dir", state)
	if code != 2 {
		t.Fatalf("incomplete scan --home: code=%d want 2; stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout, "Shell profiles") && strings.Contains(stdout, "clean") {
		t.Fatalf("failed category must never be labeled clean: stdout=%q", stdout)
	}
	if !strings.Contains(stdout, "1 error") || !strings.Contains(stdout, "Scan incomplete") {
		t.Fatalf("expected error count and incomplete summary, got stdout=%q", stdout)
	}
}

func TestScanBareDevNullAndUnreadableDir(t *testing.T) {
	const leakedAWS = "AKIA4X7Q2W3K7MNDZBXP"
	state := t.TempDir()
	work := t.TempDir()
	writeTestFile(t, filepath.Join(work, "leak.txt"), "aws_key = \""+leakedAWS+"\"\n")
	t.Chdir(work)

	origTerm := scanIsTerminal
	scanIsTerminal = func(*os.File) bool { return false }
	defer func() { scanIsTerminal = origTerm }()

	runScan := func(stdin *os.File, args ...string) (string, string, int) {
		var out, errBuf bytes.Buffer
		code := scanCommand(&out, &errBuf, stdin, append([]string{"--dir", state}, args...), mapGetenv(nil))
		return out.String(), errBuf.String(), code
	}

	// /dev/null is a character device, so bare scan defaults to "." instead of
	// reading zero bytes from stdin.
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	stdout, stderr, code := runScan(devNull)
	if code != 1 || !strings.Contains(stdout, "leak.txt") || !strings.Contains(stdout, "aws-access-token") || strings.Contains(stdout+stderr, leakedAWS) {
		t.Fatalf("bare /dev/null scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Piped stdin still reads stdin for bare scan.
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.WriteString("token = \"" + leakedAWS + "\"\n"); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	stdout, stderr, code = runScan(reader)
	_ = reader.Close()
	if code != 1 || !strings.Contains(stdout, "<stdin>") || strings.Contains(stdout, "leak.txt") || strings.Contains(stdout+stderr, leakedAWS) {
		t.Fatalf("bare pipe scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Redirected regular stdin still reads stdin for bare scan.
	redirected := filepath.Join(t.TempDir(), "input.txt")
	writeTestFile(t, redirected, "token = \""+leakedAWS+"\"\n")
	input, err := os.Open(redirected)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runScan(input)
	_ = input.Close()
	if code != 1 || !strings.Contains(stdout, "<stdin>") || strings.Contains(stdout, "leak.txt") || strings.Contains(stdout+stderr, leakedAWS) {
		t.Fatalf("bare regular stdin scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Explicit "-" always reads stdin regardless of file mode.
	emptyDevNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer emptyDevNull.Close()
	stdout, stderr, code = runScan(emptyDevNull, "-")
	if code != 0 || !strings.Contains(stdout, "Clean") {
		t.Fatalf("explicit dash with /dev/null: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	if runtime.GOOS == "windows" {
		return
	}
	locked := filepath.Join(work, "locked")
	if err := os.MkdirAll(filepath.Join(locked, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(locked, "sub", "secret.txt"), "token = \""+leakedAWS+"\"\n")
	if err := os.Chmod(locked, 0000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(locked, 0700) }()
	if probe, probeErr := os.Open(locked); probeErr == nil {
		_ = probe.Close()
		t.Skip("directory permissions do not restrict access")
	}
	stdout, stderr, code = runScan(emptyDevNull, locked)
	if code != 2 || !strings.Contains(stderr, "permission denied") || !strings.Contains(stderr, "locked") {
		t.Fatalf("unreadable directory scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestScanMissingPathSingleDiagnostic(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := map[string]string{"WITHHOLD_DIR": t.TempDir()}
	stdout, stderr, code := runBinaryInDir(t, dir, env, "", "scan", "missing.txt")
	if code != 2 {
		t.Fatalf("missing scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	prefix := "withhold: missing.txt: "
	if len(lines) != 1 || !strings.HasPrefix(lines[0], prefix) || len(lines[0]) == len(prefix) || strings.Contains(stderr, "read-error") {
		t.Fatalf("missing scan diagnostics = %q, want one OS detail line", stderr)
	}
	if !strings.Contains(stdout, "Scan incomplete") {
		t.Fatalf("missing scan stdout = %q", stdout)
	}
}

func TestScanConfigErrorExitCodes(t *testing.T) {
	t.Parallel()
	work := t.TempDir()
	env := map[string]string{"WITHHOLD_DIR": t.TempDir()}
	writeTestFile(t, filepath.Join(work, "clean.txt"), "hello world\n")

	badConfig := filepath.Join(t.TempDir(), "bad.toml")
	writeTestFile(t, badConfig, "schema = 1\nunknown = \"value\"\n")
	_, stderr, code := runBinaryInDir(t, work, env, "", "scan", "--config", badConfig, "clean.txt")
	if code != 2 {
		t.Fatalf("invalid explicit config: code=%d stderr=%q", code, stderr)
	}

	missingConfig := filepath.Join(t.TempDir(), "missing.toml")
	_, stderr, code = runBinaryInDir(t, work, env, "", "scan", "--config", missingConfig, "clean.txt")
	if code != 2 {
		t.Fatalf("missing explicit config: code=%d stderr=%q", code, stderr)
	}

	// Invalid base config is still rejected when a flag overrides it.
	badEnv := map[string]string{"WITHHOLD_DIR": t.TempDir(), "WITHHOLD_CONFIDENCE": "bogus"}
	_, stderr, code = runBinaryInDir(t, work, badEnv, "", "scan", "--confidence", "high", "clean.txt")
	if code != 2 {
		t.Fatalf("invalid env config with flag override: code=%d stderr=%q", code, stderr)
	}

	// Invalid flag values are rejected.
	_, stderr, code = runBinaryInDir(t, work, env, "", "scan", "--confidence", "bogus", "clean.txt")
	if code != 2 {
		t.Fatalf("invalid flag confidence: code=%d stderr=%q", code, stderr)
	}

	// Invalid config path flags are rejected.
	_, stderr, code = runBinaryInDir(t, work, env, "", "scan", "--config", "", "clean.txt")
	if code != 2 {
		t.Fatalf("empty config flag: code=%d stderr=%q", code, stderr)
	}

	goodConfig := filepath.Join(t.TempDir(), "config.toml")
	writeTestFile(t, goodConfig, "schema = 1\n\n[scan]\nconfidence = \"high\"\n")
	_, stderr, code = runBinaryInDir(t, work, env, "", "scan", "--config", goodConfig, "clean.txt")
	if code != 0 || stderr != "" {
		t.Fatalf("valid explicit config scan: code=%d stderr=%q", code, stderr)
	}
}

func TestConfidenceAnyAndOffClearConfiguredMinimum(t *testing.T) {
	t.Parallel()
	configDir := t.TempDir()
	writeTestFile(t, filepath.Join(configDir, "config.toml"), "schema = 1\n\n[scan]\nconfidence = \"high\"\n")
	work := t.TempDir()
	const lowConfidenceSecret = "Zf3D0LXCM3EIMbgJpUNnkRtOfOueHznB"
	writeTestFile(t, filepath.Join(work, "low.txt"), "api_key = \""+lowConfidenceSecret+"\"\n")

	// Configured high confidence hides the generic API key.
	if stdout, stderr, code := runBinaryInDir(t, work, nil, "", "scan", "--dir", configDir, "low.txt"); code != 0 {
		t.Fatalf("baseline high confidence scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
		args []string
	}{
		{name: "env any", env: map[string]string{"WITHHOLD_CONFIDENCE": "any"}, args: []string{"scan", "--dir", configDir, "low.txt"}},
		{name: "flag any", args: []string{"scan", "--dir", configDir, "--confidence", "any", "low.txt"}},
		{name: "env off", env: map[string]string{"WITHHOLD_CONFIDENCE": "off"}, args: []string{"scan", "--dir", configDir, "low.txt"}},
		{name: "flag off", args: []string{"scan", "--dir", configDir, "--confidence", "off", "low.txt"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, code := runBinaryInDir(t, work, tc.env, "", tc.args...)
			if code != 1 || !strings.Contains(stdout, "generic-api-key") || strings.Contains(stdout+stderr, lowConfidenceSecret) {
				t.Fatalf("confidence clear scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
		})
	}
}
