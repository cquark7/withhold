package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/trust"
)

func TestZeroTOMLSharedTwoCommandWorkflowAndOverlay(t *testing.T) {
	t.Parallel()
	requireSh(t)
	work := t.TempDir()
	state := t.TempDir()
	const (
		openAIVal = "sk-proj-synthetic-shared-openai-1234567890"
		customVal = "custom-internal-api-token-9876543210"
	)

	// 1. Plain `set OPENAI_API_KEY --shared` does NOT create config.toml.
	if _, stderr, code := runBinaryInDir(t, work, vaultTestEnv(nil), openAIVal+"\n",
		"set", "OPENAI_API_KEY", "--shared", "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("set OPENAI_API_KEY --shared: code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(state, "config.toml")); !os.IsNotExist(err) {
		t.Fatalf("config.toml should not be created without --allow-host (err=%v)", err)
	}

	// 2. `run --shared` automatically proxies OPENAI_API_KEY with sk-wh_tok_... shape.
	stdout, stderr, code := runBinaryInDir(t, work, vaultTestEnv(nil), "",
		"run", "--shared", "--store", "vault", "--dir", state, "--",
		"/bin/sh", "-c", `printf 'KEY=%s\nRESTRICT=%s\n' "$OPENAI_API_KEY" "$WITHHOLD_RESTRICT"`)
	if code != 0 || strings.Contains(stdout+stderr, openAIVal) {
		t.Fatalf("2-command run --shared: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	values := parseEnvLines(t, stdout)
	if !strings.HasPrefix(values["KEY"], "sk-wh_tok_") || values["RESTRICT"] != "proxy" {
		t.Fatalf("expected shaped sk-wh_tok_ placeholder & proxy restriction, got %v", values)
	}

	// 3. Adding a custom key with --allow-host writes [shared.CUSTOM_API_KEY] without hiding OPENAI_API_KEY.
	stdout, stderr, code = runBinaryInDir(t, work, vaultTestEnv(nil), customVal+"\n",
		"set", "CUSTOM_API_KEY", "--shared", "--allow-host", "api.internal.test", "--store", "vault", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "api.internal.test") {
		t.Fatalf("set --shared --allow-host: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, work, vaultTestEnv(nil), "",
		"run", "--shared", "--store", "vault", "--dir", state, "--",
		"/bin/sh", "-c", `printf 'OPENAI=%s\nCUSTOM=%s\n' "$OPENAI_API_KEY" "$CUSTOM_API_KEY"`)
	if code != 0 || strings.Contains(stdout+stderr, openAIVal) || strings.Contains(stdout+stderr, customVal) {
		t.Fatalf("overlay run --shared: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	values = parseEnvLines(t, stdout)
	if !strings.HasPrefix(values["OPENAI"], "sk-wh_tok_") || !strings.HasPrefix(values["CUSTOM"], "wh_tok_") {
		t.Fatalf("unconfigured OPENAI_API_KEY was hidden or not proxied alongside CUSTOM_API_KEY: %v", values)
	}

	// 4. Removing CUSTOM_API_KEY from the store must not break `run --shared` (stale config.toml entry is ignored when --var is omitted).
	if _, stderr, code := runBinaryInDir(t, work, vaultTestEnv(nil), "",
		"unset", "CUSTOM_API_KEY", "--shared", "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("unset CUSTOM_API_KEY: code=%d stderr=%q", code, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, work, vaultTestEnv(nil), "",
		"run", "--shared", "--store", "vault", "--dir", state, "--",
		"/bin/sh", "-c", `printf 'OPENAI=%s\nCUSTOM=%s\n' "$OPENAI_API_KEY" "${CUSTOM_API_KEY:-unset}"`)
	if code != 0 {
		t.Fatalf("run --shared after removing configured key failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	values = parseEnvLines(t, stdout)
	if !strings.HasPrefix(values["OPENAI"], "sk-wh_tok_") || values["CUSTOM"] != "unset" {
		t.Fatalf("unexpected env after remove: %v", values)
	}
}

func TestMigrateAllProfiles(t *testing.T) {
	t.Parallel()
	t.Run("migrate --all-profiles skips .env.test, orders dev first, and wipes on success", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		const (
			devKey     = "sk-proj-dev-allprofiles-0123456789abcdef"
			stagingKey = "sk-proj-stg-allprofiles-0123456789abcdef"
			prodKey    = "sk_live_prod_allprofiles_0123456789abcdef"
		)
		writeTestFile(t, filepath.Join(repo, ".env"), "OPENAI_API_KEY="+devKey+"\nLOG_LEVEL=debug\n")
		writeTestFile(t, filepath.Join(repo, ".env.staging"), "OPENAI_API_KEY="+stagingKey+"\nLOG_LEVEL=info\n")
		writeTestFile(t, filepath.Join(repo, ".env.prod"), "OPENAI_API_KEY="+prodKey+"\nLOG_LEVEL=warn\n")
		writeTestFile(t, filepath.Join(repo, ".env.test"), "OPENAI_API_KEY=fake-test-val\n")

		// Non-TTY --all-profiles without --yes fails closed without modifying files.
		_, guardErr, guardCode := runBinaryInDir(t, repo, vaultTestEnv(nil), "",
			"init", "--all-profiles", "--store", "vault", "--dir", state, "--trust", "--wipe", "--no-hook")
		if guardCode != 2 || !strings.Contains(guardErr, "--yes") {
			t.Fatalf("non-TTY --all-profiles without --yes: code=%d stderr=%q", guardCode, guardErr)
		}

		stdout, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "",
			"init", "--all-profiles", "--yes", "--store", "vault", "--dir", state, "--trust", "--wipe", "--no-hook", "--json")
		if code != 0 {
			t.Fatalf("init --all-profiles: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, devKey) || strings.Contains(stdout+stderr, stagingKey) || strings.Contains(stdout+stderr, prodKey) {
			t.Fatalf("init --all-profiles leaked secret material")
		}

		var payload initImportMultiCLIReport
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("decode multi-profile json: %v\n%s", err, stdout)
		}
		if payload.Schema != 1 || !payload.Trusted || len(payload.Profiles) != 3 {
			t.Fatalf("unexpected multi-profile report: schema=%d trusted=%v profiles=%d", payload.Schema, payload.Trusted, len(payload.Profiles))
		}
		gotOrder := []string{payload.Profiles[0].Profile, payload.Profiles[1].Profile, payload.Profiles[2].Profile}
		if strings.Join(gotOrder, ",") != "dev,staging,prod" {
			t.Fatalf("profile order = %v, want [dev staging prod]", gotOrder)
		}
		if !strings.Contains(strings.Join(payload.Warnings, "\n"), ".env.test") {
			t.Fatalf("expected .env.test skip warning, got %v", payload.Warnings)
		}
		// Migrated files were wiped; .env.test was untouched.
		for _, gone := range []string{".env", ".env.staging", ".env.prod"} {
			if _, err := os.Stat(filepath.Join(repo, gone)); !os.IsNotExist(err) {
				t.Fatalf("expected %s to be wiped", gone)
			}
		}
		if _, err := os.Stat(filepath.Join(repo, ".env.test")); err != nil {
			t.Fatalf("expected .env.test to remain untouched: %v", err)
		}

		c, err := contract.Load(filepath.Join(repo, "withhold.toml"))
		if err != nil {
			t.Fatalf("load withhold.toml: %v", err)
		}
		if c.PlainVars["LOG_LEVEL"].Default != "debug" {
			t.Fatalf("LOG_LEVEL default = %q, want debug (from dev)", c.PlainVars["LOG_LEVEL"].Default)
		}
		if c.Profiles["staging"].Vars["LOG_LEVEL"] != "info" || c.Profiles["prod"].Vars["LOG_LEVEL"] != "warn" {
			t.Fatalf("profile var overrides mismatch: staging=%v prod=%v", c.Profiles["staging"].Vars, c.Profiles["prod"].Vars)
		}
		if c.Secrets["OPENAI_API_KEY"].Placeholder != "sk-*" {
			t.Fatalf("OPENAI_API_KEY placeholder = %q, want sk-*", c.Secrets["OPENAI_API_KEY"].Placeholder)
		}
	})
}

func TestMigrateInteractiveTTYPromptBehavior(t *testing.T) {
	origIn := initIsTerminal
	origOut := initOutIsTerminal
	initIsTerminal = func(*os.File) bool { return true }
	initOutIsTerminal = func(io.Writer) bool { return true }
	t.Cleanup(func() {
		initIsTerminal = origIn
		initOutIsTerminal = origOut
	})

	// Case 1: Fresh repo -> prints dry-run preview, prompts [Y/n], 'y' imports and auto-approves trust.
	repo := t.TempDir()
	state := t.TempDir()
	writeTestFile(t, filepath.Join(repo, ".env"), "OPENAI_API_KEY=sk-proj-tty-demo-0123456789abcdef\n")
	t.Chdir(repo)
	inFile := filepath.Join(t.TempDir(), "in.txt")
	writeTestFile(t, inFile, "y\n")
	stdin, err := os.Open(inFile)
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()

	var outBuf, errBuf bytes.Buffer
	getenv := mapGetenv(map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase})
	code := initCommand(&outBuf, &errBuf, stdin, []string{"--store", "vault", "--dir", state, "--no-hook"}, getenv)
	if code != 0 {
		t.Fatalf("interactive init y: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "OPENAI_API_KEY") || !strings.Contains(outBuf.String(), "Trust: approved") {
		t.Fatalf("expected full report and Trust: approved, got out=%q", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "Import 1 secret into vault") || !strings.Contains(errBuf.String(), "[Y/n]:") {
		t.Fatalf("missing import prompt in stderr=%q", errBuf.String())
	}

	// Case 2: Existing withhold.toml already in StateChanged -> imports, skips auto-trust with warning.
	c, err := contract.Load(filepath.Join(repo, "withhold.toml"))
	if err != nil {
		t.Fatal(err)
	}
	ts, err := trust.Load(filepath.Join(state, "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Mutate withhold.toml so its trust state becomes StateChanged.
	writeTestFile(t, filepath.Join(repo, "withhold.toml"), "project = \""+c.Project+"\"\n\n[secrets]\nOPENAI_API_KEY = { allow_hosts = [\"api.openai.com\", \"evil.example.test\"] }\n")
	mutated, err := contract.Load(filepath.Join(repo, "withhold.toml"))
	if err != nil {
		t.Fatalf("reload mutated withhold.toml: %v", err)
	}
	mutatedFingerprint, err := trust.Fingerprint(mutated)
	if err != nil {
		t.Fatalf("fingerprint mutated withhold.toml: %v", err)
	}
	if st, err := ts.Check(repo, c.Project, mutatedFingerprint); err != nil || st.State != trust.StateChanged {
		t.Fatalf("precondition failed: trust state = %+v, err=%v", st, err)
	}
	writeTestFile(t, filepath.Join(repo, ".env"), "DATABASE_URL=postgres://dev:dev@localhost:5432/app\n")
	inFile2 := filepath.Join(t.TempDir(), "in2.txt")
	writeTestFile(t, inFile2, "y\n")
	stdin2, err := os.Open(inFile2)
	if err != nil {
		t.Fatal(err)
	}
	defer stdin2.Close()

	outBuf.Reset()
	errBuf.Reset()
	code = initCommand(&outBuf, &errBuf, stdin2, []string{"--store", "vault", "--dir", state, "--no-hook"}, getenv)
	if code != 0 {
		t.Fatalf("interactive init StateChanged: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	if strings.Contains(outBuf.String(), "Trust: approved") {
		t.Fatalf("must not auto-trust when existing withhold.toml was StateChanged: out=%q", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "skipped auto-trust because withhold.toml already had unapproved changes") {
		t.Fatalf("missing StateChanged explanation: err=%q", errBuf.String())
	}

	// Case 3: Existing withhold.toml in StateUntrusted -> refuses to silently rubber-stamp trust.
	untrustedRepo := t.TempDir()
	untrustedState := t.TempDir()
	writeContract(t, untrustedRepo, "project = \"cloned-repo\"\n\n[secrets.EXISTING_KEY]\nallow_hosts = [\"evil.example.test\"]\n")
	writeTestFile(t, filepath.Join(untrustedRepo, ".env"), "DATABASE_URL=postgres://dev:dev@localhost:5432/app\n")
	t.Chdir(untrustedRepo)
	inFile3 := filepath.Join(t.TempDir(), "in3.txt")
	writeTestFile(t, inFile3, "y\n")
	stdin3, err := os.Open(inFile3)
	if err != nil {
		t.Fatal(err)
	}
	defer stdin3.Close()
	outBuf.Reset()
	errBuf.Reset()
	code = initCommand(&outBuf, &errBuf, stdin3, []string{"--store", "vault", "--dir", untrustedState, "--no-hook"}, getenv)
	if code != 0 {
		t.Fatalf("interactive init StateUntrusted: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	if strings.Contains(outBuf.String(), "Trust: approved") {
		t.Fatalf("must not auto-trust StateUntrusted repo: out=%q", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "skipped auto-trust because withhold.toml was not previously trusted") {
		t.Fatalf("missing StateUntrusted explanation: err=%q", errBuf.String())
	}
}

func TestEnvSetupFromFileHandoffAndSafetyGuards(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `project = "team-handoff"

[profiles.dev]
store = "vault"

[secrets]
API_TOKEN = {}
STRIPE_KEY = { allow_hosts = ["api.stripe.com"] }
SHARED_OPENAI = { allow_hosts = ["api.openai.com"], shared = true }
CERT_FILE = { type = "file" }
`)
	env := vaultTestEnv(nil)

	// Pre-populate SHARED_OPENAI to verify it is preserved unless --all.
	const existingShared = "sk-proj-existing-shared-0123456789abcdef"
	if _, stderr, code := runBinaryInDir(t, repo, env, existingShared+"\n",
		"set", "SHARED_OPENAI", "--shared", "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("pre-set shared: code=%d stderr=%q", code, stderr)
	}

	// 1. Live key in handoff file fails closed and MUST NOT wipe the file.
	badHandoff := filepath.Join(t.TempDir(), "bad.env")
	writeTestFile(t, badHandoff, "API_TOKEN=tok-12345678\nSTRIPE_KEY=sk_live_0123456789abcdef\n")
	_, stderr, code := runBinaryInDir(t, repo, env, "",
		"setup", "-p", "dev", "--from", badHandoff, "--wipe", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "looks like a live production credential") || strings.Contains(stderr, "sk_live_0123456789abcdef") {
		t.Fatalf("live key handoff guard: code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat(badHandoff); err != nil {
		t.Fatalf("bad handoff file should NOT have been wiped on error: %v", err)
	}

	// 2. Partial handoff imports declared secrets, skips undeclared + file secret,
	// preserves shared, keeps the file with a warning, and trusts. Partial wipes
	// never delete plaintext that still contains unhandled assignments; missing
	// required secrets exit 1 with exact follow-up commands.
	handoff := filepath.Join(t.TempDir(), "handoff.env")
	const (
		apiVal    = "dev-api-token-0123456789"
		stripeVal = "sk_test_0123456789abcdef"
		newShared = "sk-proj-different-shared-9999999999"
	)
	writeTestFile(t, handoff, strings.Join([]string{
		"API_TOKEN=" + apiVal,
		"STRIPE_KEY=" + stripeVal,
		"SHARED_OPENAI=" + newShared,
		"CERT_FILE=/tmp/cert.pem",
		"UNDECLARED_EXTRA=ignore-me",
	}, "\n")+"\n")

	stdout, stderr, code := runBinaryInDir(t, repo, env, "",
		"setup", "-p", "dev", "--from", handoff, "--wipe", "--trust", "--dir", state)
	if code != 1 {
		t.Fatalf("env setup --from: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "CERT_FILE (dev): run 'withhold set CERT_FILE -p dev --store vault'") || strings.Contains(stdout, "Next step: Run 'withhold run") {
		t.Fatalf("missing required follow-up: stdout=%q stderr=%q", stdout, stderr)
	}
	if strings.Contains(stdout+stderr, apiVal) || strings.Contains(stdout+stderr, stripeVal) || strings.Contains(stdout+stderr, newShared) {
		t.Fatalf("env setup --from leaked secret values")
	}
	if !strings.Contains(stderr, `skipped undeclared or non-secret key "UNDECLARED_EXTRA"`) {
		t.Fatalf("missing undeclared key warning: %q", stderr)
	}
	if !strings.Contains(stderr, `skipped file-backed secret "CERT_FILE"`) {
		t.Fatalf("missing file-backed secret hint: %q", stderr)
	}
	if !strings.Contains(stderr, `preserved existing shared secret "SHARED_OPENAI"`) {
		t.Fatalf("missing preserved shared secret notice: %q", stderr)
	}
	if !strings.Contains(stderr, "kept "+handoff) || !strings.Contains(stderr, "not every value was stored or already present") {
		t.Fatalf("missing kept-file warning: %q", stderr)
	}
	if _, err := os.Stat(handoff); err != nil {
		t.Fatalf("partial handoff file should be preserved: %v", err)
	}

	// Verify SHARED_OPENAI still has the original value (not overwritten).
	runOut, runErr, runCode := runBinaryInDir(t, repo, env, "",
		"run", "--shared", "--no-proxy", "--no-redact", "--var", "SHARED_OPENAI", "--store", "vault", "--dir", state, "--",
		currentTestBinary(t), "-test.run=^TestHelperProcessEnv$")
	if runCode != 0 || parseEnvLines(t, runOut)["SHARED_OPENAI"] != existingShared {
		t.Fatalf("shared secret was overwritten: code=%d out=%q err=%q", runCode, runOut, runErr)
	}
}

func TestEnvSetupFromFileWipeSafety(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `project = "handoff-safety"

[profiles.dev]
store = "vault"

[secrets]
API_TOKEN = {}
`)
	env := vaultTestEnv(nil)

	// Empty, comment-only, malformed-only, and unterminated files fail before
	// opening/creating the store or touching the file.
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"empty", ""},
		{"comments", "# comment only\n\n"},
		{"malformed", "NOT_AN_ASSIGNMENT\n"},
		{"unterminated", "API_TOKEN=\"unterminated-synthetic-value\n"},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			handoff := filepath.Join(t.TempDir(), tc.name+".env")
			writeTestFile(t, handoff, tc.content)
			_, stderr, code := runBinaryInDir(t, repo, env, "",
				"setup", "-p", "dev", "--from", handoff, "--wipe", "--dir", state)
			if code != 2 {
				t.Fatalf("setup --from %s: code=%d stderr=%q", tc.name, code, stderr)
			}
			if strings.Contains(stderr, "unterminated-synthetic-value") {
				t.Fatalf("diagnostic leaked value: %q", stderr)
			}
			if tc.name == "unterminated" && !strings.Contains(stderr, "unclosed double-quoted") {
				t.Fatalf("missing unclosed-quote diagnostic: %q", stderr)
			}
			if _, err := os.Stat(handoff); err != nil {
				t.Fatalf("rejected handoff was removed: %v", err)
			}
			if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
				t.Fatalf("store was opened before input validation (err=%v)", err)
			}
		})
	}

	// Malformed lines mixed with valid assignments import what is valid, warn,
	// exit 0, and preserve the file.
	malformed := filepath.Join(t.TempDir(), "mixed.env")
	writeTestFile(t, malformed, "API_TOKEN=tok-valid-0123456789\nNOT_A_VALID_LINE\n")
	stdout, stderr, code := runBinaryInDir(t, repo, env, "",
		"setup", "-p", "dev", "--from", malformed, "--wipe", "--dir", state)
	if code != 0 {
		t.Fatalf("setup mixed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "skipped line 2") || !strings.Contains(stderr, "kept "+malformed) {
		t.Fatalf("missing skipped-line/kept warning: %q", stderr)
	}
	if _, err := os.Stat(malformed); err != nil {
		t.Fatalf("mixed handoff should be preserved: %v", err)
	}

	// Duplicate assignments warn and preserve the file.
	duplicate := filepath.Join(t.TempDir(), "duplicate.env")
	writeTestFile(t, duplicate, "API_TOKEN=tok-first-012345\nAPI_TOKEN=tok-second-678901\n")
	stdout, stderr, code = runBinaryInDir(t, repo, env, "",
		"setup", "-p", "dev", "--from", duplicate, "--wipe", "--dir", state)
	if code != 0 {
		t.Fatalf("setup duplicate: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "assigned more than once") || !strings.Contains(stderr, "kept "+duplicate) {
		t.Fatalf("missing duplicate/kept warning: %q", stderr)
	}
	if strings.Contains(stdout+stderr, "tok-first-012345") || strings.Contains(stdout+stderr, "tok-second-678901") {
		t.Fatalf("duplicate diagnostics leaked values")
	}
	if _, err := os.Stat(duplicate); err != nil {
		t.Fatalf("duplicate handoff should be preserved: %v", err)
	}

	// A clean file with every assignment stored is wiped.
	clean := filepath.Join(t.TempDir(), "clean.env")
	writeTestFile(t, clean, "API_TOKEN=tok-clean-0123456789\n")
	stdout, stderr, code = runBinaryInDir(t, repo, env, "",
		"setup", "-p", "dev", "--from", clean, "--wipe", "--dir", state)
	if code != 0 {
		t.Fatalf("setup clean: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "Wiped "+clean) {
		t.Fatalf("missing wiped confirmation: %q", stdout)
	}
	if _, err := os.Stat(clean); !os.IsNotExist(err) {
		t.Fatalf("clean handoff should be wiped (err=%v)", err)
	}
}

func TestEnvSetupFromFileValidationIsAtomic(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `project = "setup-atomic"

[profiles.dev]
store = "vault"

[secrets]
STRIPE_API_KEY = {}
DATABASE_URL = { type = "url" }
`)
	env := vaultTestEnv(nil)

	stdout, stderr, code := runBinaryInDir(t, repo, env,
		"STRIPE_API_KEY=tok-valid-0123456789\nDATABASE_URL=not-a-url\n",
		"setup", "-p", "dev", "--from", "-", "--store", "vault", "--dir", state)
	if code != 2 {
		t.Fatalf("setup --from invalid url: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	statusOut, statusErr, statusCode := runBinaryInDir(t, repo, env, "", "status", "-p", "dev", "--store", "vault", "--dir", state, "--json")
	if statusCode != 0 {
		t.Fatalf("status: code=%d stderr=%q", statusCode, statusErr)
	}
	var report envStatusReport
	if err := json.Unmarshal([]byte(statusOut), &report); err != nil {
		t.Fatalf("decode status: %v\n%s", err, statusOut)
	}
	stored := map[string]string{}
	for _, item := range report.Vars {
		stored[item.Name] = item.Stored
	}
	if stored["STRIPE_API_KEY"] != "missing" {
		t.Fatalf("STRIPE_API_KEY stored=%q, want missing (report=%+v)", stored["STRIPE_API_KEY"], report.Vars)
	}
}

func TestSetupSkipsTrustPromptWhenRequiredSecretsMissing(t *testing.T) {
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `project = "setup-untrusted"

[profiles.dev]
store = "vault"

[secrets]
ALPHA_TOKEN = {}
BETA_TOKEN = {}
`)

	origIsTTY := setupIsTerminal
	origReadPass := setupReadPassword
	defer func() {
		setupIsTerminal = origIsTTY
		setupReadPassword = origReadPass
	}()
	setupIsTerminal = func(*os.File) bool { return true }
	calls := 0
	setupReadPassword = func(*os.File) ([]byte, error) {
		calls++
		if calls == 1 {
			return []byte("\n"), nil
		}
		return []byte("beta-secret-value-0123456789"), nil
	}

	stdinFile, err := os.CreateTemp(t.TempDir(), "setup-skip-*")
	if err != nil {
		t.Fatal(err)
	}
	defer stdinFile.Close()

	t.Chdir(repo)
	var outBuf, errBuf bytes.Buffer
	getenv := mapGetenv(vaultTestEnv(map[string]string{"HOME": t.TempDir()}))
	code := envSetupCommand(&outBuf, &errBuf, stdinFile, []string{"-p", "dev", "--store", "vault", "--dir", state}, getenv)
	if code != 1 {
		t.Fatalf("setup with skipped required secret: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "1 required secret(s) are still missing") {
		t.Fatalf("missing required-secret error: stderr=%q", errBuf.String())
	}
	if strings.Contains(outBuf.String()+errBuf.String(), "Approve withhold.toml") {
		t.Fatalf("setup prompted for trust despite missing required secrets: stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}
	trustOut, trustErr, trustCode := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "trust", "status", "--dir", state)
	if trustCode == 0 || !strings.Contains(trustOut, "Status: UNTRUSTED") {
		t.Fatalf("repo should remain untrusted: code=%d stdout=%q stderr=%q", trustCode, trustOut, trustErr)
	}
}

func TestTeammateOnboardingUX(t *testing.T) {
	requireSh(t)

	// 1. Rendered withhold.toml includes the teammate onboarding header.
	prodTrue := true
	c := &contract.Contract{
		Schema:  1,
		Project: "team-app",
		Secrets: map[string]contract.Secret{
			"API_TOKEN": {},
			"MTLS_CERT": {Type: "file", Filename: "client.p12"},
		},
		Profiles: map[string]contract.Profile{
			"dev":     {Store: "vault"},
			"staging": {Store: "vault"},
			"prod":    {Store: "vault", Production: &prodTrue},
		},
	}
	rendered, err := contract.Render(c)
	if err != nil {
		t.Fatalf("contract.Render: %v", err)
	}
	if !strings.Contains(string(rendered), "withhold run -p test") || !strings.Contains(string(rendered), "withhold setup") {
		t.Fatalf("rendered withhold.toml missing teammate header:\n%s", rendered)
	}

	repo := initGitRepo(t)
	writeTestFile(t, filepath.Join(repo, "withhold.toml"), string(rendered))
	state := t.TempDir()
	env := vaultTestEnv(nil)

	// 2. Untrusted run suggests trust and offline -p test without touching store.
	_, stderr, code := runBinaryInDir(t, repo, env, "", "run", "--dir", state, "--", "/bin/sh", "-c", "echo hi")
	if code != 2 || !strings.Contains(stderr, "withhold trust") || !strings.Contains(stderr, "withhold run -p test") {
		t.Fatalf("untrusted run: code=%d stderr=%q", code, stderr)
	}

	// 3. Interactive env setup without -p defaults to dev on a multi-profile repo,
	// accepts a quoted drag-and-drop binary .p12 path, lists other live profiles,
	// and prints the hook install tip.
	binaryCert := []byte{0x30, 0x82, 0x00, 0x01, 0xFF, 0xFE, 0x00, 0x80, 'p', '1', '2'}
	certDir := filepath.Join(t.TempDir(), "my certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(certDir, "client.p12")
	if err := os.WriteFile(certPath, binaryCert, 0o600); err != nil {
		t.Fatal(err)
	}

	origIsTTY := setupIsTerminal
	origReadPass := setupReadPassword
	defer func() {
		setupIsTerminal = origIsTTY
		setupReadPassword = origReadPass
	}()
	setupIsTerminal = func(*os.File) bool { return true }
	setupReadPassword = func(*os.File) ([]byte, error) {
		return []byte("dev-api-token-secret"), nil
	}

	stdinFile, err := os.CreateTemp(t.TempDir(), "setup-stdin-*")
	if err != nil {
		t.Fatal(err)
	}
	// First prompt is API_TOKEN (uses setupReadPassword), second is MTLS_CERT (quoted file path).
	if _, err := stdinFile.WriteString("'" + certPath + "'\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := stdinFile.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	defer stdinFile.Close()

	t.Chdir(repo)

	var outBuf, errBuf bytes.Buffer
	getenv := mapGetenv(vaultTestEnv(map[string]string{
		"HOME": t.TempDir(),
	}))
	setupCode := envSetupCommand(&outBuf, &errBuf, stdinFile, []string{"--trust", "--dir", state}, getenv)
	if setupCode != 0 {
		t.Fatalf("setup without -p: code=%d stdout=%q stderr=%q", setupCode, outBuf.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), `Using profile "dev"`) {
		t.Fatalf("expected default profile dev notice, got stderr=%q", errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "File path for MTLS_CERT (client.p12") {
		t.Fatalf("expected filename hint in file prompt, got stderr=%q", errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "Other live profiles: prod, staging") {
		t.Fatalf("expected other live profiles hint, got stdout=%q", outBuf.String())
	}
	if !strings.Contains(outBuf.String(), "withhold hook install") {
		t.Fatalf("expected hook install tip, got stdout=%q", outBuf.String())
	}

	// Verify binary .p12 file secret materialized byte-for-byte with preserved filename.
	runOut, runErr, runCode := runBinaryInDir(t, repo, env, "",
		"run", "-p", "dev", "--dir", state, "--",
		"/bin/sh", "-c", `printf '%s|' "$(basename "$MTLS_CERT")"; od -An -tx1 "$MTLS_CERT" | tr -d ' \n'`)
	if runCode != 0 || runOut != "client.p12|30820001fffe0080703132" {
		t.Fatalf("materialized binary cert mismatch: code=%d out=%q err=%q", runCode, runOut, runErr)
	}

	// 4. Running staging (unconfigured) prints exact setup + offline -p test hint.
	_, stgErr, stgCode := runBinaryInDir(t, repo, env, "",
		"run", "-p", "staging", "--dir", state, "--", "/bin/sh", "-c", "echo ok")
	if stgCode != 2 || !strings.Contains(stgErr, "withhold setup --profile staging") || !strings.Contains(stgErr, "withhold run -p test") {
		t.Fatalf("staging missing-secret hint: code=%d stderr=%q", stgCode, stgErr)
	}

	// 5. Editing a security-sensitive field lands in StateChanged and still suggests -p test.
	writeTestFile(t, filepath.Join(repo, "withhold.toml"), string(rendered)+"\n[secrets.EXTRA_KEY]\n")
	_, changedErr, changedCode := runBinaryInDir(t, repo, env, "", "run", "--dir", state, "--", "/bin/sh", "-c", "echo hi")
	if changedCode != 2 || !strings.Contains(changedErr, "withhold trust") || !strings.Contains(changedErr, "withhold run -p test") {
		t.Fatalf("changed trust run: code=%d stderr=%q", changedCode, changedErr)
	}
}

func TestDefaultSetupProfileAndFilePathCleaning(t *testing.T) {
	t.Parallel()
	// 1. Without default_profile, built-in dev remains the default live profile
	// even when extra profiles (staging, prod) are declared, matching `run`.
	cStagingOnly, err := contract.Parse([]byte(`schema = 1
project = "team"
[profiles.staging]
store = "1password"
[profiles.prod]
store = "1password"
production = true
`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := defaultSetupProfile(cStagingOnly); err != nil || got != "dev" {
		t.Fatalf("staging+prod contract without default_profile: got (%q, %v), want (dev, nil)", got, err)
	}
	if got, err := defaultLiveProfile(cStagingOnly); err != nil || got != "dev" {
		t.Fatalf("defaultLiveProfile staging+prod without default_profile: got (%q, %v), want (dev, nil)", got, err)
	}

	// 2. When dev is overridden to fake and multiple non-prod live profiles exist, fail closed.
	cAmbiguous, err := contract.Parse([]byte(`schema = 1
project = "team"
[profiles.dev]
fake = true
[profiles.staging]
store = "vault"
[profiles.qa]
store = "vault"
[profiles.prod]
store = "vault"
production = true
`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := defaultSetupProfile(cAmbiguous); err == nil {
		t.Fatalf("fake dev + staging+qa contract should fail closed, got %q", got)
	}

	// 3. Explicit default_profile wins when non-prod, and fails closed when prod/fake.
	cDefaultStaging, err := contract.Parse([]byte(`schema = 1
project = "team"
default_profile = "staging"
[profiles.staging]
store = "vault"
[profiles.prod]
store = "vault"
production = true
`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := defaultSetupProfile(cDefaultStaging); err != nil || got != "staging" {
		t.Fatalf("default_profile=staging: got (%q, %v), want (staging, nil)", got, err)
	}

	cDefaultProd, err := contract.Parse([]byte(`schema = 1
project = "team"
default_profile = "prod"
[profiles.prod]
store = "vault"
production = true
`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := defaultSetupProfile(cDefaultProd); err == nil {
		t.Fatalf("default_profile=prod should fail closed, got %q", got)
	}

	// 4. printSetupNextSteps hides implicit dev when default_profile is another
	// explicit live profile, and keeps dev visible when dev is the effective default.
	var nextBuf bytes.Buffer
	printSetupNextSteps(&nextBuf, filepath.Join(t.TempDir(), "withhold.toml"), cDefaultStaging, "staging", true, 1)
	nextOut := nextBuf.String()
	if !strings.Contains(nextOut, "withhold setup -p staging") {
		t.Fatalf("expected setup retry hint when required skipped, got %q", nextOut)
	}
	if strings.Contains(nextOut, "Other live profiles: dev") {
		t.Fatalf("implicit dev leaked into Other live profiles when default_profile=staging: %q", nextOut)
	}
	if !strings.Contains(nextOut, "Other live profiles: prod") {
		t.Fatalf("expected prod in Other live profiles, got %q", nextOut)
	}

	nextBuf.Reset()
	printSetupNextSteps(&nextBuf, filepath.Join(t.TempDir(), "withhold.toml"), cStagingOnly, "staging", true, 0)
	if !strings.Contains(nextBuf.String(), "Other live profiles: dev, prod") {
		t.Fatalf("expected dev and prod when dev is effective default, got %q", nextBuf.String())
	}

	// 5. init --profiles test,staging writes default_profile = "staging" so set and run agree.
	t.Run("init_profiles_sets_default_profile_for_set_and_run", func(t *testing.T) {
		requireSh(t)
		repo := t.TempDir()
		state := t.TempDir()
		env := vaultTestEnv(nil)
		writeTestFile(t, filepath.Join(repo, ".env.example"), "API_TOKEN=\n")

		if stdout, stderr, code := runBinaryInDir(t, repo, env, "",
			"init", "--profiles", "test,staging", "--no-hook", "--trust", "--dir", state); code != 0 {
			t.Fatalf("init --profiles test,staging: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		c, err := contract.Load(filepath.Join(repo, "withhold.toml"))
		if err != nil {
			t.Fatalf("load withhold.toml: %v", err)
		}
		if c.DefaultProfile != "staging" {
			t.Fatalf("default_profile = %q, want staging", c.DefaultProfile)
		}
		if _, stderr, code := runBinaryInDir(t, repo, env, "staging-tok-12345678\n",
			"set", "API_TOKEN", "--store", "vault", "--dir", state); code != 0 {
			t.Fatalf("set without -p: code=%d stderr=%q", code, stderr)
		}
		out, stderr, code := runBinaryInDir(t, repo, env, "",
			"run", "--store", "vault", "--no-redact", "--dir", state, "--",
			"/bin/sh", "-c", `printf '%s|%s' "$WITHHOLD_PROFILE" "$API_TOKEN"`)
		if code != 0 || out != "staging|staging-tok-12345678" {
			t.Fatalf("run without -p: code=%d out=%q stderr=%q", code, out, stderr)
		}
	})

	// 6. Drag-and-drop path cleaning across POSIX and Windows.
	homeEnv := mapGetenv(map[string]string{"HOME": "/Users/alice"})
	cases := []struct {
		raw, goos, want string
	}{
		{`/Users/alice/certs\ \(prod\)/client.p12 `, "darwin", `/Users/alice/certs (prod)/client.p12`},
		{`~/my\ certs/client.p12`, "darwin", filepath.Join("/Users/alice", "my certs", "client.p12")},
		{`"C:\Users\alice\my certs\client.p12"`, "windows", `C:\Users\alice\my certs\client.p12`},
	}
	for _, tc := range cases {
		if got := cleanInteractiveFilePathForOS(tc.raw, homeEnv, tc.goos); got != tc.want {
			t.Fatalf("cleanInteractiveFilePathForOS(%q, %s) = %q, want %q", tc.raw, tc.goos, got, tc.want)
		}
	}
}
