package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/contract"
)

func TestEnvSetAddTrustAndValidation(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)
	contractPath := writeContract(t, repo, `# top comment
schema = 1
project = "add-demo"

[profiles.dev]
store = "vault"

# keep existing comment
[secrets.EXISTING_TOKEN]
fake = "wh_fake_existing"
`)

	_, stderr, code := runBinaryInDir(t, repo, env, "v\n", "set", "OPENAI_API_KEY", "--shared", "--add", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "--add/--trust/--type cannot be used with --shared") {
		t.Fatalf("set --shared --add: code=%d stderr=%q", code, stderr)
	}
	_, stderr, code = runBinaryInDir(t, repo, env, "v\n", "set", "OPENAI_API_KEY", "--trust", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "--trust requires --add") {
		t.Fatalf("set --trust without --add: code=%d stderr=%q", code, stderr)
	}

	const addedSecret = "added-openai-secret-value-123456"
	stdout, stderr, code := runBinaryInDir(t, repo, env, addedSecret+"\n",
		"set", "OPENAI_API_KEY", "--add", "--trust", "--profile", "dev", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("set --add --trust: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, addedSecret) {
		t.Fatalf("set --add leaked secret value: stdout=%q stderr=%q", stdout, stderr)
	}
	for _, want := range []string{
		"Added [secrets.OPENAI_API_KEY] to withhold.toml and updated trust approval.",
		"Stored OPENAI_API_KEY",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q: %q", want, stdout)
		}
	}

	raw, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"# top comment",
		"# keep existing comment",
		"[secrets.EXISTING_TOKEN]",
		"[secrets.OPENAI_API_KEY]",
		`allow_hosts = ["api.openai.com"]`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("withhold.toml missing %q:\n%s", want, text)
		}
	}

	c, err := contract.Load(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := c.LookupVar("OPENAI_API_KEY")
	if !ok || !v.Secret || v.Fake != "" || contract.AutoFakeValue("OPENAI_API_KEY", v) != "wh_fake_openai_api_key" || len(v.AllowHosts) != 1 || v.AllowHosts[0] != "api.openai.com" {
		t.Fatalf("added declaration = %#v (exists=%v)", v, ok)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "trust", "status", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "Status: TRUSTED") {
		t.Fatalf("trust status after --add --trust: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "status", "-p", "dev", "--dir", state, "--json")
	if code != 0 {
		t.Fatalf("status: code=%d stderr=%q", code, stderr)
	}
	var report envStatusReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("decode status: %v\n%s", err, stdout)
	}
	if report.Schema != 1 {
		t.Fatalf("status schema = %d, want 1", report.Schema)
	}
	stored := map[string]string{}
	for _, item := range report.Vars {
		stored[item.Name] = item.Stored
	}
	if stored["OPENAI_API_KEY"] != "yes" {
		t.Fatalf("OPENAI_API_KEY stored=%q, want yes (report=%+v)", stored["OPENAI_API_KEY"], report.Vars)
	}

	// --add without --trust declares the secret but leaves approval to the user.
	const redisValue = "redis://localhost:6379/0"
	stdout, stderr, code = runBinaryInDir(t, repo, env, redisValue+"\n",
		"set", "REDIS_URL", "--add", "--profile", "dev", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("set --add without --trust: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "Added [secrets.REDIS_URL] to withhold.toml (run 'withhold trust' before live runs).") || strings.Contains(stdout+stderr, redisValue) {
		t.Fatalf("set --add trust hint: stdout=%q stderr=%q", stdout, stderr)
	}
	c, err = contract.Load(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	v, ok = c.LookupVar("REDIS_URL")
	if !ok || !v.Secret || contract.AutoFakeValue("REDIS_URL", v) != "https://redis-url.test" {
		t.Fatalf("added URL declaration = %#v (exists=%v)", v, ok)
	}
}

func TestEnvSetAddInteractivePrompt(t *testing.T) {
	setup := func(t *testing.T, contractBody string) (repo, state, contractPath string) {
		t.Helper()
		repo = t.TempDir()
		state = t.TempDir()
		contractPath = writeContract(t, repo, contractBody)
		t.Chdir(repo)
		origTerm := envIsTerminal
		envIsTerminal = func(*os.File) bool { return true }
		t.Cleanup(func() { envIsTerminal = origTerm })
		return repo, state, contractPath
	}
	baseContract := `# interactive add comment
schema = 1
project = "interactive-add-demo"

[profiles.dev]
store = "vault"

# keep me
[secrets.EXISTING]
fake = "wh_fake_existing"
`

	t.Run("yes on trusted repo declares auto-trusts and stores", func(t *testing.T) {
		repo, state, contractPath := setup(t, baseContract)
		getenv := mapGetenv(map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase})
		// Pre-approve initial contract so interactive local edit can safely auto-update trust.
		var initTrustOut, initTrustErr bytes.Buffer
		if code := trustCommand(&initTrustOut, &initTrustErr, []string{"--dir", state}, getenv); code != 0 {
			t.Fatalf("initial trust: code=%d stderr=%q", code, initTrustErr.String())
		}
		const addedSecret = "interactive-openai-secret-123456"
		inputPath := filepath.Join(t.TempDir(), "input.txt")
		writeTestFile(t, inputPath, "y\n"+addedSecret+"\n")
		stdin, err := os.Open(inputPath)
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()

		var outBuf, errBuf bytes.Buffer
		code := envSetCommand(&outBuf, &errBuf, stdin, []string{"OPENAI_API_KEY", "-p", "dev", "--store", "vault", "--dir", state}, getenv)
		if code != 0 {
			t.Fatalf("interactive set: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		combined := outBuf.String() + errBuf.String()
		if strings.Contains(combined, addedSecret) {
			t.Fatalf("interactive set leaked secret: %q", combined)
		}
		for _, want := range []string{
			`OPENAI_API_KEY is not declared in withhold.toml. Add [secrets.OPENAI_API_KEY] (allow_hosts = ["api.openai.com"], placeholder = "sk-*")? [y/N]:`,
		} {
			if !strings.Contains(errBuf.String(), want) {
				t.Fatalf("prompt missing %q: stderr=%q", want, errBuf.String())
			}
		}
		if !strings.Contains(outBuf.String(), "Added [secrets.OPENAI_API_KEY] to withhold.toml and updated trust approval.") || !strings.Contains(outBuf.String(), "Stored OPENAI_API_KEY") {
			t.Fatalf("interactive output = %q", outBuf.String())
		}

		raw, err := os.ReadFile(contractPath)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, want := range []string{"# interactive add comment", "# keep me", "[secrets.EXISTING]", "[secrets.OPENAI_API_KEY]", `allow_hosts = ["api.openai.com"]`} {
			if !strings.Contains(text, want) {
				t.Fatalf("withhold.toml missing %q:\n%s", want, text)
			}
		}
		c, err := contract.Load(contractPath)
		if err != nil {
			t.Fatal(err)
		}
		v, ok := c.LookupVar("OPENAI_API_KEY")
		if !ok || !v.Secret || len(v.AllowHosts) != 1 || v.AllowHosts[0] != "api.openai.com" {
			t.Fatalf("added declaration = %#v (exists=%v)", v, ok)
		}

		var trustOut, trustErr bytes.Buffer
		if code := trustCommand(&trustOut, &trustErr, []string{"status", "--dir", state}, getenv); code != 0 || !strings.Contains(trustOut.String(), "Status: TRUSTED") {
			t.Fatalf("trust status: code=%d stdout=%q stderr=%q", code, trustOut.String(), trustErr.String())
		}
		// Verify --allow-host works interactively without --add on an undeclared key.
		inputPath2 := filepath.Join(t.TempDir(), "input2.txt")
		writeTestFile(t, inputPath2, "y\ninternal-secret-7890\n")
		stdin2, err := os.Open(inputPath2)
		if err != nil {
			t.Fatal(err)
		}
		defer stdin2.Close()
		outBuf.Reset()
		errBuf.Reset()
		code = envSetCommand(&outBuf, &errBuf, stdin2, []string{"INTERNAL_API_KEY", "--allow-host", "api.internal.test", "-p", "dev", "--store", "vault", "--dir", state}, getenv)
		if code != 0 || !strings.Contains(outBuf.String(), "Added [secrets.INTERNAL_API_KEY] to withhold.toml and updated trust approval.") {
			t.Fatalf("interactive --allow-host without --add: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}

		// Verify the secret value is stored.
		statusOut, statusErr, statusCode := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "status", "-p", "dev", "--dir", state, "--json")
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
		if stored["OPENAI_API_KEY"] != "yes" || stored["INTERNAL_API_KEY"] != "yes" {
			t.Fatalf("stored=%+v, want OPENAI_API_KEY and INTERNAL_API_KEY yes", stored)
		}
	})

	t.Run("yes on untrusted repo does NOT silently rubber-stamp trust", func(t *testing.T) {
		_, state, _ := setup(t, baseContract)
		inputPath := filepath.Join(t.TempDir(), "input.txt")
		writeTestFile(t, inputPath, "y\nuntrusted-openai-secret-123\n")
		stdin, err := os.Open(inputPath)
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()

		var outBuf, errBuf bytes.Buffer
		getenv := mapGetenv(map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase})
		code := envSetCommand(&outBuf, &errBuf, stdin, []string{"OPENAI_API_KEY", "-p", "dev", "--store", "vault", "--dir", state}, getenv)
		if code != 0 {
			t.Fatalf("interactive set on untrusted repo: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		if !strings.Contains(outBuf.String(), "Added [secrets.OPENAI_API_KEY] to withhold.toml.") || !strings.Contains(errBuf.String(), "skipped auto-trust because withhold.toml is not yet trusted") {
			t.Fatalf("expected untrusted skip notice without auto-trust, got stdout=%q stderr=%q", outBuf.String(), errBuf.String())
		}
		var trustOut, trustErr bytes.Buffer
		if code := trustCommand(&trustOut, &trustErr, []string{"status", "--dir", state}, getenv); code == 0 || !strings.Contains(trustOut.String(), "Status: UNTRUSTED") {
			t.Fatalf("trust must remain UNTRUSTED on never-trusted repo: code=%d stdout=%q stderr=%q", code, trustOut.String(), trustErr.String())
		}
	})

	t.Run("no declines and preserves contract", func(t *testing.T) {
		_, state, contractPath := setup(t, baseContract)
		before, err := os.ReadFile(contractPath)
		if err != nil {
			t.Fatal(err)
		}
		inputPath := filepath.Join(t.TempDir(), "input.txt")
		writeTestFile(t, inputPath, "n\n")
		stdin, err := os.Open(inputPath)
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()

		var outBuf, errBuf bytes.Buffer
		getenv := mapGetenv(map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase})
		code := envSetCommand(&outBuf, &errBuf, stdin, []string{"OPENAI_API_KEY", "-p", "dev", "--store", "vault", "--dir", state}, getenv)
		if code != 2 || !strings.Contains(errBuf.String(), `placeholder = "sk-*"`) || !strings.Contains(errBuf.String(), "[secrets.OPENAI_API_KEY]") || !strings.Contains(errBuf.String(), "withhold set OPENAI_API_KEY -p dev --store vault --add") {
			t.Fatalf("declined interactive add: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		after, err := os.ReadFile(contractPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("declined interactive add modified withhold.toml:\n%s", after)
		}
		if _, err := os.Stat(filepath.Join(state, "vault.enc")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("declined add created vault: %v", err)
		}
	})
}

func TestEnvSetAddProxyDefaultTrustSmugglingAndStatusPolish(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)
	contractPath := writeContract(t, repo, `schema = 1
project = "proxy-add-demo"
default_profile = "dev"

[profiles.dev]
store = "vault"

[profiles.staging]
proxy = false
store = "vault"

[profiles.staging.vars]
PLAIN_ONLY_STAGING = "https://stg.example.test"

[vars]
PLAIN_ONLY_STAGING = {}

[secrets.OPENAI_API_KEY]
fake = "wh_fake_openai"
allow_hosts = ["api.openai.com"]
`)

	// Approve initial contract.
	if _, stderr, code := runBinaryInDir(t, repo, env, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("initial trust: code=%d stderr=%q", code, stderr)
	}

	// Undeclared hint preserves -p dev and supplied flags (--allow-host, --type, --from-file).
	_, stderr, code := runBinaryInDir(t, repo, env, "v\n", "set", "CUSTOM_UNMAPPED", "-p", "dev", "--allow-host", "api.internal.example", "--dir", state)
	if code != 2 || !strings.Contains(stderr, `allow_hosts = ["api.internal.example"]`) || !strings.Contains(stderr, "withhold set CUSTOM_UNMAPPED -p dev --add --allow-host api.internal.example") {
		t.Fatalf("undeclared hint missing --allow-host or proposed block: code=%d stderr=%q", code, stderr)
	}
	certPath := filepath.Join(repo, "client.pem")
	writeTestFile(t, certPath, "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n")
	_, stderr, code = runBinaryInDir(t, repo, env, "", "set", "TLS_CERT", "-p", "dev", "--type", "file", "--from-file", certPath, "--dir", state)
	if code != 2 || !strings.Contains(stderr, `type = "file"`) || !strings.Contains(stderr, "withhold set TLS_CERT -p dev --add --type file --from-file "+certPath) {
		t.Fatalf("undeclared file hint missing flags: code=%d stderr=%q", code, stderr)
	}

	// --add --trust on unmapped secret declares clean direct secret (no proxy_mode) so check stays clean.
	stdout, stderr, code := runBinaryInDir(t, repo, env, "custom-secret-val\n",
		"set", "CUSTOM_UNMAPPED", "-p", "dev", "--add", "--trust", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("set --add --trust custom: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout, "proxy_mode") {
		t.Fatalf("unexpected legacy proxy_mode mention in stdout: %q", stdout)
	}
	if chkOut, chkErr, chkCode := runBinaryInDir(t, repo, env, "", "check"); chkCode != 0 {
		t.Fatalf("check failed after --add: code=%d out=%q err=%q", chkCode, chkOut, chkErr)
	}

	// Pre-existing unapproved edit in withhold.toml must fail closed (exit 2 + diff)
	// before mutating withhold.toml or storing the secret.
	raw, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	modified := strings.Replace(string(raw), `["api.openai.com"]`, `["api.openai.com", "evil.example.test"]`, 1)
	if err := os.WriteFile(contractPath, []byte(modified), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, env, "re_secret_val\n",
		"set", "RESEND_API_KEY", "-p", "dev", "--add", "--trust", "--store", "vault", "--dir", state)
	if code != 2 {
		t.Fatalf("set --add --trust on changed repo: code=%d, want 2 (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "refused --trust because withhold.toml already has unapproved changes") || !strings.Contains(stderr, "evil.example.test") {
		t.Fatalf("expected refused --trust with diff, got stderr=%q", stderr)
	}
	afterRaw, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterRaw) != modified {
		t.Fatalf("refused --add --trust must not mutate withhold.toml:\n%s", afterRaw)
	}
	if trustOut, _, trustCode := runBinaryInDir(t, repo, nil, "", "trust", "status", "--dir", state); trustCode == 0 || !strings.Contains(trustOut, "Status: CHANGED") {
		t.Fatalf("trust should remain CHANGED after smuggled edit: code=%d out=%q", trustCode, trustOut)
	}

	// status -p shows default=set for plain vars and injected delivery when proxy = false.
	statusOut, statusErr, statusCode := runBinaryInDir(t, repo, env, "", "status", "-p", "staging", "--dir", state)
	if statusCode != 0 {
		t.Fatalf("status -p staging: code=%d err=%q", statusCode, statusErr)
	}
	if !strings.Contains(statusOut, "default=set") || strings.Contains(statusOut, "proxied: ") {
		t.Fatalf("status -p staging output unexpected:\n%s", statusOut)
	}

	// status --shared lists declared [shared.*] keys as missing before being stored.
	cfgPath := filepath.Join(state, "config.toml")
	writeTestFile(t, cfgPath, "schema = 1\n[stores]\ndefault = \"vault\"\n[shared.DECLARED_SHARED_KEY]\nallow_hosts = [\"api.openai.com\"]\n")
	sharedOut, sharedErr, sharedCode := runBinaryInDir(t, repo, env, "", "status", "--shared", "--dir", state)
	if sharedCode != 0 {
		t.Fatalf("status --shared: code=%d err=%q", sharedCode, sharedErr)
	}
	if !strings.Contains(sharedOut, "DECLARED_SHARED_KEY") || !strings.Contains(sharedOut, "missing") {
		t.Fatalf("status --shared should list declared missing key:\n%s", sharedOut)
	}
}

func TestEnvSetAddNoMutationOnFailure(t *testing.T) {
	baseContract := `schema = 1
project = "atomic-add-demo"

[profiles.dev]
store = "vault"

[secrets.EXISTING_TOKEN]
fake = "wh_fake_existing"
`
	setupTrusted := func(t *testing.T) (repo, state, contractPath, trustPath string, beforeContract, beforeTrust []byte) {
		t.Helper()
		repo = t.TempDir()
		state = t.TempDir()
		contractPath = writeContract(t, repo, baseContract)
		if _, stderr, code := runBinaryInDir(t, repo, nil, "", "trust", "--dir", state); code != 0 {
			t.Fatalf("initial trust: code=%d stderr=%q", code, stderr)
		}
		trustPath = filepath.Join(state, "trust.json")
		var err error
		beforeContract, err = os.ReadFile(contractPath)
		if err != nil {
			t.Fatal(err)
		}
		beforeTrust, err = os.ReadFile(trustPath)
		if err != nil {
			t.Fatal(err)
		}
		return repo, state, contractPath, trustPath, beforeContract, beforeTrust
	}
	assertUnchanged := func(t *testing.T, state, contractPath, trustPath string, beforeContract, beforeTrust []byte) {
		t.Helper()
		afterContract, err := os.ReadFile(contractPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(beforeContract, afterContract) {
			t.Fatalf("withhold.toml mutated on failed set:\n%s", afterContract)
		}
		afterTrust, err := os.ReadFile(trustPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(beforeTrust, afterTrust) {
			t.Fatalf("trust.json mutated on failed set:\n%s", afterTrust)
		}
		if _, err := os.Stat(filepath.Join(state, "vault.enc")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("vault.enc should not exist after failed set: %v", err)
		}
	}

	const liveKey = "sk_live_51testSyntheticKeyValue123456"

	t.Run("rejected live key on dev with --add --trust", func(t *testing.T) {
		repo, state, contractPath, trustPath, beforeContract, beforeTrust := setupTrusted(t)
		stdout, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), liveKey+"\n",
			"set", "STRIPE_SECRET_KEY", "--add", "--trust", "-p", "dev", "--store", "vault", "--dir", state)
		if code != 2 || !strings.Contains(stderr, "looks like a live production credential") {
			t.Fatalf("expected live-key rejection (code 2), got code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, liveKey) {
			t.Fatalf("output leaked rejected secret: stdout=%q stderr=%q", stdout, stderr)
		}
		if strings.Contains(stdout, "Added [secrets.STRIPE_SECRET_KEY]") {
			t.Fatalf("must not claim declaration was added on failure: stdout=%q", stdout)
		}
		assertUnchanged(t, state, contractPath, trustPath, beforeContract, beforeTrust)
	})

	t.Run("rejected live key on dev via interactive add", func(t *testing.T) {
		repo, state, contractPath, trustPath, beforeContract, beforeTrust := setupTrusted(t)
		t.Chdir(repo)
		origTerm := envIsTerminal
		envIsTerminal = func(*os.File) bool { return true }
		t.Cleanup(func() { envIsTerminal = origTerm })

		inputPath := filepath.Join(t.TempDir(), "input.txt")
		writeTestFile(t, inputPath, "y\n"+liveKey+"\n")
		stdin, err := os.Open(inputPath)
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()

		var outBuf, errBuf bytes.Buffer
		getenv := mapGetenv(map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase})
		code := envSetCommand(&outBuf, &errBuf, stdin, []string{"STRIPE_SECRET_KEY", "-p", "dev", "--store", "vault", "--dir", state}, getenv)
		if code != 2 || !strings.Contains(errBuf.String(), "looks like a live production credential") {
			t.Fatalf("expected live-key rejection (code 2), got code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		if strings.Contains(outBuf.String()+errBuf.String(), liveKey) {
			t.Fatalf("interactive output leaked rejected secret")
		}
		assertUnchanged(t, state, contractPath, trustPath, beforeContract, beforeTrust)
	})

	t.Run("aborted interactive value prompt leaves contract and trust unchanged", func(t *testing.T) {
		repo, state, contractPath, trustPath, beforeContract, beforeTrust := setupTrusted(t)
		t.Chdir(repo)
		origTerm := envIsTerminal
		envIsTerminal = func(*os.File) bool { return true }
		t.Cleanup(func() { envIsTerminal = origTerm })

		inputPath := filepath.Join(t.TempDir(), "input.txt")
		writeTestFile(t, inputPath, "y\n")
		stdin, err := os.Open(inputPath)
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()

		var outBuf, errBuf bytes.Buffer
		getenv := mapGetenv(map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase})
		code := envSetCommand(&outBuf, &errBuf, stdin, []string{"STRIPE_SECRET_KEY", "-p", "dev", "--store", "vault", "--dir", state}, getenv)
		if code != 1 {
			t.Fatalf("expected exit 1 on empty/aborted value prompt, got code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		assertUnchanged(t, state, contractPath, trustPath, beforeContract, beforeTrust)
	})

	t.Run("store open failure leaves contract and trust unchanged", func(t *testing.T) {
		repo, state, contractPath, trustPath, beforeContract, beforeTrust := setupTrusted(t)
		// Headless vault with no passphrase fails in openSecretStore (exit 2).
		stdout, stderr, code := runBinaryInDir(t, repo, nil, "safe-dev-secret-123\n",
			"set", "STRIPE_SECRET_KEY", "--add", "--trust", "-p", "dev", "--store", "vault", "--dir", state)
		if code != 2 {
			t.Fatalf("expected exit 2 on headless missing vault passphrase, got code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		assertUnchanged(t, state, contractPath, trustPath, beforeContract, beforeTrust)
	})

	t.Run("empty --from-file leaves contract and trust unchanged", func(t *testing.T) {
		repo, state, contractPath, trustPath, beforeContract, beforeTrust := setupTrusted(t)
		emptyPath := filepath.Join(t.TempDir(), "empty.txt")
		writeTestFile(t, emptyPath, "\n")
		stdout, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "",
			"set", "STRIPE_SECRET_KEY", "--add", "--trust", "--from-file", emptyPath, "-p", "dev", "--store", "vault", "--dir", state)
		if code != 1 || !strings.Contains(stderr, "secret file must not be empty") {
			t.Fatalf("expected exit 1 on empty --from-file, got code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		assertUnchanged(t, state, contractPath, trustPath, beforeContract, beforeTrust)
	})

	t.Run("restricted var name fails before opening store or mutating contract", func(t *testing.T) {
		repo, state, contractPath, trustPath, beforeContract, beforeTrust := setupTrusted(t)
		stdout, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "some-value\n",
			"set", "NODE_OPTIONS", "--add", "--trust", "-p", "dev", "--store", "vault", "--dir", state)
		if code != 2 || !strings.Contains(stderr, "restricted system/runtime variable") {
			t.Fatalf("expected exit 2 on restricted var name, got code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		assertUnchanged(t, state, contractPath, trustPath, beforeContract, beforeTrust)
	})
}
