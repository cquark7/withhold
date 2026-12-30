package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnvStatusSharedWithoutContract(t *testing.T) {
	t.Parallel()
	work := t.TempDir()
	state := t.TempDir()
	writeTestFile(t, filepath.Join(state, "config.toml"), `schema = 1

[shared.OPENAI_API_KEY]
allow_hosts = ["gateway.openai.test"]

[shared.CUSTOM_TOKEN]
`)
	const (
		openAIValue    = "shared-openai-value-never-echoed-123"
		customValue    = "shared-custom-value-never-echoed-456"
		anthropicValue = "shared-anthropic-value-never-echoed-789"
	)
	for _, entry := range []struct {
		key, value string
	}{
		{"OPENAI_API_KEY", openAIValue},
		{"CUSTOM_TOKEN", customValue},
		{"ANTHROPIC_API_KEY", anthropicValue},
	} {
		args := []string{"set", entry.key, "--shared", "--store", "vault", "--dir", state}
		if _, stderr, code := runBinaryInDir(t, work, vaultTestEnv(nil), entry.value+"\n", args...); code != 0 {
			t.Fatalf("set shared %s: code=%d stderr=%q", entry.key, code, stderr)
		}
	}

	stdout, stderr, code := runBinaryInDir(t, work, vaultTestEnv(nil), "", "status", "--shared", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("env status --shared: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, want := range []string{
		"Namespace: _shared/default",
		"Store: vault",
		"ANTHROPIC_API_KEY",
		"proxied: api.anthropic.com",
		"CUSTOM_TOKEN",
		"injected",
		"OPENAI_API_KEY",
		"proxied: gateway.openai.test",
		"set",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("shared status missing %q:\n%s", want, stdout)
		}
	}
	if strings.Index(stdout, "ANTHROPIC_API_KEY") > strings.Index(stdout, "CUSTOM_TOKEN") || strings.Index(stdout, "CUSTOM_TOKEN") > strings.Index(stdout, "OPENAI_API_KEY") {
		t.Fatalf("shared status keys are not sorted:\n%s", stdout)
	}
	for _, leak := range []string{openAIValue, customValue, anthropicValue} {
		if strings.Contains(stdout+stderr, leak) {
			t.Fatalf("shared status leaked %q: stdout=%q stderr=%q", leak, stdout, stderr)
		}
	}

	stdout, stderr, code = runBinaryInDir(t, work, vaultTestEnv(nil), "", "status", "--shared", "--store", "vault", "--dir", state, "--json")
	if code != 0 {
		t.Fatalf("env status --shared --json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, leak := range []string{openAIValue, customValue, anthropicValue} {
		if strings.Contains(stdout+stderr, leak) {
			t.Fatalf("shared status json leaked %q: %s", leak, stdout)
		}
	}
	var report envSharedStatusReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("shared status json: %s (%v)", stdout, err)
	}
	if report.Schema != 1 || report.Namespace != "_shared/default" || report.Store != "vault" || report.StoreError != "" || len(report.Keys) != 3 {
		t.Fatalf("unexpected shared status payload: %+v", report)
	}
	if report.Keys[0].Key != "ANTHROPIC_API_KEY" || len(report.Keys[0].AllowHosts) != 1 || report.Keys[0].AllowHosts[0] != "api.anthropic.com" || report.Keys[0].Status != "set" {
		t.Fatalf("unexpected inferred shared key status: %+v", report.Keys[0])
	}
	if report.Keys[1].Key != "CUSTOM_TOKEN" || len(report.Keys[1].AllowHosts) != 0 {
		t.Fatalf("unexpected direct shared key status: %+v", report.Keys[1])
	}
	if report.Keys[2].Key != "OPENAI_API_KEY" || len(report.Keys[2].AllowHosts) != 1 || report.Keys[2].AllowHosts[0] != "gateway.openai.test" {
		t.Fatalf("unexpected explicit shared key status: %+v", report.Keys[2])
	}

	emptyState := t.TempDir()
	stdout, stderr, code = runBinaryInDir(t, work, vaultTestEnv(nil), "", "status", "--shared", "--store", "vault", "--dir", emptyState)
	if code != 0 || !strings.Contains(stdout, "Shared secrets: (none)") || !strings.Contains(stdout, "withhold set <KEY> --shared") {
		t.Fatalf("empty shared status: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(emptyState, "vault.enc")); !os.IsNotExist(err) {
		t.Fatalf("shared status created vault.enc: %v", err)
	}
	stdout, stderr, code = runBinaryInDir(t, work, vaultTestEnv(nil), "", "status", "--shared", "--store", "vault", "--dir", emptyState, "--json")
	if code != 0 || !strings.Contains(stdout, `"keys": []`) {
		t.Fatalf("empty shared status json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	_, stderr, code = runBinaryInDir(t, work, nil, "", "status", "--shared", "--profile", "dev", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "--shared and --profile cannot be combined") {
		t.Fatalf("conflicting shared/profile flags: code=%d stderr=%q", code, stderr)
	}
}

func TestEnvSetWriteValidation(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)
	writeContract(t, repo, `schema = 1
project = "validation-demo"

[profiles.dev]
store = "vault"

[profiles.prod]
store = "vault"

[profiles.prod-eu]
store = "vault"

[profiles.prod-sandbox]
production = false
store = "vault"

[secrets.ENDPOINT_URL]
type = "url"

[secrets.LIVE_KEY]

[secrets.ALLOWED_LIVE_KEY]
allow_live = true

[secrets.AWS_ACCESS_KEY_ID]
`)
	const (
		badURL    = "not-a-url-value-never-echoed"
		goodURL   = "https://api.acme.test/v1"
		liveValue = "sk_live_51hvalidationneverecho123456"
		awsKeyVal = "AKIA4X7Q2W3K7MNDZBXP"
		devValue  = "dev-only-token-value-123"
	)
	stdout, stderr, code := runBinaryInDir(t, repo, env, badURL+"\n", "set", "ENDPOINT_URL", "--profile", "dev", "--dir", state)
	if code != 2 || !strings.Contains(stderr, `"ENDPOINT_URL"`) || !strings.Contains(stderr, "must be a URL with scheme and host") || strings.Contains(stdout+stderr, badURL) {
		t.Fatalf("invalid URL set: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
		t.Fatalf("invalid URL set created vault.enc: %v", err)
	}
	badFile := filepath.Join(t.TempDir(), "url.txt")
	writeTestFile(t, badFile, badURL+"\n")
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "set", "ENDPOINT_URL", "--profile", "dev", "--dir", state, "--from-file", badFile)
	if code != 2 || !strings.Contains(stderr, "must be a URL with scheme and host") || strings.Contains(stdout+stderr, badURL) {
		t.Fatalf("invalid URL --from-file set: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, env, goodURL+"\n", "set", "ENDPOINT_URL", "--profile", "dev", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "Stored ENDPOINT_URL") || strings.Contains(stdout+stderr, goodURL) {
		t.Fatalf("valid URL set: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "status", "--profile", "dev", "--dir", state, "--json")
	if code != 0 {
		t.Fatalf("status after URL set: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var status envStatusReport
	if err := json.Unmarshal([]byte(stdout), &status); err != nil {
		t.Fatalf("status json: %s (%v)", stdout, err)
	}
	foundEndpoint := false
	for _, v := range status.Vars {
		if v.Name == "ENDPOINT_URL" && v.Stored == "yes" {
			foundEndpoint = true
		}
	}
	if !foundEndpoint {
		t.Fatalf("unexpected status after URL set: %+v", status.Vars)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, env, liveValue+"\n", "set", "LIVE_KEY", "--profile", "dev", "--dir", state)
	if code != 2 || !strings.Contains(stderr, `"LIVE_KEY"`) || !strings.Contains(stderr, "looks like a live production credential") || !strings.Contains(stderr, `non-production profile "dev"`) || strings.Contains(stdout+stderr, liveValue) {
		t.Fatalf("disallowed live set: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	// prod-sandbox explicitly opts out with production = false, so sk_live_ is blocked there too.
	stdout, stderr, code = runBinaryInDir(t, repo, env, liveValue+"\n", "set", "LIVE_KEY", "--profile", "prod-sandbox", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "looks like a live production credential") || strings.Contains(stdout+stderr, liveValue) {
		t.Fatalf("disallowed live set in prod-sandbox: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "status", "--profile", "dev", "--dir", state, "--json")
	if code != 0 || strings.Contains(stdout+stderr, liveValue) {
		t.Fatalf("status after rejected live key: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &status); err != nil {
		t.Fatalf("status json after live reject: %s (%v)", stdout, err)
	}
	for _, v := range status.Vars {
		if v.Name == "LIVE_KEY" && v.Stored == "yes" {
			t.Fatalf("rejected live key was stored: %+v", v)
		}
	}

	// Production profiles (prod, prod-eu) and allow_live = true secrets accept sk_live_.
	stdout, stderr, code = runBinaryInDir(t, repo, env, liveValue+"\n", "set", "LIVE_KEY", "--profile", "prod", "--dir", state)
	if code != 0 || strings.Contains(stdout+stderr, liveValue) {
		t.Fatalf("live key allowed in prod: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, env, liveValue+"\n", "set", "LIVE_KEY", "--profile", "prod-eu", "--dir", state)
	if code != 0 || strings.Contains(stdout+stderr, liveValue) {
		t.Fatalf("live key allowed in prod-eu: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, env, liveValue+"\n", "set", "ALLOWED_LIVE_KEY", "--profile", "dev", "--dir", state)
	if code != 0 || strings.Contains(stdout+stderr, liveValue) {
		t.Fatalf("allow_live secret in dev: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	// AWS AKIA access keys warn (never hard-block) in non-production profiles.
	stdout, stderr, code = runBinaryInDir(t, repo, env, awsKeyVal+"\n", "set", "AWS_ACCESS_KEY_ID", "--profile", "dev", "--dir", state)
	if code != 0 || !strings.Contains(stderr, "looks like an AWS access key") || strings.Contains(stdout+stderr, awsKeyVal) {
		t.Fatalf("AWS AKIA key in dev should warn and succeed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, env, devValue+"\n", "set", "LIVE_KEY", "--profile", "dev", "--dir", state)
	if code != 0 || strings.Contains(stdout+stderr, devValue) {
		t.Fatalf("non-live dev key: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestEnvStatusFormattingAndWarningsOrder(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `schema = 1
project = "format-demo"

[profiles.dev]
store = "vault"

[profiles.agent]
extends = "dev"
proxy_only = true

[secrets.OPENAI_API_KEY]
allow_hosts = ["api.openai.com"]

[secrets.DATABASE_URL]
fake = "postgres://dev:dev@localhost:5432/app"

[vars.APP_ENV]
default = "development"
`)
	writeTestFile(t, filepath.Join(repo, ".env"), "STRAY_SECRET=never-echo-this-value\n")
	stdout, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "status", "--profile", "dev", "--dir", state)
	if code != 0 {
		t.Fatalf("status: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	warningIdx := strings.Index(stdout, "Warning: stray dotenv files")
	nextIdx := strings.Index(stdout, "Next step: Run 'withhold setup --profile dev'")
	if warningIdx < 0 || nextIdx < 0 || warningIdx > nextIdx {
		t.Fatalf("warning must appear before Next step (warning=%d next=%d):\n%s", warningIdx, nextIdx, stdout)
	}
	if strings.Contains(stdout+stderr, "never-echo-this-value") {
		t.Fatalf("env status leaked dotenv value: %q %q", stdout, stderr)
	}
	lineFor := func(out, name string) string {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimPrefix(line, "  "), name+" ") {
				return line
			}
		}
		return ""
	}
	openAILine := lineFor(stdout, "OPENAI_API_KEY")
	databaseLine := lineFor(stdout, "DATABASE_URL")
	plainLine := lineFor(stdout, "APP_ENV")
	if !strings.Contains(openAILine, "proxied: api.openai.com") || !strings.Contains(databaseLine, "injected") {
		t.Fatalf("unexpected delivery columns:\nOPENAI: %q\nDATABASE: %q", openAILine, databaseLine)
	}
	if !strings.Contains(plainLine, "default=set") {
		t.Fatalf("unexpected plain column:\nPLAIN: %q", plainLine)
	}
	// Under proxy_only agent profile, DATABASE_URL shows fake delivery and stored=fake.
	agentOut, agentErr, agentCode := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "status", "--profile", "agent", "--dir", state)
	if agentCode != 0 {
		t.Fatalf("env status agent: code=%d stderr=%q", agentCode, agentErr)
	}
	agentDB := lineFor(agentOut, "DATABASE_URL")
	fields := strings.Fields(agentDB)
	hasFakeDelivery, hasStoredFake := false, false
	for _, field := range fields {
		if field == "fake" {
			hasFakeDelivery = true
		}
		if field == "stored=fake" {
			hasStoredFake = true
		}
	}
	if !hasFakeDelivery || !hasStoredFake {
		t.Fatalf("agent DATABASE_URL line = %q, want fake delivery and stored=fake", agentDB)
	}
}

func TestRemovedCommandsReturnUnknownCommand(t *testing.T) {
	t.Parallel()
	work := t.TempDir()
	for _, cmd := range [][]string{
		{"redact"}, {"leak"}, {"probe"}, {"revoke"},
		{"env"}, {"env", "status"}, {"migrate"},
	} {
		_, stderr, code := runBinaryInDir(t, work, nil, "", cmd...)
		if code != 2 {
			t.Fatalf("removed command %v: code=%d stderr=%q", cmd, code, stderr)
		}
	}
}
