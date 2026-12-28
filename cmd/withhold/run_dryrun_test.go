package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/contract"
)

func TestRunDryRunProjectOfflineAndValueFree(t *testing.T) {
	repo := t.TempDir()
	stateDir := t.TempDir()
	tomlPath := filepath.Join(repo, contract.Filename)

	raw := `project = "dryrun-demo"

[profiles.dev]
store = "vault"

[profiles.prod]
production = true

[profiles.agent]
extends = "dev"
proxy_only = true
strict_egress = true
allow_egress = ["registry.npmjs.org"]

[vars]
APP_ENV = "development"

[secrets]
OPENAI_API_KEY = { allow_hosts = ["api.openai.com"], allow_methods = ["POST"], allow_paths = ["/v1/*"], approve_methods = ["DELETE"], placeholder = "sk-*" }
DATABASE_URL = { fake = "postgres://fake.test/db" }
SIGNING_KEY = { type = "file", filename = "key.p8", required = false }
`
	if err := os.WriteFile(tomlPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Chdir(repo)

	// 1. --json without --dry-run is rejected with exit 2.
	var out, diag bytes.Buffer
	code := runCommand(&out, &diag, nil, []string{"--json", "--", "echo", "hi"}, noEnv)
	if code != 2 || !strings.Contains(diag.String(), "--json is only supported with --dry-run") {
		t.Fatalf("--json without --dry-run = %d, diag=%s", code, diag.String())
	}

	// 2. Untrusted repo + vault store WITHOUT passphrase still succeeds offline (exit 0) and reports UNTRUSTED.
	out.Reset()
	diag.Reset()
	code = runCommand(&out, &diag, nil, []string{"--dry-run", "-p", "agent", "--dir", stateDir, "--pass-env", "CUSTOM_FLAG", "--", "npm", "test"}, noEnv)
	if code != 0 {
		t.Fatalf("--dry-run agent failed (%d): diag=%s", code, diag.String())
	}
	human := out.String()
	for _, want := range []string{
		"Project: dryrun-demo",
		"Profile: agent (extends dev)",
		"Mode: proxy_only",
		"Store: vault",
		"Trust: UNTRUSTED",
		"strict_egress; allow_egress=registry.npmjs.org",
		"Command: npm test",
		"CUSTOM_FLAG",
		"OPENAI_API_KEY",
		"planned=vault",
		"hosts=api.openai.com",
		"DATABASE_URL",
	} {
		if !strings.Contains(human, want) {
			t.Errorf("dry-run human output missing %q:\n%s", want, human)
		}
	}
	if strings.Contains(human, "source=") {
		t.Errorf("dry-run human output should label planned sources, not verified source=:\n%s", human)
	}

	// 3. --dry-run --json without <cmd> produces valid schema 1 JSON.
	out.Reset()
	diag.Reset()
	code = runCommand(&out, &diag, nil, []string{"--dry-run", "--json", "-p", "agent", "--dir", stateDir}, noEnv)
	if code != 0 {
		t.Fatalf("--dry-run --json failed (%d): diag=%s", code, diag.String())
	}
	var plan dryRunPlan
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("unmarshal dry-run JSON: %v\n%s", err, out.String())
	}
	if plan.Schema != 1 || !plan.DryRun || plan.Profile != "agent" || plan.Extends != "dev" ||
		plan.Mode != "proxy_only" || plan.TrustState != "untrusted" || !plan.ProxyEnabled || !plan.StrictEgress ||
		plan.Restrict != "proxy" || len(plan.AllowEgress) != 1 || plan.AllowEgress[0] != "registry.npmjs.org" {
		t.Fatalf("unexpected dry-run plan: %+v", plan)
	}
	byName := make(map[string]dryRunVarPlan)
	for _, v := range plan.Variables {
		byName[v.Name] = v
	}
	if byName["OPENAI_API_KEY"].Mode != "proxied" || byName["OPENAI_API_KEY"].PlaceholderShape != "sk-*" {
		t.Fatalf("unexpected OPENAI_API_KEY plan: %+v", byName["OPENAI_API_KEY"])
	}
	if byName["DATABASE_URL"].Mode != "fake" {
		t.Fatalf("DATABASE_URL mode = %q, want fake under proxy_only", byName["DATABASE_URL"].Mode)
	}
	if byName["SIGNING_KEY"].Mode != "omitted" {
		t.Fatalf("optional SIGNING_KEY mode = %q, want omitted", byName["SIGNING_KEY"].Mode)
	}
	if byName["APP_ENV"].Mode != "plain" {
		t.Fatalf("APP_ENV mode = %q, want plain", byName["APP_ENV"].Mode)
	}

	// 4. Test profile reports fake mode + trust not_required.
	out.Reset()
	diag.Reset()
	code = runCommand(&out, &diag, nil, []string{"--dry-run", "--json", "-p", "test", "--dir", stateDir}, noEnv)
	if code != 0 {
		t.Fatalf("--dry-run -p test failed (%d): %s", code, diag.String())
	}
	var testPlan dryRunPlan
	if err := json.Unmarshal(out.Bytes(), &testPlan); err != nil {
		t.Fatal(err)
	}
	if testPlan.Mode != "fake" || testPlan.TrustState != "not_required" || testPlan.ProxyEnabled || testPlan.Restrict != "fake" {
		t.Fatalf("unexpected test plan: %+v", testPlan)
	}

	// 5. Production profile renders production indicator in human and JSON output.
	out.Reset()
	diag.Reset()
	code = runCommand(&out, &diag, nil, []string{"--dry-run", "-p", "prod", "--dir", stateDir}, noEnv)
	if code != 0 || !strings.Contains(out.String(), "Profile: prod (production)") {
		t.Fatalf("--dry-run -p prod = %d, out=%s diag=%s", code, out.String(), diag.String())
	}
	out.Reset()
	diag.Reset()
	code = runCommand(&out, &diag, nil, []string{"--dry-run", "--json", "-p", "prod", "--dir", stateDir}, noEnv)
	if code != 0 {
		t.Fatalf("--dry-run --json -p prod = %d, diag=%s", code, diag.String())
	}
	var prodPlan dryRunPlan
	if err := json.Unmarshal(out.Bytes(), &prodPlan); err != nil {
		t.Fatal(err)
	}
	if !prodPlan.Production {
		t.Fatalf("prodPlan.Production = false, want true")
	}

	// 6. Nested WITHHOLD_RESTRICT enforcement matches live run.
	envFake := func(k string) string {
		if k == "WITHHOLD_RESTRICT" {
			return "fake"
		}
		return ""
	}
	out.Reset()
	diag.Reset()
	if code := runCommand(&out, &diag, nil, []string{"--dry-run", "-p", "agent", "--dir", stateDir}, envFake); code != 2 {
		t.Fatalf("--dry-run live inside WITHHOLD_RESTRICT=fake = %d, want 2; out=%s diag=%s", code, out.String(), diag.String())
	}
	envProxy := func(k string) string {
		if k == "WITHHOLD_RESTRICT" {
			return "proxy"
		}
		return ""
	}
	out.Reset()
	diag.Reset()
	if code := runCommand(&out, &diag, nil, []string{"--dry-run", "-p", "dev", "--dir", stateDir}, envProxy); code != 2 {
		t.Fatalf("--dry-run direct secret inside WITHHOLD_RESTRICT=proxy = %d, want 2; out=%s diag=%s", code, out.String(), diag.String())
	}

	// 7. --strict rejects stray .env file just like live run.
	dotEnvPath := filepath.Join(repo, ".env")
	if err := os.WriteFile(dotEnvPath, []byte("DATABASE_URL=postgres://leaked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	if code := runCommand(&out, &diag, nil, []string{"--dry-run", "--strict", "-p", "agent", "--dir", stateDir}, noEnv); code != 2 {
		t.Fatalf("--dry-run --strict with stray .env = %d, want 2; out=%s diag=%s", code, out.String(), diag.String())
	}
}

func TestRunDryRunSharedOffline(t *testing.T) {
	t.Parallel()
	stateDir := t.TempDir()
	cfgPath := filepath.Join(stateDir, "config.toml")
	cfgData := `schema = 1
[stores]
default = "vault"

[shared.OPENAI_API_KEY]
allow_hosts = ["api.openai.com"]
placeholder = "sk-*"
`
	if err := os.WriteFile(cfgPath, []byte(cfgData), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, diag bytes.Buffer
	code := runCommand(&out, &diag, nil, []string{"--shared", "--dry-run", "--json", "--dir", stateDir, "--var", "OPENAI_API_KEY", "--var", "CUSTOM_TOKEN"}, noEnv)
	if code != 0 {
		t.Fatalf("--shared --dry-run failed (%d): %s", code, diag.String())
	}
	var plan dryRunPlan
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if !plan.Shared || plan.Store != "vault" || plan.TrustState != "not_required" || !plan.ProxyEnabled || len(plan.Variables) != 2 {
		t.Fatalf("unexpected shared plan: %+v", plan)
	}
	if plan.Variables[0].Name != "CUSTOM_TOKEN" || plan.Variables[0].Mode != "injected" {
		t.Fatalf("unexpected CUSTOM_TOKEN plan: %+v", plan.Variables[0])
	}
	if plan.Variables[1].Name != "OPENAI_API_KEY" || plan.Variables[1].Mode != "proxied" {
		t.Fatalf("unexpected OPENAI_API_KEY plan: %+v", plan.Variables[1])
	}

	// --shared --proxy-only fails closed on direct keys without allow_hosts (matches live runShared).
	out.Reset()
	diag.Reset()
	code = runCommand(&out, &diag, nil, []string{"--shared", "--proxy-only", "--dry-run", "--dir", stateDir, "--var", "CUSTOM_TOKEN"}, noEnv)
	if code != 2 || !strings.Contains(diag.String(), "has no allow_hosts for --proxy-only") {
		t.Fatalf("--shared --proxy-only --dry-run on direct key = %d, diag=%s", code, diag.String())
	}

	// --shared --dry-run without --var notes runtime key resolution even when [shared.*] entries exist.
	out.Reset()
	diag.Reset()
	code = runCommand(&out, &diag, nil, []string{"--shared", "--dry-run", "--dir", stateDir}, noEnv)
	if code != 0 || !strings.Contains(out.String(), "resolved at runtime when --var is omitted") {
		t.Fatalf("--shared --dry-run without --var = %d, out=%s diag=%s", code, out.String(), diag.String())
	}
}
