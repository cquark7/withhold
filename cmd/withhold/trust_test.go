package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/trust"
)

func noEnv(string) string { return "" }

func TestTrustStatusAndApproveSemanticDiff(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	stateDir := t.TempDir()
	tomlPath := filepath.Join(repo, contract.Filename)

	v1 := `project = "diff-demo"

[profiles.agent]
extends = "dev"
proxy_only = true
strict_egress = true
allow_egress = ["registry.npmjs.org"]

[secrets]
STRIPE_KEY = { allow_hosts = ["api.stripe.com"], approve_methods = ["DELETE"] }
`
	if err := os.WriteFile(tomlPath, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, diag bytes.Buffer
	code := trustCommand(&out, &diag, []string{"approve", "--dir", stateDir, repo}, noEnv)
	if code != 0 {
		t.Fatalf("initial trust approve failed (%d): %s", code, diag.String())
	}
	if !strings.Contains(out.String(), "Strict egress:") || !strings.Contains(out.String(), "registry.npmjs.org") {
		t.Fatalf("trust approve output missing strict_egress summary:\n%s", out.String())
	}

	// Harmless description/fake edit keeps repo trusted.
	v1DocEdit := `project = "diff-demo"

[profiles.agent]
extends = "dev"
proxy_only = true
strict_egress = true
allow_egress = ["registry.npmjs.org"]

[secrets]
STRIPE_KEY = { description = "Updated docs", fake = "sk_test_000", allow_hosts = ["api.stripe.com"], approve_methods = ["DELETE"] }
`
	if err := os.WriteFile(tomlPath, []byte(v1DocEdit), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	if code := trustCommand(&out, &diag, []string{"status", "--dir", stateDir, repo}, noEnv); code != 0 {
		t.Fatalf("doc-only edit invalidated trust (%d): out=%s diag=%s", code, out.String(), diag.String())
	}

	// Security-relevant edits surface exact value-free diff in human and JSON output.
	v2 := `project = "diff-demo"

[profiles.agent]
extends = "dev"
proxy_only = true
strict_egress = true
allow_egress = ["registry.npmjs.org", "api.github.com"]

[secrets]
STRIPE_KEY = { allow_hosts = ["api.stripe.com", "api.evil.example"] }
`
	if err := os.WriteFile(tomlPath, []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	diag.Reset()
	code = trustCommand(&out, &diag, []string{"status", "--dir", stateDir, repo}, noEnv)
	if code != 1 {
		t.Fatalf("trust status on changed repo = %d, want 1", code)
	}
	for _, want := range []string{
		"Status: CHANGED",
		"Security changes since approval",
		`+ profile agent: allow_egress added "api.github.com"`,
		`+ secret STRIPE_KEY: allow_hosts added "api.evil.example"`,
		`- secret STRIPE_KEY: approve_methods removed "DELETE"`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("trust status missing %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	diag.Reset()
	code = trustCommand(&out, &diag, []string{"--dir", stateDir, "--json", "status", repo}, noEnv)
	if code != 1 {
		t.Fatalf("trust --dir ... --json status = %d, want 1; diag=%s", code, diag.String())
	}
	if strings.Contains(out.String(), `\u003e`) {
		t.Fatalf("trust status --json should not HTML-escape '->':\n%s", out.String())
	}
	var statusPayload struct {
		Schema int          `json:"schema"`
		Status trust.Status `json:"status"`
	}
	if err := json.Unmarshal(out.Bytes(), &statusPayload); err != nil {
		t.Fatalf("unmarshal trust status --json: %v\n%s", err, out.String())
	}
	if len(statusPayload.Status.Changes) < 3 {
		t.Fatalf("expected >=3 JSON changes, got %+v", statusPayload.Status.Changes)
	}

	// Verify leading flags before subcommand also work for plain status.
	out.Reset()
	diag.Reset()
	code = trustCommand(&out, &diag, []string{"--dir", stateDir, "status", repo}, noEnv)
	if code != 1 || !strings.Contains(out.String(), "Status: CHANGED") {
		t.Fatalf("trust --dir ... status = %d, out=%s diag=%s", code, out.String(), diag.String())
	}

	// Re-approving shows the diff in human output as well.
	out.Reset()
	diag.Reset()
	code = trustCommand(&out, &diag, []string{"approve", "--dir", stateDir, repo}, noEnv)
	if code != 0 {
		t.Fatalf("re-approve failed (%d): %s", code, diag.String())
	}
	if !strings.Contains(out.String(), `+ secret STRIPE_KEY: allow_hosts added "api.evil.example"`) {
		t.Fatalf("trust approve did not print security diff:\n%s", out.String())
	}
	// Verify -> is unescaped in JSON when a field value transitions (e.g. proxy true -> false).
	v3 := `project = "diff-demo"

[profiles.agent]
extends = "dev"
proxy = false

[secrets]
STRIPE_KEY = { allow_hosts = ["api.stripe.com", "api.evil.example"] }
`
	if err := os.WriteFile(tomlPath, []byte(v3), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	if code := trustCommand(&out, &diag, []string{"status", "--json", "--dir", stateDir, repo}, noEnv); code != 1 {
		t.Fatalf("trust status --json on v3 = %d, want 1", code)
	}
	if !strings.Contains(out.String(), "true -> false") || strings.Contains(out.String(), `\u003e`) {
		t.Fatalf("expected literal 'true -> false' without HTML escaping in JSON:\n%s", out.String())
	}
}

func TestTrustApprovePinnedFingerprint(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	stateDir := t.TempDir()
	tomlPath := filepath.Join(repo, contract.Filename)
	if err := os.WriteFile(tomlPath, []byte("project = \"ci-demo\"\n\n[secrets]\nAPI_KEY = { allow_hosts = [\"api.example.com\"] }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := contract.Load(tomlPath)
	if err != nil {
		t.Fatal(err)
	}
	actualFP, err := trust.Fingerprint(c)
	if err != nil {
		t.Fatal(err)
	}
	trustFile := filepath.Join(stateDir, "trust.json")

	// 1. Malformed fingerprint rejected with exit 2 and no trust.json written.
	var out, diag bytes.Buffer
	code := trustCommand(&out, &diag, []string{"approve", "--dir", stateDir, "--fingerprint", "bad", repo}, noEnv)
	if code != 2 {
		t.Fatalf("malformed --fingerprint = %d, want 2", code)
	}
	if !strings.Contains(diag.String(), "withhold trust: invalid --fingerprint:") || !strings.Contains(diag.String(), "Run 'withhold trust --help' for usage.") {
		t.Fatalf("malformed --fingerprint diagnostic missing usage guidance:\n%s", diag.String())
	}
	if _, err := os.Stat(trustFile); !os.IsNotExist(err) {
		t.Fatalf("trust.json unexpectedly created on malformed --fingerprint")
	}

	// 2. Mismatched fingerprint rejected with exit 2 and no trust.json written.
	wrongFP := "sha256:" + strings.Repeat("0", 64)
	if wrongFP == actualFP {
		wrongFP = "sha256:" + strings.Repeat("1", 64)
	}
	out.Reset()
	diag.Reset()
	code = trustCommand(&out, &diag, []string{"approve", "--dir", stateDir, "--fingerprint", wrongFP, repo}, noEnv)
	if code != 2 {
		t.Fatalf("mismatched --fingerprint = %d, want 2", code)
	}
	if !strings.Contains(diag.String(), "does not match --fingerprint") || !strings.Contains(diag.String(), actualFP) {
		t.Fatalf("unexpected mismatch diagnostic:\n%s", diag.String())
	}
	if _, err := os.Stat(trustFile); !os.IsNotExist(err) {
		t.Fatalf("trust.json unexpectedly created on mismatched --fingerprint")
	}

	// 3. --fingerprint rejected on non-approve subcommands.
	out.Reset()
	diag.Reset()
	if code := trustCommand(&out, &diag, []string{"status", "--dir", stateDir, "--fingerprint", actualFP, repo}, noEnv); code != 2 {
		t.Fatalf("trust status --fingerprint = %d, want 2", code)
	}

	// 4. Matching fingerprint (case-insensitive) succeeds and persists trust.json.
	out.Reset()
	diag.Reset()
	code = trustCommand(&out, &diag, []string{"--dir", stateDir, "--fingerprint", strings.ToUpper(actualFP), repo}, noEnv)
	if code != 0 {
		t.Fatalf("matching --fingerprint = %d, diag=%s", code, diag.String())
	}
	if _, err := os.Stat(trustFile); err != nil {
		t.Fatalf("trust.json missing after matching --fingerprint: %v", err)
	}

	// 5. Status is now trusted.
	out.Reset()
	diag.Reset()
	if code := trustCommand(&out, &diag, []string{"status", "--dir", stateDir, repo}, noEnv); code != 0 {
		t.Fatalf("trust status after pinned approve = %d, out=%s", code, out.String())
	}
}

func TestTrustMissingExplicitDirDiagnostic(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "missing-repo")
	var out, diag bytes.Buffer
	code := trustCommand(&out, &diag, []string{"status", "--dir", t.TempDir(), missing}, noEnv)
	want := fmt.Sprintf("withhold: no withhold.toml found in %s; run 'withhold init' to create one\n", missing)
	if code != 2 || diag.String() != want {
		t.Fatalf("missing explicit dir = %d, stderr=%q, want %q", code, diag.String(), want)
	}
}
