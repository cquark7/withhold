package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/migrate"
	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/secretstore/localvault"
)

const (
	vaultTestTokenSecret = "super-secret-token-12345"
	vaultTestFileSecret  = "file-secret-content-67890"
	vaultTestLiveSecret  = "sk_live_51habcdef1234567890"
)

const vaultTestContract = `schema = 1
project = "vault-demo"

[profiles.dev]
store = "vault"

[profiles.dev.vars]
APP_NAME = "demo-app"
APP_URL = "https://api.acme.org"
APP_MODE = "a"

[profiles.agent]
extends = "dev"
proxy_only = true
store = "keychain"

[secrets.API_TOKEN]
description = "API token"

[secrets.FILE_SECRET]
description = "File secret"
type = "file"

[secrets.LIVE_KEY]
description = "Live key"
required = false
allow_hosts = ["api.acme.org"]

[vars.APP_NAME]
description = "Application name"

[vars.APP_URL]
description = "Application URL"
type = "url"

[vars.APP_MODE]
description = "Application mode"
type = "enum"
values = ["a", "b"]
`

func TestMigrate(t *testing.T) {
	t.Parallel()
	requireSh(t)
	repo := initGitRepo(t)
	state := t.TempDir()
	const databaseValue = "postgres://vaultuser:vaultdbpassword@db.acme.org/app"
	writeTestFile(t, filepath.Join(repo, ".env"), strings.Join([]string{
		"API_TOKEN=" + vaultTestTokenSecret,
		"DATABASE_URL=" + databaseValue,
		"APP_NAME=demo-app",
		"",
	}, "\n"))

	secrets := []string{vaultTestTokenSecret, databaseValue}
	checkNoLeak := func(label, combined string) {
		t.Helper()
		for _, secret := range secrets {
			if strings.Contains(combined, secret) {
				t.Fatalf("%s leaked a secret value: %q", label, combined)
			}
		}
	}

	// Dry-run works without a passphrase and writes nothing.
	stdout, stderr, code := runBinaryInDir(t, repo, nil, "", "init", "--dir", state, "--store", "vault", "--dry-run")
	if code != 0 {
		t.Fatalf("init --dry-run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	checkNoLeak("init dry-run human", stdout+stderr)
	for _, want := range []string{"Dry run:", "Project:", "Profile: dev", "Store: vault", "API_TOKEN", "Next step:"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("init dry-run missing %q:\n%s", want, stdout)
		}
	}
	hookPath := filepath.Join(repo, ".git", "hooks", "pre-commit")

	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "init", "--dir", state, "--store", "vault", "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("init --dry-run --json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	checkNoLeak("init dry-run json", stdout+stderr)
	var dry initImportCLIReport
	if err := json.Unmarshal([]byte(stdout), &dry); err != nil {
		t.Fatalf("init dry-run json: %s (%v)", stdout, err)
	}
	if dry.Schema != 1 || !dry.DryRun || dry.Project == "" || len(dry.SourceFiles) != 1 || dry.SourceFiles[0] != ".env" || len(dry.Keys) < 2 {
		t.Fatalf("unexpected dry-run report: %+v", dry)
	}

	// Unknown stores fail closed.
	_, stderr, code = runBinaryInDir(t, repo, nil, "", "init", "--dir", state, "--store", "bogus", "--dry-run")
	if code != 2 || !strings.Contains(stderr, "unknown secret store") {
		t.Fatalf("init unknown store: code=%d stderr=%q", code, stderr)
	}

	// Non-TTY --wipe without --yes must fail closed and leave .env intact.
	_, stderr, code = runBinaryInDir(t, repo, map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase}, "", "init", "--dir", state, "--store", "vault", "--wipe")
	if code != 2 || !strings.Contains(stderr, "--yes") {
		t.Fatalf("non-TTY init --wipe without --yes: code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(repo, ".env")); err != nil {
		t.Fatalf(".env should remain intact after rejected non-TTY --wipe: %v", err)
	}

	// Real migration into vault.
	stdout, stderr, code = runBinaryInDir(t, repo, map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase}, "", "init", "--yes", "--dir", state, "--store", "vault", "--wipe", "--json")
	if code != 0 {
		t.Fatalf("migrate: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	checkNoLeak("migrate json", stdout+stderr)
	var report migrate.Report
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("migrate json: %s (%v)", stdout, err)
	}
	if report.DryRun || report.Store != "vault" || !report.ContractCreated || len(report.SourceFiles) != 1 || report.SourceFiles[0] != ".env" || len(report.RemovedFiles) != 1 || report.RemovedFiles[0] != ".env" || !report.HookInstalled {
		t.Fatalf("unexpected migrate report: %+v", report)
	}
	secretKeys := map[string]bool{}
	for _, key := range report.Keys {
		if key.Name == "API_TOKEN" {
			if !key.Secret || !key.Stored {
				t.Fatalf("API_TOKEN not stored as secret: %+v", key)
			}
			secretKeys["API_TOKEN"] = true
		}
	}
	if !secretKeys["API_TOKEN"] {
		t.Fatalf("migrate report missing API_TOKEN: %+v", report.Keys)
	}

	contractData, err := os.ReadFile(filepath.Join(repo, "withhold.toml"))
	if err != nil {
		t.Fatal(err)
	}
	checkNoLeak("migrate contract", string(contractData))
	if _, err := os.Stat(filepath.Join(repo, ".env")); !os.IsNotExist(err) {
		t.Fatalf(".env was not removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".gitignore")); !os.IsNotExist(err) {
		t.Fatalf("init should not create .gitignore: %v", err)
	}
	hook, err := os.ReadFile(hookPath)
	if err != nil || !strings.Contains(string(hook), "withhold scan --staged") {
		t.Fatalf("pre-commit hook not installed: %q err=%v", hook, err)
	}
	vaultInfo, err := os.Stat(filepath.Join(state, "vault.enc"))
	if err != nil {
		t.Fatalf("vault.enc missing: %v", err)
	}
	if runtime.GOOS != "windows" && vaultInfo.Mode().Perm() != 0600 {
		t.Fatalf("vault.enc mode=%o", vaultInfo.Mode().Perm())
	}
}

func TestTrust(t *testing.T) {
	t.Parallel()
	requireSh(t)
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, vaultTestContract)

	stdout, stderr, code := runBinaryInDir(t, repo, nil, "", "trust", "status", "--dir", state)
	if code != 1 || !strings.Contains(stdout, "UNTRUSTED") || !strings.Contains(stdout, "Run 'withhold trust' to approve.") {
		t.Fatalf("untrusted status: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "trust", "status", "--dir", state, "--json")
	if code != 1 {
		t.Fatalf("untrusted status json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var untrustedPayload struct {
		Schema int `json:"schema"`
		Status struct {
			State string `json:"state"`
		} `json:"status"`
	}
	if err := json.Unmarshal([]byte(stdout), &untrustedPayload); err != nil || untrustedPayload.Schema != 1 || untrustedPayload.Status.State != "untrusted" {
		t.Fatalf("untrusted status payload: %s (%v)", stdout, err)
	}

	// Live direct run fails closed before any store access.
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "-p", "dev", "--dir", state, "--", "/bin/sh", "-c", "echo should-not-run")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "not trusted") || strings.Contains(stderr, "should-not-run") {
		t.Fatalf("untrusted run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "trust", "--dir", state)
	if code != 0 {
		t.Fatalf("trust approve: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	canonical, err := filepath.EvalSymlinks(repo)
	if err != nil {
		canonical = repo
	}
	for _, want := range []string{canonical, "Project: vault-demo", "Fingerprint: sha256:", "dev: store=vault", "agent: proxy-only, store=keychain, extends=dev", "API_TOKEN", "FILE_SECRET", "api.acme.org"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("trust approve output missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "Allow live:") || strings.Contains(stdout, "Approval required:") {
		t.Fatalf("trust approve printed unused allow_live/approval sections:\n%s", stdout)
	}

	// Verify allow_live, approve, and approve_methods appear in trust approve summary.
	policyRepo := t.TempDir()
	policyState := t.TempDir()
	writeContract(t, policyRepo, `schema = 1
project = "policy-trust-demo"

[secrets]
BILLING_KEY = { allow_hosts = ["api.stripe.com"], allow_live = true, approve_methods = ["POST", "DELETE"] }
ADMIN_KEY = { allow_hosts = ["api.acme.org"], approve = true }
`)
	policyOut, policyErr, policyCode := runBinaryInDir(t, policyRepo, nil, "", "trust", "--dir", policyState)
	if policyCode != 0 {
		t.Fatalf("policy trust approve: code=%d stdout=%q stderr=%q", policyCode, policyOut, policyErr)
	}
	for _, want := range []string{
		"Allow live: BILLING_KEY",
		"Approval required:",
		"  ADMIN_KEY: all requests",
		"  BILLING_KEY: POST, DELETE",
	} {
		if !strings.Contains(policyOut, want) {
			t.Fatalf("policy trust approve missing %q:\n%s", want, policyOut)
		}
	}
	contractData, err := os.ReadFile(filepath.Join(repo, "withhold.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout+stderr, string(contractData)) {
		t.Fatalf("trust approve echoed contract content")
	}

	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "trust", "status", "--dir", state, "--json")
	if code != 0 {
		t.Fatalf("trusted status json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var statusPayload struct {
		Schema int `json:"schema"`
		Status struct {
			State       string `json:"state"`
			RepoPath    string `json:"repo_path"`
			Fingerprint string `json:"fingerprint"`
		} `json:"status"`
	}
	if err := json.Unmarshal([]byte(stdout), &statusPayload); err != nil || statusPayload.Schema != 1 || statusPayload.Status.State != "trusted" || statusPayload.Status.Fingerprint == "" {
		t.Fatalf("trusted status payload: %s (%v)", stdout, err)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "trust", "list", "--dir", state)
	if code != 0 || !strings.Contains(stdout, canonical) || !strings.Contains(stdout, "vault-demo") {
		t.Fatalf("trust list: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "trust", "list", "--dir", state, "--json")
	if code != 0 {
		t.Fatalf("trust list json: code=%d stderr=%q", code, stderr)
	}
	var listPayload struct {
		Schema  int `json:"schema"`
		Entries []struct {
			RepoPath string `json:"repo_path"`
			Project  string `json:"project"`
		} `json:"entries"`
	}
	if err := json.Unmarshal([]byte(stdout), &listPayload); err != nil || listPayload.Schema != 1 || len(listPayload.Entries) != 1 || listPayload.Entries[0].Project != "vault-demo" {
		t.Fatalf("trust list json: %s (%v)", stdout, err)
	}

	// allow_hosts is security-sensitive and invalidates approval.
	changed := strings.Replace(vaultTestContract, `allow_hosts = ["api.acme.org"]`, `allow_hosts = ["api.acme.org", "other.acme.org"]`, 1)
	writeContract(t, repo, changed)
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "trust", "status", "--dir", state)
	if code != 1 || !strings.Contains(stdout, "CHANGED") {
		t.Fatalf("changed status: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "-p", "dev", "--dir", state, "--", "/bin/sh", "-c", "echo should-not-run")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "changed") || strings.Contains(stderr, "should-not-run") {
		t.Fatalf("changed run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "trust", "approve", "--dir", state)
	if code != 0 {
		t.Fatalf("re-approve: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	_, _, code = runBinaryInDir(t, repo, nil, "", "trust", "status", "--dir", state)
	if code != 0 {
		t.Fatalf("status after re-approve: code=%d", code)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "trust", "revoke", "--dir", state, "--json")
	if code != 0 {
		t.Fatalf("trust revoke json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var revokePayload struct {
		Schema   int    `json:"schema"`
		Action   string `json:"action"`
		RepoPath string `json:"repo_path"`
		Revoked  bool   `json:"revoked"`
	}
	if err := json.Unmarshal([]byte(stdout), &revokePayload); err != nil || revokePayload.Schema != 1 || revokePayload.Action != "revoke" || !revokePayload.Revoked || revokePayload.RepoPath != canonical {
		t.Fatalf("revoke payload: %s (%v)", stdout, err)
	}
	_, stderr, code = runBinaryInDir(t, repo, nil, "", "trust", "status", "--dir", state)
	if code != 1 {
		t.Fatalf("status after revoke: code=%d stderr=%q", code, stderr)
	}

	// Missing contract is a usage/contract error.
	empty := t.TempDir()
	_, stderr, code = runBinaryInDir(t, empty, nil, "", "trust", "approve", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "no withhold.toml") {
		t.Fatalf("trust approve missing contract: code=%d stderr=%q", code, stderr)
	}
}

func TestEnvSetDelete(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state := t.TempDir()
	writeContract(t, dir, vaultTestContract)
	env := vaultTestEnv(nil)

	stdout, stderr, code := runBinaryInDir(t, dir, env, vaultTestTokenSecret+"\r\n", "set", "API_TOKEN", "--profile", "dev", "--store", "vault", "--dir", state)
	if code != 0 || strings.TrimSpace(stdout) != "Stored API_TOKEN for vault-demo/dev in vault (new)" {
		t.Fatalf("set: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, vaultTestTokenSecret) {
		t.Fatalf("set leaked secret: %q %q", stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(state, "vault.enc")); err != nil {
		t.Fatalf("set did not persist vault: %v", err)
	}

	stdout, stderr, code = runBinaryInDir(t, dir, env, "", "set", "API_TOKEN", vaultTestTokenSecret+"-arg", "--profile", "dev", "--store", "vault", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "never accepted as CLI arguments") || strings.Contains(stdout+stderr, vaultTestTokenSecret) {
		t.Fatalf("set positional value: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	_, stderr, code = runBinaryInDir(t, dir, env, "value\n", "set", "APP_NAME", "--profile", "dev", "--store", "vault", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "not declared secret") {
		t.Fatalf("set non-secret var: code=%d stderr=%q", code, stderr)
	}
	_, stderr, code = runBinaryInDir(t, dir, env, "value\n", "set", "UNDECLARED_KEY", "--profile", "dev", "--store", "vault", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "not declared") {
		t.Fatalf("set undeclared var: code=%d stderr=%q", code, stderr)
	}
	ambiguousDir := t.TempDir()
	writeContract(t, ambiguousDir, `schema = 1
project = "ambiguous-demo"

[profiles.dev]
fake = true

[profiles.staging]
store = "vault"

[profiles.qa]
store = "vault"

[secrets.API_TOKEN]
`)
	_, stderr, code = runBinaryInDir(t, ambiguousDir, env, "value\n", "set", "API_TOKEN", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "choose --profile NAME") {
		t.Fatalf("set missing profile on ambiguous contract: code=%d stderr=%q", code, stderr)
	}
	_, stderr, code = runBinaryInDir(t, dir, map[string]string{"WITHHOLD_VAULT_PASSPHRASE": "wrong-passphrase"}, "value\n", "set", "API_TOKEN", "--profile", "dev", "--store", "vault", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "wrong vault passphrase") {
		t.Fatalf("set wrong passphrase: code=%d stderr=%q", code, stderr)
	}
	// Non-interactive vault without a passphrase fails closed with exit 2.
	_, stderr, code = runBinaryInDir(t, dir, nil, "value\n", "set", "API_TOKEN", "--profile", "dev", "--store", "vault", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "WITHHOLD_VAULT_PASSPHRASE") {
		t.Fatalf("set missing passphrase: code=%d stderr=%q", code, stderr)
	}

	// Piped stdin trimmed only the trailing CRLF; verify the stored value by
	// running the direct profile with --no-redact.
	_, stderr, code = runBinaryInDir(t, dir, env, vaultTestFileSecret+"\n", "set", "FILE_SECRET", "--profile", "dev", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("set FILE_SECRET: code=%d stderr=%q", code, stderr)
	}
	_, stderr, code = runBinaryInDir(t, dir, env, "", "trust", "--dir", state)
	if code != 0 {
		t.Fatalf("approve before run: code=%d stderr=%q", code, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, dir, env, "", "run", "-p", "dev", "--dir", state, "--no-redact", "--",
		currentTestBinary(t), "-test.run=^TestHelperProcessEnv$")
	if code != 0 || parseEnvLines(t, stdout)["API_TOKEN"] != vaultTestTokenSecret || strings.Contains(stderr, vaultTestTokenSecret) {
		t.Fatalf("set value verification: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, dir, env, "", "unset", "API_TOKEN", "--profile", "dev", "--store", "vault", "--dir", state)
	if code != 0 || strings.TrimSpace(stdout) != "Removed API_TOKEN for vault-demo/dev from vault" {
		t.Fatalf("unset: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, vaultTestTokenSecret) {
		t.Fatalf("unset leaked secret: %q %q", stdout, stderr)
	}
	_, stderr, code = runBinaryInDir(t, dir, env, "", "unset", "API_TOKEN", "--profile", "dev", "--store", "vault", "--dir", state)
	if code != 1 || !strings.Contains(stderr, "not found") {
		t.Fatalf("unset missing secret: code=%d stderr=%q", code, stderr)
	}
}

func TestRunDirectMode(t *testing.T) {
	t.Parallel()
	requireSh(t)
	dir := t.TempDir()
	state := t.TempDir()
	writeContract(t, dir, vaultTestContract)
	env := vaultTestEnv(nil)

	setSecret := func(key, value string) {
		t.Helper()
		_, stderr, code := runBinaryInDir(t, dir, env, value+"\n", "set", key, "--profile", "dev", "--store", "vault", "--dir", state)
		if code != 0 {
			t.Fatalf("set %s: code=%d stderr=%q", key, code, stderr)
		}
	}
	setSecret("API_TOKEN", vaultTestTokenSecret)
	setSecret("FILE_SECRET", vaultTestFileSecret)
	stdout, stderr, code := runBinaryInDir(t, dir, env, "", "trust", "--dir", state)
	if code != 0 {
		t.Fatalf("trust approve: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	t.Run("injects secrets and validates non-secret values", func(t *testing.T) {
		script := `printf "API=%s\nAPP=%s\nURL=%s\nMODE=%s\nPROFILE=%s\nRUNMODE=%s\n" "$API_TOKEN" "$APP_NAME" "$APP_URL" "$APP_MODE" "$WITHHOLD_PROFILE" "$WITHHOLD_MODE"`
		stdout, stderr, code := runBinaryInDir(t, dir, env, "", "run", "-p", "dev", "--dir", state, "--", "/bin/sh", "-c", script)
		if code != 0 {
			t.Fatalf("direct run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, vaultTestTokenSecret) {
			t.Fatalf("direct run leaked secret: %q %q", stdout, stderr)
		}
		values := parseEnvLines(t, stdout)
		for key, want := range map[string]string{
			"API":     "[WITHHELD:API_TOKEN]",
			"APP":     "demo-app",
			"URL":     "https://api.acme.org",
			"MODE":    "a",
			"PROFILE": "dev",
			"RUNMODE": "live",
		} {
			if values[key] != want {
				t.Fatalf("child %s=%q, want %q; full=%v", key, values[key], want, values)
			}
		}
	})

	t.Run("materializes private file secret and removes it", func(t *testing.T) {
		tempRoot := t.TempDir()
		env := vaultTestEnv(map[string]string{"TMPDIR": tempRoot})
		script := `p="$FILE_SECRET"; c=$(cat "$p"); if stat -c %a "$p" >/dev/null 2>&1; then m=$(stat -c %a "$p"); else m=$(stat -f %Lp "$p"); fi; printf "path=%s\nmode=%s\ncontent=%s\n" "$p" "$m" "$c"`

		// Redaction also covers raw file-secret content printed to stdout.
		stdout, stderr, code := runBinaryInDir(t, dir, env, "", "run", "-p", "dev", "--dir", state, "--", "/bin/sh", "-c", `cat "$FILE_SECRET"`)
		if code != 0 || strings.TrimSpace(stdout) != "[WITHHELD:FILE_SECRET]" || strings.Contains(stdout+stderr, vaultTestFileSecret) {
			t.Fatalf("file secret redaction: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		stdout, stderr, code = runBinaryInDir(t, dir, env, "", "run", "-p", "dev", "--dir", state, "--no-redact", "--", "/bin/sh", "-c", script)
		if code != 0 {
			t.Fatalf("file secret run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		values := parseEnvLines(t, stdout)
		filePath := values["path"]
		if filePath == "" || values["content"] != vaultTestFileSecret {
			t.Fatalf("file secret output: %v (stdout=%q)", values, stdout)
		}
		if runtime.GOOS != "windows" && values["mode"] != "600" {
			t.Fatalf("file secret mode=%q, want 600", values["mode"])
		}
		if filepath.Base(filePath) != "FILE_SECRET" {
			t.Fatalf("unexpected file path %q", filePath)
		}
		runDir := filepath.Dir(filepath.Dir(filePath))
		if !strings.HasPrefix(filepath.Base(runDir), "withhold-run-") {
			t.Fatalf("run directory %q is not ephemeral", runDir)
		}
		if _, err := os.Stat(filePath); !os.IsNotExist(err) {
			t.Fatalf("ephemeral file still exists: %v", err)
		}
		if _, err := os.Stat(runDir); !os.IsNotExist(err) {
			t.Fatalf("ephemeral run directory still exists: %v", err)
		}
	})

	t.Run("disallowed live value fails closed", func(t *testing.T) {
		t.Cleanup(func() {
			_, _, _ = runBinaryInDir(t, dir, env, "", "unset", "LIVE_KEY", "--profile", "dev", "--store", "vault", "--dir", state)
		})
		// set rejects live credentials in disallowed stages at write time;
		// seed the vault directly so the run-time guard is exercised too.
		vault, err := localvault.Open(localvault.Options{Path: filepath.Join(state, "vault.enc"), Passphrase: []byte(vaultTestPassphrase)})
		if err != nil {
			t.Fatal(err)
		}
		if err := vault.Set(context.Background(), secretstore.Ref{Project: "vault-demo", Profile: "dev", Key: "LIVE_KEY"}, vaultTestLiveSecret); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := runBinaryInDir(t, dir, env, "", "run", "-p", "dev", "--dir", state, "--", "/bin/sh", "-c", "echo should-not-run")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "looks like a live production credential") || strings.Contains(stdout+stderr, vaultTestLiveSecret) || strings.Contains(stdout+stderr, "should-not-run") {
			t.Fatalf("disallowed live value: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

}

func TestDoctor(t *testing.T) {
	t.Parallel()
	tempRoot := t.TempDir()
	state := t.TempDir()
	env := map[string]string{"TMPDIR": tempRoot, "TMP": tempRoot, "TEMP": tempRoot, "WITHHOLD_DIR": state}

	stdout, stderr, code := runBinaryInDir(t, t.TempDir(), env, "", "doctor", "--json")
	if code != 0 {
		t.Fatalf("doctor clean: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var report doctorReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil || report.Schema != 1 || !report.OK || len(report.Checks) != 6 {
		t.Fatalf("doctor json: %s (%v)", stdout, err)
	}
	checks := map[string]doctorCheck{}
	for _, check := range report.Checks {
		checks[check.Name] = check
	}
	for _, name := range []string{"config", "detector", "trust", "store", "orphaned_runs", "mcp"} {
		if check, ok := checks[name]; !ok || !check.OK {
			t.Fatalf("doctor check %q failed: %+v", name, check)
		}
	}
	if trustCheck := checks["trust"]; !strings.Contains(trustCheck.Detail, "trust store readable (0 approved repositories)") {
		t.Fatalf("doctor trust check: %+v", trustCheck)
	}
	if orphanCheck := checks["orphaned_runs"]; !strings.Contains(orphanCheck.Detail, "no orphaned temporary run directories") {
		t.Fatalf("doctor orphaned_runs check: %+v", orphanCheck)
	}

	// Malformed config fails value-free.
	badConfig := t.TempDir()
	writeTestFile(t, filepath.Join(badConfig, "config.toml"), "schema = 1\nunknown = \"TOPSECRET-DOCTOR-VALUE\"\n")
	stdout, stderr, code = runBinaryInDir(t, t.TempDir(), nil, "", "doctor", "--json", "--dir", badConfig)
	if code != 1 || strings.Contains(stdout+stderr, "TOPSECRET") {
		t.Fatalf("doctor malformed config: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil || report.Schema != 1 || report.OK || len(report.Checks) != 6 || report.Checks[0].Name != "config" || report.Checks[0].OK {
		t.Fatalf("doctor malformed report: %s (error=%v)", stdout, err)
	}

	// Corrupted trust store fails read-only.
	trustPath := filepath.Join(state, "trust.json")
	writeTestFile(t, trustPath, "{not valid json")
	if err := localstate.Protect(trustPath); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(trustPath)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runBinaryInDir(t, t.TempDir(), env, "", "doctor", "--json")
	if code != 1 {
		t.Fatalf("doctor corrupted trust: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil || report.OK {
		t.Fatalf("doctor corrupted trust json: %s (%v)", stdout, err)
	}
	trustFailed := false
	for _, check := range report.Checks {
		if check.Name == "trust" {
			trustFailed = !check.OK
		}
	}
	if !trustFailed {
		t.Fatalf("doctor did not fail trust check: %+v", report.Checks)
	}
	after, err := os.ReadFile(trustPath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("doctor modified trust store: before=%q after=%q err=%v", before, after, err)
	}

	// Stale ephemeral run and broker directories fail orphaned_runs; fresh ones are ignored.
	cleanState := t.TempDir()
	oldDir := filepath.Join(tempRoot, "withhold-run-stale")
	oldBroker := filepath.Join(tempRoot, "withhold-broker-stale")
	freshBroker := filepath.Join(tempRoot, "withhold-broker-fresh")
	for _, dir := range []string{oldDir, oldBroker, freshBroker} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	for _, dir := range []string{oldDir, oldBroker} {
		if err := os.Chtimes(dir, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}
	env2 := map[string]string{"TMPDIR": tempRoot, "TMP": tempRoot, "TEMP": tempRoot, "WITHHOLD_DIR": cleanState}
	stdout, stderr, code = runBinaryInDir(t, t.TempDir(), env2, "", "doctor", "--json")
	if code != 1 {
		t.Fatalf("doctor orphaned run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil || report.OK {
		t.Fatalf("doctor orphaned run json: %s (%v)", stdout, err)
	}
	orphanFailed := false
	for _, check := range report.Checks {
		if check.Name == "orphaned_runs" && !check.OK && strings.Contains(check.Detail, "2 orphaned temporary run or proxy directories") && strings.Contains(check.Detail, "withhold-broker-*") {
			orphanFailed = true
		}
	}
	if !orphanFailed {
		t.Fatalf("doctor did not fail orphaned_runs check: %+v", report.Checks)
	}
	if _, err := os.Lstat(freshBroker); err != nil {
		t.Fatalf("doctor flagged or removed fresh broker dir: %v", err)
	}
}
