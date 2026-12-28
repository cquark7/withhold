package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestNestedLiveProjectRunGuard(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `schema = 1
project = "nested-guard-demo"

[profiles.dev]
store = "vault"

[secrets.API_TOKEN]
description = "API token"
`)

	// Nested live project run must fail closed with exit 2 BEFORE trust checks
	// or vault passphrase prompts (notice repo is untrusted and no passphrase set).
	nestedEnv := map[string]string{
		"WITHHOLD_MODE":    "live",
		"WITHHOLD_PROFILE": "staging",
	}
	_, stderr, code := runBinaryInDir(t, repo, nestedEnv, "", "run", "-p", "dev", "--dir", state, "echo", "hi")
	if code != 2 {
		t.Fatalf("nested live run exit code = %d, want 2 (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stderr, `already inside a live withhold session (profile "staging")`) {
		t.Fatalf("nested live run missing clear error: %q", stderr)
	}
	if strings.Contains(stderr, "not trusted") || strings.Contains(stderr, "passphrase") {
		t.Fatalf("nested live run should fail before trust/vault checks: %q", stderr)
	}

	// Live project --dry-run inside an active live project session also fails closed.
	_, stderr, code = runBinaryInDir(t, repo, nestedEnv, "", "run", "--dry-run", "-p", "dev", "--dir", state)
	if code != 2 || !strings.Contains(stderr, `already inside a live withhold session (profile "staging")`) {
		t.Fatalf("nested live dry-run: code=%d stderr=%q", code, stderr)
	}

	// Nested fake (-p test) inside an active live project session MUST remain allowed.
	stdout, stderr, code := runBinaryInDir(t, repo, nestedEnv, "", "run", "-p", "test", "--dir", state, "echo", "fake-ok")
	if code != 0 || strings.TrimSpace(stdout) != "fake-ok" {
		t.Fatalf("nested fake run inside live session failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Outer --shared session (WITHHOLD_MODE=live, WITHHOLD_PROFILE="") MUST allow inner project run.
	_, stderr, code = runBinaryInDir(t, repo, vaultTestEnv(nil), "tok_nested_ok_1234\n", "set", "API_TOKEN", "-p", "dev", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("set: code=%d stderr=%q", code, stderr)
	}
	_, stderr, code = runBinaryInDir(t, repo, nil, "", "trust", "--dir", state)
	if code != 0 {
		t.Fatalf("trust: code=%d stderr=%q", code, stderr)
	}
	sharedOuterEnv := vaultTestEnv(map[string]string{
		"WITHHOLD_MODE":    "live",
		"WITHHOLD_PROFILE": "",
	})
	stdout, stderr, code = runBinaryInDir(t, repo, sharedOuterEnv, "", "run", "-p", "dev", "--dir", state, "echo", "shared-outer-ok")
	if code != 0 || strings.TrimSpace(stdout) != "shared-outer-ok" {
		t.Fatalf("project run inside --shared session failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestEnvStatusOfflineFooterAndGroupedRunHelp(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `schema = 1
project = "status-footer-demo"

[secrets.API_TOKEN]
description = "API token"
`)

	stdout, stderr, code := runBinaryInDir(t, repo, nil, "", "status", "--dir", state)
	if code != 0 {
		t.Fatalf("status: code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "Store presence: not checked offline (run 'withhold status -p dev' to check stored secrets).") {
		t.Fatalf("status missing offline footer:\n%s", stdout)
	}

	// When -p dev is provided, the offline footer must NOT appear.
	stdout, stderr, code = runBinaryInDir(t, repo, vaultTestEnv(nil), "", "status", "-p", "dev", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("status -p dev: code=%d stderr=%q", code, stderr)
	}
	if strings.Contains(stdout, "Store presence: not checked offline") {
		t.Fatalf("status -p dev should not print offline footer:\n%s", stdout)
	}

	// Grouped run --help sections.
	var out, diag bytes.Buffer
	if code := dispatch([]string{"run", "--help"}, &out, &diag, os.Stdin, mapGetenv(nil)); code != 0 {
		t.Fatalf("run --help failed: code=%d stderr=%q", code, diag.String())
	}
	helpText := out.String()
	for _, heading := range []string{"Profile & delivery:", "Debugging & audit:", "Advanced:", "Config overrides:"} {
		if !strings.Contains(helpText, heading) {
			t.Fatalf("run --help missing group %q:\n%s", heading, helpText)
		}
	}
}

func TestHelperProcessStdoutStat(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_STDOUT_STAT") != "1" {
		return
	}
	fiOut, err := os.Stdout.Stat()
	if err != nil {
		os.Exit(125)
	}
	fiErr, err := os.Stderr.Stat()
	if err != nil {
		os.Exit(124)
	}
	_, _ = os.Stdout.WriteString("fd_regular=" + map[bool]string{true: "yes", false: "no"}[fiOut.Mode().IsRegular()] +
		" stderr_regular=" + map[bool]string{true: "yes", false: "no"}[fiErr.Mode().IsRegular()] + "\n")
	_, _ = os.Stdout.WriteString("tp=" + os.Getenv("TERM_PROGRAM") + " tpv=" + os.Getenv("TERM_PROGRAM_VERSION") + " restrict=" + os.Getenv("WITHHOLD_RESTRICT") + " key=" + os.Getenv("ANTHROPIC_API_KEY") + "\n")
	os.Exit(0)
}

func TestSharedProxyOnlyPreservesTerminalMetadataAndDirectStdoutFD(t *testing.T) {
	dir := t.TempDir()
	state := t.TempDir()
	secret := "sk-ant-synthetic-harness-key-1234567890"
	_, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), secret+"\n", "set", "ANTHROPIC_API_KEY", "--shared", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("set --shared: code=%d stderr=%q", code, stderr)
	}

	// Run in-process with regular *os.File descriptors for both stdout and stderr
	// so we verify runner did NOT interpose OS pipes when all secrets are proxied.
	t.Setenv("TERM_PROGRAM", "ghostty")
	t.Setenv("TERM_PROGRAM_VERSION", "1.1.0")
	t.Setenv("GO_WANT_HELPER_STDOUT_STAT", "1")
	outFile, err := os.CreateTemp(t.TempDir(), "harness-out-*")
	if err != nil {
		t.Fatal(err)
	}
	errFile, err := os.CreateTemp(t.TempDir(), "harness-err-*")
	if err != nil {
		t.Fatal(err)
	}
	env := vaultTestEnv(map[string]string{
		"PATH": os.Getenv("PATH"),
	})
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	code = dispatch(
		[]string{"run", "--shared", "--proxy-only", "--var", "ANTHROPIC_API_KEY", "--pass-env", "GO_WANT_HELPER_STDOUT_STAT", "--store", "vault", "--dir", state,
			exe, "-test.run=^TestHelperProcessStdoutStat$"},
		outFile, errFile, os.Stdin, mapGetenv(env),
	)
	_ = outFile.Close()
	_ = errFile.Close()
	errBytes, _ := os.ReadFile(errFile.Name())
	if code != 0 {
		t.Fatalf("run --shared --proxy-only: code=%d stderr=%q", code, string(errBytes))
	}
	data, err := os.ReadFile(outFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if !strings.Contains(got, "fd_regular=yes stderr_regular=yes") {
		t.Fatalf("expected direct stdout and stderr fds without pipes for proxied-only harness run, got:\n%s", got)
	}
	if !strings.Contains(got, "tp=ghostty tpv=1.1.0 restrict=proxy") {
		t.Fatalf("missing terminal metadata or WITHHOLD_RESTRICT=proxy:\n%s", got)
	}
	if !strings.Contains(got, "key=sk-ant-wh_tok_") || strings.Contains(got, secret) {
		t.Fatalf("expected shaped placeholder without raw secret:\n%s", got)
	}
}
