package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/secretstore/localvault"
)

func TestInitForceSafetyAndTrust(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)
	writeContract(t, repo, "project = \"force-demo\"\n\n[profiles.dev]\nstore = \"vault\"\n")
	if _, stderr, code := runBinaryInDir(t, repo, env, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("initial trust: code=%d stderr=%q", code, stderr)
	}
	writeTestFile(t, filepath.Join(repo, ".env"), "API_TOKEN=plaintext-handoff-value\n")

	// --force refuses to ignore stray plaintext files without explicit --no-import.
	_, stderr, code := runBinaryInDir(t, repo, env, "", "init", "--force", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "withhold init --force --no-import") {
		t.Fatalf("init --force with .env: code=%d stderr=%q", code, stderr)
	}

	// --force --no-import overwrites the contract but leaves .env untouched.
	stdout, stderr, code := runBinaryInDir(t, repo, env, "", "init", "--force", "--no-import", "--dir", state)
	if code != 0 || strings.Contains(stdout, "Trust: approved") {
		t.Fatalf("init --force --no-import: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if data, err := os.ReadFile(filepath.Join(repo, ".env")); err != nil || string(data) != "API_TOKEN=plaintext-handoff-value\n" {
		t.Fatalf("--force --no-import changed .env: %q err=%v", data, err)
	}
	if stdout, stderr, code := runBinaryInDir(t, repo, env, "", "trust", "status", "--dir", state); code == 0 || !strings.Contains(stdout, "Status: UNTRUSTED") {
		t.Fatalf("overwritten contract should be untrusted: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestInitForceSuppressesTTYAutoTrust(t *testing.T) {
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, "project = \"force-tty\"\n\n[profiles.dev]\nstore = \"vault\"\n")
	if _, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "trust", "--dir", state); code != 0 {
		t.Fatalf("initial trust: code=%d stderr=%q", code, stderr)
	}
	origIn, origOut := initIsTerminal, initOutIsTerminal
	initIsTerminal = func(*os.File) bool { return true }
	initOutIsTerminal = func(w io.Writer) bool { return true }
	t.Cleanup(func() {
		initIsTerminal = origIn
		initOutIsTerminal = origOut
	})
	t.Chdir(repo)
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	var outBuf, errBuf bytes.Buffer
	code := initCommand(&outBuf, &errBuf, stdin, []string{"--force", "--dir", state}, mapGetenv(map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase}))
	if code != 0 || strings.Contains(outBuf.String(), "Trust: approved") || !strings.Contains(errBuf.String(), "skipped auto-trust because --force replaced withhold.toml") {
		t.Fatalf("TTY init --force trust: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
	}
	if stdout, stderr, code := runBinaryInDir(t, repo, nil, "", "trust", "status", "--dir", state); code == 0 || !strings.Contains(stdout, "Status: UNTRUSTED") {
		t.Fatalf("TTY --force silently approved the replacement contract: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestInitForceExplicitTrustRefusesChangedContract(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	contractPath := writeContract(t, repo, "project = \"force-changed\"\n\n[profiles.dev]\nstore = \"vault\"\n")
	if _, stderr, code := runBinaryInDir(t, repo, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("initial trust: code=%d stderr=%q", code, stderr)
	}
	if err := os.WriteFile(contractPath, []byte("project = \"force-changed\"\n\n[profiles.dev]\nstore = \"vault\"\n\n[secrets.ADDED]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runBinaryInDir(t, repo, nil, "", "init", "--force", "--trust", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "refused --trust because withhold.toml already has unapproved changes") {
		t.Fatalf("init --force --trust on changed contract: code=%d stderr=%q", code, stderr)
	}
	if after, err := os.ReadFile(contractPath); err != nil || string(after) != string(before) {
		t.Fatalf("refused --force --trust modified contract: %q err=%v", after, err)
	}
}

func TestTrustWarnsOnDuplicateProjectAcrossRepos(t *testing.T) {
	t.Parallel()
	state := t.TempDir()
	repoA := t.TempDir()
	repoB := t.TempDir()
	writeContract(t, repoA, "project = \"shared-project\"\n\n[profiles.dev]\nstore = \"vault\"\n")
	writeContract(t, repoB, "project = \"shared-project\"\n\n[profiles.dev]\nstore = \"vault\"\n")
	if _, stderr, code := runBinaryInDir(t, repoA, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust repo A: code=%d stderr=%q", code, stderr)
	}
	stdout, stderr, code := runBinaryInDir(t, repoB, nil, "", "trust", "--json", "--dir", state)
	if code != 0 || !json.Valid([]byte(stdout)) {
		t.Fatalf("trust repo B json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	canonicalA, err := filepath.EvalSymlinks(repoA)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, `project "shared-project" is also approved for repository `+canonicalA) ||
		!strings.Contains(stderr, "both repositories share the same stored secrets") {
		t.Fatalf("missing duplicate-project warning: %q", stderr)
	}
}

func TestInitWarnsOnDuplicateProjectBeforeImport(t *testing.T) {
	t.Parallel()
	state := t.TempDir()
	env := vaultTestEnv(nil)
	alpha := filepath.Join(t.TempDir(), "team-alpha", "api")
	beta := filepath.Join(t.TempDir(), "team-beta", "api")

	writeTestFile(t, filepath.Join(alpha, ".env"), "API_KEY=alpha-val\n")
	if stdout, stderr, code := runBinaryInDir(t, alpha, env, "", "init", "--yes", "--dir", state, "--store", "vault", "--no-hook"); code != 0 {
		t.Fatalf("init alpha: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stdout, stderr, code := runBinaryInDir(t, alpha, env, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust alpha: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	writeTestFile(t, filepath.Join(beta, ".env"), "API_KEY=beta-val\n")
	stdout, stderr, code := runBinaryInDir(t, beta, env, "", "init", "--dry-run", "--dir", state, "--store", "vault", "--no-hook")
	if code != 0 {
		t.Fatalf("init beta dry-run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "both repositories share the same stored secrets") || !strings.Contains(stdout, "pass --project") || !strings.Contains(stdout, filepath.Join("team-alpha", "api")) {
		t.Fatalf("init beta dry-run missing collision warning: stdout=%q stderr=%q", stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, beta, env, "", "init", "--yes", "--project", "api-beta", "--dir", state, "--store", "vault", "--no-hook")
	if code != 0 {
		t.Fatalf("init beta import: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	v, err := localvault.Open(localvault.Options{
		Path:       filepath.Join(state, "vault.enc"),
		Passphrase: []byte(vaultTestPassphrase),
	})
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	got, err := v.Get(context.Background(), secretstore.Ref{Project: "api", Profile: "dev", Key: "API_KEY"})
	_ = v.Close()
	if err != nil || got != "alpha-val" {
		t.Fatalf("alpha secret = (%q, %v), want alpha-val untouched", got, err)
	}
}

func TestInitRejectsInvalidExplicitProject(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, stderr, code := runBinaryInDir(t, dir, nil, "", "init", "--project", "bad name")
	if code != 2 || !strings.Contains(stderr, "invalid --project") {
		t.Fatalf("init invalid --project: code=%d stderr=%q", code, stderr)
	}
}
