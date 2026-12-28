package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/secretstore/localvault"
)

func TestSharedValidationBoundaries(t *testing.T) {
	t.Parallel()
	requireSh(t)
	env := vaultTestEnv(nil)

	t.Run("set shared rejects restricted names before store or config writes", func(t *testing.T) {
		for _, key := range []string{"NODE_OPTIONS", "PATH", "LD_PRELOAD"} {
			state := t.TempDir()
			_, stderr, code := runBinaryInDir(t, t.TempDir(), env, "synthetic-value\n",
				"set", key, "--shared", "--store", "vault", "--dir", state)
			if code != 2 || !strings.Contains(stderr, "restricted system/runtime variable") || strings.Contains(stderr, "synthetic-value") {
				t.Fatalf("set %s --shared: code=%d stderr=%q", key, code, stderr)
			}
			if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
				t.Fatalf("set %s --shared opened/created store before validation (err=%v)", key, err)
			}
			if _, err := os.Stat(filepath.Join(state, "config.toml")); !os.IsNotExist(err) {
				t.Fatalf("set %s --shared wrote config before validation (err=%v)", key, err)
			}
		}
	})

	t.Run("set shared rejects NUL bytes before opening store", func(t *testing.T) {
		state := t.TempDir()
		nulFile := filepath.Join(t.TempDir(), "nul.txt")
		if err := os.WriteFile(nulFile, []byte("nul-shared-never-echo\x00tail\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := runBinaryInDir(t, t.TempDir(), env, "",
			"set", "API_TOKEN", "--shared", "--store", "vault", "--dir", state, "--from-file", nulFile)
		if code != 2 || !strings.Contains(stderr, "must not contain NUL (0x00) bytes") || strings.Contains(stderr, "nul-shared-never-echo") {
			t.Fatalf("set shared NUL: code=%d stderr=%q", code, stderr)
		}
		if strings.Contains(stderr, "--type file") {
			t.Fatalf("shared NUL diagnostic must not suggest --type file: %q", stderr)
		}
		if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
			t.Fatalf("set shared NUL opened/created store before validation (err=%v)", err)
		}
	})

	t.Run("run shared rejects explicit restricted var", func(t *testing.T) {
		_, stderr, code := runBinaryInDir(t, t.TempDir(), env, "",
			"run", "--shared", "--var", "NODE_OPTIONS", "--store", "vault", "--dir", t.TempDir(),
			"--", "/bin/sh", "-c", "echo CHILD_RAN")
		if code != 2 || !strings.Contains(stderr, "restricted system/runtime variable") || strings.Contains(stderr, "CHILD_RAN") {
			t.Fatalf("run --shared restricted var: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("run shared fails closed on legacy restricted stored key", func(t *testing.T) {
		state := t.TempDir()
		v, err := localvault.Open(localvault.Options{
			Path:       filepath.Join(state, "vault.enc"),
			Passphrase: []byte(vaultTestPassphrase),
			KDF:        vaultKDF,
		})
		if err != nil {
			t.Fatalf("open vault: %v", err)
		}
		if err := v.Set(context.Background(), secretstore.Ref{Project: sharedSecretProject, Profile: sharedSecretProfile, Key: "NODE_OPTIONS"}, "--inspect"); err != nil {
			t.Fatalf("seed restricted shared key: %v", err)
		}
		_ = v.Close()
		_, stderr, code := runBinaryInDir(t, t.TempDir(), env, "",
			"run", "--shared", "--store", "vault", "--dir", state,
			"--", "/bin/sh", "-c", "echo CHILD_RAN")
		if code != 2 || !strings.Contains(stderr, `stored shared secret "NODE_OPTIONS" is a restricted system/runtime variable`) ||
			!strings.Contains(stderr, "withhold unset NODE_OPTIONS --shared") || strings.Contains(stderr, "CHILD_RAN") {
			t.Fatalf("run --shared legacy restricted key: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("setup from warns on restricted names and preserves file", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		writeContract(t, repo, `project = "restricted-handoff"

[profiles.dev]
store = "vault"

[secrets]
API_TOKEN = {}
`)
		handoff := filepath.Join(t.TempDir(), "handoff.env")
		writeTestFile(t, handoff, "API_TOKEN=tok-valid-0123456789\nNODE_OPTIONS=--max-old-space-size=1\n")
		stdout, stderr, code := runBinaryInDir(t, repo, env, "",
			"setup", "-p", "dev", "--from", handoff, "--wipe", "--dir", state)
		if code != 0 {
			t.Fatalf("setup restricted handoff: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stderr, `skipped restricted system/runtime variable "NODE_OPTIONS"`) || !strings.Contains(stderr, "kept "+handoff) {
			t.Fatalf("missing restricted/kept warning: %q", stderr)
		}
		if _, err := os.Stat(handoff); err != nil {
			t.Fatalf("restricted handoff should be preserved: %v", err)
		}
	})
}

func TestSetRejectsFakeProfileBeforeReadingInput(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `project = "fake-set"

[profiles.test]
fake = true

[profiles.dev]
store = "vault"

[secrets]
API_TOKEN = {}
`)
	_, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "should-not-stored\n",
		"set", "API_TOKEN", "-p", "test", "--store", "vault", "--dir", state)
	if code != 2 || !strings.Contains(stderr, "uses fake values and does not store secrets") || strings.Contains(stderr, "should-not-stored") {
		t.Fatalf("set on fake profile: code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
		t.Fatalf("set on fake profile opened/created store (err=%v)", err)
	}
}

func TestSetStringSecretsRejectNUL(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)
	writeContract(t, repo, `project = "nul-string"

[profiles.dev]
store = "vault"

[secrets]
API_TOKEN = {}
`)

	nulFile := filepath.Join(t.TempDir(), "nul.txt")
	if err := os.WriteFile(nulFile, []byte("nul-string-never-echo\x00tail\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runBinaryInDir(t, repo, env, "",
		"set", "API_TOKEN", "-p", "dev", "--store", "vault", "--dir", state, "--from-file", nulFile)
	if code != 2 || !strings.Contains(stderr, "must not contain NUL (0x00) bytes") ||
		!strings.Contains(stderr, "--type file") || strings.Contains(stderr, "nul-string-never-echo") {
		t.Fatalf("set string NUL --from-file: code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
		t.Fatalf("set string NUL opened/created store before validation (err=%v)", err)
	}

	handoff := filepath.Join(t.TempDir(), "nul.env")
	if err := os.WriteFile(handoff, []byte("API_TOKEN=nul-handoff-never-echo\x00tail\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = runBinaryInDir(t, repo, env, "",
		"setup", "-p", "dev", "--from", handoff, "--dir", state)
	if code != 2 || !strings.Contains(stderr, "must not contain NUL (0x00) bytes") ||
		!strings.Contains(stderr, "--type file") || strings.Contains(stderr, "nul-handoff-never-echo") {
		t.Fatalf("setup from string NUL: code=%d stderr=%q", code, stderr)
	}

	initRepo := t.TempDir()
	initState := t.TempDir()
	dotenv := filepath.Join(initRepo, ".env")
	if err := os.WriteFile(dotenv, []byte("API_TOKEN=nul-init-never-echo\x00tail\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = runBinaryInDir(t, initRepo, env, "",
		"init", "--yes", "--store", "vault", "--wipe", "--no-hook", "--dir", initState)
	if code != 2 || !strings.Contains(stderr, "NUL (0x00)") ||
		!strings.Contains(stderr, "--type file") || strings.Contains(stderr, "nul-init-never-echo") {
		t.Fatalf("init string NUL: code=%d stderr=%q", code, stderr)
	}
	if _, statErr := os.Stat(dotenv); statErr != nil {
		t.Fatalf("init string NUL removed source file: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(initRepo, "withhold.toml")); !os.IsNotExist(statErr) {
		t.Fatalf("init string NUL wrote withhold.toml (err=%v)", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(initState, "vault.enc")); !os.IsNotExist(statErr) {
		t.Fatalf("init string NUL opened/created store (err=%v)", statErr)
	}
}

func TestFileSecretPipedStdinPreservesRawBytes(t *testing.T) {
	t.Parallel()
	requireSh(t)
	repo := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)
	writeContract(t, repo, `project = "raw-file-secret"

[profiles.dev]
store = "vault"

[secrets.RAW_FROM_STDIN]
type = "file"

[secrets.RAW_FROM_FILE]
type = "file"
`)
	raw := []byte{0x00, 0x01, 'a', 'b', '\n'}
	stdout, stderr, code := runBinaryInDir(t, repo, env, string(raw),
		"set", "RAW_FROM_STDIN", "-p", "dev", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("set RAW_FROM_STDIN: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	source := filepath.Join(t.TempDir(), "raw.bin")
	if err := os.WriteFile(source, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, env, "",
		"set", "RAW_FROM_FILE", "-p", "dev", "--store", "vault", "--dir", state, "--from-file", source)
	if code != 0 {
		t.Fatalf("set RAW_FROM_FILE: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, stderr, code := runBinaryInDir(t, repo, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust: code=%d stderr=%q", code, stderr)
	}
	outStdin := filepath.Join(t.TempDir(), "stdin.out")
	outFile := filepath.Join(t.TempDir(), "file.out")
	stdout, stderr, code = runBinaryInDir(t, repo, env, "",
		"run", "-p", "dev", "--store", "vault", "--dir", state, "--",
		"/bin/sh", "-c", `cp "$RAW_FROM_STDIN" "$1"; cp "$RAW_FROM_FILE" "$2"`, "--", outStdin, outFile)
	if code != 0 {
		t.Fatalf("run file secrets: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, outPath := range []string{outStdin, outFile} {
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read %s: %v", outPath, err)
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("%s bytes = %x, want %x", outPath, got, raw)
		}
	}
}
