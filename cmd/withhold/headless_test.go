package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/secretstore/keychain"
	"github.com/cquark7/withhold/internal/secretstore/localvault"
)

func TestEnvSetupFromStdinAndVaultTTYFallback(t *testing.T) {
	repo := t.TempDir()
	stateDir := t.TempDir()
	tomlPath := filepath.Join(repo, contract.Filename)
	raw := `project = "stdin-demo"

[profiles.dev]
store = "vault"

[secrets]
API_KEY = { allow_hosts = ["api.example.com"] }
DB_URL = {}
`
	if err := os.WriteFile(tomlPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Chdir(repo)

	// 1. --from - --wipe is rejected with exit 2.
	var out, diag bytes.Buffer
	code := envSetupCommand(&out, &diag, nil, []string{"-p", "dev", "--dir", stateDir, "--from", "-", "--wipe"}, noEnv)
	if code != 2 || !strings.Contains(diag.String(), "--wipe cannot be used with --from -") {
		t.Fatalf("--from - --wipe = %d, diag=%s", code, diag.String())
	}

	// 2. --from - with vault passphrase via WITHHOLD_VAULT_PASSPHRASE imports without touching disk.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("API_KEY=tok_stdin_123456\nDB_URL=postgres://user:pass@localhost/db\nIGNORED_VAR=hello\n")
	_ = w.Close()
	defer func() { _ = r.Close() }()

	envWithPass := func(k string) string {
		if k == "WITHHOLD_VAULT_PASSPHRASE" {
			return "test-passphrase-123"
		}
		return ""
	}
	out.Reset()
	diag.Reset()
	code = envSetupCommand(&out, &diag, r, []string{"-p", "dev", "--dir", stateDir, "--from", "-", "--trust"}, envWithPass)
	if code != 0 {
		t.Fatalf("--from - with vault passphrase failed (%d): out=%s diag=%s", code, out.String(), diag.String())
	}
	if !strings.Contains(out.String(), "Configured 2 secret(s)") || !strings.Contains(out.String(), "from stdin") {
		t.Fatalf("unexpected setup output:\n%s", out.String())
	}

	// Verify stored in vault.
	v, err := localvault.Open(localvault.Options{
		Path:       filepath.Join(stateDir, "vault.enc"),
		Passphrase: []byte("test-passphrase-123"),
	})
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	gotAPI, err := v.Get(t.Context(), secretstore.Ref{Project: "stdin-demo", Profile: "dev", Key: "API_KEY"})
	if err != nil || gotAPI != "tok_stdin_123456" {
		t.Fatalf("stored API_KEY = (%q, %v)", gotAPI, err)
	}

	// 3. --from - with vault and NO env passphrase falls back to controlling TTY.
	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.WriteString("API_KEY=tok_stdin_updated\nDB_URL=postgres://user:pass@localhost/db2\n")
	_ = w2.Close()
	defer func() { _ = r2.Close() }()

	ttyIn, ttyInW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = ttyInW.Close()
	defer func() { _ = ttyIn.Close() }()
	ttyOut, err := os.CreateTemp(t.TempDir(), "tty-out")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ttyOut.Close() }()

	origOpenTTY := openVaultTTY
	origReadPass := vaultReadPassword
	openVaultTTY = func() (*ttyIO, error) {
		return &ttyIO{in: ttyIn, out: ttyOut}, nil
	}
	vaultReadPassword = func(_ *os.File) ([]byte, error) {
		return []byte("test-passphrase-123"), nil
	}
	t.Cleanup(func() {
		openVaultTTY = origOpenTTY
		vaultReadPassword = origReadPass
	})

	out.Reset()
	diag.Reset()
	code = envSetupCommand(&out, &diag, r2, []string{"-p", "dev", "--dir", stateDir, "--from", "-"}, noEnv)
	if code != 0 {
		t.Fatalf("--from - with controlling TTY fallback failed (%d): out=%s diag=%s", code, out.String(), diag.String())
	}

	// 4. Truly headless (no env passphrase, no TTY) fails closed with exit 2 and exact hint.
	openVaultTTY = func() (*ttyIO, error) {
		return nil, errors.New("no interactive terminal")
	}
	r3, w3, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w3.WriteString("API_KEY=tok_headless\n")
	_ = w3.Close()
	defer func() { _ = r3.Close() }()

	out.Reset()
	diag.Reset()
	code = envSetupCommand(&out, &diag, r3, []string{"-p", "dev", "--dir", stateDir, "--from", "-"}, noEnv)
	if code != 2 || !strings.Contains(diag.String(), "WITHHOLD_VAULT_PASSPHRASE") {
		t.Fatalf("headless --from - without passphrase = %d, diag=%s", code, diag.String())
	}

	// 5. Empty, comment-only, and non-dotenv stdin fail closed with exit 2 (never silent exit 0).
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"empty", ""},
		{"comments only", "# just a comment\n\n"},
		{"garbage clipboard", "NOT_A_VALID_LINE\n"},
		{"mixed valid and garbage", "API_KEY=tok_valid_123\nGARBAGE_LINE_WITHOUT_EQUALS\n"},
	} {
		t.Run("reject_stdin/"+tc.name, func(t *testing.T) {
			pr, pw, pipeErr := os.Pipe()
			if pipeErr != nil {
				t.Fatal(pipeErr)
			}
			_, _ = pw.WriteString(tc.input)
			_ = pw.Close()
			defer func() { _ = pr.Close() }()

			var sOut, sDiag bytes.Buffer
			gotCode := envSetupCommand(&sOut, &sDiag, pr, []string{"-p", "dev", "--dir", stateDir, "--from", "-"}, envWithPass)
			if gotCode != 2 {
				t.Fatalf("env setup --from - (%s) = %d, want 2; out=%q diag=%q", tc.name, gotCode, sOut.String(), sDiag.String())
			}
			if strings.Contains(sDiag.String(), "tok_valid_123") || strings.Contains(sDiag.String(), "NOT_A_VALID_LINE") {
				t.Fatalf("diagnostic echoed stdin content: %q", sDiag.String())
			}
		})
	}

	// 6. Read-only `status` MUST NOT prompt on /dev/tty even when openVaultTTY is available.
	ttyCalls := 0
	openVaultTTY = func() (*ttyIO, error) {
		ttyCalls++
		return &ttyIO{in: ttyIn, out: ttyOut}, nil
	}
	out.Reset()
	diag.Reset()
	code = statusCommand(&out, &diag, nil, []string{"-p", "dev", "--dir", stateDir}, noEnv)
	if ttyCalls != 0 {
		t.Fatalf("env status called openVaultTTY %d times, want 0 (status must never prompt)", ttyCalls)
	}
	if code != 0 || !strings.Contains(out.String(), "Store check: unavailable") {
		t.Fatalf("expected store unavailable note without vault passphrase, got:\n%s", out.String())
	}
}

func TestVaultStatusInteractiveAndMissingVault(t *testing.T) {
	repo := t.TempDir()
	stateDir := t.TempDir()
	writeContract(t, repo, "project = \"vault-status-test\"\n\n[profiles.dev]\nstore = \"vault\"\n\n[secrets.API_KEY]\n")
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repo); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	origIsTTY := statusIsTerminal
	origReadPass := vaultReadPassword
	t.Cleanup(func() {
		statusIsTerminal = origIsTTY
		vaultReadPassword = origReadPass
	})

	fakeTTY, err := os.CreateTemp(t.TempDir(), "fake-tty")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fakeTTY.Close() }()

	prompts := 0
	statusIsTerminal = func(f *os.File) bool { return f == fakeTTY }
	vaultReadPassword = func(_ *os.File) ([]byte, error) {
		prompts++
		return []byte("test-passphrase-123"), nil
	}

	// 1. Missing vault.enc: status -p dev and status --shared treat vault as empty without prompting.
	var out, diag bytes.Buffer
	code := statusCommand(&out, &diag, fakeTTY, []string{"-p", "dev", "--store", "vault", "--dir", stateDir}, noEnv)
	if code != 0 || prompts != 0 || strings.Contains(out.String(), "Store check: unavailable") || !strings.Contains(out.String(), "stored=missing") {
		t.Fatalf("missing vault status -p dev: code=%d prompts=%d out=%q diag=%q", code, prompts, out.String(), diag.String())
	}
	out.Reset()
	diag.Reset()
	code = statusCommand(&out, &diag, fakeTTY, []string{"--shared", "--store", "vault", "--dir", stateDir}, noEnv)
	if code != 0 || prompts != 0 || strings.Contains(out.String(), "Store check: unavailable") || !strings.Contains(out.String(), "(none)") {
		t.Fatalf("missing vault status --shared: code=%d prompts=%d out=%q diag=%q", code, prompts, out.String(), diag.String())
	}

	// Seed vault.enc with one key.
	envWithPass := mapGetenv(map[string]string{"WITHHOLD_VAULT_PASSPHRASE": "test-passphrase-123"})
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("synthetic-secret-val\n")
	_ = w.Close()
	out.Reset()
	diag.Reset()
	if code := envSetCommand(&out, &diag, r, []string{"API_KEY", "-p", "dev", "--store", "vault", "--dir", stateDir}, envWithPass); code != 0 {
		t.Fatalf("seed vault set failed: code=%d diag=%q", code, diag.String())
	}
	_ = r.Close()

	// 2. Interactive TTY status prompts once and reports stored=yes.
	out.Reset()
	diag.Reset()
	prompts = 0
	code = statusCommand(&out, &diag, fakeTTY, []string{"-p", "dev", "--store", "vault", "--dir", stateDir}, noEnv)
	if code != 0 || prompts != 1 || !strings.Contains(out.String(), "stored=yes") || !strings.Contains(diag.String(), "Vault passphrase:") {
		t.Fatalf("TTY status unlock: code=%d prompts=%d out=%q diag=%q", code, prompts, out.String(), diag.String())
	}

	// 3. Wrong passphrase populates Store check: unavailable without duplicating error to stderr.
	vaultReadPassword = func(_ *os.File) ([]byte, error) {
		prompts++
		return []byte("wrong-passphrase"), nil
	}
	out.Reset()
	diag.Reset()
	prompts = 0
	code = statusCommand(&out, &diag, fakeTTY, []string{"-p", "dev", "--store", "vault", "--dir", stateDir}, noEnv)
	if code != 0 || prompts != 1 || !strings.Contains(out.String(), "wrong vault passphrase") || strings.Contains(diag.String(), "wrong vault passphrase") {
		t.Fatalf("TTY wrong passphrase: code=%d prompts=%d out=%q diag=%q", code, prompts, out.String(), diag.String())
	}

	// 4. Ctrl-C during vault prompt exits 130 immediately.
	vaultReadPassword = func(_ *os.File) ([]byte, error) {
		prompts++
		return nil, errTerminalInterrupted
	}
	out.Reset()
	diag.Reset()
	code = statusCommand(&out, &diag, fakeTTY, []string{"-p", "dev", "--store", "vault", "--dir", stateDir}, noEnv)
	if code != 130 {
		t.Fatalf("TTY Ctrl-C exit = %d, want 130 (out=%q diag=%q)", code, out.String(), diag.String())
	}

	// 5. --json never prompts even when stdin is a TTY.
	prompts = 0
	out.Reset()
	diag.Reset()
	code = statusCommand(&out, &diag, fakeTTY, []string{"-p", "dev", "--store", "vault", "--dir", stateDir, "--json"}, noEnv)
	if code != 0 || prompts != 0 || !strings.Contains(out.String(), "WITHHOLD_VAULT_PASSPHRASE") {
		t.Fatalf("status --json in TTY: code=%d prompts=%d out=%q diag=%q", code, prompts, out.String(), diag.String())
	}

	// 6. Non-vault store error in TTY (openbao missing token) stays in Store check without leaking to stderr.
	out.Reset()
	diag.Reset()
	code = statusCommand(&out, &diag, fakeTTY, []string{"-p", "dev", "--store", "openbao", "--dir", stateDir}, mapGetenv(map[string]string{"WITHHOLD_OPENBAO_ADDR": "http://127.0.0.1:8200"}))
	if code != 0 || !strings.Contains(out.String(), "openbao requires a token") || strings.Contains(diag.String(), "openbao requires a token") {
		t.Fatalf("TTY openbao error handling: code=%d out=%q diag=%q", code, out.String(), diag.String())
	}
}

func TestVaultRejectsEmptyNewPassphraseBeforeConfirm(t *testing.T) {
	stateDir := t.TempDir()
	fakeTTY, err := os.CreateTemp(t.TempDir(), "fake-tty")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fakeTTY.Close() }()

	origIsTTY := statusIsTerminal
	origReadPass := vaultReadPassword
	t.Cleanup(func() {
		statusIsTerminal = origIsTTY
		vaultReadPassword = origReadPass
	})

	prompts := 0
	statusIsTerminal = func(f *os.File) bool { return f == fakeTTY }
	vaultReadPassword = func(_ *os.File) ([]byte, error) {
		prompts++
		return []byte{}, nil
	}

	var diag bytes.Buffer
	store, code := openSecretStore("vault", stateDir, config.Stores{}, fakeTTY, &diag, noEnv, true)
	if store != nil || code != 1 {
		t.Fatalf("openSecretStore empty new pass = (%v, %d), want (nil, 1)", store, code)
	}
	if prompts != 1 {
		t.Fatalf("prompt count = %d, want 1 (must reject before confirm prompt); diag=%q", prompts, diag.String())
	}
	if strings.Contains(diag.String(), "Confirm vault passphrase") || !strings.Contains(diag.String(), "must not be empty") {
		t.Fatalf("unexpected diagnostics: %q", diag.String())
	}
	if _, statErr := os.Lstat(filepath.Join(stateDir, "vault.enc")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("vault.enc should not be created on empty passphrase: err=%v", statErr)
	}
}

func TestDoctorOfflineStoreCheck(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	origGOOS := doctorGOOS
	origLookPath := doctorLookPath
	t.Cleanup(func() {
		doctorGOOS = origGOOS
		doctorLookPath = origLookPath
	})

	// 1. Headless Linux keychain missing secret-tool / D-Bus -> WARN (exit 0, ok=true, warn=true).
	t.Run("linux headless keychain warns and exits 0", func(t *testing.T) {
		stateDir := t.TempDir()
		doctorGOOS = "linux"
		doctorLookPath = func(string) (string, error) { return "", errors.New("not found") }

		var out, diag bytes.Buffer
		code := doctorCommand(&out, &diag, []string{"--dir", stateDir}, noEnv)
		if code != 0 {
			t.Fatalf("doctor headless linux = %d, want 0; out=%s diag=%s", code, out.String(), diag.String())
		}
		if !strings.Contains(out.String(), "WARN store:") || !strings.Contains(out.String(), "--store vault") || !strings.Contains(out.String(), "withhold config --init") {
			t.Fatalf("doctor missing WARN store hint:\n%s", out.String())
		}

		out.Reset()
		code = doctorCommand(&out, &diag, []string{"--dir", stateDir, "--json"}, noEnv)
		if code != 0 {
			t.Fatalf("doctor --json = %d, want 0", code)
		}
		var rep doctorReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if !rep.OK {
			t.Fatalf("report.OK = false on warn-only store check: %+v", rep)
		}
		foundStore := false
		for _, ch := range rep.Checks {
			if ch.Name == "store" {
				foundStore = true
				if !ch.OK || !ch.Warn {
					t.Fatalf("store check = %+v, want OK=true Warn=true", ch)
				}
			}
		}
		if !foundStore {
			t.Fatalf("store check missing from doctor report: %+v", rep.Checks)
		}
	})

	// 2. OpenBao non-HTTPS remote address -> hard FAIL (exit 1).
	t.Run("openbao insecure remote addr fails with exit 1", func(t *testing.T) {
		stateDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(stateDir, "config.toml"), []byte("schema = 1\n[stores]\ndefault = \"openbao\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		env := func(k string) string {
			if k == "WITHHOLD_OPENBAO_ADDR" {
				return "http://vault.example.com:8200"
			}
			return ""
		}
		var out, diag bytes.Buffer
		code := doctorCommand(&out, &diag, []string{"--dir", stateDir}, env)
		if code != 1 || !strings.Contains(out.String(), "FAIL store:") {
			t.Fatalf("doctor insecure openbao = %d, want 1; out=%s", code, out.String())
		}
	})

	// 2b. OpenBao invalid mount path -> hard FAIL (exit 1).
	t.Run("openbao invalid mount fails with exit 1", func(t *testing.T) {
		stateDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(stateDir, "config.toml"), []byte("schema = 1\n[stores]\ndefault = \"openbao\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		env := func(k string) string {
			switch k {
			case "WITHHOLD_OPENBAO_ADDR":
				return "https://vault.example.com:8200"
			case "WITHHOLD_OPENBAO_MOUNT":
				return "../escape"
			default:
				return ""
			}
		}
		var out, diag bytes.Buffer
		code := doctorCommand(&out, &diag, []string{"--dir", stateDir}, env)
		if code != 1 || !strings.Contains(out.String(), "FAIL store:") {
			t.Fatalf("doctor invalid openbao mount = %d, want 1; out=%s", code, out.String())
		}
	})

	// 3. Vault world-readable or unreadable permissions -> hard FAIL (exit 1) on Unix.
	if runtime.GOOS != "windows" {
		t.Run("world-readable vault.enc fails with chmod hint", func(t *testing.T) {
			stateDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(stateDir, "config.toml"), []byte("schema = 1\n[stores]\ndefault = \"vault\"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			vaultPath := filepath.Join(stateDir, "vault.enc")
			if err := os.WriteFile(vaultPath, []byte("ciphertext"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(vaultPath, 0o644); err != nil {
				t.Fatal(err)
			}
			var out, diag bytes.Buffer
			code := doctorCommand(&out, &diag, []string{"--dir", stateDir}, noEnv)
			if code != 1 || !strings.Contains(out.String(), "FAIL store:") || !strings.Contains(out.String(), "chmod 0600") {
				t.Fatalf("doctor world-readable vault = %d, out=%s", code, out.String())
			}
		})

		t.Run("unreadable vault.enc fails with exit 1", func(t *testing.T) {
			stateDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(stateDir, "config.toml"), []byte("schema = 1\n[stores]\ndefault = \"vault\"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			vaultPath := filepath.Join(stateDir, "vault.enc")
			if err := os.WriteFile(vaultPath, []byte("ciphertext"), 0o200); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(vaultPath, 0o200); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(vaultPath, 0o600) })
			var out, diag bytes.Buffer
			code := doctorCommand(&out, &diag, []string{"--dir", stateDir}, noEnv)
			if code != 1 || !strings.Contains(out.String(), "FAIL store:") || !strings.Contains(out.String(), "chmod 0600") {
				t.Fatalf("doctor unreadable vault = %d, out=%s", code, out.String())
			}
		})
	}

	// 4. 1Password missing op binary -> WARN (exit 0), honoring [stores.1password].bin.
	t.Run("1password missing op warns and exits 0", func(t *testing.T) {
		stateDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(stateDir, "config.toml"), []byte("schema = 1\n[stores]\ndefault = \"1password\"\n[stores.1password]\nbin = \"/custom/op\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var lookedUp string
		doctorLookPath = func(bin string) (string, error) {
			lookedUp = bin
			return "", errors.New("not found")
		}
		var out, diag bytes.Buffer
		code := doctorCommand(&out, &diag, []string{"--dir", stateDir}, noEnv)
		if code != 0 || !strings.Contains(out.String(), "WARN store:") || lookedUp != "/custom/op" {
			t.Fatalf("doctor missing op = %d, lookedUp=%q, out=%s", code, lookedUp, out.String())
		}
	})

	// 5. OpenBao config.toml [stores.openbao].addr honored by doctor without env vars.
	t.Run("openbao config.toml addr honored by doctor", func(t *testing.T) {
		stateDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(stateDir, "config.toml"), []byte("schema = 1\n[stores]\ndefault = \"openbao\"\n[stores.openbao]\naddr = \"https://bao.example.com\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, diag bytes.Buffer
		code := doctorCommand(&out, &diag, []string{"--dir", stateDir}, noEnv)
		if code != 0 || !strings.Contains(out.String(), "WARN store: openbao address valid, but token is unset") {
			t.Fatalf("doctor config.toml openbao = %d, out=%s", code, out.String())
		}
	})
}

func TestFormatStoreErrorKeychainHint(t *testing.T) {
	freshDir := t.TempDir()
	msg := formatStoreError("keychain", freshDir, "read secret \"API_KEY\"", fmt.Errorf("keychain: %w", secretstore.ErrUnavailable))
	if !strings.Contains(msg, "OS keychain is unavailable in this session") || !strings.Contains(msg, "withhold config --init") || !strings.Contains(msg, "--store vault") {
		t.Fatalf("unexpected fresh keychain hint: %s", msg)
	}
	if strings.Contains(msg, "has secrets stored in keychain") {
		t.Fatalf("fresh keychain hint should not claim populated keychain: %s", msg)
	}

	populatedDir := t.TempDir()
	indexPath := filepath.Join(populatedDir, "keychain-index.json")
	if err := os.WriteFile(indexPath, []byte(`{"version":1,"keys":{"demo":{"dev":["API_KEY"]}}}`), 0o600); err != nil {
		t.Fatalf("write keychain-index.json: %v", err)
	}
	if err := localstate.Protect(indexPath); err != nil {
		t.Fatalf("protect keychain-index.json: %v", err)
	}
	origGOOS := storeGOOS
	t.Cleanup(func() { storeGOOS = origGOOS })

	storeGOOS = "darwin"
	darwinMsg := formatStoreError("keychain", populatedDir, "read secret \"API_KEY\"", fmt.Errorf("keychain: %w", secretstore.ErrUnavailable))
	if !strings.Contains(darwinMsg, "withhold has secrets stored in keychain on this machine") ||
		!strings.Contains(darwinMsg, "security unlock-keychain") ||
		!strings.Contains(darwinMsg, "--from-store keychain --store vault --all-profiles") {
		t.Fatalf("unexpected populated darwin keychain hint: %s", darwinMsg)
	}

	storeGOOS = "linux"
	linuxMsg := formatStoreError("keychain", populatedDir, "read secret \"API_KEY\"", fmt.Errorf("keychain: %w", secretstore.ErrUnavailable))
	if !strings.Contains(linuxMsg, "withhold has secrets stored in keychain on this machine") ||
		!strings.Contains(linuxMsg, "unlock your desktop keyring") ||
		strings.Contains(linuxMsg, "security unlock-keychain") ||
		!strings.Contains(linuxMsg, "--from-store keychain --store vault --all-profiles") {
		t.Fatalf("unexpected populated linux keychain hint: %s", linuxMsg)
	}

	other := formatStoreError("vault", freshDir, "read secret \"API_KEY\"", secretstore.ErrLocked)
	if strings.Contains(other, "OS keychain") {
		t.Fatalf("non-keychain error unexpectedly included keychain hint: %s", other)
	}
	opErr := formatStoreError("1password", freshDir, "read secret \"API_KEY\"", fmt.Errorf("1password: vault \"withhold\" not found: %w", secretstore.ErrUnavailable))
	if opErr != `cannot read secret "API_KEY" in 1password: vault "withhold" not found` {
		t.Fatalf("1password formatted error = %q", opErr)
	}
	baoErr := formatStoreError("openbao", freshDir, "read secret \"API_KEY\"", fmt.Errorf("%w: openbao: authentication or permission denied", secretstore.ErrLocked))
	if baoErr != `cannot read secret "API_KEY" in openbao: authentication or permission denied` {
		t.Fatalf("openbao formatted error = %q", baoErr)
	}

	chmodMsg := formatStoreError("keychain", populatedDir, "list secrets", fmt.Errorf("keychain: index: %w", keychain.ErrIndexPermissions))
	if !strings.Contains(chmodMsg, "chmod 600 "+filepath.Join(populatedDir, "keychain-index.json")) {
		t.Fatalf("keychain index permission error missing chmod hint: %s", chmodMsg)
	}
	missingIndexMsg := formatStoreError("keychain", freshDir, "list secrets", secretstore.ErrListingUnavailable)
	if !strings.Contains(missingIndexMsg, "no keychain key list found") || !strings.Contains(missingIndexMsg, "first keychain write") || !strings.Contains(missingIndexMsg, "keychain-index.json") {
		t.Fatalf("keychain missing index message not explicit: %s", missingIndexMsg)
	}
	limitErr := fmt.Errorf("keychain: value exceeds macOS security CLI line limit (4095 bytes); use --store vault (or 1password/openbao) for large or file-backed secrets")
	limitMsg := formatStoreError("keychain", populatedDir, "save secret \"CERT_PEM\"", limitErr)
	if !strings.Contains(limitMsg, "4095 bytes") || !strings.Contains(limitMsg, "--store vault") || strings.Contains(limitMsg, "OS keychain is unavailable") {
		t.Fatalf("keychain size limit error was rewritten unexpectedly: %q", limitMsg)
	}
	if code := storeErrExitCode(limitErr); code != 1 {
		t.Fatalf("storeErrExitCode(limitErr) = %d, want 1", code)
	}
}

func TestRunStrictEgressEndToEnd(t *testing.T) {
	t.Parallel()
	var allowedHits, deniedHits atomic.Int32
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "allowed-response")
	}))
	defer allowedSrv.Close()

	deniedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deniedHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "should-not-reach")
	}))
	defer deniedSrv.Close()

	repo := t.TempDir()
	stateDir := t.TempDir()
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	tomlPath := filepath.Join(repo, contract.Filename)
	raw := `project = "egress-demo"

[profiles.agent]
extends = "dev"
store = "vault"
strict_egress = true
allow_egress = ["127.0.0.1"]

[vars]
APP_MODE = "agent"
`
	if err := os.WriteFile(tomlPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := runBinaryInDir(t, repo, nil, "", "trust", "approve", "--dir", stateDir)
	if code != 0 {
		t.Fatalf("trust approve failed (%d): stdout=%q stderr=%q", code, stdout, stderr)
	}

	clientBin := buildProxyClient(t)

	// 1. Allowed host reaches upstream even with 0 secrets configured.
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "-p", "agent", "--dir", stateDir, "--", clientBin, "policy", allowedSrv.URL+"/ok", "GET")
	if code != 0 {
		t.Fatalf("strict_egress allowed run failed (%d): stdout=%q stderr=%q", code, stdout, stderr)
	}
	vals := parseEnvLines(t, stdout)
	if vals["STATUS"] != "200" || allowedHits.Load() != 1 {
		t.Fatalf("allowed run STATUS=%q hits=%d; stdout=%q", vals["STATUS"], allowedHits.Load(), stdout)
	}

	// 2. Unapproved host (localhost) is blocked with 403, stderr hint, and audit event.
	deniedURL, err := url.Parse(deniedSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	deniedTarget := "http://localhost:" + deniedURL.Port() + "/exfil"
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "-p", "agent", "--dir", stateDir, "--audit-log", auditPath, "--proxy-trace", "--", clientBin, "policy", deniedTarget, "GET")
	if code != 0 {
		t.Fatalf("strict_egress denied run failed (%d): stdout=%q stderr=%q", code, stdout, stderr)
	}
	vals = parseEnvLines(t, stdout)
	if vals["STATUS"] != "403" || !strings.Contains(vals["BODY"], "withhold_broker_egress_blocked") {
		t.Fatalf("denied run STATUS=%q BODY=%q", vals["STATUS"], vals["BODY"])
	}
	if deniedHits.Load() != 0 {
		t.Fatalf("denied upstream received traffic: hits=%d", deniedHits.Load())
	}
	if !strings.Contains(stderr, "outside strict_egress allowlist") || !strings.Contains(stderr, "(blocked_egress)") {
		t.Fatalf("stderr missing strict_egress blocked_egress hint/trace: %q", stderr)
	}
	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(auditData), `"action":"blocked_egress"`) {
		t.Fatalf("audit log missing blocked_egress event: %s", auditData)
	}

	// 3. IMDS request under strict_egress reports unconditional SSRF/IMDS block (never allow_egress).
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "-p", "agent", "--dir", stateDir, "--", clientBin, "policy", "http://169.254.169.254/latest/meta-data/", "GET")
	if code != 0 {
		t.Fatalf("IMDS under strict_egress run failed (%d): stdout=%q stderr=%q", code, stdout, stderr)
	}
	vals = parseEnvLines(t, stdout)
	if vals["STATUS"] != "403" || strings.Contains(vals["BODY"], "allow_egress") {
		t.Fatalf("IMDS under strict_egress STATUS=%q BODY=%q", vals["STATUS"], vals["BODY"])
	}
	if !strings.Contains(stderr, "unconditionally blocked by SSRF/IMDS protection") || strings.Contains(stderr, "allow_egress") {
		t.Fatalf("IMDS stderr should report unconditional SSRF/IMDS block without allow_egress: %q", stderr)
	}
}
