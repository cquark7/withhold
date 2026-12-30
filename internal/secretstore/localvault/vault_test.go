package localvault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/secretstore"
)

var fastKDF = KDFParams{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}

func openTestVault(t *testing.T, path string, pass []byte) *Vault {
	t.Helper()
	v, err := Open(Options{Path: path, Passphrase: pass, KDF: fastKDF})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return v
}

func TestRoundTripAndReopen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vault.enc")
	pass := []byte("correct horse battery staple")
	v := openTestVault(t, path, pass)
	if v.Name() != "vault" {
		t.Fatalf("Name() = %q", v.Name())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("vault file created before first Set: %v", err)
	}
	empty, err := v.List(ctx, "proj", "default")
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("List on new vault = %v, %v", empty, err)
	}

	jsonValue := "{\n  \"api_key\": \"sk-secret-value\",\n  \"nested\": [1, 2, 3]\n}\n"
	pemValue := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
	ref := secretstore.Ref{Project: "proj", Profile: "default", Key: "token"}
	if err := v.Set(ctx, ref, "plain"); err != nil {
		t.Fatal(err)
	}
	if err := v.Set(ctx, secretstore.Ref{Project: "proj", Profile: "default", Key: "json"}, jsonValue); err != nil {
		t.Fatal(err)
	}
	if err := v.Set(ctx, secretstore.Ref{Project: "proj", Profile: "default", Key: "pem"}, pemValue); err != nil {
		t.Fatal(err)
	}
	if err := v.Set(ctx, secretstore.Ref{Project: "proj", Profile: "other", Key: "k"}, "v"); err != nil {
		t.Fatal(err)
	}

	got, err := v.Get(ctx, ref)
	if err != nil || got != "plain" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	if got, err := v.Get(ctx, secretstore.Ref{Project: "proj", Profile: "default", Key: "json"}); err != nil || got != jsonValue {
		t.Fatalf("json Get mismatch: %q, %v", got, err)
	}
	if got, err := v.Get(ctx, secretstore.Ref{Project: "proj", Profile: "default", Key: "pem"}); err != nil || got != pemValue {
		t.Fatalf("pem Get mismatch: %q, %v", got, err)
	}
	keys, err := v.List(ctx, "proj", "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 || keys[0] != "json" || keys[1] != "pem" || keys[2] != "token" {
		t.Fatalf("List = %v", keys)
	}
	if _, err := v.Get(ctx, secretstore.Ref{Project: "proj", Profile: "default", Key: "missing"}); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Get missing error = %v", err)
	}

	// Re-encrypting the same value must use a fresh nonce.
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Set(ctx, ref, "plain"); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) == string(after) {
		t.Fatal("vault file did not change on rewrite (nonce reuse?)")
	}

	reopened := openTestVault(t, path, pass)
	if got, err := reopened.Get(ctx, ref); err != nil || got != "plain" {
		t.Fatalf("reopened Get = %q, %v", got, err)
	}
	if got, err := reopened.Get(ctx, secretstore.Ref{Project: "proj", Profile: "default", Key: "pem"}); err != nil || got != pemValue {
		t.Fatalf("reopened pem Get mismatch: %q, %v", got, err)
	}

	if err := reopened.Delete(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Get(ctx, ref); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Get deleted error = %v", err)
	}
	if err := reopened.Delete(ctx, ref); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Delete missing error = %v", err)
	}
	final := openTestVault(t, path, pass)
	keys, err = final.List(ctx, "proj", "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0] != "json" || keys[1] != "pem" {
		t.Fatalf("List after delete = %v", keys)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Fatalf("vault permissions = %o, want 0600", perm)
		}
	}
}

func TestCloseZeroesSensitiveBuffersAndRejectsOperations(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vault.enc")
	pass := []byte("close-passphrase")
	v := openTestVault(t, path, pass)
	ref := secretstore.Ref{Project: "p", Profile: "default", Key: "k"}
	if err := v.Set(ctx, ref, "secret-value"); err != nil {
		t.Fatal(err)
	}

	keyBuf := v.key
	passBuf := v.passphrase
	saltBuf := v.salt
	if len(keyBuf) != keySize || len(passBuf) == 0 || len(saltBuf) != saltSize {
		t.Fatalf("unexpected sensitive buffer lengths: key=%d passphrase=%d salt=%d", len(keyBuf), len(passBuf), len(saltBuf))
	}

	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if v.key != nil || v.passphrase != nil || v.salt != nil || v.secrets != nil || !v.closed {
		t.Fatal("Close did not clear vault state")
	}
	for _, tc := range []struct {
		name string
		buf  []byte
	}{
		{"key", keyBuf},
		{"passphrase", passBuf},
		{"salt", saltBuf},
	} {
		for i, b := range tc.buf {
			if b != 0 {
				t.Fatalf("%s buffer byte %d was not zeroed", tc.name, i)
			}
		}
	}

	if err := v.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	if _, err := v.Get(ctx, ref); !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("Get after Close error = %v, want ErrLocked", err)
	}
	if err := v.Set(ctx, ref, "other"); !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("Set after Close error = %v, want ErrLocked", err)
	}
	if err := v.Delete(ctx, ref); !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("Delete after Close error = %v, want ErrLocked", err)
	}
	if _, err := v.List(ctx, "p", "default"); !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("List after Close error = %v, want ErrLocked", err)
	}

	reopened := openTestVault(t, path, pass)
	if got, err := reopened.Get(ctx, ref); err != nil || got != "secret-value" {
		t.Fatalf("reopened Get = %q, %v", got, err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("reopened Close: %v", err)
	}
}

func TestWrongPassphraseAndTampering(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vault.enc")
	pass := []byte("very-secret-passphrase")
	v := openTestVault(t, path, pass)
	if err := v.Set(ctx, secretstore.Ref{Project: "p", Profile: "p", Key: "k"}, "secret-value"); err != nil {
		t.Fatal(err)
	}

	wrong := []byte("not-the-right-passphrase")
	_, err := Open(Options{Path: path, Passphrase: wrong, KDF: fastKDF})
	if !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("wrong passphrase error = %v, want ErrLocked", err)
	}
	if strings.Contains(err.Error(), string(wrong)) || strings.Contains(err.Error(), string(pass)) {
		t.Fatalf("error leaked passphrase: %v", err)
	}

	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var env envelope
	if err := json.Unmarshal(original, &env); err != nil {
		t.Fatal(err)
	}

	cases := map[string]func(*envelope){
		"ciphertext": func(e *envelope) {
			raw, _ := base64.StdEncoding.DecodeString(e.Ciphertext)
			raw[len(raw)-1] ^= 0x01
			e.Ciphertext = base64.StdEncoding.EncodeToString(raw)
		},
		"nonce": func(e *envelope) {
			raw, _ := base64.StdEncoding.DecodeString(e.Nonce)
			raw[0] ^= 0x01
			e.Nonce = base64.StdEncoding.EncodeToString(raw)
		},
		"kdf-time": func(e *envelope) {
			e.Time++
		},
		"kdf-memory": func(e *envelope) {
			e.MemoryKiB = fastKDF.MemoryKiB + 1
		},
		"salt": func(e *envelope) {
			raw, _ := base64.StdEncoding.DecodeString(e.Salt)
			raw[0] ^= 0x01
			e.Salt = base64.StdEncoding.EncodeToString(raw)
		},
		"cipher-name": func(e *envelope) {
			e.Cipher = "aes-gcm"
		},
		"version": func(e *envelope) {
			e.Version = 2
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			tampered := env
			mutate(&tampered)
			data, err := json.Marshal(tampered)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(Options{Path: path, Passphrase: pass, KDF: fastKDF}); !errors.Is(err, secretstore.ErrLocked) {
				t.Fatalf("tampered %s error = %v, want ErrLocked", name, err)
			}
		})
	}

	// Garbage input also fails cleanly.
	if err := os.WriteFile(path, []byte("not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Path: path, Passphrase: pass, KDF: fastKDF}); !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("garbage error = %v, want ErrLocked", err)
	}
}

func TestOversizedVaultRejected(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "vault.enc")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxVaultBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := localstate.Protect(path); err != nil {
		t.Fatal(err)
	}
	_, err = Open(Options{Path: path, Passphrase: []byte("oversized-pass"), KDF: fastKDF})
	if err == nil {
		t.Fatal("Open accepted oversized vault file")
	}
	if !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("oversized vault error = %v", err)
	}
}

func TestOpenValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	if _, err := Open(Options{Path: "", Passphrase: []byte("p")}); err == nil {
		t.Fatal("empty path accepted")
	}
	if _, err := Open(Options{Path: filepath.Join(dir, "v.enc"), Passphrase: nil}); err == nil {
		t.Fatal("empty passphrase accepted")
	}
	if _, err := Open(Options{Path: dir, Passphrase: []byte("p"), KDF: fastKDF}); err == nil {
		t.Fatal("directory path accepted")
	}
	if _, err := Open(Options{Path: filepath.Join(dir, "v.enc"), Passphrase: []byte("p"), KDF: KDFParams{Time: 1}}); err == nil {
		t.Fatal("partial KDF accepted")
	}

	path := filepath.Join(dir, "v.enc")
	v := openTestVault(t, path, []byte("pass"))
	if err := v.Set(ctx, secretstore.Ref{}, "v"); err == nil {
		t.Fatal("empty ref accepted")
	}
	if _, err := v.List(ctx, "", "p"); err == nil {
		t.Fatal("invalid list scope accepted")
	}
}

func TestNonPrivateVaultRejected(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file mode check")
	}
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vault.enc")
	pass := []byte("permission-pass")
	v := openTestVault(t, path, pass)
	if err := v.Set(ctx, secretstore.Ref{Project: "p", Profile: "p", Key: "k"}, "value"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Path: path, Passphrase: pass, KDF: fastKDF}); err == nil {
		t.Fatal("Open accepted vault with mode 0644")
	}

	t.Run("reload", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "vault.enc")
		pass := []byte("permission-pass")
		v := openTestVault(t, path, pass)
		if err := v.Set(ctx, secretstore.Ref{Project: "p", Profile: "p", Key: "k"}, "value"); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if err := v.Set(ctx, secretstore.Ref{Project: "p", Profile: "p", Key: "other"}, "other"); err == nil {
			t.Fatal("Set accepted a non-private vault on reload")
		}
	})
}

func TestSeparateHandlesMergeWrites(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vault.enc")
	pass := []byte("shared-passphrase")
	seed := openTestVault(t, path, pass)
	seedRef := secretstore.Ref{Project: "p", Profile: "default", Key: "seed"}
	if err := seed.Set(ctx, seedRef, "seed-value"); err != nil {
		t.Fatal(err)
	}
	v1 := openTestVault(t, path, pass)
	v2 := openTestVault(t, path, pass)
	refA := secretstore.Ref{Project: "p", Profile: "default", Key: "a"}
	refB := secretstore.Ref{Project: "p", Profile: "default", Key: "b"}
	if err := v1.Set(ctx, refA, "alpha"); err != nil {
		t.Fatal(err)
	}
	if err := v2.Set(ctx, refB, "beta"); err != nil {
		t.Fatal(err)
	}
	reopened := openTestVault(t, path, pass)
	for _, tc := range []struct {
		ref  secretstore.Ref
		want string
	}{
		{seedRef, "seed-value"},
		{refA, "alpha"},
		{refB, "beta"},
	} {
		got, err := reopened.Get(ctx, tc.ref)
		if err != nil || got != tc.want {
			t.Fatalf("Get %v = %q, %v; want %q", tc.ref, got, err, tc.want)
		}
	}
}

func TestConcurrentFirstCreatePreservesBoth(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vault.enc")
	pass := []byte("first-create-passphrase")
	v1 := openTestVault(t, path, pass)
	v2 := openTestVault(t, path, pass)
	refA := secretstore.Ref{Project: "p", Profile: "default", Key: "a"}
	refB := secretstore.Ref{Project: "p", Profile: "default", Key: "b"}
	if err := v1.Set(ctx, refA, "alpha"); err != nil {
		t.Fatal(err)
	}
	if err := v2.Set(ctx, refB, "beta"); err != nil {
		t.Fatal(err)
	}
	reopened := openTestVault(t, path, pass)
	for _, tc := range []struct {
		ref  secretstore.Ref
		want string
	}{
		{refA, "alpha"},
		{refB, "beta"},
	} {
		got, err := reopened.Get(ctx, tc.ref)
		if err != nil || got != tc.want {
			t.Fatalf("Get %v = %q, %v; want %q", tc.ref, got, err, tc.want)
		}
	}
}

func TestConcurrentAccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vault.enc")
	pass := []byte("concurrent-pass")
	v := openTestVault(t, path, pass)
	const workers = 4
	const perWorker = 10
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				ref := secretstore.Ref{Project: "p", Profile: "default", Key: fmt.Sprintf("k-%d-%d", w, i)}
				if err := v.Set(ctx, ref, fmt.Sprintf("value-%d-%d", w, i)); err != nil {
					t.Errorf("Set: %v", err)
				}
				if _, err := v.Get(ctx, ref); err != nil {
					t.Errorf("Get: %v", err)
				}
				if _, err := v.List(ctx, "p", "default"); err != nil {
					t.Errorf("List: %v", err)
				}
			}
		}(w)
	}
	wg.Wait()

	reopened := openTestVault(t, path, pass)
	keys, err := reopened.List(ctx, "p", "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != workers*perWorker {
		t.Fatalf("List count = %d, want %d", len(keys), workers*perWorker)
	}
	for w := 0; w < workers; w++ {
		for i := 0; i < perWorker; i++ {
			ref := secretstore.Ref{Project: "p", Profile: "default", Key: fmt.Sprintf("k-%d-%d", w, i)}
			want := fmt.Sprintf("value-%d-%d", w, i)
			if got, err := reopened.Get(ctx, ref); err != nil || got != want {
				t.Fatalf("Get %v = %q, %v; want %q", ref, got, err, want)
			}
		}
	}
}
