package localvault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/secretstore"
)

// fuzzKDF is a minimal Argon2id configuration. It keeps each fuzz iteration
// fast while still exercising key derivation and AEAD decryption.
var fuzzKDF = KDFParams{Time: 1, MemoryKiB: 8, Threads: 1}

var fuzzPassphrase = []byte("LOCALVAULT-FUZZ-PASSPHRASE-SENTINEL")

const fuzzSecretValue = "LOCALVAULT-FUZZ-SECRET-SENTINEL"

// FuzzDecodeVaultEnvelope fuzzes envelope parsing and AEAD decryption with
// corrupted or hostile vault.enc bytes. Envelope-supplied KDF parameters are
// capped so random valid-looking metadata cannot trigger expensive Argon2id
// work.
func FuzzDecodeVaultEnvelope(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("not json"))
	f.Add([]byte(`{"version":1,"kdf":"argon2id","salt":"bad","cipher":"xchacha20-poly1305"}`))

	// Include a genuine envelope sealed with fuzzKDF so the successful
	// decryption path is covered as well.
	path := filepath.Join(f.TempDir(), "vault.enc")
	v, err := Open(Options{Path: path, Passphrase: fuzzPassphrase, KDF: fuzzKDF})
	if err != nil {
		f.Fatalf("seed Open: %v", err)
	}
	ref := secretstore.Ref{Project: "p", Profile: "default", Key: "k"}
	if err := v.Set(context.Background(), ref, fuzzSecretValue); err != nil {
		f.Fatalf("seed Set: %v", err)
	}
	seed, err := os.ReadFile(path)
	if err != nil {
		f.Fatalf("read seed vault: %v", err)
	}
	if err := v.Close(); err != nil {
		f.Fatalf("close seed vault: %v", err)
	}
	f.Add(seed)

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxVaultBytes {
			return
		}
		parsed, err := parseEnvelope(data)
		if err != nil {
			checkFuzzError(t, err)
			return
		}
		// Never trust envelope-supplied KDF cost in the fuzz harness. The
		// envelope's original metadata remains bound as AAD.
		parsed.kdf = fuzzKDF
		key := deriveKey(fuzzPassphrase, parsed.salt, parsed.kdf)
		defer clear(key)
		secrets, err := decryptPayload(parsed, key)
		if err != nil {
			checkFuzzError(t, err)
			return
		}
		clear(secrets)
	})
}

func checkFuzzError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("error = %v, want ErrLocked", err)
	}
	msg := err.Error()
	if strings.Contains(msg, string(fuzzPassphrase)) || strings.Contains(msg, fuzzSecretValue) {
		t.Fatalf("error leaked sensitive fuzz data: %v", err)
	}
}
