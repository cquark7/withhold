// Package localvault stores secrets in a single encrypted local file.
//
// Security invariants:
//   - Keys are derived with Argon2id and payloads are sealed with
//     XChaCha20-Poly1305 using the envelope metadata as AAD.
//   - Vault files are private (0600 on POSIX, current-user DACL on Windows)
//     and cross-handle writes are serialized by a sidecar .lock file.
//   - Plaintext JSON buffers are zero-overwritten before release, and Close
//     zero-overwrites key material and drops cached secrets from memory.
package localvault

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"sync"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/secretstore"
)

const (
	saltSize      = 16
	nonceSize     = chacha20poly1305.NonceSizeX
	keySize       = 32
	maxKDFTime    = 100
	maxKDFMemory  = 1024 * 1024 // KiB == 1 GiB
	maxKDFThread  = 64
	maxVaultBytes = 32 << 20 // 32 MiB
)

// KDFParams configures Argon2id key derivation.
type KDFParams struct {
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
}

// DefaultKDFParams returns production Argon2id parameters.
func DefaultKDFParams() KDFParams {
	return KDFParams{Time: 3, MemoryKiB: 64 * 1024, Threads: 4}
}

// Options configures opening or creating a local vault.
type Options struct {
	Path       string
	Passphrase []byte
	KDF        KDFParams
}

type envelope struct {
	Version    int    `json:"version"`
	KDF        string `json:"kdf"`
	Salt       string `json:"salt"`
	Time       uint32 `json:"time"`
	MemoryKiB  uint32 `json:"memory_kib"`
	Threads    uint8  `json:"threads"`
	Cipher     string `json:"cipher"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func (e envelope) aad() []byte {
	return []byte(fmt.Sprintf("%d|%s|%s|%d|%d|%d|%s",
		e.Version, e.KDF, e.Salt, e.Time, e.MemoryKiB, e.Threads, e.Cipher))
}

type payload struct {
	Schema  int                                     `json:"schema"`
	Secrets map[string]map[string]map[string]string `json:"secrets"`
}

// Vault is a goroutine-safe encrypted secret store.
type Vault struct {
	mu         sync.Mutex
	path       string
	kdf        KDFParams
	salt       []byte
	key        []byte
	passphrase []byte
	secrets    map[string]map[string]map[string]string
	closed     bool
}

func normalizeKDF(k KDFParams) (KDFParams, error) {
	if k == (KDFParams{}) {
		return DefaultKDFParams(), nil
	}
	if err := validateKDF(k); err != nil {
		return KDFParams{}, err
	}
	return k, nil
}

func validateKDF(k KDFParams) error {
	if k.Time == 0 || k.MemoryKiB == 0 || k.Threads == 0 {
		return errors.New("localvault: invalid KDF parameters")
	}
	if k.Time > maxKDFTime || k.MemoryKiB > maxKDFMemory || k.Threads > maxKDFThread {
		return errors.New("localvault: KDF parameters out of range")
	}
	return nil
}

func locked(reason string) error {
	return fmt.Errorf("localvault: %s: %w", reason, secretstore.ErrLocked)
}

func deriveKey(passphrase, salt []byte, kdf KDFParams) []byte {
	return argon2.IDKey(passphrase, salt, kdf.Time, kdf.MemoryKiB, kdf.Threads, keySize)
}

// Open opens an existing vault or prepares a new one at opts.Path.
func Open(opts Options) (*Vault, error) {
	if opts.Path == "" {
		return nil, errors.New("localvault: path is required")
	}
	if len(opts.Passphrase) == 0 {
		return nil, errors.New("localvault: passphrase is required")
	}
	if err := localstate.Regular(opts.Path); err != nil {
		return nil, fmt.Errorf("localvault: %w", err)
	}

	_, statErr := os.Stat(opts.Path)
	switch {
	case statErr == nil:
		return openExisting(opts)
	case os.IsNotExist(statErr):
		return openNew(opts)
	default:
		return nil, fmt.Errorf("localvault: %w", statErr)
	}
}

func openNew(opts Options) (*Vault, error) {
	kdf, err := normalizeKDF(opts.KDF)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("localvault: generate salt: %w", err)
	}
	key := deriveKey(opts.Passphrase, salt, kdf)
	return &Vault{
		path:       opts.Path,
		kdf:        kdf,
		salt:       salt,
		key:        key,
		passphrase: append([]byte(nil), opts.Passphrase...),
		secrets:    make(map[string]map[string]map[string]string),
	}, nil
}

type parsedEnvelope struct {
	env        envelope
	kdf        KDFParams
	salt       []byte
	nonce      []byte
	ciphertext []byte
}

func readPrivateVault(path string) ([]byte, bool, error) {
	if err := localstate.Regular(path); err != nil {
		return nil, false, err
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()
	if err := localstate.CheckPrivate(path); err != nil {
		return nil, false, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxVaultBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(raw) > maxVaultBytes {
		return nil, false, fmt.Errorf("vault file exceeds maximum size of %d bytes", maxVaultBytes)
	}
	return raw, true, nil
}

func parseEnvelope(raw []byte) (parsedEnvelope, error) {
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return parsedEnvelope{}, locked("invalid vault envelope")
	}
	if env.Version != 1 || env.KDF != "argon2id" || env.Cipher != "xchacha20-poly1305" {
		return parsedEnvelope{}, locked("unsupported vault metadata")
	}
	kdf := KDFParams{Time: env.Time, MemoryKiB: env.MemoryKiB, Threads: env.Threads}
	if err := validateKDF(kdf); err != nil {
		return parsedEnvelope{}, locked("invalid vault parameters")
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) != saltSize {
		return parsedEnvelope{}, locked("invalid vault salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != nonceSize {
		return parsedEnvelope{}, locked("invalid vault nonce")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return parsedEnvelope{}, locked("invalid vault ciphertext")
	}
	return parsedEnvelope{
		env:        env,
		kdf:        kdf,
		salt:       salt,
		nonce:      nonce,
		ciphertext: ciphertext,
	}, nil
}

func decryptPayload(parsed parsedEnvelope, key []byte) (map[string]map[string]map[string]string, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, locked("cipher unavailable")
	}
	plaintext, err := aead.Open(nil, parsed.nonce, parsed.ciphertext, parsed.env.aad())
	if err != nil {
		return nil, locked("decryption failed")
	}
	defer clear(plaintext)

	var p payload
	if err := json.Unmarshal(plaintext, &p); err != nil {
		return nil, locked("invalid vault payload")
	}
	if p.Schema != 1 {
		return nil, locked("unsupported payload schema")
	}
	if p.Secrets == nil {
		p.Secrets = make(map[string]map[string]map[string]string)
	}
	return p.Secrets, nil
}

func openExisting(opts Options) (*Vault, error) {
	raw, exists, err := readPrivateVault(opts.Path)
	if err != nil {
		return nil, fmt.Errorf("localvault: read vault: %w", err)
	}
	if !exists {
		return nil, errors.New("localvault: read vault: file does not exist")
	}
	parsed, err := parseEnvelope(raw)
	if err != nil {
		return nil, err
	}
	key := deriveKey(opts.Passphrase, parsed.salt, parsed.kdf)
	secrets, err := decryptPayload(parsed, key)
	if err != nil {
		clear(key)
		return nil, err
	}
	return &Vault{
		path:    opts.Path,
		kdf:     parsed.kdf,
		salt:    parsed.salt,
		key:     key,
		secrets: secrets,
	}, nil
}

func (v *Vault) Name() string { return "vault" }

var _ io.Closer = (*Vault)(nil)

// Close zero-overwrites sensitive key material, clears cached secrets, and
// marks the handle closed. Subsequent operations fail with
// secretstore.ErrLocked. Close is idempotent.
func (v *Vault) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	clear(v.key)
	clear(v.passphrase)
	clear(v.salt)
	clear(v.secrets)
	v.key = nil
	v.passphrase = nil
	v.salt = nil
	v.secrets = nil
	v.closed = true
	return nil
}

// ensureOpenLocked rejects operations on a closed or uninitialized handle.
// Callers must hold v.mu.
func (v *Vault) ensureOpenLocked() error {
	if v.closed || v.key == nil {
		return locked("vault closed")
	}
	return nil
}

func (v *Vault) Get(ctx context.Context, ref secretstore.Ref) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := ref.Validate(); err != nil {
		return "", err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.ensureOpenLocked(); err != nil {
		return "", err
	}
	profiles := v.secrets[ref.Project]
	if profiles == nil {
		return "", secretstore.ErrNotFound
	}
	profile := profiles[ref.Profile]
	if profile == nil {
		return "", secretstore.ErrNotFound
	}
	value, ok := profile[ref.Key]
	if !ok {
		return "", secretstore.ErrNotFound
	}
	return value, nil
}

func (v *Vault) Set(ctx context.Context, ref secretstore.Ref, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.ensureOpenLocked(); err != nil {
		return err
	}
	return localstate.WithLock(v.path+".lock", func() error {
		if err := v.reloadLocked(); err != nil {
			return err
		}
		old, hadOld := v.lookupLocked(ref)
		v.setLocked(ref, value)
		if err := v.persistLocked(); err != nil {
			if hadOld {
				v.setLocked(ref, old)
			} else {
				v.deleteLocked(ref)
			}
			return err
		}
		return nil
	})
}

func (v *Vault) Delete(ctx context.Context, ref secretstore.Ref) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.ensureOpenLocked(); err != nil {
		return err
	}
	return localstate.WithLock(v.path+".lock", func() error {
		if err := v.reloadLocked(); err != nil {
			return err
		}
		old, ok := v.lookupLocked(ref)
		if !ok {
			return secretstore.ErrNotFound
		}
		v.deleteLocked(ref)
		if err := v.persistLocked(); err != nil {
			v.setLocked(ref, old)
			return err
		}
		return nil
	})
}

func (v *Vault) reloadLocked() error {
	if err := v.ensureOpenLocked(); err != nil {
		return err
	}
	raw, exists, err := readPrivateVault(v.path)
	if err != nil {
		return fmt.Errorf("localvault: read vault: %w", err)
	}
	if !exists {
		v.secrets = make(map[string]map[string]map[string]string)
		return nil
	}
	parsed, err := parseEnvelope(raw)
	if err != nil {
		return err
	}
	if v.kdf == parsed.kdf && bytes.Equal(v.salt, parsed.salt) {
		secrets, err := decryptPayload(parsed, v.key)
		if err != nil {
			return err
		}
		v.secrets = secrets
		return nil
	}
	if len(v.passphrase) == 0 {
		return locked("vault security parameters changed on disk")
	}
	key := deriveKey(v.passphrase, parsed.salt, parsed.kdf)
	secrets, err := decryptPayload(parsed, key)
	if err != nil {
		clear(key)
		return err
	}
	clear(v.key)
	v.kdf = parsed.kdf
	v.salt = parsed.salt
	v.key = key
	v.secrets = secrets
	clear(v.passphrase)
	v.passphrase = nil
	return nil
}

func (v *Vault) List(ctx context.Context, project, profile string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := secretstore.ValidateScope(project, profile); err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.ensureOpenLocked(); err != nil {
		return nil, err
	}
	keys := make([]string, 0)
	if profiles := v.secrets[project]; profiles != nil {
		for key := range profiles[profile] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

func (v *Vault) lookupLocked(ref secretstore.Ref) (string, bool) {
	profiles := v.secrets[ref.Project]
	if profiles == nil {
		return "", false
	}
	profile := profiles[ref.Profile]
	if profile == nil {
		return "", false
	}
	value, ok := profile[ref.Key]
	return value, ok
}

func (v *Vault) setLocked(ref secretstore.Ref, value string) {
	if v.secrets == nil {
		v.secrets = make(map[string]map[string]map[string]string)
	}
	profiles := v.secrets[ref.Project]
	if profiles == nil {
		profiles = make(map[string]map[string]string)
		v.secrets[ref.Project] = profiles
	}
	profile := profiles[ref.Profile]
	if profile == nil {
		profile = make(map[string]string)
		profiles[ref.Profile] = profile
	}
	profile[ref.Key] = value
}

func (v *Vault) deleteLocked(ref secretstore.Ref) {
	profiles := v.secrets[ref.Project]
	if profiles == nil {
		return
	}
	profile := profiles[ref.Profile]
	if profile == nil {
		return
	}
	delete(profile, ref.Key)
	if len(profile) == 0 {
		delete(profiles, ref.Profile)
	}
	if len(profiles) == 0 {
		delete(v.secrets, ref.Project)
	}
}

func (v *Vault) persistLocked() error {
	plain, err := json.Marshal(payload{Schema: 1, Secrets: v.secrets})
	if err != nil {
		return fmt.Errorf("localvault: encode payload: %w", err)
	}
	defer clear(plain)

	aead, err := chacha20poly1305.NewX(v.key)
	if err != nil {
		return fmt.Errorf("localvault: cipher unavailable")
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("localvault: generate nonce: %w", err)
	}
	env := envelope{
		Version:   1,
		KDF:       "argon2id",
		Salt:      base64.StdEncoding.EncodeToString(v.salt),
		Time:      v.kdf.Time,
		MemoryKiB: v.kdf.MemoryKiB,
		Threads:   v.kdf.Threads,
		Cipher:    "xchacha20-poly1305",
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
	}
	sealed := aead.Seal(nil, nonce, plain, env.aad())
	env.Ciphertext = base64.StdEncoding.EncodeToString(sealed)
	data, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("localvault: encode envelope: %w", err)
	}
	if len(data) > maxVaultBytes {
		return errors.New("localvault: vault exceeds size limit")
	}
	if err := localstate.Write(v.path, data, false); err != nil {
		return fmt.Errorf("localvault: write vault: %w", err)
	}
	return nil
}
