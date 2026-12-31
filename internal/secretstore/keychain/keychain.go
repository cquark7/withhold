// Package keychain stores secrets in the platform OS keychain.
package keychain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"sync"

	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/secretstore"
)

const maxIndexBytes = 4 << 20

// ErrIndexPermissions marks a keychain index that exists but is not an owned
// private local-state file. Callers surface a chmod hint instead of treating it
// as an empty index.
var ErrIndexPermissions = errors.New("keychain key list is not private")

// Options configures a keychain store.
type Options struct {
	// IndexPath optionally points to a value-free local JSON index used for List.
	IndexPath string
}

// Keychain implements secretstore.Store over the platform keychain.
type Keychain struct {
	mu          sync.Mutex
	indexPath   string
	index       map[string]map[string]map[string]struct{}
	indexLoaded bool
	run         secretstore.ExecFunc
}

// New creates a keychain store.
func New(opts Options) *Keychain {
	return &Keychain{
		indexPath: opts.IndexPath,
		index:     make(map[string]map[string]map[string]struct{}),
		run:       secretstore.RealExec,
	}
}

func (k *Keychain) Name() string { return "keychain" }

func (k *Keychain) Get(ctx context.Context, ref secretstore.Ref) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := ref.Validate(); err != nil {
		return "", err
	}
	return k.lookup(ctx, ref)
}

func (k *Keychain) Set(ctx context.Context, ref secretstore.Ref, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.withIndexMutationLocked(func() error {
		if k.indexPath != "" {
			if err := k.loadIndexLocked(); err != nil {
				return err
			}
		} else if err := k.ensureIndexLocked(); err != nil {
			return err
		}
		if err := k.store(ctx, ref, value); err != nil {
			return err
		}
		k.addIndexLocked(ref)
		return k.persistIndexLocked()
	})
}

func (k *Keychain) Delete(ctx context.Context, ref secretstore.Ref) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.withIndexMutationLocked(func() error {
		if k.indexPath != "" {
			if err := k.loadIndexLocked(); err != nil {
				return err
			}
		} else if err := k.ensureIndexLocked(); err != nil {
			return err
		}
		if err := k.remove(ctx, ref); err != nil {
			if errors.Is(err, secretstore.ErrNotFound) && k.removeIndexLocked(ref) {
				_ = k.persistIndexLocked()
			}
			return err
		}
		if k.removeIndexLocked(ref) {
			return k.persistIndexLocked()
		}
		return nil
	})
}

func (k *Keychain) withIndexMutationLocked(fn func() error) error {
	if k.indexPath == "" {
		return fn()
	}
	return localstate.WithLock(k.indexPath+".lock", fn)
}

func (k *Keychain) List(ctx context.Context, project, profile string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := secretstore.ValidateScope(project, profile); err != nil {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.indexPath != "" && !k.indexLoaded {
		if _, err := os.Lstat(k.indexPath); errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("keychain: key list file missing: %w", secretstore.ErrListingUnavailable)
		} else if err != nil {
			return nil, fmt.Errorf("keychain: inspect key list: %w", err)
		}
	}
	if err := k.ensureIndexLocked(); err != nil {
		return nil, err
	}
	keys := make([]string, 0)
	if profiles := k.index[project]; profiles != nil {
		for key := range profiles[profile] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

func (k *Keychain) addIndexLocked(ref secretstore.Ref) {
	if k.index == nil {
		k.index = make(map[string]map[string]map[string]struct{})
	}
	profiles := k.index[ref.Project]
	if profiles == nil {
		profiles = make(map[string]map[string]struct{})
		k.index[ref.Project] = profiles
	}
	keys := profiles[ref.Profile]
	if keys == nil {
		keys = make(map[string]struct{})
		profiles[ref.Profile] = keys
	}
	keys[ref.Key] = struct{}{}
}

func (k *Keychain) removeIndexLocked(ref secretstore.Ref) bool {
	profiles := k.index[ref.Project]
	if profiles == nil {
		return false
	}
	keys := profiles[ref.Profile]
	if keys == nil {
		return false
	}
	if _, ok := keys[ref.Key]; !ok {
		return false
	}
	delete(keys, ref.Key)
	if len(keys) == 0 {
		delete(profiles, ref.Profile)
	}
	if len(profiles) == 0 {
		delete(k.index, ref.Project)
	}
	return true
}

type indexFile struct {
	Version int                            `json:"version"`
	Keys    map[string]map[string][]string `json:"keys"`
}

func (k *Keychain) ensureIndexLocked() error {
	if k.indexLoaded {
		return nil
	}
	return k.loadIndexLocked()
}

func (k *Keychain) loadIndexLocked() error {
	index := make(map[string]map[string]map[string]struct{})
	if k.indexPath != "" {
		parsed, exists, err := readAndValidateIndex(k.indexPath)
		if err != nil {
			return err
		}
		if exists {
			for project, profiles := range parsed.Keys {
				for profile, keys := range profiles {
					set := make(map[string]struct{}, len(keys))
					for _, key := range keys {
						set[key] = struct{}{}
					}
					if index[project] == nil {
						index[project] = make(map[string]map[string]struct{})
					}
					index[project][profile] = set
				}
			}
		}
	}
	k.index = index
	k.indexLoaded = true
	return nil
}

// CheckIndex validates an existing keychain index file at indexPath without
// modifying it or invoking OS keychain tools. Returns nil if indexPath is empty
// or does not exist.
func CheckIndex(indexPath string) error {
	if indexPath == "" {
		return nil
	}
	_, _, err := readAndValidateIndex(indexPath)
	return err
}

func readAndValidateIndex(indexPath string) (indexFile, bool, error) {
	if err := localstate.Regular(indexPath); err != nil {
		return indexFile{}, false, fmt.Errorf("keychain: key list: %w", err)
	}
	if _, err := os.Lstat(indexPath); errors.Is(err, os.ErrNotExist) {
		return indexFile{}, false, nil
	} else if err != nil {
		return indexFile{}, false, fmt.Errorf("keychain: inspect key list: %w", err)
	}
	if err := localstate.CheckPrivate(indexPath); err != nil {
		return indexFile{}, false, fmt.Errorf("keychain: key list: %w: %v", ErrIndexPermissions, err)
	}
	f, err := os.Open(indexPath)
	if err != nil {
		return indexFile{}, false, fmt.Errorf("keychain: read index: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxIndexBytes+1))
	if err != nil {
		return indexFile{}, false, fmt.Errorf("keychain: read index: %w", err)
	}
	if len(raw) > maxIndexBytes {
		return indexFile{}, false, fmt.Errorf("keychain: key list exceeds %d bytes", maxIndexBytes)
	}
	var parsed indexFile
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return indexFile{}, false, errors.New("keychain: invalid index file")
	}
	if parsed.Version != 1 {
		return indexFile{}, false, errors.New("keychain: unsupported index version")
	}
	return parsed, true, nil
}

func (k *Keychain) persistIndexLocked() error {
	if k.indexPath == "" {
		return nil
	}
	f := indexFile{
		Version: 1,
		Keys:    make(map[string]map[string][]string),
	}
	for project, profiles := range k.index {
		for profile, keys := range profiles {
			list := make([]string, 0, len(keys))
			for key := range keys {
				list = append(list, key)
			}
			sort.Strings(list)
			if f.Keys[project] == nil {
				f.Keys[project] = make(map[string][]string)
			}
			f.Keys[project][profile] = list
		}
	}
	data, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("keychain: encode index: %w", err)
	}
	if err := localstate.Write(k.indexPath, data, false); err != nil {
		return fmt.Errorf("keychain: write index: %w", err)
	}
	return nil
}

// HasIndexedKeys reports whether withhold's private keychain index file at
// indexPath exists, is readable, and records at least one stored secret key.
// It is strictly read-only, offline, value-free, and never invokes OS keychain
// tools. Missing or invalid index files return false.
func HasIndexedKeys(indexPath string) bool {
	if indexPath == "" {
		return false
	}
	if err := localstate.Regular(indexPath); err != nil {
		return false
	}
	f, err := os.Open(indexPath)
	if err != nil {
		return false
	}
	defer f.Close()
	if err := localstate.CheckPrivate(indexPath); err != nil {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxIndexBytes+1))
	if err != nil || len(raw) > maxIndexBytes {
		return false
	}
	var parsed indexFile
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Version != 1 {
		return false
	}
	for _, profiles := range parsed.Keys {
		for _, keys := range profiles {
			if len(keys) > 0 {
				return true
			}
		}
	}
	return false
}
