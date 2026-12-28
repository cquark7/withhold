package secretstore

import (
	"context"
	"sort"
	"sync"
)

// MemoryStore keeps secrets in process memory only.
type MemoryStore struct {
	mu      sync.RWMutex
	secrets map[Ref]string
}

func NewMemory() *MemoryStore {
	return &MemoryStore{secrets: make(map[Ref]string)}
}

func (m *MemoryStore) Name() string { return "memory" }

func (m *MemoryStore) Get(ctx context.Context, ref Ref) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := ref.Validate(); err != nil {
		return "", err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	value, ok := m.secrets[ref]
	if !ok {
		return "", ErrNotFound
	}
	return value, nil
}

func (m *MemoryStore) Set(ctx context.Context, ref Ref, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.secrets == nil {
		m.secrets = make(map[Ref]string)
	}
	m.secrets[ref] = value
	return nil
}

func (m *MemoryStore) Delete(ctx context.Context, ref Ref) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.secrets[ref]; !ok {
		return ErrNotFound
	}
	delete(m.secrets, ref)
	return nil
}

func (m *MemoryStore) List(ctx context.Context, project, profile string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateScope(project, profile); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	keys := make([]string, 0)
	for ref := range m.secrets {
		if ref.Project == project && ref.Profile == profile {
			keys = append(keys, ref.Key)
		}
	}
	sort.Strings(keys)
	return keys, nil
}
