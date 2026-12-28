package secretstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
)

func TestRefValidateAndNames(t *testing.T) {
	t.Parallel()
	valid := Ref{Project: "proj", Profile: "default", Key: "api-key"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid ref rejected: %v", err)
	}
	if got, want := valid.Service(), "withhold:proj"; got != want {
		t.Fatalf("Service() = %q, want %q", got, want)
	}
	if got, want := valid.Account(), "default/api-key"; got != want {
		t.Fatalf("Account() = %q, want %q", got, want)
	}

	bad := []Ref{
		{Project: "", Profile: "p", Key: "k"},
		{Project: "p", Profile: "", Key: "k"},
		{Project: "p", Profile: "p", Key: ""},
		{Project: "a b", Profile: "p", Key: "k"},
		{Project: "p", Profile: "a\u00a0b", Key: "k"},
		{Project: "p", Profile: "p", Key: "a/b"},
		{Project: "p", Profile: "p", Key: "a\x00b"},
	}
	for _, ref := range bad {
		if err := ref.Validate(); err == nil {
			t.Errorf("invalid ref accepted: %+v", ref)
		}
	}
}

func TestMemoryStoreCRUD(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := NewMemory()
	if m.Name() != "memory" {
		t.Fatalf("Name() = %q", m.Name())
	}
	ref := Ref{Project: "proj", Profile: "default", Key: "b"}
	other := Ref{Project: "proj", Profile: "default", Key: "a"}
	otherProfile := Ref{Project: "proj", Profile: "other", Key: "c"}

	if _, err := m.Get(ctx, ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing error = %v, want ErrNotFound", err)
	}
	if err := m.Set(ctx, ref, "value-b"); err != nil {
		t.Fatal(err)
	}
	if err := m.Set(ctx, other, "value-a"); err != nil {
		t.Fatal(err)
	}
	if err := m.Set(ctx, otherProfile, "value-c"); err != nil {
		t.Fatal(err)
	}
	got, err := m.Get(ctx, ref)
	if err != nil || got != "value-b" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	keys, err := m.List(ctx, "proj", "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0] != "a" || keys[1] != "b" {
		t.Fatalf("List = %v", keys)
	}
	empty, err := m.List(ctx, "proj", "missing")
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("List missing = %v, %v", empty, err)
	}
	if err := m.Delete(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(ctx, ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get deleted error = %v", err)
	}
	if err := m.Delete(ctx, ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete missing error = %v", err)
	}
	if err := m.Set(ctx, Ref{Key: "k"}, "v"); err == nil {
		t.Fatal("invalid ref accepted")
	}
	if _, err := m.List(ctx, "", "p"); err == nil {
		t.Fatal("invalid list scope accepted")
	}
}

func TestMemoryStoreConcurrency(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	m := NewMemory()
	const workers = 8
	const perWorker = 20
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				ref := Ref{Project: "proj", Profile: "p", Key: fmt.Sprintf("k-%d-%d", w, i)}
				if err := m.Set(ctx, ref, "v"); err != nil {
					t.Errorf("Set: %v", err)
				}
				if _, err := m.Get(ctx, ref); err != nil {
					t.Errorf("Get: %v", err)
				}
				if _, err := m.List(ctx, "proj", "p"); err != nil {
					t.Errorf("List: %v", err)
				}
			}
		}(w)
	}
	wg.Wait()
	keys, err := m.List(ctx, "proj", "p")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != workers*perWorker {
		t.Fatalf("List count = %d, want %d", len(keys), workers*perWorker)
	}
}

type recordingSetterStore struct {
	*MemoryStore
	setCalls        []string
	setProfileCalls int
}

func (r *recordingSetterStore) Set(ctx context.Context, ref Ref, value string) error {
	r.setCalls = append(r.setCalls, ref.Key)
	return r.MemoryStore.Set(ctx, ref, value)
}

type batchRecordingStore struct {
	*recordingSetterStore
}

func (b *batchRecordingStore) SetProfile(ctx context.Context, project, profile string, values map[string]string) error {
	b.setProfileCalls++
	for k, v := range values {
		if err := b.MemoryStore.Set(ctx, Ref{Project: project, Profile: profile, Key: k}, v); err != nil {
			return err
		}
	}
	return nil
}

func TestSetProfileHelper(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Fallback store uses sorted deterministic Set calls.
	fallback := &recordingSetterStore{MemoryStore: NewMemory()}
	if err := SetProfile(ctx, fallback, "proj", "dev", map[string]string{
		"Z_KEY": "z",
		"A_KEY": "a",
		"M_KEY": "m",
	}); err != nil {
		t.Fatalf("SetProfile fallback: %v", err)
	}
	if !slices.Equal(fallback.setCalls, []string{"A_KEY", "M_KEY", "Z_KEY"}) {
		t.Fatalf("fallback Set order = %v, want [A_KEY M_KEY Z_KEY]", fallback.setCalls)
	}

	// Store implementing ProfileSetter uses a single SetProfile call.
	batched := &batchRecordingStore{recordingSetterStore: &recordingSetterStore{MemoryStore: NewMemory()}}
	if err := SetProfile(ctx, batched, "proj", "dev", map[string]string{
		"K1": "v1",
		"K2": "v2",
	}); err != nil {
		t.Fatalf("SetProfile batched: %v", err)
	}
	if batched.setProfileCalls != 1 || len(batched.setCalls) != 0 {
		t.Fatalf("batched calls: setProfile=%d set=%d, want 1 and 0", batched.setProfileCalls, len(batched.setCalls))
	}

	// Empty map is a no-op.
	if err := SetProfile(ctx, batched, "proj", "dev", map[string]string{}); err != nil {
		t.Fatalf("SetProfile empty: %v", err)
	}
	if batched.setProfileCalls != 1 {
		t.Fatalf("empty map triggered SetProfile (%d)", batched.setProfileCalls)
	}

	// Invalid key fails upfront with zero store writes.
	before := len(fallback.setCalls)
	if err := SetProfile(ctx, fallback, "proj", "dev", map[string]string{
		"GOOD":    "ok",
		"BAD/KEY": "no",
	}); err == nil {
		t.Fatal("expected error for invalid key")
	}
	if len(fallback.setCalls) != before {
		t.Fatalf("invalid key triggered partial Set writes (%d -> %d)", before, len(fallback.setCalls))
	}

	// Invalid scope fails upfront.
	if err := SetProfile(ctx, fallback, "bad scope", "dev", map[string]string{"K": "v"}); err == nil {
		t.Fatal("expected error for invalid project")
	}

	// Canceled context fails upfront.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := SetProfile(canceled, batched, "proj", "dev", map[string]string{"K": "v"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx err = %v, want context.Canceled", err)
	}
}
