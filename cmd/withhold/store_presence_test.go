package main

import (
	"context"
	"errors"
	"testing"

	"github.com/cquark7/withhold/internal/secretstore"
)

type listOverrideStore struct {
	secretstore.Store
	name   string
	listed []string
	err    error
}

func (s *listOverrideStore) Name() string { return s.name }
func (s *listOverrideStore) List(context.Context, string, string) ([]string, error) {
	return s.listed, s.err
}

func TestKeysPresentKeychainFallsBackToGet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mem := secretstore.NewMemory()
	ref := secretstore.Ref{Project: "demo", Profile: "dev", Key: "API_TOKEN"}
	if err := mem.Set(ctx, ref, "synthetic-value"); err != nil {
		t.Fatal(err)
	}
	if err := mem.Set(ctx, secretstore.Ref{Project: "demo", Profile: "dev", Key: "STALE_TOKEN"}, "synthetic-value-2"); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		listed []string
		err    error
	}{
		{"missing index", nil, secretstore.ErrListingUnavailable},
		{"stale index missing key", []string{"API_TOKEN"}, nil},
		{"stale index listing deleted key", []string{"API_TOKEN", "GHOST_TOKEN"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &listOverrideStore{Store: mem, name: "keychain", listed: tc.listed, err: tc.err}
			got, err := keysPresent(ctx, store, "demo", "dev", []string{"API_TOKEN", "STALE_TOKEN", "GHOST_TOKEN", "MISSING_TOKEN"})
			if err != nil {
				t.Fatal(err)
			}
			if !got["API_TOKEN"] || !got["STALE_TOKEN"] || got["GHOST_TOKEN"] || got["MISSING_TOKEN"] {
				t.Fatalf("presence = %v", got)
			}
		})
	}

	failing := &listOverrideStore{Store: mem, name: "vault", err: errors.New("list failed")}
	if _, err := keysPresent(ctx, failing, "demo", "dev", []string{"API_TOKEN"}); err == nil {
		t.Fatal("non-keychain list failure was masked")
	}
}

func TestSharedStatusKeysVerifiesKeychainNames(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mem := secretstore.NewMemory()
	for _, key := range []string{"API_TOKEN", "UNLISTED_TOKEN"} {
		if err := mem.Set(ctx, secretstore.Ref{Project: sharedSecretProject, Profile: sharedSecretProfile, Key: key}, "synthetic-"+key); err != nil {
			t.Fatal(err)
		}
	}
	configured := []string{"API_TOKEN", "MISSING_TOKEN", "GHOST_TOKEN", "UNLISTED_TOKEN"}
	store := &listOverrideStore{Store: mem, name: "keychain", listed: []string{"API_TOKEN", "GHOST_TOKEN"}}
	allKeys, storedSet, declaredChecks, err := sharedStatusKeys(ctx, store, configured, store.listed, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !storedSet["API_TOKEN"] || !storedSet["UNLISTED_TOKEN"] || storedSet["GHOST_TOKEN"] || storedSet["MISSING_TOKEN"] {
		t.Fatalf("storedSet = %v", storedSet)
	}
	for _, key := range configured {
		if !declaredChecks[key] {
			t.Fatalf("declaredChecks missing %q: %v", key, declaredChecks)
		}
	}
	if len(allKeys) != len(configured) {
		t.Fatalf("allKeys = %v, want configured keys", allKeys)
	}

	listErr := errors.New("list failed")
	nonKeychain := &listOverrideStore{Store: mem, name: "vault", err: listErr}
	allKeys, _, _, err = sharedStatusKeys(ctx, nonKeychain, configured, nil, listErr)
	if err == nil || len(allKeys) != len(configured) {
		t.Fatalf("non-keychain list failure: allKeys=%v err=%v", allKeys, err)
	}
}
