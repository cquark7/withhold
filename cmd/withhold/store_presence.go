package main

import (
	"context"
	"errors"

	"github.com/cquark7/withhold/internal/secretstore"
)

// keysPresent resolves whether the named keys exist in one store scope. List
// is authoritative when it succeeds for normal stores, but the keychain key
// list is only an advisory cache: keychain entries are verified with direct
// Get calls so stale entries cannot produce false positives or negatives.
func keysPresent(ctx context.Context, store secretstore.Store, project, profile string, names []string) (map[string]bool, error) {
	var (
		listed  []string
		listErr error
	)
	if len(names) > 0 {
		listed, listErr = store.List(ctx, project, profile)
	}
	return keysPresentFromListing(ctx, store, project, profile, names, listed, listErr)
}

func keysPresentFromListing(ctx context.Context, store secretstore.Store, project, profile string, names []string, listed []string, listErr error) (map[string]bool, error) {
	present := make(map[string]bool, len(names))
	if len(names) == 0 {
		return present, nil
	}
	if listErr != nil && !(store.Name() == "keychain" && errors.Is(listErr, secretstore.ErrListingUnavailable)) {
		return nil, listErr
	}
	if store.Name() == "keychain" {
		for _, name := range names {
			_, err := store.Get(ctx, secretstore.Ref{Project: project, Profile: profile, Key: name})
			if err == nil {
				present[name] = true
				continue
			}
			if errors.Is(err, secretstore.ErrNotFound) {
				continue
			}
			return nil, err
		}
		return present, nil
	}
	if listErr == nil {
		listedSet := make(map[string]bool, len(listed))
		for _, key := range listed {
			listedSet[key] = true
		}
		for _, name := range names {
			if listedSet[name] {
				present[name] = true
			}
		}
	}
	return present, nil
}
