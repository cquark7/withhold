// Package secretstore provides small, local secret storage adapters.
package secretstore

import (
	"context"
	"errors"
	"slices"
	"strings"
	"unicode"
)

var (
	ErrNotFound           = errors.New("secret not found")
	ErrUnavailable        = errors.New("secret store unavailable")
	ErrLocked             = errors.New("secret store locked or authentication required")
	ErrListingUnavailable = errors.New("secret store cannot list stored keys")
)

// Ref identifies a stored secret without exposing any secret material.
type Ref struct {
	Project string
	Profile string
	Key     string
}

// Validate rejects empty or unsafe reference components. Error messages never
// include the offending component value.
func (r Ref) Validate() error {
	if err := validateComponent("project", r.Project); err != nil {
		return err
	}
	if err := validateComponent("profile", r.Profile); err != nil {
		return err
	}
	return validateComponent("key", r.Key)
}

func validateComponent(field, value string) error {
	if value == "" {
		return errors.New("secretstore: ref " + field + " must not be empty")
	}
	if strings.ContainsAny(value, "\x00\r\n/\\") {
		return errors.New("secretstore: ref " + field + " contains an invalid character")
	}
	for _, r := range value {
		if unicode.IsSpace(r) {
			return errors.New("secretstore: ref " + field + " contains whitespace")
		}
	}
	return nil
}

// ValidateScope rejects empty or unsafe project/profile scope components.
// Error messages never include the offending component value.
func ValidateScope(project, profile string) error {
	// A placeholder key validates only the scope components.
	return Ref{Project: project, Profile: profile, Key: "_"}.Validate()
}

// Service returns the logical service name for a reference.
func (r Ref) Service() string {
	return "withhold:" + r.Project
}

// Account returns the account name for a reference.
func (r Ref) Account() string {
	return r.Profile + "/" + r.Key
}

// Store is a keyed secret store. Errors must never include secret values.
type Store interface {
	Name() string
	Get(ctx context.Context, ref Ref) (string, error)
	Set(ctx context.Context, ref Ref, value string) error
	Delete(ctx context.Context, ref Ref) error
	List(ctx context.Context, project, profile string) ([]string, error)
}

// ProfileGetter is an optional interface implemented by stores that can fetch
// every key/value pair for a (project, profile) scope in a single round trip.
type ProfileGetter interface {
	GetProfile(ctx context.Context, project, profile string) (map[string]string, error)
}

// ProfileSetter is an optional interface implemented by stores that can write
// multiple key/value pairs for a (project, profile) scope in a single batch.
// Existing keys in the same scope that are not in values must be preserved.
type ProfileSetter interface {
	SetProfile(ctx context.Context, project, profile string, values map[string]string) error
}

// SetProfile writes every key/value pair in values to (project, profile),
// using ProfileSetter when supported or falling back to deterministic sorted
// Store.Set calls. Empty values is a no-op after validating ctx and scope.
func SetProfile(ctx context.Context, store Store, project, profile string, values map[string]string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateScope(project, profile); err != nil {
		return err
	}
	if len(values) == 0 {
		return nil
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		if err := (Ref{Project: project, Profile: profile, Key: k}).Validate(); err != nil {
			return err
		}
		keys = append(keys, k)
	}
	if ps, ok := store.(ProfileSetter); ok {
		return ps.SetProfile(ctx, project, profile, values)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if err := store.Set(ctx, Ref{Project: project, Profile: profile, Key: k}, values[k]); err != nil {
			return err
		}
	}
	return nil
}

type profileScope struct {
	project string
	profile string
}

// ReadCache wraps a Store for a single command invocation, batching repeated
// Get calls against the same (project, profile) via ProfileGetter when
// supported. Call Clear once setup finishes to drop cached values.
type ReadCache struct {
	Store
	batch ProfileGetter
	items map[profileScope]map[string]string
}

// NewReadCache returns a short-lived ReadCache around store.
func NewReadCache(store Store) *ReadCache {
	rc := &ReadCache{Store: store}
	if bg, ok := store.(ProfileGetter); ok {
		rc.batch = bg
		rc.items = make(map[profileScope]map[string]string)
	}
	return rc
}

// Get returns the secret at ref, using a cached profile map when the underlying
// store implements ProfileGetter.
func (c *ReadCache) Get(ctx context.Context, ref Ref) (string, error) {
	if c.batch == nil {
		return c.Store.Get(ctx, ref)
	}
	if err := ref.Validate(); err != nil {
		return "", err
	}
	scope := profileScope{project: ref.Project, profile: ref.Profile}
	vals, ok := c.items[scope]
	if !ok {
		fetched, err := c.batch.GetProfile(ctx, ref.Project, ref.Profile)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				c.items[scope] = nil
				return "", ErrNotFound
			}
			return "", err
		}
		vals = fetched
		c.items[scope] = vals
	}
	if vals == nil {
		return "", ErrNotFound
	}
	val, found := vals[ref.Key]
	if !found {
		return "", ErrNotFound
	}
	return val, nil
}

// Clear drops all cached profile maps.
func (c *ReadCache) Clear() {
	for scope, vals := range c.items {
		clear(vals)
		delete(c.items, scope)
	}
}
