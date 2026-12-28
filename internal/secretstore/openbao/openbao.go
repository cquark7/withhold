// Package openbao implements a secret store backed by the OpenBao / HashiCorp
// Vault KV v2 HTTP API.
//
// Security invariants:
//   - Connections require HTTPS, or HTTP strictly for loopback addresses, so
//     tokens and secrets never cross the network in cleartext.
//   - HTTP redirects are disabled (http.ErrUseLastResponse) to prevent token
//     forwarding to untrusted hosts.
//   - Responses are size-bounded and returned errors never include tokens or
//     secret values.
package openbao

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cquark7/withhold/internal/policy"
	"github.com/cquark7/withhold/internal/secretstore"
)

const (
	defaultMount   = "secret"
	defaultPrefix  = "withhold"
	maxResponseLen = 4 << 20
)

// Options configures an OpenBao KV v2 store.
type Options struct {
	Addr       string
	Token      string
	Namespace  string
	Mount      string
	Prefix     string
	HTTPClient *http.Client
}

// Store is a secretstore.Store backed by an OpenBao KV v2 mount.
type Store struct {
	addr      string
	token     string
	namespace string
	mount     string
	prefix    string
	client    *http.Client
	mu        sync.Mutex
}

var (
	_ secretstore.ProfileGetter = (*Store)(nil)
	_ secretstore.ProfileSetter = (*Store)(nil)
)

// New validates opts and returns a Store. The address must use HTTPS, or HTTP
// only when the host is a loopback address so tokens never cross the network
// in cleartext.
func New(opts Options) (*Store, error) {
	if strings.TrimSpace(opts.Addr) == "" {
		return nil, fmt.Errorf("%w: openbao: address is required", secretstore.ErrUnavailable)
	}
	addr, err := validateAddr(opts.Addr)
	if err != nil {
		return nil, err
	}
	if opts.Token == "" {
		return nil, fmt.Errorf("%w: openbao: token is required", secretstore.ErrLocked)
	}

	mount := opts.Mount
	if mount == "" {
		mount = defaultMount
	}
	mount, err = cleanPath("mount", mount)
	if err != nil {
		return nil, err
	}
	if mount == "" {
		return nil, errors.New("openbao: mount must not be empty")
	}

	prefix := opts.Prefix
	if prefix == "" {
		prefix = defaultPrefix
	}
	prefix, err = cleanPath("prefix", prefix)
	if err != nil {
		return nil, err
	}

	var client *http.Client
	if opts.HTTPClient != nil {
		cloned := *opts.HTTPClient
		client = &cloned
	} else {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &Store{
		addr:      addr,
		token:     opts.Token,
		namespace: opts.Namespace,
		mount:     mount,
		prefix:    prefix,
		client:    client,
	}, nil
}

// Name returns the adapter name.
func (s *Store) Name() string { return "openbao" }

// Get returns the secret stored at ref.
func (s *Store) Get(ctx context.Context, ref secretstore.Ref) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := ref.Validate(); err != nil {
		return "", err
	}
	env, ok, err := s.getEnvelope(ctx, ref.Project, ref.Profile)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", secretstore.ErrNotFound
	}
	raw, ok := env.Data.Data[ref.Key]
	if !ok {
		return "", secretstore.ErrNotFound
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", errors.New("openbao: invalid secret value encoding")
	}
	str, ok := value.(string)
	if !ok {
		return "", errors.New("openbao: secret value is not a string")
	}
	if str == "" {
		return "", secretstore.ErrNotFound
	}
	return str, nil
}

// GetProfile fetches every string key/value pair for a (project, profile) path
// in a single HTTP GET request.
func (s *Store) GetProfile(ctx context.Context, project, profile string) (map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := secretstore.ValidateScope(project, profile); err != nil {
		return nil, err
	}
	env, ok, err := s.getEnvelope(ctx, project, profile)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, secretstore.ErrNotFound
	}
	vals := make(map[string]string, len(env.Data.Data))
	for key, raw := range env.Data.Data {
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, errors.New("openbao: invalid secret value encoding")
		}
		str, ok := value.(string)
		if !ok {
			return nil, errors.New("openbao: secret value is not a string")
		}
		if str == "" {
			continue
		}
		vals[key] = str
	}
	return vals, nil
}

// Set stores value at ref, preserving any other keys in the same profile item.
func (s *Store) Set(ctx context.Context, ref secretstore.Ref, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	return s.SetProfile(ctx, ref.Project, ref.Profile, map[string]string{ref.Key: value})
}

// SetProfile writes multiple key/value pairs to a (project, profile) path in a
// single read-modify-write round trip, preserving any other keys in the item.
func (s *Store) SetProfile(ctx context.Context, project, profile string, values map[string]string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := secretstore.ValidateScope(project, profile); err != nil {
		return err
	}
	if len(values) == 0 {
		return nil
	}
	for k := range values {
		if err := (secretstore.Ref{Project: project, Profile: profile, Key: k}).Validate(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	current, version, err := s.readItem(ctx, project, profile)
	if err != nil {
		return err
	}
	for k, v := range values {
		current[k] = v
	}
	return s.writeItem(ctx, project, profile, current, version)
}

// Delete removes ref from its profile item, deleting the item's metadata when
// no keys remain.
func (s *Store) Delete(ctx context.Context, ref secretstore.Ref) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	current, version, err := s.readItem(ctx, ref.Project, ref.Profile)
	if err != nil {
		return err
	}
	if _, ok := current[ref.Key]; !ok {
		return secretstore.ErrNotFound
	}
	delete(current, ref.Key)
	if len(current) == 0 {
		_, _, err := s.do(ctx, http.MethodDelete, s.metadataURL(ref.Project, ref.Profile), nil)
		return err
	}
	return s.writeItem(ctx, ref.Project, ref.Profile, current, version)
}

// List returns the sorted key names for a profile.
func (s *Store) List(ctx context.Context, project, profile string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := secretstore.ValidateScope(project, profile); err != nil {
		return nil, err
	}
	env, ok, err := s.getEnvelope(ctx, project, profile)
	if err != nil {
		return nil, err
	}
	if !ok {
		return []string{}, nil
	}
	keys := make([]string, 0, len(env.Data.Data))
	for key, raw := range env.Data.Data {
		var str string
		if err := json.Unmarshal(raw, &str); err == nil && str == "" {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys, nil
}

// readItem fetches the current key/value map and version. A missing item yields
// an empty map at version 0; a soft-deleted or destroyed item yields an empty
// map while preserving its metadata version for CAS writes.
func (s *Store) readItem(ctx context.Context, project, profile string) (map[string]any, int, error) {
	env, active, err := s.getEnvelope(ctx, project, profile)
	if err != nil {
		return nil, 0, err
	}
	if !active {
		version := 0
		if env != nil && env.Data != nil {
			version = env.Data.Metadata.Version
		}
		return make(map[string]any), version, nil
	}
	current := make(map[string]any, len(env.Data.Data))
	for key, raw := range env.Data.Data {
		var value any
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, 0, errors.New("openbao: invalid secret value encoding")
		}
		current[key] = value
	}
	return current, env.Data.Metadata.Version, nil
}

func (s *Store) writeItem(ctx context.Context, project, profile string, data map[string]any, version int) error {
	payload := map[string]any{
		"data":    data,
		"options": map[string]any{"cas": version},
	}
	_, _, err := s.do(ctx, http.MethodPost, s.dataURL(project, profile), payload)
	return err
}

type envelope struct {
	Data *struct {
		Data     map[string]json.RawMessage `json:"data"`
		Metadata struct {
			Version      int    `json:"version"`
			DeletionTime string `json:"deletion_time"`
			Destroyed    bool   `json:"destroyed"`
		} `json:"metadata"`
	} `json:"data"`
}

func decodeEnvelope(body []byte) (*envelope, error) {
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, errors.New("openbao: invalid response")
	}
	return &env, nil
}

// getEnvelope fetches and decodes the KV v2 data envelope for a profile. It
// reports active=false for missing, destroyed, or deleted items while still
// returning any decoded envelope (including HTTP 404 metadata bodies returned
// by real OpenBao/Vault for soft-deleted or destroyed versions) so callers can
// inspect metadata.version.
func (s *Store) getEnvelope(ctx context.Context, project, profile string) (*envelope, bool, error) {
	status, body, err := s.do(ctx, http.MethodGet, s.dataURL(project, profile), nil)
	if err != nil {
		if errors.Is(err, secretstore.ErrNotFound) || status == http.StatusNotFound {
			if len(body) > 0 {
				if env, decErr := decodeEnvelope(body); decErr == nil && env.Data != nil {
					return env, false, nil
				}
			}
			return nil, false, nil
		}
		return nil, false, err
	}
	env, err := decodeEnvelope(body)
	if err != nil {
		return nil, false, err
	}
	if env.Data == nil || env.Data.Data == nil || env.Data.Metadata.Destroyed || env.Data.Metadata.DeletionTime != "" {
		return env, false, nil
	}
	return env, true, nil
}

// do performs an authenticated API request and classifies errors without
// echoing secrets or response bodies.
func (s *Store) do(ctx context.Context, method, rawURL string, payload any) (int, []byte, error) {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, errors.New("openbao: invalid request encoding")
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: openbao: invalid request", secretstore.ErrUnavailable)
	}
	req.Header.Set("X-Vault-Token", s.token)
	if s.namespace != "" {
		req.Header.Set("X-Vault-Namespace", s.namespace)
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := s.client.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, nil, ctxErr
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return 0, nil, err
		}
		return 0, nil, fmt.Errorf("%w: openbao: request failed", secretstore.ErrUnavailable)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseLen))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return resp.StatusCode, nil, ctxErr
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return resp.StatusCode, nil, err
		}
		return resp.StatusCode, nil, fmt.Errorf("%w: openbao: failed to read response", secretstore.ErrUnavailable)
	}

	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return resp.StatusCode, nil, fmt.Errorf("%w: openbao: authentication or permission denied", secretstore.ErrLocked)
	case http.StatusNotFound:
		return resp.StatusCode, data, secretstore.ErrNotFound
	case http.StatusServiceUnavailable:
		return resp.StatusCode, nil, fmt.Errorf("%w: openbao: server is sealed or unavailable (HTTP 503)", secretstore.ErrUnavailable)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, nil, fmt.Errorf("openbao: server returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, data, nil
}

func (s *Store) dataURL(project, profile string) string {
	return s.itemURL("data", project, profile)
}

func (s *Store) metadataURL(project, profile string) string {
	return s.itemURL("metadata", project, profile)
}

func (s *Store) itemURL(kind, project, profile string) string {
	segments := []string{"v1"}
	segments = append(segments, strings.Split(s.mount, "/")...)
	segments = append(segments, kind)
	if s.prefix != "" {
		segments = append(segments, strings.Split(s.prefix, "/")...)
	}
	segments = append(segments, project, profile)
	escaped := make([]string, len(segments))
	for i, segment := range segments {
		escaped[i] = url.PathEscape(segment)
	}
	return s.addr + "/" + strings.Join(escaped, "/")
}

func validateAddr(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%w: openbao: invalid address", secretstore.ErrUnavailable)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: openbao: address must not include credentials", secretstore.ErrUnavailable)
	}
	if strings.ContainsAny(raw, "?#") {
		return "", fmt.Errorf("%w: openbao: address must not include query or fragment", secretstore.ErrUnavailable)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		// Strict TLS verification is enforced by the default HTTP client.
	case "http":
		if !policy.IsLoopbackHost(u.Hostname()) {
			return "", fmt.Errorf("%w: openbao: http is only allowed for loopback hosts", secretstore.ErrUnavailable)
		}
	default:
		return "", fmt.Errorf("%w: openbao: address must use https or loopback http", secretstore.ErrUnavailable)
	}
	return strings.TrimRight(raw, "/"), nil
}

func cleanPath(field, value string) (string, error) {
	cleaned := strings.Trim(value, "/")
	if cleaned == "" {
		return "", nil
	}
	for _, segment := range strings.Split(cleaned, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("openbao: %s contains an invalid path segment", field)
		}
	}
	return cleaned, nil
}
