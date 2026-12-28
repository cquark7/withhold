// Package mcp manages proxied and secret-store-backed protection for local
// Model Context Protocol (MCP) server configurations. All server commands,
// arguments, and host allowlists live in a user-owned private manifest
// (<configDir>/mcp.json) so repository files cannot redirect MCP secret
// execution to untrusted commands.
//
// Security invariants:
//   - mcp.json never stores raw secret values; rescued secrets live only in
//     the configured secret store under the reserved "_mcp" project namespace.
//   - mcp.json is a private regular file (0600 on POSIX or current-user DACL
//     on Windows) updated atomically under a sidecar lock with symlink rejection.
//   - Unwrapping restores commands, args, and non-secret env vars without ever
//     writing raw secret values back to disk.
package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/policy"
)

const (
	// ManifestFileName is the user-owned private MCP registry filename inside
	// withhold's state directory.
	ManifestFileName = "mcp.json"

	// SecretStoreProject is the reserved secret-store project namespace for MCP
	// servers. Because withhold.toml project names cannot start with '_', this
	// namespace never collides with project contracts.
	SecretStoreProject = "_mcp"

	manifestSchemaVersion = 1
	maxManifestBytes      = 1 << 20
)

var (
	serverNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	envKeyPattern     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// ValidServerName reports whether name is a valid registered MCP server name.
func ValidServerName(name string) bool {
	return serverNamePattern.MatchString(name)
}

// ValidEnvKey reports whether name is a valid MCP environment variable key.
func ValidEnvKey(name string) bool {
	return envKeyPattern.MatchString(name)
}

// EnvVar describes one environment variable for a registered MCP server.
// Secret entries never store raw values in mcp.json.
type EnvVar struct {
	Secret       bool     `json:"secret"`
	AllowHosts   []string `json:"allow_hosts,omitempty"`
	AllowMethods []string `json:"allow_methods,omitempty"`
	AllowPaths   []string `json:"allow_paths,omitempty"`
	Placeholder  string   `json:"placeholder,omitempty"`
	Value        string   `json:"value,omitempty"`
}

// Server describes one registered MCP server in the user-owned manifest.
type Server struct {
	Name         string            `json:"name"`
	Command      string            `json:"command"`
	Args         []string          `json:"args,omitempty"`
	Store        string            `json:"store"`
	ProxyOnly    bool              `json:"proxy_only,omitempty"`
	StrictEgress bool              `json:"strict_egress,omitempty"`
	AllowEgress  []string          `json:"allow_egress,omitempty"`
	PassEnv      []string          `json:"pass_env,omitempty"`
	SourceConfig string            `json:"source_config,omitempty"`
	SourceServer string            `json:"source_server,omitempty"`
	Env          map[string]EnvVar `json:"env,omitempty"`
	UpdatedAt    string            `json:"updated_at"`
}

// Validate checks a Server entry for structural and security invariants.
// Errors never include secret values.
func (s Server) Validate() error {
	if !ValidServerName(s.Name) {
		return fmt.Errorf("mcp: server name %q must start with a letter or digit and contain only letters, digits, '.', '_', or '-'", s.Name)
	}
	if strings.TrimSpace(s.Command) == "" {
		return fmt.Errorf("mcp: server %q command must not be empty", s.Name)
	}
	switch s.Store {
	case "keychain", "vault", "1password", "openbao":
	default:
		return fmt.Errorf("mcp: server %q store must be keychain, vault, 1password, or openbao", s.Name)
	}
	for _, pass := range s.PassEnv {
		if strings.TrimSpace(pass) == "" || strings.Contains(pass, "=") {
			return fmt.Errorf("mcp: server %q pass_env contains an invalid variable name", s.Name)
		}
		if policy.IsRestrictedEnvVar(pass) {
			return fmt.Errorf("mcp: server %q pass_env variable %q is a restricted system/runtime variable and cannot be forwarded", s.Name, pass)
		}
	}
	if len(s.AllowEgress) > 0 && !s.StrictEgress {
		return fmt.Errorf("mcp: server %q allow_egress requires strict_egress = true", s.Name)
	}
	for i, host := range s.AllowEgress {
		if !policy.ValidHostPattern(host) {
			return fmt.Errorf("mcp: server %q allow_egress[%d] must be an exact hostname or *.domain wildcard", s.Name, i)
		}
	}
	for key, ev := range s.Env {
		if !envKeyPattern.MatchString(key) {
			return fmt.Errorf("mcp: server %q env key %q is not a valid environment variable name", s.Name, key)
		}
		if policy.IsRestrictedEnvVar(key) {
			return fmt.Errorf("mcp: server %q env variable %q is a restricted system/runtime variable and cannot be managed", s.Name, key)
		}
		if ev.Secret && ev.Value != "" {
			return fmt.Errorf("mcp: server %q secret env %q must not store a plaintext value in %s", s.Name, key, ManifestFileName)
		}
		if len(ev.AllowHosts) > 0 && !ev.Secret {
			return fmt.Errorf("mcp: server %q env %q allow_hosts requires secret = true", s.Name, key)
		}
		for i, host := range ev.AllowHosts {
			if !policy.ValidHostPattern(host) {
				return fmt.Errorf("mcp: server %q env %q allow_hosts[%d] must be an exact hostname or *.domain wildcard", s.Name, key, i)
			}
		}
		if len(ev.AllowMethods) > 0 || len(ev.AllowPaths) > 0 || ev.Placeholder != "" {
			if !ev.Secret || len(ev.AllowHosts) == 0 {
				return fmt.Errorf("mcp: server %q env %q allow_methods, allow_paths, and placeholder require a secret with allow_hosts", s.Name, key)
			}
		}
		for i, method := range ev.AllowMethods {
			if !policy.ValidHTTPMethod(method) {
				return fmt.Errorf("mcp: server %q env %q allow_methods[%d] must be an uppercase HTTP method", s.Name, key, i)
			}
		}
		for i, p := range ev.AllowPaths {
			if !policy.ValidAllowPath(p) {
				return fmt.Errorf("mcp: server %q env %q allow_paths[%d] must be an absolute path or trailing /* prefix", s.Name, key, i)
			}
		}
		if ev.Placeholder != "" && !policy.ValidPlaceholderTemplate(ev.Placeholder) {
			return fmt.Errorf("mcp: server %q env %q placeholder must contain exactly one '*' and no whitespace or control characters", s.Name, key)
		}
	}
	if s.ProxyOnly && len(s.SecretKeys()) > 0 && !s.AllSecretsHaveAllowHosts() {
		return fmt.Errorf("mcp: server %q enables proxy_only but one or more secrets lack allow_hosts", s.Name)
	}
	return nil
}

// SecretKeys returns the sorted names of secret environment variables on s.
func (s Server) SecretKeys() []string {
	keys := make([]string, 0, len(s.Env))
	for k, ev := range s.Env {
		if ev.Secret {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// AllSecretsHaveAllowHosts reports whether s has at least one secret variable
// and every secret variable declares at least one allowed host pattern.
func (s Server) AllSecretsHaveAllowHosts() bool {
	secretCount := 0
	for _, ev := range s.Env {
		if !ev.Secret {
			continue
		}
		secretCount++
		if len(ev.AllowHosts) == 0 {
			return false
		}
	}
	return secretCount > 0
}

type manifestDocument struct {
	Schema  int      `json:"schema"`
	Servers []Server `json:"servers"`
}

// Manifest manages user-owned private MCP server registrations.
type Manifest struct {
	mu             sync.RWMutex
	path           string
	servers        map[string]Server
	pendingUpserts map[string]Server
	pendingDeletes map[string]struct{}
}

// LoadManifest reads the MCP manifest at path. A missing file loads as an empty
// manifest. Existing files must be regular private files containing schema 1.
func LoadManifest(path string) (*Manifest, error) {
	servers, err := readManifest(path)
	if err != nil {
		return nil, err
	}
	return &Manifest{
		path:           path,
		servers:        servers,
		pendingUpserts: make(map[string]Server),
		pendingDeletes: make(map[string]struct{}),
	}, nil
}

func readManifest(path string) (map[string]Server, error) {
	servers := make(map[string]Server)
	if err := localstate.Regular(path); err != nil {
		return nil, fmt.Errorf("mcp: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return servers, nil
		}
		return nil, fmt.Errorf("mcp: cannot read manifest: %w", err)
	}
	defer f.Close()
	if err := localstate.CheckPrivate(path); err != nil {
		return nil, fmt.Errorf("mcp: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, errors.New("mcp: cannot read manifest")
	}
	if len(data) > maxManifestBytes {
		return nil, fmt.Errorf("mcp: manifest exceeds %d bytes", maxManifestBytes)
	}
	var doc manifestDocument
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New("mcp: invalid manifest JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("mcp: manifest must contain one JSON object")
	}
	if doc.Schema != manifestSchemaVersion {
		return nil, fmt.Errorf("mcp: manifest schema must be %d", manifestSchemaVersion)
	}
	for _, s := range doc.Servers {
		if err := s.Validate(); err != nil {
			return nil, err
		}
		servers[s.Name] = cloneServer(s)
	}
	return servers, nil
}

// Save atomically persists pending upserts and deletes onto the latest on-disk
// manifest with private permissions and advisory locking.
func (m *Manifest) Save() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var merged map[string]Server
	err := localstate.WithLock(m.path+".lock", func() error {
		servers, err := readManifest(m.path)
		if err != nil {
			return err
		}
		for name := range m.pendingDeletes {
			delete(servers, name)
		}
		for name, s := range m.pendingUpserts {
			servers[name] = cloneServer(s)
		}
		doc := manifestDocument{
			Schema:  manifestSchemaVersion,
			Servers: sortedServers(servers),
		}
		data, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return fmt.Errorf("mcp: cannot encode manifest: %w", err)
		}
		data = append(data, '\n')
		if err := localstate.Write(m.path, data, false); err != nil {
			return fmt.Errorf("mcp: cannot write manifest: %w", err)
		}
		merged = servers
		return nil
	})
	if err != nil {
		return err
	}
	m.servers = merged
	m.pendingUpserts = make(map[string]Server)
	m.pendingDeletes = make(map[string]struct{})
	return nil
}

// Get returns a copy of the named server registration.
func (m *Manifest) Get(name string) (Server, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.servers[name]
	if !ok {
		return Server{}, false
	}
	return cloneServer(s), true
}

// Upsert validates and stages a server registration in memory. Call Save to
// persist.
func (m *Manifest) Upsert(s Server) error {
	if s.UpdatedAt == "" {
		s.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if err := s.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.servers == nil {
		m.servers = make(map[string]Server)
	}
	if m.pendingUpserts == nil {
		m.pendingUpserts = make(map[string]Server)
	}
	if m.pendingDeletes == nil {
		m.pendingDeletes = make(map[string]struct{})
	}
	cp := cloneServer(s)
	m.servers[s.Name] = cp
	m.pendingUpserts[s.Name] = cp
	delete(m.pendingDeletes, s.Name)
	return nil
}

// Delete removes name from memory and reports whether it existed. Call Save to
// persist.
func (m *Manifest) Delete(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, existed := m.servers[name]
	delete(m.servers, name)
	if m.pendingDeletes == nil {
		m.pendingDeletes = make(map[string]struct{})
	}
	delete(m.pendingUpserts, name)
	m.pendingDeletes[name] = struct{}{}
	return existed
}

// List returns copies of all registered servers sorted by name.
func (m *Manifest) List() []Server {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return sortedServers(m.servers)
}

func sortedServers(m map[string]Server) []Server {
	out := make([]Server, 0, len(m))
	for _, s := range m {
		out = append(out, cloneServer(s))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

func cloneServer(s Server) Server {
	cp := s
	if s.Args != nil {
		cp.Args = append([]string(nil), s.Args...)
	}
	if s.AllowEgress != nil {
		cp.AllowEgress = append([]string(nil), s.AllowEgress...)
	}
	if s.PassEnv != nil {
		cp.PassEnv = append([]string(nil), s.PassEnv...)
	}
	if s.Env != nil {
		cp.Env = make(map[string]EnvVar, len(s.Env))
		for k, ev := range s.Env {
			evCopy := ev
			if ev.AllowHosts != nil {
				evCopy.AllowHosts = append([]string(nil), ev.AllowHosts...)
			}
			if ev.AllowMethods != nil {
				evCopy.AllowMethods = append([]string(nil), ev.AllowMethods...)
			}
			if ev.AllowPaths != nil {
				evCopy.AllowPaths = append([]string(nil), ev.AllowPaths...)
			}
			cp.Env[k] = evCopy
		}
	}
	return cp
}
