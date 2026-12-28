// Package config defines withhold's user-scoped policy configuration.
// Working-directory files are never discovered.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/policy"
)

type Scan struct {
	Confidence string   `json:"confidence" toml:"confidence"` // "high" | "medium" | "low" | "" | "any" | "off" (default "medium")
	MaxBytes   string   `json:"max_bytes" toml:"max_bytes"`   // e.g. "32m", up to 128m (default "32m")
	Timeout    string   `json:"timeout" toml:"timeout"`       // positive Go duration (default "10s")
	Exclude    []string `json:"exclude" toml:"exclude"`       // literal paths/subtrees excluded from filesystem scans
}

// StoreNames returns all supported secret store backend names in canonical order.
func StoreNames() []string {
	return []string{"keychain", "vault", "1password", "openbao"}
}

// IsValidStore reports whether name is a supported secret store backend.
func IsValidStore(name string) bool {
	switch name {
	case "keychain", "vault", "1password", "openbao":
		return true
	default:
		return false
	}
}

// OnePasswordStore holds non-secret routing settings for the 1Password CLI
// store. Credentials never belong in config.toml.
type OnePasswordStore struct {
	Vault   string `json:"vault,omitempty" toml:"vault,omitempty"`
	Account string `json:"account,omitempty" toml:"account,omitempty"`
	Bin     string `json:"bin,omitempty" toml:"bin,omitempty"`
}

// OpenBaoStore holds non-secret routing settings for the OpenBao / HashiCorp
// Vault KV v2 store. Auth tokens must come from environment variables only.
type OpenBaoStore struct {
	Addr      string `json:"addr,omitempty" toml:"addr,omitempty"`
	Mount     string `json:"mount,omitempty" toml:"mount,omitempty"`
	Prefix    string `json:"prefix,omitempty" toml:"prefix,omitempty"`
	Namespace string `json:"namespace,omitempty" toml:"namespace,omitempty"`
}

type Stores struct {
	Default     string            `json:"default" toml:"default"` // "keychain" | "vault" | "1password" | "openbao"
	OnePassword *OnePasswordStore `json:"1password,omitempty" toml:"1password,omitempty"`
	OpenBao     *OpenBaoStore     `json:"openbao,omitempty" toml:"openbao,omitempty"`
}

// OnePasswordConfig returns the effective non-secret 1Password settings.
func (s Stores) OnePasswordConfig() OnePasswordStore {
	if s.OnePassword == nil {
		return OnePasswordStore{}
	}
	return *s.OnePassword
}

// OpenBaoConfig returns the effective non-secret OpenBao settings.
func (s Stores) OpenBaoConfig() OpenBaoStore {
	if s.OpenBao == nil {
		return OpenBaoStore{}
	}
	return *s.OpenBao
}

// ResolveOnePassword returns the effective 1Password routing settings with
// environment overrides applied.
func (s Stores) ResolveOnePassword(get func(string) string) OnePasswordStore {
	op := s.OnePasswordConfig()
	if get == nil {
		return op
	}
	if v := firstNonEmptyEnv(get, "WITHHOLD_1PASSWORD_VAULT"); v != "" {
		op.Vault = v
	}
	if v := firstNonEmptyEnv(get, "WITHHOLD_1PASSWORD_ACCOUNT"); v != "" {
		op.Account = v
	}
	if v := firstNonEmptyEnv(get, "WITHHOLD_1PASSWORD_BIN"); v != "" {
		op.Bin = v
	}
	return op
}

// ResolveOpenBao returns the effective non-secret OpenBao routing settings with
// environment overrides applied.
func (s Stores) ResolveOpenBao(get func(string) string) OpenBaoStore {
	bao := s.OpenBaoConfig()
	if get == nil {
		return bao
	}
	if v := firstNonEmptyEnv(get, "WITHHOLD_OPENBAO_ADDR", "BAO_ADDR", "VAULT_ADDR"); v != "" {
		bao.Addr = v
	}
	if v := firstNonEmptyEnv(get, "WITHHOLD_OPENBAO_NAMESPACE", "BAO_NAMESPACE", "VAULT_NAMESPACE"); v != "" {
		bao.Namespace = v
	}
	if v := firstNonEmptyEnv(get, "WITHHOLD_OPENBAO_MOUNT"); v != "" {
		bao.Mount = v
	}
	if v := firstNonEmptyEnv(get, "WITHHOLD_OPENBAO_PREFIX"); v != "" {
		bao.Prefix = v
	}
	return bao
}

type Run struct {
	PassEnv               []string `json:"pass_env" toml:"pass_env"` // user-owned parent env var names passed through in `withhold run`
	RequireTTYForInjected bool     `json:"require_tty_for_injected" toml:"require_tty_for_injected"`
}

type SharedSecret struct {
	AllowHosts     []string `json:"allow_hosts,omitempty" toml:"allow_hosts,omitempty"`
	AllowMethods   []string `json:"allow_methods,omitempty" toml:"allow_methods,omitempty"`
	AllowPaths     []string `json:"allow_paths,omitempty" toml:"allow_paths,omitempty"`
	Placeholder    string   `json:"placeholder,omitempty" toml:"placeholder,omitempty"`
	Approve        bool     `json:"approve,omitempty" toml:"approve,omitempty"`
	ApproveMethods []string `json:"approve_methods,omitempty" toml:"approve_methods,omitempty"`
}

type Config struct {
	Schema int                     `json:"schema" toml:"schema"`
	Scan   Scan                    `json:"scan" toml:"scan"`
	Stores Stores                  `json:"stores" toml:"stores"`
	Run    Run                     `json:"run" toml:"run"`
	Shared map[string]SharedSecret `json:"shared,omitempty" toml:"shared,omitempty"`
}

func Defaults() Config {
	return Config{
		Schema: 1,
		Scan: Scan{
			Confidence: "medium",
			MaxBytes:   "32m",
			Timeout:    "10s",
			Exclude:    []string{},
		},
		Stores: Stores{Default: "keychain"},
		Run: Run{
			PassEnv:               []string{},
			RequireTTYForInjected: false,
		},
		Shared: map[string]SharedSecret{},
	}
}

// DefaultDir resolves the per-user configuration directory. Callers apply
// WITHHOLD_DIR or their own directory option before using this fallback.
func DefaultDir() (string, error) {
	if runtime.GOOS == "windows" {
		dir, err := os.UserConfigDir()
		if err != nil || strings.TrimSpace(dir) == "" {
			return "", errors.New("cannot resolve user config directory; set WITHHOLD_DIR or use --dir")
		}
		return filepath.Join(dir, "withhold"), nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "withhold"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", errors.New("cannot resolve user config directory; set WITHHOLD_DIR or use --dir")
	}
	return filepath.Join(home, ".config", "withhold"), nil
}

const maxConfigBytes = 1 << 20

var errConfigTooLarge = errors.New("config exceeds read limit")

func readConfigBytes(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigBytes {
		return nil, errConfigTooLarge
	}
	return data, nil
}

// Load reads TOML and rejects ambiguous, unknown, or oversized settings.
// Missing implicit configuration is normal; missing explicit files are errors.
func Load(path string, explicit bool, defaults Config) (Config, error) {
	if err := localstate.Regular(path); err != nil {
		return defaults, fmt.Errorf("config: %w", err)
	}
	data, err := readConfigBytes(path)
	if err != nil {
		if os.IsNotExist(err) && !explicit {
			return defaults, nil
		}
		if errors.Is(err, errConfigTooLarge) {
			return defaults, err
		}
		return defaults, fmt.Errorf("cannot read config: %w", err)
	}
	if err := decodeTOML(data, &defaults); err != nil {
		return defaults, err
	}
	return defaults, nil
}

// decodeTOML decodes user configuration directly with go-toml/v2 while
// enforcing schema 1, strict key casing, nesting depth, and value-free errors.
func decodeTOML(data []byte, target *Config) error {
	var raw map[string]any
	if err := toml.Unmarshal(data, &raw); err != nil {
		return errors.New("invalid TOML configuration")
	}
	if err := validateTOMLTree(raw, 0, false); err != nil {
		return err
	}
	schemaVal, ok := raw["schema"]
	if !ok {
		return errors.New("config requires schema 1")
	}
	if n, ok := schemaVal.(int64); !ok || n != 1 {
		return errors.New("config requires schema 1")
	}
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return errors.New("config contains unknown fields or invalid field types")
	}
	return nil
}

func validateTOMLTree(value any, depth int, envKeys bool) error {
	if depth > 32 {
		return errors.New("config nesting exceeds limit")
	}
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			if envKeys {
				if !sharedKeyPattern.MatchString(key) {
					return errors.New("duplicate or invalid config key")
				}
			} else if key != strings.ToLower(key) {
				return errors.New("duplicate or invalid config key")
			}
			childEnvKeys := !envKeys && depth == 0 && key == "shared"
			if err := validateTOMLTree(item, depth+1, childEnvKeys); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := validateTOMLTree(item, depth+1, false); err != nil {
				return err
			}
		}
	case string, bool, int64, uint64, float64:
	default:
		return errors.New("config contains unsupported TOML values; use strings for durations and paths")
	}
	return nil
}

func firstNonEmptyEnv(get func(string) string, names ...string) string {
	for _, name := range names {
		if v := strings.TrimSpace(get(name)); v != "" {
			return v
		}
	}
	return ""
}

func (c *Config) Environment(get func(string) string) {
	if get == nil {
		return
	}
	if v := get("WITHHOLD_MAX_BYTES"); v != "" {
		c.Scan.MaxBytes = v
	}
	if v := get("WITHHOLD_SCAN_TIMEOUT"); v != "" {
		c.Scan.Timeout = v
	}
	if v := get("WITHHOLD_CONFIDENCE"); v != "" {
		c.Scan.Confidence = v
	}
	if op := c.Stores.ResolveOnePassword(get); op != (OnePasswordStore{}) {
		c.Stores.OnePassword = &op
	}
	if bao := c.Stores.ResolveOpenBao(get); bao != (OpenBaoStore{}) {
		c.Stores.OpenBao = &bao
	}
}

var sharedKeyPattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

func (c *Config) Validate() error {
	if c.Schema != 1 {
		return errors.New("config requires schema 1")
	}
	confidence, err := detector.ParseConfidence(c.Scan.Confidence)
	if err != nil {
		return err
	}
	c.Scan.Confidence = confidence
	if _, err := Size(c.Scan.MaxBytes); err != nil {
		return err
	}
	if d, err := time.ParseDuration(c.Scan.Timeout); err != nil || d <= 0 {
		return errors.New("timeout must be a positive duration (for example 10s)")
	}
	exclude := make([]string, 0, len(c.Scan.Exclude))
	seenExclude := make(map[string]bool, len(c.Scan.Exclude))
	for _, entry := range c.Scan.Exclude {
		if strings.TrimSpace(entry) == "" || strings.ContainsRune(entry, 0) {
			return errors.New("scan.exclude must not contain empty entries")
		}
		if !seenExclude[entry] {
			seenExclude[entry] = true
			exclude = append(exclude, entry)
		}
	}
	c.Scan.Exclude = exclude
	if !IsValidStore(c.Stores.Default) {
		return errors.New("stores.default must be keychain, vault, 1password, or openbao")
	}
	if c.Stores.OnePassword != nil {
		op := c.Stores.OnePassword
		if err := validateStoreTextField("stores.1password.vault", op.Vault); err != nil {
			return err
		}
		if err := validateStoreTextField("stores.1password.account", op.Account); err != nil {
			return err
		}
		if err := validateStoreTextField("stores.1password.bin", op.Bin); err != nil {
			return err
		}
		if *op == (OnePasswordStore{}) {
			c.Stores.OnePassword = nil
		}
	}
	if c.Stores.OpenBao != nil {
		bao := c.Stores.OpenBao
		if err := validateStoreTextField("stores.openbao.addr", bao.Addr); err != nil {
			return err
		}
		if bao.Addr != "" {
			u, err := url.Parse(bao.Addr)
			if err != nil {
				return errors.New("stores.openbao.addr must be a valid URL")
			}
			if u.User != nil {
				return errors.New("stores.openbao.addr must not include credentials")
			}
			if strings.ContainsAny(bao.Addr, "?#") {
				return errors.New("stores.openbao.addr must not include query or fragment")
			}
		}
		if err := validateStoreTextField("stores.openbao.mount", bao.Mount); err != nil {
			return err
		}
		if err := validateStoreTextField("stores.openbao.prefix", bao.Prefix); err != nil {
			return err
		}
		if err := validateStoreTextField("stores.openbao.namespace", bao.Namespace); err != nil {
			return err
		}
		if *bao == (OpenBaoStore{}) {
			c.Stores.OpenBao = nil
		}
	}
	passEnv := make([]string, 0, len(c.Run.PassEnv))
	seenPassEnv := make(map[string]bool, len(c.Run.PassEnv))
	for _, name := range c.Run.PassEnv {
		if strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) || strings.ContainsAny(name, "=\x00 \t\r\n") {
			return errors.New("run.pass_env entries must be valid environment variable names")
		}
		if strings.HasPrefix(strings.ToUpper(name), "WITHHOLD_") {
			return errors.New("run.pass_env must not include WITHHOLD_* variables")
		}
		if !seenPassEnv[name] {
			seenPassEnv[name] = true
			passEnv = append(passEnv, name)
		}
	}
	c.Run.PassEnv = passEnv
	if c.Shared == nil {
		c.Shared = map[string]SharedSecret{}
	}
	sharedKeys := make([]string, 0, len(c.Shared))
	for key := range c.Shared {
		sharedKeys = append(sharedKeys, key)
	}
	sort.Strings(sharedKeys)
	for _, key := range sharedKeys {
		if !sharedKeyPattern.MatchString(key) {
			return errors.New("shared keys must be uppercase environment variable names")
		}
		if strings.HasPrefix(key, "WITHHOLD_") {
			return errors.New("shared keys must not start with WITHHOLD_")
		}
		if policy.IsRestrictedEnvVar(key) {
			return fmt.Errorf("shared.%s is a restricted system/runtime variable and cannot be managed in config.toml", key)
		}
		shared := c.Shared[key]
		for _, host := range shared.AllowHosts {
			if !policy.ValidHostPattern(host) {
				return fmt.Errorf("shared.%s allow_hosts entries must be hostnames or *.<domain> wildcards without scheme, port, path, or whitespace", key)
			}
		}
		for _, method := range shared.AllowMethods {
			if !policy.ValidHTTPMethod(method) {
				return fmt.Errorf("shared.%s allow_methods entries must be uppercase HTTP methods", key)
			}
		}
		for _, path := range shared.AllowPaths {
			if !policy.ValidAllowPath(path) {
				return fmt.Errorf("shared.%s allow_paths entries must start with /, omit ? and #, and use * only as a trailing /*", key)
			}
		}
		if shared.Placeholder != "" && !policy.ValidPlaceholderTemplate(shared.Placeholder) {
			return fmt.Errorf("shared.%s placeholder must be at most 128 characters, contain exactly one '*' with a prefix or suffix, and omit whitespace/control characters", key)
		}
		for _, method := range shared.ApproveMethods {
			if !policy.ValidHTTPMethod(method) {
				return fmt.Errorf("shared.%s approve_methods entries must be uppercase HTTP methods", key)
			}
		}
		if (len(shared.AllowMethods) > 0 || len(shared.AllowPaths) > 0 || shared.Placeholder != "" || shared.Approve || len(shared.ApproveMethods) > 0) && len(shared.AllowHosts) == 0 {
			return fmt.Errorf("shared.%s proxy policy fields (allow_methods, allow_paths, placeholder, approve, approve_methods) require allow_hosts", key)
		}
	}
	return nil
}

func validateStoreTextField(field, value string) error {
	if value == "" {
		return nil
	}
	if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\x00\r\n") {
		return fmt.Errorf("%s must not be whitespace-only or contain control characters", field)
	}
	return nil
}

func Size(s string) (int64, error) {
	mult := int64(1)
	if len(s) > 0 {
		switch strings.ToLower(s[len(s)-1:]) {
		case "k":
			mult = 1024
			s = s[:len(s)-1]
		case "m":
			mult = 1024 * 1024
			s = s[:len(s)-1]
		case "g":
			mult = 1024 * 1024 * 1024
			s = s[:len(s)-1]
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > 128*1024*1024/mult {
		return 0, errors.New("max_bytes must be positive and at most 128 MiB")
	}
	return n * mult, nil
}
