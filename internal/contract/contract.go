// Package contract parses, validates, resolves, and inspects project environment
// contracts stored in withhold.toml. Contracts are value-free: secret values are
// never stored, returned, or echoed in errors.
package contract

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/policy"
)

// Filename is the project environment contract filename.
const Filename = "withhold.toml"

const maxContractBytes = 1 << 20

// BoolPtr returns a pointer to v.
func BoolPtr(v bool) *bool {
	return &v
}

// Profile describes one runnable project environment.
type Profile struct {
	Extends      string            `toml:"extends,omitempty" json:"extends,omitempty"`
	Store        string            `toml:"store,omitempty" json:"store,omitempty"`
	Vars         map[string]string `toml:"vars,omitempty" json:"vars,omitempty"`
	Fake         *bool             `toml:"fake,omitempty" json:"fake,omitempty"`
	Proxy        *bool             `toml:"proxy,omitempty" json:"proxy,omitempty"`
	ProxyOnly    *bool             `toml:"proxy_only,omitempty" json:"proxy_only,omitempty"`
	StrictEgress *bool             `toml:"strict_egress,omitempty" json:"strict_egress,omitempty"`
	AllowEgress  []string          `toml:"allow_egress,omitempty" json:"allow_egress,omitempty"`
	Production   *bool             `toml:"production,omitempty" json:"production,omitempty"`
}

// IsFake reports whether the resolved profile runs offline with fake values.
func (p Profile) IsFake() bool {
	return p.Fake != nil && *p.Fake
}

// IsProxyEnabled reports whether the resolved profile uses the loopback proxy
// for secrets declaring allow_hosts (default true).
func (p Profile) IsProxyEnabled() bool {
	return p.Proxy == nil || *p.Proxy
}

// IsProxyOnly reports whether the resolved profile substitutes fake values for
// secrets without allow_hosts so zero raw secrets enter the child environment.
func (p Profile) IsProxyOnly() bool {
	return p.ProxyOnly != nil && *p.ProxyOnly
}

// IsStrictEgress reports whether the resolved profile blocks proxy egress to
// hosts outside the union of active secret allow_hosts and profile allow_egress.
func (p Profile) IsStrictEgress() bool {
	return p.StrictEgress != nil && *p.StrictEgress
}

// IsProduction reports whether the resolved profile is a production environment.
func (p Profile) IsProduction() bool {
	return p.Production != nil && *p.Production
}

// IsProductionName reports whether a profile name conventionally identifies a
// production environment (prod, production, prod-*, prod_*, production-*, production_*).
func IsProductionName(name string) bool {
	return name == "prod" || name == "production" ||
		strings.HasPrefix(name, "prod-") || strings.HasPrefix(name, "prod_") ||
		strings.HasPrefix(name, "production-") || strings.HasPrefix(name, "production_")
}

// Secret describes one inherently secret environment variable in the [secrets]
// table of withhold.toml. Secret values live only in a secret store; defaults
// are structurally impossible.
type Secret struct {
	Description    string   `toml:"description,omitempty" json:"description,omitempty"`
	Shared         bool     `toml:"shared,omitempty" json:"shared,omitempty"`
	AllowLive      bool     `toml:"allow_live,omitempty" json:"allow_live,omitempty"`
	Required       *bool    `toml:"required,omitempty" json:"required,omitempty"`
	Type           string   `toml:"type,omitempty" json:"type,omitempty"` // "" | "string" | "url" | "enum" | "file"
	Filename       string   `toml:"filename,omitempty" json:"filename,omitempty"`
	Values         []string `toml:"values,omitempty" json:"values,omitempty"`
	Fake           string   `toml:"fake,omitempty" json:"fake,omitempty"`
	AllowHosts     []string `toml:"allow_hosts,omitempty" json:"allow_hosts,omitempty"`
	AllowMethods   []string `toml:"allow_methods,omitempty" json:"allow_methods,omitempty"`
	AllowPaths     []string `toml:"allow_paths,omitempty" json:"allow_paths,omitempty"`
	Placeholder    string   `toml:"placeholder,omitempty" json:"placeholder,omitempty"`
	Approve        bool     `toml:"approve,omitempty" json:"approve,omitempty"`
	ApproveMethods []string `toml:"approve_methods,omitempty" json:"approve_methods,omitempty"`
}

// PlainVar describes one inherently non-secret environment variable in the
// [vars] table of withhold.toml. In TOML, a bare string `KEY = "value"` is
// shorthand for `{ default = "value" }`.
type PlainVar struct {
	Description string   `toml:"description,omitempty" json:"description,omitempty"`
	Required    *bool    `toml:"required,omitempty" json:"required,omitempty"`
	Type        string   `toml:"type,omitempty" json:"type,omitempty"` // "" | "string" | "url" | "enum"
	Values      []string `toml:"values,omitempty" json:"values,omitempty"`
	Fake        string   `toml:"fake,omitempty" json:"fake,omitempty"`
	Default     string   `toml:"default,omitempty" json:"default,omitempty"`
}

// Var is the unified read view over a [secrets] or [vars] declaration.
// Contracts never decode directly into Var; use AllVars, LookupVar,
// SortedVarNames, and SetVar to read and update declarations.
type Var struct {
	Description    string   `json:"description,omitempty"`
	Secret         bool     `json:"secret"`
	Shared         bool     `json:"shared,omitempty"`
	AllowLive      bool     `json:"allow_live,omitempty"`
	Required       *bool    `json:"required,omitempty"`
	Type           string   `json:"type,omitempty"`
	Filename       string   `json:"filename,omitempty"`
	Values         []string `json:"values,omitempty"`
	Fake           string   `json:"fake,omitempty"`
	Default        string   `json:"default,omitempty"`
	AllowHosts     []string `json:"allow_hosts,omitempty"`
	AllowMethods   []string `json:"allow_methods,omitempty"`
	AllowPaths     []string `json:"allow_paths,omitempty"`
	Placeholder    string   `json:"placeholder,omitempty"`
	Approve        bool     `json:"approve,omitempty"`
	ApproveMethods []string `json:"approve_methods,omitempty"`
}

// IsRequired reports whether the variable must have a value. Variables are
// required by default when Required is unset.
func (v Var) IsRequired() bool {
	return v.Required == nil || *v.Required
}

// Contract is a schema-1 project environment contract.
type Contract struct {
	Schema           int                 `toml:"schema" json:"schema"`
	Project          string              `toml:"project" json:"project"`
	DefaultProfile   string              `toml:"default_profile,omitempty" json:"default_profile,omitempty"`
	Profiles         map[string]Profile  `toml:"profiles" json:"profiles"`
	Secrets          map[string]Secret   `toml:"secrets,omitempty" json:"secrets,omitempty"`
	PlainVars        map[string]PlainVar `toml:"vars,omitempty" json:"vars,omitempty"`
	explicitProfiles map[string]bool
}

// IsImplicitProfile reports whether name was auto-populated as a built-in
// profile rather than explicitly declared in withhold.toml.
func (c *Contract) IsImplicitProfile(name string) bool {
	return c != nil && c.explicitProfiles != nil && !c.explicitProfiles[name]
}

// HasExplicitLiveProfiles reports whether withhold.toml explicitly declares at
// least one live (non-fake) profile.
func (c *Contract) HasExplicitLiveProfiles() bool {
	if c == nil || len(c.explicitProfiles) == 0 {
		return false
	}
	for name := range c.explicitProfiles {
		if eff, err := c.EffectiveProfile(name); err == nil && !eff.IsFake() {
			return true
		}
	}
	return false
}

// EffectiveDefaultProfile returns default_profile when set, or "dev" when the
// built-in dev profile exists.
func (c *Contract) EffectiveDefaultProfile() string {
	if c == nil {
		return ""
	}
	if c.DefaultProfile != "" {
		return c.DefaultProfile
	}
	if _, ok := c.Profiles["dev"]; ok {
		return "dev"
	}
	return ""
}

// EnsureBuiltInProfiles populates built-in "test" and "dev" profiles when
// missing so every contract supports offline fake testing and default local
// runs without boilerplate [profiles] headers.
func (c *Contract) EnsureBuiltInProfiles() {
	if c == nil {
		return
	}
	if c.Profiles == nil {
		c.Profiles = make(map[string]Profile)
	}
	if _, ok := c.Profiles["test"]; !ok {
		c.Profiles["test"] = Profile{}
	}
	if _, ok := c.Profiles["dev"]; !ok {
		c.Profiles["dev"] = Profile{}
	}
}

// AllVars returns a unified copy of every secret and plain variable declared
// in the contract.
func (c *Contract) AllVars() map[string]Var {
	out := make(map[string]Var)
	if c == nil {
		return out
	}
	for name, p := range c.PlainVars {
		out[name] = p.toVar()
	}
	for name, s := range c.Secrets {
		out[name] = s.toVar()
	}
	return out
}

// LookupVar returns the unified view of one declared variable.
func (c *Contract) LookupVar(name string) (Var, bool) {
	if c == nil {
		return Var{}, false
	}
	if s, ok := c.Secrets[name]; ok {
		return s.toVar(), true
	}
	if p, ok := c.PlainVars[name]; ok {
		return p.toVar(), true
	}
	return Var{}, false
}

// SortedVarNames returns every declared variable name in sorted order.
func (c *Contract) SortedVarNames() []string {
	if c == nil {
		return []string{}
	}
	names := make([]string, 0, len(c.Secrets)+len(c.PlainVars))
	for name := range c.Secrets {
		names = append(names, name)
	}
	for name := range c.PlainVars {
		if _, dup := c.Secrets[name]; !dup {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// SetVar writes a unified variable declaration into [secrets] or [vars]
// according to v.Secret, removing any stale declaration from the other table.
func (c *Contract) SetVar(name string, v Var) {
	if c == nil {
		return
	}
	if v.Secret {
		if c.Secrets == nil {
			c.Secrets = make(map[string]Secret)
		}
		c.Secrets[name] = secretFromVar(v)
		delete(c.PlainVars, name)
		return
	}
	if c.PlainVars == nil {
		c.PlainVars = make(map[string]PlainVar)
	}
	c.PlainVars[name] = plainFromVar(v)
	delete(c.Secrets, name)
}

func (s Secret) toVar() Var {
	return Var{
		Description:    s.Description,
		Secret:         true,
		Shared:         s.Shared,
		AllowLive:      s.AllowLive,
		Required:       cloneBoolPtr(s.Required),
		Type:           s.Type,
		Filename:       s.Filename,
		Values:         cloneStrings(s.Values),
		Fake:           s.Fake,
		AllowHosts:     cloneStrings(s.AllowHosts),
		AllowMethods:   cloneStrings(s.AllowMethods),
		AllowPaths:     cloneStrings(s.AllowPaths),
		Placeholder:    s.Placeholder,
		Approve:        s.Approve,
		ApproveMethods: cloneStrings(s.ApproveMethods),
	}
}

func secretFromVar(v Var) Secret {
	return Secret{
		Description:    v.Description,
		Shared:         v.Shared,
		AllowLive:      v.AllowLive,
		Required:       cloneBoolPtr(v.Required),
		Type:           v.Type,
		Filename:       v.Filename,
		Values:         cloneStrings(v.Values),
		Fake:           v.Fake,
		AllowHosts:     cloneStrings(v.AllowHosts),
		AllowMethods:   cloneStrings(v.AllowMethods),
		AllowPaths:     cloneStrings(v.AllowPaths),
		Placeholder:    v.Placeholder,
		Approve:        v.Approve,
		ApproveMethods: cloneStrings(v.ApproveMethods),
	}
}

func (p PlainVar) toVar() Var {
	return Var{
		Description: p.Description,
		Secret:      false,
		Required:    cloneBoolPtr(p.Required),
		Type:        p.Type,
		Values:      cloneStrings(p.Values),
		Fake:        p.Fake,
		Default:     p.Default,
	}
}

func plainFromVar(v Var) PlainVar {
	return PlainVar{
		Description: v.Description,
		Required:    cloneBoolPtr(v.Required),
		Type:        v.Type,
		Values:      cloneStrings(v.Values),
		Fake:        v.Fake,
		Default:     v.Default,
	}
}

func cloneBoolPtr(v *bool) *bool {
	if v == nil {
		return nil
	}
	copied := *v
	return &copied
}

func cloneStrings(values []string) []string {
	if values == nil {
		return nil
	}
	return append([]string{}, values...)
}

var (
	projectNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	profileNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	varNamePattern     = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
)

// ValidVarName reports whether name is a valid contract environment variable name.
func ValidVarName(name string) bool {
	return varNamePattern.MatchString(name)
}

// ValidProjectName reports whether name is a valid project secret-store
// namespace identifier.
func ValidProjectName(name string) bool {
	return projectNamePattern.MatchString(name)
}

// Find walks upward from startDir looking for withhold.toml. The search stops
// after checking a directory that contains .git or after checking the
// filesystem root.
func Find(startDir string) (string, error) {
	dir, err := filepath.Abs(startDir)
	if err != nil {
		return "", fmt.Errorf("contract: cannot resolve start directory: %w", err)
	}
	if info, err := os.Stat(dir); err == nil && !info.IsDir() {
		dir = filepath.Dir(dir)
	}
	for {
		candidate := filepath.Join(dir, Filename)
		if info, err := os.Lstat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate, nil
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", fmt.Errorf("%s not found: %w", Filename, os.ErrNotExist)
}

type rawContract struct {
	Schema         *int               `toml:"schema"`
	Project        string             `toml:"project"`
	DefaultProfile string             `toml:"default_profile"`
	Profiles       map[string]Profile `toml:"profiles"`
	Secrets        map[string]any     `toml:"secrets"`
	PlainVars      map[string]any     `toml:"vars"`
}

// Parse strictly decodes and validates raw TOML bytes into a Contract. Errors
// never include contract values.
func Parse(data []byte) (*Contract, error) {
	if len(data) > maxContractBytes {
		return nil, fmt.Errorf("withhold.toml: exceeds %d bytes", maxContractBytes)
	}
	var raw rawContract
	decoder := toml.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&raw); err != nil {
		var strict *toml.StrictMissingError
		if errors.As(err, &strict) {
			if len(strict.Errors) > 0 {
				line, column := strict.Errors[0].Position()
				field := safeUnknownFieldName(strict.Errors[0].Key())
				if line > 0 && field != "" {
					return nil, fmt.Errorf("withhold.toml: unknown field %q at line %d, column %d", field, line, column)
				}
				if line > 0 {
					return nil, fmt.Errorf("withhold.toml: unknown field at line %d, column %d", line, column)
				}
				if field != "" {
					return nil, fmt.Errorf("withhold.toml: unknown field %q", field)
				}
			}
			return nil, errors.New("withhold.toml: contains unknown fields")
		}
		var parseErr *toml.DecodeError
		if errors.As(err, &parseErr) {
			line, column := parseErr.Position()
			return nil, fmt.Errorf("withhold.toml: invalid TOML at line %d, column %d", line, column)
		}
		return nil, errors.New("withhold.toml: invalid TOML")
	}

	schema := 1
	if raw.Schema != nil {
		schema = *raw.Schema
	}
	explicitProfiles := make(map[string]bool, len(raw.Profiles))
	for name := range raw.Profiles {
		explicitProfiles[name] = true
	}
	c := &Contract{
		Schema:           schema,
		Project:          raw.Project,
		DefaultProfile:   raw.DefaultProfile,
		Profiles:         raw.Profiles,
		Secrets:          make(map[string]Secret, len(raw.Secrets)),
		PlainVars:        make(map[string]PlainVar, len(raw.PlainVars)),
		explicitProfiles: explicitProfiles,
	}

	for _, name := range sortedMapKeys(raw.Secrets) {
		val := raw.Secrets[name]
		tbl, ok := val.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("withhold.toml: [secrets] entry %q must be a table (for example %s = {}), never a literal value", name, name)
		}
		if _, hasDefault := tbl["default"]; hasDefault {
			return nil, fmt.Errorf("withhold.toml: secrets.%s cannot declare a default value; secrets live only in a secret store", name)
		}
		if _, hasDefaults := tbl["defaults"]; hasDefaults {
			return nil, fmt.Errorf("withhold.toml: secrets.%s cannot declare default values; secrets live only in a secret store", name)
		}
		sec, err := decodeStrictMap[Secret]("secrets."+name, tbl)
		if err != nil {
			return nil, err
		}
		c.Secrets[name] = sec
	}

	for _, name := range sortedMapKeys(raw.PlainVars) {
		val := raw.PlainVars[name]
		switch typed := val.(type) {
		case string:
			c.PlainVars[name] = PlainVar{Default: typed}
		case map[string]any:
			pv, err := decodeStrictMap[PlainVar]("vars."+name, typed)
			if err != nil {
				return nil, err
			}
			c.PlainVars[name] = pv
		default:
			return nil, fmt.Errorf("withhold.toml: vars.%s must be a quoted string default or a table", name)
		}
	}

	c.EnsureBuiltInProfiles()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func decodeStrictMap[T any](section string, tbl map[string]any) (T, error) {
	var zero T
	encoded, err := toml.Marshal(tbl)
	if err != nil {
		return zero, fmt.Errorf("withhold.toml: %s contains an invalid field value", section)
	}
	var out T
	dec := toml.NewDecoder(bytes.NewReader(encoded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		var strict *toml.StrictMissingError
		if errors.As(err, &strict) {
			fields := safeUnknownFieldNames(strict)
			if len(fields) == 1 {
				return zero, fmt.Errorf("withhold.toml: %s contains unknown field %q", section, fields[0])
			}
			if len(fields) > 1 {
				return zero, fmt.Errorf("withhold.toml: %s contains unknown fields: %s", section, strings.Join(fields, ", "))
			}
			return zero, fmt.Errorf("withhold.toml: %s contains unknown fields", section)
		}
		return zero, fmt.Errorf("withhold.toml: %s has an invalid field type", section)
	}
	return out, nil
}

func safeUnknownFieldNames(strict *toml.StrictMissingError) []string {
	if strict == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(strict.Errors))
	fields := make([]string, 0, len(strict.Errors))
	for i := range strict.Errors {
		name := safeUnknownFieldName(strict.Errors[i].Key())
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		fields = append(fields, name)
	}
	sort.Strings(fields)
	return fields
}

// safeUnknownFieldName returns the leaf field name only when it matches
// lowercase snake_case schema syntax, preventing accidental echoing of
// pasted uppercase or credential-shaped keys.
func safeUnknownFieldName(key toml.Key) string {
	if len(key) == 0 {
		return ""
	}
	name := key[len(key)-1]
	if len(name) == 0 || len(name) > 32 {
		return ""
	}
	if name[0] < 'a' || name[0] > 'z' {
		return ""
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return ""
	}
	return name
}

// Load reads and strictly decodes withhold.toml, then validates it. Errors
// never include contract values.
func Load(path string) (*Contract, error) {
	if err := localstate.Regular(path); err != nil {
		return nil, fmt.Errorf("withhold.toml: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("withhold.toml: cannot read file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxContractBytes+1))
	if err != nil {
		return nil, errors.New("withhold.toml: cannot read file")
	}
	c, err := Parse(data)
	if errors.Is(err, errProjectRequired) {
		suggestion := DefaultProjectName(filepath.Dir(path))
		return nil, fmt.Errorf("withhold.toml: project is required; add project = %q (groups repositories that share stored secrets)", suggestion)
	}
	return c, err
}

const maxProfileInheritanceDepth = 5

// ProfileChain returns the inheritance chain starting with profileName and
// walking extends parents, rejecting missing profiles, cycles, and chains
// deeper than maxProfileInheritanceDepth.
func (c *Contract) ProfileChain(profileName string) ([]string, error) {
	if c == nil {
		return nil, errors.New("contract: nil contract")
	}
	chain := make([]string, 0, 2)
	seen := make(map[string]bool)
	current := profileName
	for {
		profile, ok := c.Profiles[current]
		if !ok {
			if len(chain) == 0 {
				return nil, fmt.Errorf("withhold.toml: profile %q is not defined", current)
			}
			return nil, fmt.Errorf("withhold.toml: profile %q extends unknown profile %q", chain[len(chain)-1], current)
		}
		if seen[current] {
			return nil, fmt.Errorf("withhold.toml: profile %q has circular extends inheritance", profileName)
		}
		if len(chain) >= maxProfileInheritanceDepth {
			return nil, fmt.Errorf("withhold.toml: profile %q exceeds maximum extends depth (%d)", profileName, maxProfileInheritanceDepth)
		}
		seen[current] = true
		chain = append(chain, current)
		if profile.Extends == "" {
			return chain, nil
		}
		current = profile.Extends
	}
}

// EffectiveProfile resolves a profile's store, egress settings, and boolean
// flags by walking its extends chain and inheriting any omitted fields from
// ancestor profiles. Defaults when unset across the chain: fake = true for
// "test" (else false), proxy = true, proxy_only = false, strict_egress = false,
// production = true for prod/production names (else false).
func (c *Contract) EffectiveProfile(profileName string) (Profile, error) {
	chain, err := c.ProfileChain(profileName)
	if err != nil {
		return Profile{}, err
	}
	resolved := Profile{Extends: c.Profiles[profileName].Extends}
	for _, name := range chain {
		p := c.Profiles[name]
		if resolved.Store == "" && p.Store != "" {
			resolved.Store = p.Store
		}
		if resolved.Fake == nil && p.Fake != nil {
			resolved.Fake = cloneBoolPtr(p.Fake)
		}
		if resolved.Proxy == nil && p.Proxy != nil {
			resolved.Proxy = cloneBoolPtr(p.Proxy)
		}
		if resolved.ProxyOnly == nil && p.ProxyOnly != nil {
			resolved.ProxyOnly = cloneBoolPtr(p.ProxyOnly)
		}
		if resolved.StrictEgress == nil && p.StrictEgress != nil {
			resolved.StrictEgress = cloneBoolPtr(p.StrictEgress)
		}
		if resolved.AllowEgress == nil && p.AllowEgress != nil {
			resolved.AllowEgress = normalizeProfileHosts(p.AllowEgress)
		}
		if resolved.Production == nil && p.Production != nil {
			resolved.Production = cloneBoolPtr(p.Production)
		}
	}
	if resolved.Fake == nil {
		resolved.Fake = BoolPtr(chainHasFakeDefault(chain))
	}
	if resolved.Proxy == nil {
		resolved.Proxy = BoolPtr(true)
	}
	if resolved.ProxyOnly == nil {
		resolved.ProxyOnly = BoolPtr(false)
	}
	if resolved.StrictEgress == nil {
		resolved.StrictEgress = BoolPtr(false)
	}
	if resolved.Production == nil {
		resolved.Production = BoolPtr(chainHasProductionDefault(chain))
	}
	return resolved, nil
}

func normalizeProfileHosts(hosts []string) []string {
	if hosts == nil {
		return nil
	}
	out := make([]string, 0, len(hosts))
	seen := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		norm := h
		if normalized, err := policy.NormalizeHostPattern(h); err == nil {
			norm = normalized
		} else {
			norm = strings.ToLower(strings.TrimSpace(h))
		}
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	return out
}

func chainHasFakeDefault(chain []string) bool {
	for _, name := range chain {
		if name == "test" {
			return true
		}
	}
	return false
}

func chainHasProductionDefault(chain []string) bool {
	for _, name := range chain {
		if IsProductionName(name) {
			return true
		}
	}
	return false
}

// DefaultForProfile returns the effective non-secret default for varName under
// profileName, walking [profiles.<name>.vars] along the profile inheritance
// chain before falling back to v.Default. An explicit empty value on any
// profile in the chain suppresses fallback. Secret variables never resolve
// defaults.
func (c *Contract) DefaultForProfile(varName string, v Var, profileName string) (string, bool) {
	if v.Secret {
		return "", false
	}
	if chain, err := c.ProfileChain(profileName); err == nil {
		for _, name := range chain {
			if value, ok := c.Profiles[name].Vars[varName]; ok {
				if value == "" {
					return "", false
				}
				return value, true
			}
		}
	}
	if v.Default != "" {
		return v.Default, true
	}
	return "", false
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := slices.AppendSeq(make([]string, 0, len(m)), maps.Keys(m))
	slices.Sort(keys)
	return keys
}
