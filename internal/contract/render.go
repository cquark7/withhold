package contract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ParseProfileList parses and validates a comma-separated list of profile names,
// deduplicating and ordering standard environments predictably.
func ParseProfileList(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	seen := make(map[string]bool)
	names := make([]string, 0, len(parts))
	for _, part := range parts {
		name := strings.TrimSpace(part)
		if name == "" {
			return nil, errors.New("contract: profile list contains an empty profile name")
		}
		if !profileNamePattern.MatchString(name) {
			return nil, fmt.Errorf("contract: profile %q must be a lowercase name containing letters, digits, '_', or '-'", name)
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, errors.New("contract: at least one profile is required")
	}
	return orderProfileNames(names), nil
}

// DefaultProfileSpec returns the recommended profile configuration and inline
// comment for a profile name. Store is left empty so each workstation uses its
// own default store (keychain on desktop, vault on headless) unless a team
// store or explicit --store override is chosen.
func DefaultProfileSpec(name string) (Profile, string, error) {
	if !profileNamePattern.MatchString(name) {
		return Profile{}, "", fmt.Errorf("contract: profile %q must be a lowercase name containing letters, digits, '_', or '-'", name)
	}
	switch name {
	case "test":
		return Profile{}, "Offline fake values; zero store access, safe for agents and CI.", nil
	case "testing", "ci":
		return Profile{Fake: BoolPtr(true)}, "Offline fake environment.", nil
	case "agent":
		return Profile{Extends: "dev", ProxyOnly: BoolPtr(true)}, "Proxy secrets with allow_hosts; fake non-HTTP secrets for AI agents.", nil
	case "dev", "local":
		return Profile{}, "Local development environment.", nil
	case "staging", "stage":
		return Profile{}, "Staging environment.", nil
	default:
		if IsProductionName(name) {
			return Profile{}, "Production environment.", nil
		}
		return Profile{}, "", nil
	}
}

func orderProfileNames(names []string) []string {
	canonical := map[string]int{
		"test":       0,
		"agent":      1,
		"local":      2,
		"dev":        3,
		"staging":    4,
		"stage":      5,
		"prod":       6,
		"production": 7,
	}
	out := append([]string(nil), names...)
	sort.Slice(out, func(i, j int) bool {
		ri, oki := canonical[out[i]]
		rj, okj := canonical[out[j]]
		switch {
		case oki && okj:
			return ri < rj
		case oki:
			return true
		case okj:
			return false
		default:
			return out[i] < out[j]
		}
	})
	return out
}

const defaultContractHeader = "# withhold.toml — committed to Git. Never store real secret values here.\n" +
	"# Teammates: run 'withhold run -p test <cmd>' offline, or 'withhold setup' for live runs.\n\n"

// Render formats c into clean, canonical, human-readable TOML. Built-in
// profile defaults (test and dev) and default schema = 1 are omitted when
// redundant. The rendered output is round-trip parsed and validated before
// returning.
func Render(c *Contract) ([]byte, error) {
	return renderContract(c, defaultContractHeader)
}

func renderContract(c *Contract, headerComment string) ([]byte, error) {
	if c == nil {
		return nil, errors.New("contract: nil contract")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}

	var b strings.Builder
	if headerComment != "" {
		b.WriteString(headerComment)
		if !strings.HasSuffix(headerComment, "\n\n") {
			if !strings.HasSuffix(headerComment, "\n") {
				b.WriteByte('\n')
			}
			b.WriteByte('\n')
		}
	}
	b.WriteString("project = " + tomlString(c.Project) + "\n")
	if c.DefaultProfile != "" && c.DefaultProfile != "dev" {
		b.WriteString("default_profile = " + tomlString(c.DefaultProfile) + "\n")
	}

	// Render [secrets]: compact inline tables first, then rich [secrets.KEY] subtables.
	inlineSecrets := make([]string, 0, len(c.Secrets))
	tableSecrets := make([]string, 0)
	for _, name := range sortedMapKeys(c.Secrets) {
		if canInlineSecret(c.Secrets[name]) {
			inlineSecrets = append(inlineSecrets, name)
		} else {
			tableSecrets = append(tableSecrets, name)
		}
	}
	if len(inlineSecrets) > 0 {
		b.WriteString("\n[secrets]\n")
		for _, name := range inlineSecrets {
			b.WriteString(name)
			b.WriteString(" = ")
			b.WriteString(formatInlineSecret(c.Secrets[name]))
			b.WriteByte('\n')
		}
	}
	for _, name := range tableSecrets {
		b.WriteByte('\n')
		writeVarTable(&b, name, c.Secrets[name].toVar())
	}

	// Render [vars]: bare strings and compact inline tables first, then rich [vars.KEY] subtables.
	inlineVars := make([]string, 0, len(c.PlainVars))
	tableVars := make([]string, 0)
	for _, name := range sortedMapKeys(c.PlainVars) {
		if canInlinePlainVar(c.PlainVars[name]) {
			inlineVars = append(inlineVars, name)
		} else {
			tableVars = append(tableVars, name)
		}
	}
	if len(inlineVars) > 0 {
		b.WriteString("\n[vars]\n")
		for _, name := range inlineVars {
			b.WriteString(name)
			b.WriteString(" = ")
			b.WriteString(formatInlinePlainVar(c.PlainVars[name]))
			b.WriteByte('\n')
		}
	}
	for _, name := range tableVars {
		b.WriteByte('\n')
		writeVarTable(&b, name, c.PlainVars[name].toVar())
	}

	// Render non-default [profiles.*] blocks.
	profileNames := orderProfileNames(sortedMapKeys(c.Profiles))
	for _, name := range profileNames {
		writeProfileRendered(&b, c, name, c.Profiles[name])
	}

	data := []byte(b.String())
	if _, err := Parse(data); err != nil {
		return nil, fmt.Errorf("contract: rendered withhold.toml is invalid: %w", err)
	}
	return data, nil
}

func isDefaultBuiltInProfile(name string, p Profile) bool {
	if p.Extends != "" || p.Store != "" || len(p.Vars) > 0 || p.Proxy != nil || p.ProxyOnly != nil || p.StrictEgress != nil || len(p.AllowEgress) > 0 || p.Production != nil {
		return false
	}
	switch name {
	case "test":
		return p.Fake == nil || *p.Fake
	case "dev":
		return p.Fake == nil || !*p.Fake
	default:
		return false
	}
}

func formatProfileFields(name string, p Profile) []string {
	var fields []string
	if p.Extends != "" {
		fields = append(fields, "extends = "+tomlString(p.Extends))
	}
	if p.Store != "" {
		fields = append(fields, "store = "+tomlString(p.Store))
	}
	if p.Fake != nil && (p.Extends != "" || *p.Fake != (name == "test")) {
		fields = append(fields, fmt.Sprintf("fake = %t", *p.Fake))
	}
	if p.Proxy != nil && (p.Extends != "" || !*p.Proxy) {
		fields = append(fields, fmt.Sprintf("proxy = %t", *p.Proxy))
	}
	if p.ProxyOnly != nil && (p.Extends != "" || *p.ProxyOnly) {
		fields = append(fields, fmt.Sprintf("proxy_only = %t", *p.ProxyOnly))
	}
	if p.StrictEgress != nil && (p.Extends != "" || *p.StrictEgress) {
		fields = append(fields, fmt.Sprintf("strict_egress = %t", *p.StrictEgress))
	}
	if len(p.AllowEgress) > 0 || (p.Extends != "" && p.AllowEgress != nil) {
		fields = append(fields, "allow_egress = "+tomlStringArray(p.AllowEgress))
	}
	if p.Production != nil && (p.Extends != "" || *p.Production != IsProductionName(name)) {
		fields = append(fields, fmt.Sprintf("production = %t", *p.Production))
	}
	return fields
}

func writeProfileRendered(b *strings.Builder, _ *Contract, name string, p Profile) {
	if isDefaultBuiltInProfile(name, p) {
		return
	}
	fields := formatProfileFields(name, p)

	if len(fields) == 0 && len(p.Vars) > 0 {
		writeProfileVars(b, name, p.Vars)
		return
	}

	b.WriteString("\n[profiles.")
	b.WriteString(name)
	b.WriteString("]\n")
	for _, field := range fields {
		b.WriteString(field)
		b.WriteByte('\n')
	}
	if len(p.Vars) > 0 {
		if len(p.Vars) <= 2 {
			b.WriteString("vars = ")
			b.WriteString(formatInlineStringMap(p.Vars))
			b.WriteByte('\n')
		} else {
			writeProfileVars(b, name, p.Vars)
		}
	}
}

func writeProfileVars(b *strings.Builder, name string, vars map[string]string) {
	b.WriteString("\n[profiles.")
	b.WriteString(name)
	b.WriteString(".vars]\n")
	for _, varName := range sortedMapKeys(vars) {
		b.WriteString(varName)
		b.WriteString(" = ")
		b.WriteString(tomlString(vars[varName]))
		b.WriteByte('\n')
	}
}

func canInlineSecret(s Secret) bool {
	if s.Description != "" || len(s.AllowMethods) > 0 || len(s.AllowPaths) > 0 ||
		s.Approve || len(s.ApproveMethods) > 0 {
		return false
	}
	count := 0
	if len(s.AllowHosts) > 0 {
		count++
	}
	if s.Shared {
		count++
	}
	if s.AllowLive {
		count++
	}
	if s.Type != "" {
		count++
	}
	if s.Filename != "" {
		count++
	}
	if len(s.Values) > 0 {
		count++
	}
	if s.Required != nil && !*s.Required {
		count++
	}
	if s.Placeholder != "" {
		count++
	}
	if s.Fake != "" {
		count++
	}
	return count <= 3
}

func formatInlineSecret(s Secret) string {
	parts := make([]string, 0, 3)
	if len(s.AllowHosts) > 0 {
		parts = append(parts, "allow_hosts = "+tomlStringArray(s.AllowHosts))
	}
	if s.Shared {
		parts = append(parts, "shared = true")
	}
	if s.AllowLive {
		parts = append(parts, "allow_live = true")
	}
	if s.Type != "" {
		parts = append(parts, "type = "+tomlString(s.Type))
	}
	if s.Filename != "" {
		parts = append(parts, "filename = "+tomlString(s.Filename))
	}
	if len(s.Values) > 0 {
		parts = append(parts, "values = "+tomlStringArray(s.Values))
	}
	if s.Required != nil && !*s.Required {
		parts = append(parts, "required = false")
	}
	if s.Placeholder != "" {
		parts = append(parts, "placeholder = "+tomlString(s.Placeholder))
	}
	if s.Fake != "" {
		parts = append(parts, "fake = "+tomlString(s.Fake))
	}
	if len(parts) == 0 {
		return "{}"
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

func canInlinePlainVar(v PlainVar) bool {
	if v.Description != "" {
		return false
	}
	count := 0
	if v.Default != "" {
		count++
	}
	if v.Required != nil && !*v.Required {
		count++
	}
	if v.Type != "" {
		count++
	}
	if len(v.Values) > 0 {
		count++
	}
	if v.Fake != "" {
		count++
	}
	return count <= 3
}

func formatInlinePlainVar(v PlainVar) string {
	if v.Default != "" && v.Description == "" && (v.Required == nil || *v.Required) &&
		v.Type == "" && len(v.Values) == 0 && v.Fake == "" {
		return tomlString(v.Default)
	}
	parts := make([]string, 0, 3)
	if v.Default != "" {
		parts = append(parts, "default = "+tomlString(v.Default))
	}
	if v.Required != nil && !*v.Required {
		parts = append(parts, "required = false")
	}
	if v.Type != "" {
		parts = append(parts, "type = "+tomlString(v.Type))
	}
	if len(v.Values) > 0 {
		parts = append(parts, "values = "+tomlStringArray(v.Values))
	}
	if v.Fake != "" {
		parts = append(parts, "fake = "+tomlString(v.Fake))
	}
	if len(parts) == 0 {
		return "{}"
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

func formatInlineStringMap(m map[string]string) string {
	parts := make([]string, 0, len(m))
	for _, k := range sortedMapKeys(m) {
		parts = append(parts, k+" = "+tomlString(m[k]))
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// StarterOptions configures rendering of a new starter withhold.toml.
type StarterOptions struct {
	Project  string
	Profiles []string
	Vars     map[string]Var
}

// RenderStarter renders a clean, validated schema-1 starter contract.
func RenderStarter(opts StarterOptions) ([]byte, error) {
	project := SanitizeProject(opts.Project)
	profiles := opts.Profiles
	if len(profiles) == 0 {
		profiles = []string{"test", "dev"}
	} else {
		var err error
		profiles, err = ParseProfileList(strings.Join(profiles, ","))
		if err != nil {
			return nil, err
		}
	}

	c := &Contract{
		Schema:    1,
		Project:   project,
		Profiles:  make(map[string]Profile, len(profiles)),
		Secrets:   make(map[string]Secret),
		PlainVars: make(map[string]PlainVar),
	}

	for _, name := range sortedMapKeys(opts.Vars) {
		if !varNamePattern.MatchString(name) {
			continue
		}
		v := opts.Vars[name]
		if err := validateUnifiedVar(name, v); err != nil {
			return nil, err
		}
		c.SetVar(name, v)
	}

	hasDev := false
	for _, name := range profiles {
		if name == "dev" {
			hasDev = true
		}
		spec, _, err := DefaultProfileSpec(name)
		if err != nil {
			return nil, err
		}
		c.Profiles[name] = spec
	}
	c.EnsureBuiltInProfiles()

	if len(opts.Profiles) > 0 && !hasDev {
		standaloneNonProdLive := make([]string, 0, len(profiles))
		for _, name := range profiles {
			spec := c.Profiles[name]
			eff, err := c.EffectiveProfile(name)
			if err != nil {
				continue
			}
			if !eff.IsFake() && !eff.IsProxyOnly() && spec.Extends == "" && !eff.IsProduction() {
				standaloneNonProdLive = append(standaloneNonProdLive, name)
			}
		}
		if len(standaloneNonProdLive) == 1 {
			c.DefaultProfile = standaloneNonProdLive[0]
		}
	}

	rendered, err := renderContract(c, defaultContractHeader)
	if err != nil {
		return nil, err
	}
	if len(c.Secrets) == 0 && len(c.PlainVars) == 0 {
		rendered = append(rendered, starterExampleComment...)
		if _, err := Parse(rendered); err != nil {
			return nil, err
		}
	}
	return rendered, nil
}

const starterExampleComment = `
# Example declarations (uncomment or add with 'withhold set <VAR_NAME>'):
#
# [secrets.OPENAI_API_KEY]
# allow_hosts = ["api.openai.com"]
#
# [secrets.DATABASE_URL]
# fake = "postgres://postgres:postgres@localhost:5432/app_test"
#
# [vars.LOG_LEVEL]
# default = "info"
`

func writeProfileBlock(b *strings.Builder, name string, spec Profile, comment string) {
	b.WriteString("\n[profiles.")
	b.WriteString(name)
	b.WriteString("]\n")
	if comment != "" {
		b.WriteString("# " + comment + "\n")
	}
	for _, field := range formatProfileFields(name, spec) {
		b.WriteString(field)
		b.WriteByte('\n')
	}
}

func writeVarTable(b *strings.Builder, name string, v Var) {
	if v.Secret {
		b.WriteString("[secrets.")
	} else {
		b.WriteString("[vars.")
	}
	b.WriteString(name)
	b.WriteString("]\n")
	if v.Description != "" {
		b.WriteString("description = " + tomlString(v.Description) + "\n")
	}
	if v.Secret {
		if v.Shared {
			b.WriteString("shared = true\n")
		}
		if v.AllowLive {
			b.WriteString("allow_live = true\n")
		}
	}
	if !v.IsRequired() {
		b.WriteString("required = false\n")
	}
	if v.Type != "" {
		b.WriteString("type = " + tomlString(v.Type) + "\n")
	}
	if v.Secret && v.Filename != "" {
		b.WriteString("filename = " + tomlString(v.Filename) + "\n")
	}
	if len(v.Values) > 0 {
		b.WriteString("values = " + tomlStringArray(v.Values) + "\n")
	}
	if v.Secret {
		if v.Fake != "" {
			b.WriteString("fake = " + tomlString(v.Fake) + "\n")
		}
		if len(v.AllowHosts) > 0 {
			b.WriteString("allow_hosts = " + tomlStringArray(v.AllowHosts) + "\n")
		}
		if len(v.AllowMethods) > 0 {
			b.WriteString("allow_methods = " + tomlStringArray(v.AllowMethods) + "\n")
		}
		if len(v.AllowPaths) > 0 {
			b.WriteString("allow_paths = " + tomlStringArray(v.AllowPaths) + "\n")
		}
		if v.Placeholder != "" {
			b.WriteString("placeholder = " + tomlString(v.Placeholder) + "\n")
		}
		if v.Approve {
			b.WriteString("approve = true\n")
		}
		if len(v.ApproveMethods) > 0 {
			b.WriteString("approve_methods = " + tomlStringArray(v.ApproveMethods) + "\n")
		}
		return
	}
	if v.Default != "" {
		b.WriteString("default = " + tomlString(v.Default) + "\n")
	}
	if v.Fake != "" {
		b.WriteString("fake = " + tomlString(v.Fake) + "\n")
	}
}

// FormatSecretBlock renders a standalone [secrets.<KEY>] TOML block ending in
// a newline so callers can reuse the canonical declaration formatting.
func FormatSecretBlock(key string, s Secret) string {
	var b strings.Builder
	writeVarTable(&b, key, s.toVar())
	return b.String()
}

func tomlString(value string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return `""`
	}
	out := strings.TrimSuffix(buf.String(), "\n")
	return strings.ReplaceAll(out, "\x7f", `\u007f`)
}

func tomlStringArray(values []string) string {
	parts := make([]string, 0, len(values))
	for _, v := range values {
		parts = append(parts, tomlString(v))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}
