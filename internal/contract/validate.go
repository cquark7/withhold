package contract

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/policy"
)

var errProjectRequired = errors.New("withhold.toml: project is required")

// Validate checks the schema, names, profiles, and variable declarations.
// Error messages identify fields and declarations but never include values.
func (c *Contract) Validate() error {
	if c == nil {
		return errors.New("withhold.toml: nil contract")
	}
	if c.Schema != 1 {
		return errors.New("withhold.toml: schema must be 1")
	}
	if c.Project == "" {
		return errProjectRequired
	}
	if !ValidProjectName(c.Project) {
		return errors.New("withhold.toml: project must start with a letter or digit and contain only letters, digits, '.', '_', or '-'")
	}
	if len(c.Profiles) == 0 {
		return errors.New("withhold.toml: at least one profile is required")
	}
	for _, name := range sortedMapKeys(c.Profiles) {
		profile := c.Profiles[name]
		if !profileNamePattern.MatchString(name) {
			return fmt.Errorf("withhold.toml: profile %q must be a lowercase name containing letters, digits, '_', or '-'", name)
		}
		if profile.Extends != "" && !profileNamePattern.MatchString(profile.Extends) {
			return fmt.Errorf("withhold.toml: profile %q extends invalid profile name %q", name, profile.Extends)
		}
		switch profile.Store {
		case "", "keychain", "vault", "1password", "openbao":
		default:
			return fmt.Errorf("withhold.toml: profile %q store must be empty, keychain, vault, 1password, or openbao", name)
		}
		for i, host := range profile.AllowEgress {
			if !policy.ValidHostPattern(host) {
				return fmt.Errorf("withhold.toml: profile %q allow_egress[%d] must be a hostname or *.example.com wildcard (at least two labels after '*.') without scheme, path, userinfo, whitespace, or port", name, i)
			}
		}
	}
	if c.DefaultProfile != "" {
		if _, ok := c.Profiles[c.DefaultProfile]; !ok {
			return fmt.Errorf("withhold.toml: default_profile %q is not a defined profile", c.DefaultProfile)
		}
	}
	for _, name := range sortedMapKeys(c.Profiles) {
		effective, err := c.EffectiveProfile(name)
		if err != nil {
			return err
		}
		if effective.IsFake() && (!effective.IsProxyEnabled() || effective.IsProxyOnly()) {
			return fmt.Errorf("withhold.toml: profile %q cannot combine fake = true with proxy = false or proxy_only = true", name)
		}
		if !effective.IsProxyEnabled() && effective.IsProxyOnly() {
			return fmt.Errorf("withhold.toml: profile %q cannot combine proxy = false with proxy_only = true", name)
		}
		if effective.IsFake() && (effective.IsStrictEgress() || len(effective.AllowEgress) > 0) {
			return fmt.Errorf("withhold.toml: profile %q cannot combine fake = true with strict_egress or allow_egress", name)
		}
		if !effective.IsProxyEnabled() && (effective.IsStrictEgress() || len(effective.AllowEgress) > 0) {
			return fmt.Errorf("withhold.toml: profile %q cannot combine proxy = false with strict_egress or allow_egress", name)
		}
		if !effective.IsStrictEgress() && len(effective.AllowEgress) > 0 {
			return fmt.Errorf("withhold.toml: profile %q allow_egress requires strict_egress = true", name)
		}
	}
	for _, name := range sortedMapKeys(c.Secrets) {
		if _, duplicate := c.PlainVars[name]; duplicate {
			return fmt.Errorf("withhold.toml: var %q is declared in both [secrets] and [vars]", name)
		}
		if !varNamePattern.MatchString(name) {
			return fmt.Errorf("withhold.toml: variable %q must be uppercase letters, digits, or '_' and start with a letter or '_'", name)
		}
		if policy.IsRestrictedEnvVar(name) {
			return fmt.Errorf("withhold.toml: variable %q is a restricted system/runtime variable and cannot be declared in withhold.toml", name)
		}
		if err := validateSecret(name, c.Secrets[name]); err != nil {
			return err
		}
	}
	for _, name := range sortedMapKeys(c.PlainVars) {
		if !varNamePattern.MatchString(name) {
			return fmt.Errorf("withhold.toml: variable %q must be uppercase letters, digits, or '_' and start with a letter or '_'", name)
		}
		if policy.IsRestrictedEnvVar(name) {
			return fmt.Errorf("withhold.toml: variable %q is a restricted system/runtime variable and cannot be declared in withhold.toml", name)
		}
		if err := validatePlainVar(name, c.PlainVars[name]); err != nil {
			return err
		}
	}
	for _, profileName := range sortedMapKeys(c.Profiles) {
		profile := c.Profiles[profileName]
		for _, varName := range sortedMapKeys(profile.Vars) {
			if _, isSecret := c.Secrets[varName]; isSecret {
				return fmt.Errorf("withhold.toml: profile %q vars cannot set secret %q", profileName, varName)
			}
			pv, ok := c.PlainVars[varName]
			if !ok {
				return fmt.Errorf("withhold.toml: profile %q vars references undeclared variable %q; declare it in [vars] first", profileName, varName)
			}
			val := profile.Vars[varName]
			if val == "" {
				continue
			}
			switch pv.Type {
			case "enum":
				if !slices.Contains(pv.Values, val) {
					return fmt.Errorf("withhold.toml: profile %q vars.%s must be one of the declared enum values", profileName, varName)
				}
			case "url":
				if !validURL(val) {
					return fmt.Errorf("withhold.toml: profile %q vars.%s must be a URL with scheme and host", profileName, varName)
				}
			}
		}
	}
	return nil
}

func validateUnifiedVar(name string, v Var) error {
	if !varNamePattern.MatchString(name) {
		return fmt.Errorf("withhold.toml: variable %q must be uppercase letters, digits, or '_' and start with a letter or '_'", name)
	}
	if policy.IsRestrictedEnvVar(name) {
		return fmt.Errorf("withhold.toml: variable %q is a restricted system/runtime variable and cannot be declared in withhold.toml", name)
	}
	if v.Secret {
		if v.Default != "" {
			return fmt.Errorf("withhold.toml: var %q is secret and must not declare default", name)
		}
		return validateSecret(name, secretFromVar(v))
	}
	if v.Shared || v.AllowLive || v.Filename != "" || len(v.AllowHosts) > 0 ||
		len(v.AllowMethods) > 0 || len(v.AllowPaths) > 0 ||
		v.Placeholder != "" || v.Approve || len(v.ApproveMethods) > 0 {
		return fmt.Errorf("withhold.toml: var %q uses secret-only fields outside [secrets]", name)
	}
	return validatePlainVar(name, plainFromVar(v))
}

func validateSecret(name string, s Secret) error {
	for i, host := range s.AllowHosts {
		if !policy.ValidHostPattern(host) {
			return fmt.Errorf("withhold.toml: var %q allow_hosts[%d] must be a hostname or *.example.com wildcard (at least two labels after '*.') without scheme, path, userinfo, whitespace, or port", name, i)
		}
	}
	if err := validateAllowMethods(name, s.AllowMethods); err != nil {
		return err
	}
	if err := validateAllowPaths(name, s.AllowPaths); err != nil {
		return err
	}
	if s.Placeholder != "" && !policy.ValidPlaceholderTemplate(s.Placeholder) {
		return fmt.Errorf("withhold.toml: var %q placeholder must be at most 128 characters, contain exactly one '*' with a prefix or suffix, and omit whitespace/control characters", name)
	}
	for i, method := range s.ApproveMethods {
		if !policy.ValidHTTPMethod(method) {
			return fmt.Errorf("withhold.toml: var %q approve_methods[%d] must be GET, HEAD, POST, PUT, PATCH, DELETE, or OPTIONS in uppercase", name, i)
		}
	}
	switch s.Type {
	case "", "string", "url", "enum", "file":
	default:
		return fmt.Errorf("withhold.toml: var %q type must be empty, string, url, enum, or file", name)
	}
	if s.Type == "file" && len(s.AllowHosts) > 0 {
		return fmt.Errorf("withhold.toml: var %q type \"file\" cannot declare allow_hosts", name)
	}
	if s.Filename != "" {
		if s.Type != "file" {
			return fmt.Errorf("withhold.toml: var %q filename is only valid when type = \"file\"", name)
		}
		if !ValidCredentialFilename(s.Filename) {
			return fmt.Errorf("withhold.toml: var %q filename must be a plain basename (1-128 bytes) without path separators, '..', whitespace, or control characters", name)
		}
	}
	if (len(s.AllowMethods) > 0 || len(s.AllowPaths) > 0 || s.Placeholder != "" || s.Approve || len(s.ApproveMethods) > 0) && len(s.AllowHosts) == 0 {
		return fmt.Errorf("withhold.toml: var %q proxy policy fields (allow_methods, allow_paths, placeholder, approve, approve_methods) require allow_hosts", name)
	}
	switch s.Type {
	case "enum":
		if len(s.Values) == 0 {
			return fmt.Errorf("withhold.toml: var %q enum type requires at least one value", name)
		}
		if s.Fake != "" && !slices.Contains(s.Values, s.Fake) {
			return fmt.Errorf("withhold.toml: var %q fake must be one of the declared enum values", name)
		}
	case "url":
		if s.Fake != "" && !validURL(s.Fake) {
			return fmt.Errorf("withhold.toml: var %q fake must be a URL with scheme and host", name)
		}
	}
	return nil
}

func validatePlainVar(name string, v PlainVar) error {
	switch v.Type {
	case "", "string", "url", "enum":
	default:
		return fmt.Errorf("withhold.toml: var %q type must be empty, string, url, or enum in [vars]", name)
	}
	switch v.Type {
	case "enum":
		if len(v.Values) == 0 {
			return fmt.Errorf("withhold.toml: var %q enum type requires at least one value", name)
		}
		if v.Fake != "" && !slices.Contains(v.Values, v.Fake) {
			return fmt.Errorf("withhold.toml: var %q fake must be one of the declared enum values", name)
		}
		if v.Default != "" && !slices.Contains(v.Values, v.Default) {
			return fmt.Errorf("withhold.toml: var %q default must be one of the declared enum values", name)
		}
	case "url":
		if v.Fake != "" && !validURL(v.Fake) {
			return fmt.Errorf("withhold.toml: var %q fake must be a URL with scheme and host", name)
		}
		if v.Default != "" && !validURL(v.Default) {
			return fmt.Errorf("withhold.toml: var %q default must be a URL with scheme and host", name)
		}
	}
	return nil
}

func validateAllowMethods(name string, methods []string) error {
	seen := make(map[string]bool, len(methods))
	for i, method := range methods {
		if !policy.ValidHTTPMethod(method) {
			return fmt.Errorf("withhold.toml: var %q allow_methods[%d] must be GET, HEAD, POST, PUT, PATCH, DELETE, or OPTIONS in uppercase", name, i)
		}
		if seen[method] {
			return fmt.Errorf("withhold.toml: var %q allow_methods contains duplicate methods", name)
		}
		seen[method] = true
	}
	return nil
}

// ValidCredentialFilename reports whether name is a safe basename for an
// ephemeral credential file materialized for a type = "file" secret.
func ValidCredentialFilename(name string) bool {
	return policy.ValidCredentialFilename(name)
}

func validateAllowPaths(name string, paths []string) error {
	for i, path := range paths {
		if !policy.ValidAllowPath(path) {
			return fmt.Errorf("withhold.toml: var %q allow_paths[%d] must start with '/', contain no whitespace, '?', or '#', and use '*' only as a trailing '/*'", name, i)
		}
	}
	return nil
}

func validURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme != "" && u.Host != ""
}

// AutoFakeValue synthesizes a safe, deterministic offline fake value for a
// required secret when no explicit fake is configured.
func AutoFakeValue(name string, v Var) string {
	if v.Type == "enum" && len(v.Values) > 0 {
		return v.Values[0]
	}
	if v.Type == "url" || isURLName(name) {
		slug := strings.Trim(strings.ReplaceAll(strings.ToLower(name), "_", "-"), "-")
		if slug == "" {
			slug = "fake"
		}
		return "https://" + slug + ".test"
	}
	return "wh_fake_" + strings.ToLower(name)
}

// ResolveFake builds the offline fake environment for profileName. It works
// for any defined profile so callers can run offline fake sessions for both
// fake profiles (-p test) and live profiles (--fake -p staging). Variables are
// processed in sorted order; secret variables auto-synthesize safe fake values
// when omitted and required, and never fall back to defaults.
func (c *Contract) ResolveFake(profileName string) (map[string]string, error) {
	if c == nil {
		return nil, errors.New("withhold.toml: nil contract")
	}
	if _, err := c.EffectiveProfile(profileName); err != nil {
		return nil, err
	}
	all := c.AllVars()
	resolved := make(map[string]string, len(all))
	missing := make([]string, 0)
	for _, name := range c.SortedVarNames() {
		v := all[name]
		value, ok := c.fakeValue(name, v, profileName)
		if !ok {
			if v.IsRequired() {
				missing = append(missing, name)
			}
			continue
		}
		if err := validateFakeValue(name, v, value); err != nil {
			return nil, err
		}
		resolved[name] = value
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("profile %q needs fake values in withhold.toml for: %s", profileName, strings.Join(missing, ", "))
	}
	return resolved, nil
}

func (c *Contract) fakeValue(name string, v Var, profileName string) (string, bool) {
	if v.Fake != "" {
		return v.Fake, true
	}
	if v.Secret {
		if !v.IsRequired() {
			return "", false
		}
		return AutoFakeValue(name, v), true
	}
	return c.DefaultForProfile(name, v, profileName)
}

// ResolveFakeVar resolves and validates the offline fake value for one
// variable in profileName, walking any extends chain. Returns ok=false when
// the variable has no fake value or default.
func (c *Contract) ResolveFakeVar(name string, v Var, profileName string) (string, bool, error) {
	value, ok := c.fakeValue(name, v, profileName)
	if !ok {
		return "", false, nil
	}
	if err := validateFakeValue(name, v, value); err != nil {
		return "", false, err
	}
	return value, true, nil
}

func validateFakeValue(name string, v Var, value string) error {
	if LooksLikeLiveKey(value) {
		return fmt.Errorf("withhold.toml: var %q fake value looks like a live credential; replace it with a fake placeholder", name)
	}
	switch v.Type {
	case "enum":
		if !slices.Contains(v.Values, value) {
			return fmt.Errorf("withhold.toml: var %q fake value is not one of the declared enum values", name)
		}
	case "url":
		if !validURL(value) {
			return fmt.Errorf("withhold.toml: var %q fake value must be a URL with scheme and host", name)
		}
	}
	return nil
}

// IsPublicPrefix reports whether varName uses a prefix exposed to browser or
// client-side bundles.
func IsPublicPrefix(varName string) bool {
	return policy.IsPublicEnvPrefix(varName)
}

var awsAccessKeyIDPattern = regexp.MustCompile(`^AKIA[0-9A-Z]{16}$`)

var liveKeyPrefixes = []string{"sk_live_", "rk_live_", "sk_org_"}

// LooksLikeLivePrefix reports whether val uses an unambiguously secret live or
// org-scoped credential prefix (such as Stripe sk_live_, rk_live_, or sk_org_).
// Publishable frontend prefixes (pk_live_) and sandbox org keys (sk_org_test_)
// are intentionally excluded.
func LooksLikeLivePrefix(val string) bool {
	trimmed := strings.TrimSpace(val)
	if strings.HasPrefix(trimmed, "sk_org_test_") {
		return false
	}
	for _, prefix := range liveKeyPrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

// LooksLikeAWSAccessKey reports whether val matches an AWS access key ID (AKIA...).
func LooksLikeAWSAccessKey(val string) bool {
	return awsAccessKeyIDPattern.MatchString(strings.TrimSpace(val))
}

// LooksLikeLiveKey reports whether val matches any known live credential
// prefix or AWS access key ID format (used to reject literal keys in withhold.toml).
func LooksLikeLiveKey(val string) bool {
	return LooksLikeLivePrefix(val) || LooksLikeAWSAccessKey(val)
}

// TemplateDotEnvNames lists common committed dotenv template filenames
// auto-detected by `withhold init`.
var TemplateDotEnvNames = []string{
	".env.example",
	".env.sample",
	".env.template",
	".env.schema",
	".env.dist",
	".env.defaults",
}

var templateDotEnvSuffixes = []string{
	".example",
	".sample",
	".template",
	".schema",
	".dist",
	".defaults",
}

// IsDotEnvFileName reports whether base is a dotenv filename (".env" or
// ".env.<name>"), excluding unrelated dotfiles that merely share the ".env"
// prefix (such as ".envrc" or ".env-cmdrc.json").
func IsDotEnvFileName(base string) bool {
	return base == ".env" || (strings.HasPrefix(base, ".env.") && len(base) > len(".env."))
}

// IsTemplateDotEnvName reports whether base is a recognized dotenv template
// filename (such as ".env.example" or ".env.docker.template") rather than a
// stray secret-bearing dotenv file.
func IsTemplateDotEnvName(base string) bool {
	if !IsDotEnvFileName(base) {
		return false
	}
	lower := strings.ToLower(base)
	for _, suffix := range templateDotEnvSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// FindStrayDotEnvFiles returns sorted basenames of regular .env and .env.*
// files in dir that may contain plaintext secrets. Documentation templates
// and non-dotenv files (such as .envrc) are excluded.
func FindStrayDotEnvFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("contract: cannot read directory: %w", err)
	}
	files := make([]string, 0)
	for _, entry := range entries {
		name := entry.Name()
		if !IsDotEnvFileName(name) || IsTemplateDotEnvName(name) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("contract: cannot inspect %q: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		files = append(files, name)
	}
	sort.Strings(files)
	return files, nil
}

const (
	workspaceStrayDotEnvMaxDepth   = 3
	workspaceStrayDotEnvMaxEntries = 50
	workspaceStrayDotEnvMaxDirs    = 1000
)

// FindSubdirDotEnvFiles returns sorted slash-separated relative paths of
// regular .env and .env.* files in subdirectories of root up to maxDepth
// levels deep (excluding depth-0 files in root itself). Symlinks, template
// dotenv files, hidden directories, and common dependency/build/fixture
// directories are skipped, and traversal is bounded to keep status/check fast.
func FindSubdirDotEnvFiles(root string, maxDepth int) []string {
	found := make([]string, 0)
	visitedDirs := 0
	var walk func(dir, rel string, depth int)
	walk = func(dir, rel string, depth int) {
		if depth > maxDepth || len(found) >= workspaceStrayDotEnvMaxEntries || visitedDirs >= workspaceStrayDotEnvMaxDirs {
			return
		}
		visitedDirs++
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if len(found) >= workspaceStrayDotEnvMaxEntries || visitedDirs >= workspaceStrayDotEnvMaxDirs {
				return
			}
			name := entry.Name()
			if entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			childRel := name
			if rel != "" {
				childRel = rel + "/" + name
			}
			if entry.IsDir() {
				if depth >= maxDepth {
					continue
				}
				switch name {
				case ".git", "node_modules", ".venv", "venv", "vendor", "dist", "build", "target", ".next", ".nuxt", ".turbo", "__pycache__", "testdata":
					continue
				}
				if strings.HasPrefix(name, ".") {
					continue
				}
				walk(filepath.Join(dir, name), childRel, depth+1)
				continue
			}
			if depth > 0 && IsDotEnvFileName(name) && !IsTemplateDotEnvName(name) && entry.Type().IsRegular() {
				found = append(found, childRel)
			}
		}
	}
	walk(root, "", 0)
	sort.Strings(found)
	return found
}

// InferDotEnvProfile maps a dotenv basename (such as .env, .env.staging,
// .env.prod.local, or .env.test) to the target profile name used by import
// commands and stray-dotenv guidance.
func InferDotEnvProfile(base string) string {
	lower := strings.ToLower(strings.TrimSpace(base))
	switch lower {
	case ".env", ".env.local", ".env.dev", ".env.development", ".env.dev.local", ".env.development.local":
		return "dev"
	case ".env.test", ".env.test.local", ".env.testing", ".env.testing.local":
		return "test"
	case ".env.staging", ".env.stage", ".env.staging.local", ".env.stage.local":
		return "staging"
	case ".env.prod", ".env.production", ".env.prod.local", ".env.production.local":
		return "prod"
	}
	trimmed := strings.TrimPrefix(lower, ".env.")
	trimmed = strings.TrimSuffix(trimmed, ".local")
	if trimmed == "" || !profileNamePattern.MatchString(trimmed) {
		return "dev"
	}
	return trimmed
}

// FindWorkspaceStrayDotEnvFiles returns sorted slash-separated relative paths
// of stray regular .env and .env.* files in dir and its subdirectories up to
// 3 levels deep.
func FindWorkspaceStrayDotEnvFiles(dir string) ([]string, error) {
	rootFiles, err := FindStrayDotEnvFiles(dir)
	if err != nil {
		return nil, err
	}
	subFiles := FindSubdirDotEnvFiles(dir, workspaceStrayDotEnvMaxDepth)
	if len(subFiles) == 0 {
		return rootFiles, nil
	}
	all := make([]string, 0, len(rootFiles)+len(subFiles))
	all = append(all, rootFiles...)
	all = append(all, subFiles...)
	sort.Strings(all)
	return all, nil
}
