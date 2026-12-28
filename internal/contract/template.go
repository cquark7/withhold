package contract

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/policy"
)

const maxTemplateBytes = 1 << 20

var dotEnvKeyRegexp = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// TemplateEntry is one parsed key/value entry from a dotenv template file such
// as .env.example, .env.sample, or .env.template.
type TemplateEntry struct {
	Key   string
	Value string
}

// ParseDotEnvTemplate parses a bounded dotenv template file, preserving entry
// order and values while ignoring comments and blank lines. Errors never
// include template values.
func ParseDotEnvTemplate(r io.Reader) ([]TemplateEntry, error) {
	if r == nil {
		return []TemplateEntry{}, nil
	}
	data, err := io.ReadAll(io.LimitReader(r, maxTemplateBytes+1))
	if err != nil {
		return nil, errors.New("contract: cannot read template file")
	}
	if len(data) > maxTemplateBytes {
		return nil, fmt.Errorf("contract: template file exceeds %d bytes", maxTemplateBytes)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("contract: template file appears to be binary")
	}
	content := strings.TrimPrefix(string(data), "\ufeff")
	lines := strings.Split(content, "\n")

	entries := make([]TemplateEntry, 0)
	indexByKey := make(map[string]int)

	for _, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "export") && len(trimmed) > len("export") &&
			(trimmed[len("export")] == ' ' || trimmed[len("export")] == '\t') {
			trimmed = strings.TrimLeft(trimmed[len("export"):], " \t")
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:eq])
		if !dotEnvKeyRegexp.MatchString(key) {
			continue
		}
		val := parseTemplateValue(trimmed[eq+1:])
		if idx, exists := indexByKey[key]; exists {
			entries[idx].Value = val
			continue
		}
		indexByKey[key] = len(entries)
		entries = append(entries, TemplateEntry{Key: key, Value: val})
	}
	return entries, nil
}

func parseTemplateValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || (trimmed[0] == '#' && (raw[0] == ' ' || raw[0] == '\t')) {
		return ""
	}
	switch trimmed[0] {
	case '\'':
		if end := strings.IndexByte(trimmed[1:], '\''); end >= 0 {
			return trimmed[1 : 1+end]
		}
		return trimmed[1:]
	case '"':
		var b strings.Builder
		escaped := false
		for i := 1; i < len(trimmed); i++ {
			ch := trimmed[i]
			if escaped {
				switch ch {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '"', '\\':
					b.WriteByte(ch)
				default:
					b.WriteByte('\\')
					b.WriteByte(ch)
				}
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				return b.String()
			}
			b.WriteByte(ch)
		}
		if escaped {
			b.WriteByte('\\')
		}
		return b.String()
	default:
		for i := 0; i < len(trimmed); i++ {
			if trimmed[i] == '#' && i > 0 && (trimmed[i-1] == ' ' || trimmed[i-1] == '\t') {
				return strings.TrimSpace(trimmed[:i])
			}
		}
		return trimmed
	}
}

// BuildTemplateVars converts dotenv template entries into value-free contract
// variable declarations. Values are screened with det (when non-nil) and
// live-key heuristics so real secrets accidentally committed to templates are
// never written into withhold.toml.
func BuildTemplateVars(ctx context.Context, entries []TemplateEntry, det *detector.Detector) (map[string]Var, []string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	vars := make(map[string]Var, len(entries))
	warnings := make([]string, 0)

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if !varNamePattern.MatchString(entry.Key) {
			warnings = append(warnings, fmt.Sprintf("skipped %q: key is not a valid uppercase contract variable name", entry.Key))
			continue
		}
		if policy.IsRestrictedEnvVar(entry.Key) {
			warnings = append(warnings, fmt.Sprintf("skipped %q: restricted system/runtime variable cannot be declared in withhold.toml", entry.Key))
			continue
		}
		looksLive := LooksLikeLiveKey(entry.Value)
		hasSecretFinding := false
		var ruleIDs []string
		if det != nil && entry.Value != "" {
			findings, err := det.Inspect(ctx, entry.Key+"="+entry.Value)
			if err != nil {
				return nil, nil, fmt.Errorf("contract: cannot classify template variable %q: %w", entry.Key, err)
			}
			for _, f := range findings {
				if f.Kind == "secret" {
					hasSecretFinding = true
					ruleIDs = append(ruleIDs, f.RuleID)
				}
			}
		}
		hasURLCreds := URLHasCredentials(entry.Value)
		secret := LooksSecretName(entry.Key) || looksLive || hasSecretFinding || hasURLCreds
		if looksLive || hasSecretFinding || hasURLCreds {
			warnings = append(warnings, fmt.Sprintf("template value for %q looks like a real secret or live credential; value was discarded and variable was classified as a secret", entry.Key))
		}

		v := Var{
			Secret: secret,
		}

		if secret {
			v.AllowHosts = InferAllowHosts(ruleIDs, entry.Key)
			if len(v.AllowHosts) > 0 {
				v.Placeholder = InferPlaceholder(ruleIDs, entry.Key)
			}
		} else {
			switch {
			case entry.Value == "":
				optional := false
				v.Required = &optional
			case !isTemplatePlaceholder(entry.Value):
				v.Default = entry.Value
			default:
				v.Fake = AutoFakeValue(entry.Key, Var{Secret: true})
			}
		}
		vars[entry.Key] = v
	}
	return vars, warnings, nil
}

// URLHasCredentials reports whether raw is a URL carrying userinfo credentials
// (for example https://user:pass@host or postgres://user:pass@host).
func URLHasCredentials(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && u.Scheme != "" && u.Host != "" && u.User != nil
}

func isTemplatePlaceholder(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return false
	}
	if (strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">")) ||
		(strings.HasPrefix(trimmed, "${") && strings.HasSuffix(trimmed, "}")) ||
		(strings.HasPrefix(trimmed, "{{") && strings.HasSuffix(trimmed, "}}")) {
		return true
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "changeme", "change-me", "change_me", "replace-me", "replace_me", "replaceme",
		"todo", "tbd", "xxx", "xxxx", "placeholder", "example", "...":
		return true
	}
	for _, prefix := range []string{
		"your-", "your_", "replace-", "replace_", "insert-", "insert_", "enter-", "enter_",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// FindTemplateFile returns the basename of the first common dotenv template
// regular file found in dir, or empty string if none exist.
func FindTemplateFile(dir string) string {
	for _, name := range TemplateDotEnvNames {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err == nil && info.Mode().IsRegular() {
			return name
		}
	}
	return ""
}

// DefaultProjectName derives a stable, valid project name for dir. When dir is
// a subdirectory inside a Git repository (such as a monorepo package), it
// prefixes the Git root directory name to avoid secret-store collisions across
// repositories with identically named subdirectories (e.g. apps/web).
func DefaultProjectName(dir string) string {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return SanitizeProject(filepath.Base(dir))
	}
	cur := absDir
	for {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			if cur == absDir {
				return SanitizeProject(filepath.Base(absDir))
			}
			rel, err := filepath.Rel(cur, absDir)
			if err == nil && rel != "" && rel != "." && !strings.HasPrefix(rel, "..") {
				suffix := strings.ReplaceAll(filepath.ToSlash(rel), "/", "-")
				return SanitizeProject(filepath.Base(cur) + "-" + suffix)
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return SanitizeProject(filepath.Base(absDir))
}

// SanitizeProject normalizes a human project name (such as a directory name or
// --project argument) into a valid withhold.toml project identifier.
func SanitizeProject(project string) string {
	if projectNamePattern.MatchString(project) {
		return project
	}
	var b strings.Builder
	for _, r := range strings.TrimSpace(project) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	sanitized := strings.TrimLeft(b.String(), "._-")
	if sanitized == "" {
		return "project"
	}
	return sanitized
}

// LooksSecretName reports whether a variable name conventionally refers to a
// credential rather than plain configuration.
func LooksSecretName(name string) bool {
	switch name {
	case "DATABASE_URL", "REDIS_URL", "MONGODB_URI", "POSTGRES_URL", "MYSQL_URL":
		return true
	}
	words := strings.Split(name, "_")
	for _, word := range words {
		switch word {
		case "SECRET", "SECRETS", "KEY", "KEYS", "TOKEN", "TOKENS", "PASSWORD", "PASSWD", "PWD",
			"CREDENTIAL", "CREDENTIALS", "AUTH", "PRIVATE", "DSN",
			"PASS", "PASSCODE", "PASSPHRASE", "COOKIE", "SESSION", "SALT", "JWT", "HMAC",
			"SIGNING", "WEBHOOK", "APIKEY", "CERT", "CERTIFICATE", "PIN", "BEARER", "OAUTH":
			return true
		}
	}
	return false
}

func isURLName(name string) bool {
	return strings.HasSuffix(name, "_URL") || strings.HasSuffix(name, "_URI") ||
		name == "URL" || name == "URI"
}
