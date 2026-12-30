package main

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cquark7/withhold/internal/config"
)

type secretHygiene struct {
	Warnings   []string
	DBURLShape string
}

// inspectSecretValue returns strictly value-free hygiene warnings and an
// optional fail-closed DB URL structural summary. It never includes any secret
// bytes, prefixes, or hashes in its return values.
func inspectSecretValue(key, varType, value string) secretHygiene {
	if varType == "file" || value == "" {
		return secretHygiene{}
	}
	var h secretHygiene
	hasNewline := strings.ContainsAny(value, "\r\n")
	if hasNewline {
		h.Warnings = append(h.Warnings, "value contains newline characters")
	}
	noEdgeNL := strings.Trim(value, "\r\n")
	if strings.TrimSpace(noEdgeNL) != noEdgeNL {
		h.Warnings = append(h.Warnings, "value has leading or trailing whitespace")
	}
	trimmed := strings.TrimSpace(value)
	if len(trimmed) >= 2 && ((trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') || (trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'')) {
		h.Warnings = append(h.Warnings, "value is wrapped in matching quotes")
	}
	if key != "" && (strings.HasPrefix(trimmed, key+"=") || strings.HasPrefix(trimmed, "export "+key+"=")) {
		h.Warnings = append(h.Warnings, fmt.Sprintf("value starts with %q (paste only the value, not KEY=VALUE)", key+"="))
	}
	h.DBURLShape = formatSafeDBURL(value)
	return h
}

func writeSecretHygieneWarnings(w io.Writer, key string, warnings []string) {
	for _, msg := range warnings {
		fmt.Fprintf(w, "withhold: warning: %s: %s\n", key, msg)
	}
}

func isKnownDBScheme(scheme string) bool {
	switch scheme {
	case "postgres", "postgresql", "psql", "cockroachdb",
		"mysql", "mariadb", "clickhouse", "sqlserver",
		"redis", "rediss", "valkey", "valkeys",
		"mongodb", "mongodb+srv", "amqp", "amqps":
		return true
	default:
		return false
	}
}

func isSafeDBIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func isSafeDBHostname(host string) bool {
	if host == "" {
		return false
	}
	if strings.ContainsRune(host, ':') {
		return net.ParseIP(host) != nil
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '.' && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func isValidTCPPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	port, err := strconv.Atoi(s)
	return err == nil && port >= 1 && port <= 65535
}

// formatSafeDBURL returns a strictly value-free structural summary for known
// database connection URLs (e.g. "postgres://••••@db.local:5432/app?sslmode=••••").
// It never calls Go's url.Redacted(), never formats HTTP(S) URLs, and fails
// closed (returning "") on any ambiguous or unescaped input that could expose
// credentials.
func formatSafeDBURL(value string) string {
	if value == "" || !utf8.ValidString(value) {
		return ""
	}
	if strings.ContainsRune(value, '#') {
		return ""
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return ""
		}
	}
	u, err := url.Parse(value)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if !isKnownDBScheme(scheme) {
		return ""
	}
	if u.Opaque != "" || u.Fragment != "" || u.RawPath != "" {
		return ""
	}
	// Fail closed whenever userinfo is absent: this prevents both verbatim echoes
	// of unauthenticated URLs and missing-'@' mistakes such as
	// "postgres://secretuser:123456?sslmode=require" where url.Parse would treat
	// user:pin as host:port, as well as unescaped '?'/'#'/'/' inside a password
	// pushing '@' into host/path/query.
	if u.User == nil {
		return ""
	}
	if u.Host == "" || strings.ContainsRune(u.Host, '@') {
		return ""
	}
	hostname := u.Hostname()
	if !isSafeDBHostname(hostname) {
		return ""
	}
	if port := u.Port(); port != "" && !isValidTCPPort(port) {
		return ""
	}
	// Allow empty path, "/", or a single safe database name segment ("/<name>").
	if u.Path != "" && u.Path != "/" {
		if !strings.HasPrefix(u.Path, "/") {
			return ""
		}
		seg := u.Path[1:]
		if !isSafeDBIdentifier(seg) {
			return ""
		}
	}
	var queryKeys []string
	if u.RawQuery != "" {
		if strings.ContainsAny(u.RawQuery, "@:/") {
			return ""
		}
		seen := make(map[string]bool)
		for _, part := range strings.Split(u.RawQuery, "&") {
			if part == "" {
				return ""
			}
			k, _, hasEq := strings.Cut(part, "=")
			if !hasEq || !isSafeDBIdentifier(k) {
				return ""
			}
			if !seen[k] {
				seen[k] = true
				queryKeys = append(queryKeys, k)
			}
		}
		slices.Sort(queryKeys)
	}

	var b strings.Builder
	b.WriteString(scheme)
	b.WriteString("://••••@")
	b.WriteString(u.Host)
	b.WriteString(u.Path)
	if len(queryKeys) > 0 {
		b.WriteByte('?')
		for i, k := range queryKeys {
			if i > 0 {
				b.WriteByte('&')
			}
			b.WriteString(k)
			b.WriteString("=••••")
		}
	}
	formatted := b.String()
	if formatted == value {
		return ""
	}
	return formatted
}

// formatStoreRef returns a human-readable native lookup reference for a secret
// in the given store, honoring store config and environment overrides.
func formatStoreRef(storeName, stateDir, project, profile, key string, stores config.Stores, getenv func(string) string) string {
	return formatStoreRefForOS(storeName, stateDir, project, profile, key, runtime.GOOS, stores, getenv)
}

func formatStoreRefForOS(storeName, stateDir, project, profile, key, goos string, stores config.Stores, getenv func(string) string) string {
	switch storeName {
	case "keychain":
		if goos == "windows" {
			return fmt.Sprintf("withhold/%s/%s/%s", project, profile, key)
		}
		return fmt.Sprintf("service=\"withhold:%s\", account=\"%s/%s\"", project, profile, key)
	case "vault":
		return fmt.Sprintf("%s (%s/%s/%s)", filepath.Join(stateDir, "vault.enc"), project, profile, key)
	case "1password":
		vault := stores.ResolveOnePassword(getenv).Vault
		if vault == "" {
			vault = "withhold"
		}
		return fmt.Sprintf("vault %q, item \"withhold/%s/%s\", field %q", vault, project, profile, key)
	case "openbao":
		bao := stores.ResolveOpenBao(getenv)
		mount := "secret"
		prefix := "withhold"
		if m := strings.Trim(strings.TrimSpace(bao.Mount), "/"); m != "" {
			mount = m
		}
		if bao.Prefix != "" {
			prefix = strings.Trim(strings.TrimSpace(bao.Prefix), "/")
		}
		var path string
		if prefix != "" {
			path = fmt.Sprintf("%s/%s/%s/%s", mount, prefix, project, profile)
		} else {
			path = fmt.Sprintf("%s/%s/%s", mount, project, profile)
		}
		if ns := strings.TrimSpace(bao.Namespace); ns != "" {
			return fmt.Sprintf("%s (namespace %q, key %q)", path, ns, key)
		}
		return fmt.Sprintf("%s (key %q)", path, key)
	default:
		return fmt.Sprintf("%s/%s/%s", project, profile, key)
	}
}
