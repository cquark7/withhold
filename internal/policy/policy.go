// Package policy centralizes shared validation rules for proxy hosts, HTTP
// methods, path patterns, placeholder templates, credential filenames, and
// restricted environment variables so contract, config, broker, runner, and MCP
// stay strictly aligned.
//
// Security invariants:
//   - Wildcard host patterns require an anchored "*." prefix with at least two
//     domain labels after "*." and never match the apex or IP literals.
//   - Restricted runtime/proxy/toolchain environment variable names cannot be
//     overridden by untrusted repository contracts.
//   - Credential filenames are strict plain basenames (1–128 bytes, no path
//     separators, "..", whitespace, or control characters).
package policy

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"unicode"
)

// ValidCredentialFilename reports whether name is a safe basename for an
// ephemeral credential file materialized for a type = "file" secret.
func ValidCredentialFilename(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	if name == "." || name == ".." || strings.Contains(name, "..") {
		return false
	}
	if strings.ContainsAny(name, `/\:`) || filepath.Base(name) != name {
		return false
	}
	for _, r := range name {
		if r == 0 || unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// ValidHTTPMethod reports whether method is one of the uppercase HTTP methods
// accepted for allow_methods and approve_methods.
func ValidHTTPMethod(method string) bool {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return true
	default:
		return false
	}
}

// ValidPlaceholderTemplate reports whether tmpl is a valid shaped proxy
// placeholder template: non-empty, longer than a bare "*", at most 128 bytes,
// containing exactly one "*" and no whitespace or control characters.
func ValidPlaceholderTemplate(tmpl string) bool {
	if len(tmpl) <= 1 || len(tmpl) > 128 {
		return false
	}
	if strings.Count(tmpl, "*") != 1 {
		return false
	}
	for _, r := range tmpl {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ValidHostname reports whether host is a valid exact hostname or IP literal
// without scheme, path, port, userinfo, wildcards, trailing dot, or whitespace.
func ValidHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if strings.ContainsAny(host, "/\\@*?#[ ]%\t\r\n") {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if strings.Contains(host, ":") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}

// ValidHostPattern reports whether host is a valid exact hostname/IP or an
// anchored subdomain wildcard of the form *.<domain> with at least two valid
// DNS labels and an alphabetic TLD.
func ValidHostPattern(host string) bool {
	if ValidHostname(host) {
		return true
	}
	if !strings.HasPrefix(host, "*.") {
		return false
	}
	suffix := host[2:]
	if len(host) > 253 || net.ParseIP(suffix) != nil || !ValidHostname(suffix) {
		return false
	}
	labels := strings.Split(suffix, ".")
	if len(labels) < 2 {
		return false
	}
	last := labels[len(labels)-1]
	for i := 0; i < len(last); i++ {
		c := last[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

// NormalizeHostPattern trims whitespace, removes an optional trailing DNS dot
// or IPv6 brackets, lowercases, and validates against ValidHostPattern.
func NormalizeHostPattern(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", errors.New("allowed host must not be empty")
	}
	if strings.Contains(h, "://") {
		return "", fmt.Errorf("allowed host %q must not include a scheme", raw)
	}
	if strings.ContainsAny(h, "/\\?#@ \t\r\n") {
		return "", fmt.Errorf("allowed host %q must be a plain hostname without paths or whitespace", raw)
	}
	if _, _, err := net.SplitHostPort(h); err == nil {
		return "", fmt.Errorf("allowed host %q must not include a port", raw)
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" {
		return "", errors.New("allowed host must not be empty")
	}
	if !ValidHostPattern(h) {
		return "", fmt.Errorf("allowed host %q is not a valid hostname or *.example.com wildcard (at least two labels after '*.')", raw)
	}
	return h, nil
}

// ValidAllowPath reports whether path is a valid proxy path rule: starts with
// '/', has no whitespace/control/'?'/'#', uses '*' only as a trailing "/*", and
// contains no backslashes, semicolons, or traversal sequences.
func ValidAllowPath(p string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	for _, r := range p {
		if r <= 0x20 || r == 0x7f || r == '?' || r == '#' {
			return false
		}
	}
	if star := strings.IndexByte(p, '*'); star >= 0 {
		if star != len(p)-1 || len(p) < 2 || p[len(p)-2] != '/' {
			return false
		}
	}
	return !PathPolicyUnsafe(p)
}

// PathPolicyUnsafe reports whether a path pattern or request path contains
// ambiguous separators, dot-segment traversal, or percent-encoded traversal.
func PathPolicyUnsafe(raw string) bool {
	current := raw
	for pass := 0; pass < 4; pass++ {
		if hasUnsafePathTokens(current) {
			return true
		}
		unescaped, err := url.PathUnescape(current)
		if err != nil {
			return true
		}
		if unescaped == current {
			return false
		}
		current = unescaped
	}
	return true
}

func hasUnsafePathTokens(p string) bool {
	if strings.ContainsAny(p, "\\;\x00") {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// IsRestrictedEnvVar reports whether key is a loader, interpreter, shell,
// proxy, TLS trust, or withhold internal variable that untrusted repo files or
// rescued MCP manifests must never inject.
func IsRestrictedEnvVar(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if strings.HasPrefix(upper, "WITHHOLD_") ||
		strings.HasPrefix(upper, "DYLD_") ||
		strings.HasPrefix(upper, "LD_") ||
		strings.HasPrefix(upper, "BASH_FUNC_") ||
		strings.HasPrefix(upper, "GIT_CONFIG_") ||
		strings.HasPrefix(upper, "CORECLR_PROFILER") ||
		strings.HasPrefix(upper, "DOTNET_PROFILER") {
		return true
	}
	switch upper {
	case "PATH", "HOME", "SHELL", "IFS", "BASH_ENV", "ZDOTDIR",
		"NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "NODE_USE_ENV_PROXY",
		"PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME",
		"RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS", "GOFLAGS", "GODEBUG",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
		"AWS_CA_BUNDLE", "PIP_CERT", "NPM_CONFIG_CAFILE", "PNPM_CONFIG_CAFILE",
		"YARN_HTTPS_CA_FILE_PATH", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
		"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE", "COMPOSER_CAFILE",
		"CARGO_HTTP_CAINFO", "DENO_CERT", "GIT_SSL_CAINFO", "GIT_SSH_COMMAND",
		"SSLKEYLOGFILE", "OPENSSL_CONF", "OPENSSL_CONF_INCLUDE", "OPENSSL_MODULES",
		"GCONV_PATH", "GLIBC_TUNABLES", "NODE_TLS_REJECT_UNAUTHORIZED",
		"CDPATH", "GIT_EXEC_PATH", "GIT_ASKPASS", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE",
		"NODE_PATH", "PYTHONUSERBASE", "RUBYLIB", "RUBYPATH", "PERL5LIB", "PERLLIB",
		"JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "GRADLE_OPTS", "MAVEN_OPTS",
		"DOTNET_STARTUP_HOOKS", "CORECLR_ENABLE_PROFILING", "DOTNET_ENABLE_PROFILING",
		"GOENV", "GOCACHEPROG", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER":
		return true
	}
	return false
}

// publicEnvPrefixes lists environment variable prefixes exposed to browser or
// client-side bundles, ordered longest-first so regex alternations match the
// most specific prefix.
var publicEnvPrefixes = []string{
	"PLASMO_PUBLIC_",
	"NEXT_PUBLIC_",
	"NUXT_PUBLIC_",
	"EXPO_PUBLIC_",
	"REACT_APP_",
	"STORYBOOK_",
	"TAURI_ENV_",
	"GATSBY_",
	"PUBLIC_",
	"VITE_",
	"WXT_",
}

// PublicEnvPrefixes returns a fresh copy of the client-exposed environment
// variable prefixes.
func PublicEnvPrefixes() []string {
	prefixes := make([]string, len(publicEnvPrefixes))
	copy(prefixes, publicEnvPrefixes)
	return prefixes
}

// IsPublicEnvPrefix reports whether varName uses a prefix exposed to browser
// or client-side bundles.
func IsPublicEnvPrefix(varName string) bool {
	for _, prefix := range publicEnvPrefixes {
		if strings.HasPrefix(varName, prefix) {
			return true
		}
	}
	return false
}

// InferVarPlaceholder returns a universal, non-mode-leaking placeholder
// template for well-known variable names whose SDKs commonly validate a key
// prefix locally. Mode-leaking prefixes (such as Stripe sk_live_/sk_test_) are
// intentionally omitted.
func InferVarPlaceholder(varName string) string {
	switch strings.ToUpper(strings.TrimSpace(varName)) {
	case "OPENAI_API_KEY":
		return "sk-*"
	case "ANTHROPIC_API_KEY":
		return "sk-ant-*"
	default:
		return ""
	}
}
