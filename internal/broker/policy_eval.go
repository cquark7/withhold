package broker

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/policy"
)

type hostAllowlist struct {
	exact     map[string]struct{}
	wildcards []string
}

func (a hostAllowlist) allows(host string) bool {
	if _, ok := a.exact[host]; ok {
		return true
	}
	for _, domain := range a.wildcards {
		if len(host) > len(domain)+1 && strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

type secretEntry struct {
	varName        string
	value          string
	coreToken      string
	coreBytes      []byte
	placeholder    string
	phBytes        []byte
	shape          placeholderShape
	realUser       string
	realPass       string
	realPath       string
	realRawPath    string
	realRawQuery   string
	scrubExtra     []string
	allow          hostAllowlist
	allowMethods   map[string]struct{}
	allowPaths     []string
	approve        bool
	approveMethods map[string]struct{}
}

func (e *secretEntry) allowsMethod(method string) bool {
	if len(e.allowMethods) == 0 {
		return true
	}
	_, ok := e.allowMethods[strings.ToUpper(method)]
	return ok
}

func (e *secretEntry) requiresApproval(method string) bool {
	if e.approve {
		return true
	}
	if len(e.approveMethods) == 0 {
		return false
	}
	_, ok := e.approveMethods[strings.ToUpper(method)]
	return ok
}

type approvalKey struct {
	varName string
	host    string
	method  string
}

func (e *secretEntry) allowsPath(cleanPath string, unsafe bool) bool {
	if len(e.allowPaths) == 0 {
		return true
	}
	if unsafe {
		return false
	}
	for _, allowed := range e.allowPaths {
		if strings.HasSuffix(allowed, "*") {
			if strings.HasPrefix(cleanPath, strings.TrimSuffix(allowed, "*")) {
				return true
			}
			continue
		}
		if cleanPath == allowed {
			return true
		}
	}
	return false
}

func (b *Broker) recordBlocked(entries []*secretEntry, host, method, cleanPath string) {
	b.recordBlockedWithReason(entries, host, method, cleanPath, "")
}

func (b *Broker) recordBlockedWithReason(entries []*secretEntry, host, method, cleanPath, reason string) {
	for _, entry := range entries {
		b.recordEvent(Event{
			Action:  "blocked_exfiltration",
			VarName: entry.varName,
			Host:    host,
			Method:  method,
			Path:    cleanPath,
			Reason:  reason,
		})
	}
}

func (b *Broker) recordPolicyBlocked(entries []*secretEntry, host, method, cleanPath string) {
	for _, entry := range entries {
		b.recordEvent(Event{
			Action:  "blocked_policy",
			VarName: entry.varName,
			Host:    host,
			Method:  method,
			Path:    cleanPath,
		})
	}
}

func (st *runState) scanURLAndHost(req *http.Request, found map[*secretEntry]struct{}) {
	if req.URL != nil {
		st.findInString(req.URL.Path, found)
		st.findInString(req.URL.RawPath, found)
		st.findInString(req.URL.RawQuery, found)
		st.findInString(req.URL.EscapedPath(), found)
		if req.URL.User != nil {
			st.findInString(req.URL.User.String(), found)
			st.findInString(req.URL.User.Username(), found)
			if pass, ok := req.URL.User.Password(); ok {
				st.findInString(pass, found)
			}
		}
		st.findInString(req.URL.Opaque, found)
	}
	st.findInString(req.Host, found)
}

func (st *runState) scanHeaders(h http.Header, found map[*secretEntry]struct{}) {
	for key, vals := range h {
		for _, val := range vals {
			st.findInString(val, found)
			if strings.EqualFold(key, "Authorization") {
				if decoded, ok := decodeBasicAuth(val); ok {
					st.findInString(decoded, found)
				}
			}
		}
	}
}

func (st *runState) findInString(s string, found map[*secretEntry]struct{}) {
	if s == "" || st == nil {
		return
	}
	for _, entry := range st.entries {
		if entry.placeholder != "" && strings.Contains(s, entry.placeholder) {
			found[entry] = struct{}{}
			continue
		}
		if entry.coreToken != "" && strings.Contains(s, entry.coreToken) {
			found[entry] = struct{}{}
		}
	}
}

func (st *runState) findInBytes(data []byte, found map[*secretEntry]struct{}) {
	if len(data) == 0 || st == nil {
		return
	}
	for _, entry := range st.entries {
		if len(entry.phBytes) > 0 && bytes.Contains(data, entry.phBytes) {
			found[entry] = struct{}{}
			continue
		}
		if len(entry.coreBytes) > 0 && bytes.Contains(data, entry.coreBytes) {
			found[entry] = struct{}{}
		}
	}
}

func unauthorizedEntries(found map[*secretEntry]struct{}, host string) []*secretEntry {
	var out []*secretEntry
	for entry := range found {
		if !entry.allow.allows(host) {
			out = append(out, entry)
		}
	}
	sortEntries(out)
	return out
}

func policyViolatingEntries(found map[*secretEntry]struct{}, method, rawPath, cleanPath string, unsafePath bool) []*secretEntry {
	var out []*secretEntry
	for entry := range found {
		entryPath := cleanPath
		entryUnsafe := unsafePath
		if entry.shape == shapeURLSecretPath {
			if rewritten, changed := rewriteSecretPath(rawPath, entry); changed {
				entryPath = cleanRequestPath(rewritten)
				if decodedPathUnsafe(rewritten) {
					entryUnsafe = true
				}
			}
		}
		if !entry.allowsMethod(method) || !entry.allowsPath(entryPath, entryUnsafe) {
			out = append(out, entry)
		}
	}
	sortEntries(out)
	return out
}

func sortedFound(found map[*secretEntry]struct{}) []*secretEntry {
	out := make([]*secretEntry, 0, len(found))
	for entry := range found {
		out = append(out, entry)
	}
	sortEntries(out)
	return out
}

func sortEntries(entries []*secretEntry) {
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].varName < entries[j].varName
	})
}

func normalizeAllowMethod(raw string) (string, error) {
	if !policy.ValidHTTPMethod(raw) {
		return "", fmt.Errorf("allowed method %q must be GET, HEAD, POST, PUT, PATCH, DELETE, or OPTIONS in uppercase", raw)
	}
	return raw, nil
}

func normalizeAllowPath(raw string) (string, error) {
	if !policy.ValidAllowPath(raw) {
		return "", fmt.Errorf("allowed path %q must start with '/', omit whitespace/query/fragment/traversal, and use '*' only as trailing '/*'", raw)
	}
	return raw, nil
}

func cleanRequestPath(raw string) string {
	if raw == "" {
		return "/"
	}
	trailingSlash := len(raw) > 1 && strings.HasSuffix(raw, "/")
	cleaned := path.Clean(raw)
	if cleaned == "." {
		cleaned = "/"
	}
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if trailingSlash && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned
}

// requestPathUnsafe reports whether any representation of the request path
// contains syntax that upstream servers could normalize differently than the
// broker's path.Clean-based allow_paths matching. It fails closed on malformed
// percent-encoding in RawPath while allowing legitimate literal percent signs
// (such as %25 -> "%") in already-decoded u.Path.
func requestPathUnsafe(u *url.URL) bool {
	if u == nil {
		return false
	}
	if decodedPathUnsafe(u.Path) {
		return true
	}
	if u.RawPath != "" && policy.PathPolicyUnsafe(u.RawPath) {
		return true
	}
	return false
}

func decodedPathUnsafe(p string) bool {
	if p == "" {
		return false
	}
	if strings.ContainsAny(p, "\\;\x00") {
		return true
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	lower := strings.ToLower(p)
	for _, encoded := range []string{"%2e", "%2f", "%5c", "%3b", "%25", "%00"} {
		if strings.Contains(lower, encoded) {
			return true
		}
	}
	return false
}

func authorityMatches(scheme, expected, actual string) bool {
	expHost, expPort, okA := normalizeAuthority(scheme, expected)
	actHost, actPort, okB := normalizeAuthority(scheme, actual)
	return okA && okB && expHost == actHost && expPort == actPort
}

func formatUpstreamHost(scheme, hostPort string) string {
	host, port, ok := normalizeAuthority(scheme, hostPort)
	if !ok {
		return hostPort
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

func normalizeAuthority(scheme, raw string) (string, string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false
	}
	host := trimmed
	port := ""
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		host, port = h, p
	} else if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		host = trimmed[1 : len(trimmed)-1]
	} else if strings.Count(trimmed, ":") == 1 {
		return "", "", false
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return "", "", false
	}
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return host, port, true
}

func normalizeTargetHost(hostPort string) string {
	h := strings.TrimSpace(hostPort)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func validateEnvVarName(name string) error {
	if name == "" {
		return errors.New("environment variable name must not be empty")
	}
	if strings.ContainsAny(name, "=\x00") {
		return fmt.Errorf("environment variable name %q is invalid", name)
	}
	return nil
}

func decodeBasicAuth(value string) (string, bool) {
	value = strings.TrimSpace(value)
	idx := strings.IndexByte(value, ' ')
	if idx <= 0 {
		return "", false
	}
	if !strings.EqualFold(value[:idx], "basic") {
		return "", false
	}
	raw := strings.TrimSpace(value[idx+1:])
	if raw == "" {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return "", false
	}
	return string(decoded), true
}

func (b *Broker) allowsEgress(host string) bool {
	if !b.strictEgress {
		return true
	}
	return b.egressAllow.allows(host)
}

// denyEgress records a blocked_egress audit event and returns the 403
// response. When trace is non-nil the caller emits the blocked trace on return;
// otherwise an immediate forbidden TraceEvent is sent to OnRequest.
func (b *Broker) denyEgress(host, method, requestPath, reason string, allowEgressHint bool, trace *TraceEvent) *http.Response {
	b.recordEvent(Event{
		Action: "blocked_egress",
		Host:   host,
		Method: method,
		Path:   requestPath,
		Reason: reason,
	})
	if trace != nil {
		trace.Blocked = "blocked_egress"
	} else if b.onRequest != nil {
		b.onRequest(TraceEvent{
			Method:  method,
			Host:    b.sanitizeAuditString(host),
			Path:    requestPath,
			Status:  http.StatusForbidden,
			Blocked: "blocked_egress",
		})
	}
	return b.egressBlockedResponse(host, method, requestPath, reason, allowEgressHint)
}

type secretPolicy struct {
	allow          hostAllowlist
	allowMethods   map[string]struct{}
	allowPaths     []string
	approveMethods map[string]struct{}
}

func parseSecretPolicies(opts Options) ([]secretPolicy, hostAllowlist, error) {
	egressAllow := hostAllowlist{exact: make(map[string]struct{})}
	addEgressHost := func(host string) {
		if strings.HasPrefix(host, "*.") {
			domain := host[2:]
			for _, existing := range egressAllow.wildcards {
				if existing == domain {
					return
				}
			}
			egressAllow.wildcards = append(egressAllow.wildcards, domain)
		} else {
			egressAllow.exact[host] = struct{}{}
		}
	}
	for _, rawHost := range opts.AllowEgress {
		host, err := policy.NormalizeHostPattern(rawHost)
		if err != nil {
			return nil, hostAllowlist{}, fmt.Errorf("broker: AllowEgress: %w", err)
		}
		addEgressHost(host)
	}

	seenVar := make(map[string]struct{}, len(opts.Secrets))
	policies := make([]secretPolicy, len(opts.Secrets))
	for i, s := range opts.Secrets {
		if err := validateEnvVarName(s.VarName); err != nil {
			return nil, hostAllowlist{}, fmt.Errorf("broker: secret at index %d: %w", i, err)
		}
		if s.Value == "" {
			return nil, hostAllowlist{}, fmt.Errorf("broker: secret %q: Value must not be empty", s.VarName)
		}
		if len(s.AllowHosts) == 0 {
			return nil, hostAllowlist{}, fmt.Errorf("broker: secret %q: AllowHosts must not be empty", s.VarName)
		}
		if s.Placeholder != "" && !policy.ValidPlaceholderTemplate(s.Placeholder) {
			return nil, hostAllowlist{}, fmt.Errorf("broker: secret %q: Placeholder must be at most 128 characters, contain exactly one '*' with a prefix or suffix, and omit whitespace/control characters", s.VarName)
		}
		if _, dup := seenVar[s.VarName]; dup {
			return nil, hostAllowlist{}, fmt.Errorf("broker: duplicate secret variable %q", s.VarName)
		}
		seenVar[s.VarName] = struct{}{}

		allow := hostAllowlist{exact: make(map[string]struct{}, len(s.AllowHosts))}
		for _, rawHost := range s.AllowHosts {
			host, err := policy.NormalizeHostPattern(rawHost)
			if err != nil {
				return nil, hostAllowlist{}, fmt.Errorf("broker: secret %q: %w", s.VarName, err)
			}
			if strings.HasPrefix(host, "*.") {
				allow.wildcards = append(allow.wildcards, host[2:])
			} else {
				allow.exact[host] = struct{}{}
			}
			addEgressHost(host)
		}
		spec := secretPolicy{allow: allow}
		if len(s.AllowMethods) > 0 {
			methods := make(map[string]struct{}, len(s.AllowMethods))
			for _, rawMethod := range s.AllowMethods {
				method, err := normalizeAllowMethod(rawMethod)
				if err != nil {
					return nil, hostAllowlist{}, fmt.Errorf("broker: secret %q: %w", s.VarName, err)
				}
				methods[method] = struct{}{}
			}
			spec.allowMethods = methods
		}
		if len(s.AllowPaths) > 0 {
			paths := make([]string, 0, len(s.AllowPaths))
			for _, rawPath := range s.AllowPaths {
				allowedPath, err := normalizeAllowPath(rawPath)
				if err != nil {
					return nil, hostAllowlist{}, fmt.Errorf("broker: secret %q: %w", s.VarName, err)
				}
				paths = append(paths, allowedPath)
			}
			spec.allowPaths = paths
		}
		if len(s.ApproveMethods) > 0 {
			methods := make(map[string]struct{}, len(s.ApproveMethods))
			for _, rawMethod := range s.ApproveMethods {
				method, err := normalizeAllowMethod(rawMethod)
				if err != nil {
					return nil, hostAllowlist{}, fmt.Errorf("broker: secret %q: ApproveMethods: %w", s.VarName, err)
				}
				methods[method] = struct{}{}
			}
			spec.approveMethods = methods
		}
		policies[i] = spec
	}
	return policies, egressAllow, nil
}

func (rc *requestContext) scanPlaceholders() {
	st := rc.st
	found := rc.found
	st.scanURLAndHost(rc.req, found)
	st.scanHeaders(rc.req.Header, found)
	st.findInString(rc.req.Method, found)

	if len(st.sigv4Pairs) == 0 {
		return
	}
	authVals := rc.req.Header.Values("Authorization")
	if len(authVals) == 1 && authVals[0] != "" {
		if parsed, ok := parseSigV4Authorization(authVals[0]); ok {
			if pair := st.sigv4Pairs[parsed.accessKeyID]; pair != nil {
				rc.sigv4ReqAuth = parsed
				rc.sigv4ReqPair = pair
				found[pair.accessKey] = struct{}{}
				found[pair.secretKey] = struct{}{}
				if pair.sessionToken != nil {
					found[pair.sessionToken] = struct{}{}
				}
			}
		}
	}
	if rc.sigv4ReqPair == nil {
		for _, hdr := range authVals {
			for _, akid := range parseSigV4VariantCredentials(hdr) {
				if pair := st.sigv4Pairs[akid]; pair != nil {
					rc.unsupportedSigV4Pair = pair
					rc.unsupportedSigV4Reason = "AWS SigV4a requests are not supported by the withhold proxy"
					rc.unsupportedSigV4Hint = "use standard AWS SigV4 (AWS4-HMAC-SHA256) or " + rc.b.noProxyAdvice()
					break
				}
			}
			if rc.unsupportedSigV4Pair != nil {
				break
			}
			if pair := findMalformedSigV4Pair(hdr, st.sigv4Pairs); pair != nil {
				rc.unsupportedSigV4Pair = pair
				rc.unsupportedSigV4Reason = "malformed or non-standard AWS SigV4 Authorization header is not supported by the withhold proxy"
				rc.unsupportedSigV4Hint = "use standard AWS SigV4 (AWS4-HMAC-SHA256) or " + rc.b.noProxyAdvice()
				break
			}
		}
		if rc.unsupportedSigV4Pair == nil {
			for _, akid := range parseSigV4PresignedCredentials(rc.req.URL.RawQuery) {
				if pair := st.sigv4Pairs[akid]; pair != nil {
					rc.unsupportedSigV4Pair = pair
					rc.unsupportedSigV4Reason = "AWS SigV4 presigned query-string requests are not supported by the withhold proxy"
					rc.unsupportedSigV4Hint = "use Authorization header SigV4 signing or " + rc.b.noProxyAdvice()
					break
				}
			}
		}
	}
	if rc.unsupportedSigV4Pair != nil {
		pair := rc.unsupportedSigV4Pair
		found[pair.accessKey] = struct{}{}
		found[pair.secretKey] = struct{}{}
		if pair.sessionToken != nil {
			found[pair.sessionToken] = struct{}{}
		}
	}
}
