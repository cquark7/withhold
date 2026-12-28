package broker

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

const (
	sigv4Algorithm          = "AWS4-HMAC-SHA256"
	sigv4Terminator         = "aws4_request"
	sigv4AccessKeySuffix    = "_ACCESS_KEY_ID"
	sigv4SecretKeySuffix    = "_SECRET_ACCESS_KEY"
	sigv4SessionTokenSuffix = "_SESSION_TOKEN"
	sigv4UnsupportedReason  = "streaming AWS SigV4 chunked payload is not supported"
)

type sigv4Pair struct {
	prefix       string
	accessKey    *secretEntry
	secretKey    *secretEntry
	sessionToken *secretEntry
}

type sigv4Auth struct {
	accessKeyID   string
	date          string
	region        string
	service       string
	signedHeaders []string
	signature     string
}

// sigv4AccessKeyShapeInfo inspects opts.Secrets before placeholder generation
// and returns a map of paired <PREFIX>_ACCESS_KEY_ID variable names to whether
// they have a paired <PREFIX>_SESSION_TOKEN in the same broker run.
func sigv4AccessKeyShapeInfo(secrets []Secret) map[string]bool {
	byName := make(map[string]struct{}, len(secrets))
	for _, s := range secrets {
		byName[s.VarName] = struct{}{}
	}
	paired := make(map[string]bool)
	for _, s := range secrets {
		if !strings.HasSuffix(s.VarName, sigv4AccessKeySuffix) {
			continue
		}
		prefix := strings.TrimSuffix(s.VarName, sigv4AccessKeySuffix)
		if prefix == "" {
			continue
		}
		if _, hasSecret := byName[prefix+sigv4SecretKeySuffix]; !hasSecret {
			continue
		}
		_, hasSession := byName[prefix+sigv4SessionTokenSuffix]
		paired[s.VarName] = hasSession
	}
	return paired
}

// randomSigV4AccessKeyPlaceholder generates a 20-character AWS-format access
// key ID placeholder ("AKIAWH..." or "ASIAWH..." when paired with a session
// token) using crypto/rand without reading the real credential value.
func randomSigV4AccessKeyPlaceholder(hasSessionToken bool) (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	const suffixLen = 14
	prefix := "AKIAWH"
	if hasSessionToken {
		prefix = "ASIAWH"
	}
	var out [suffixLen]byte
	var buf [32]byte
	filled := 0
	// Rejection-sample bytes < 252 (7 * 36) to avoid modulo bias.
	for filled < suffixLen {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b >= 252 {
				continue
			}
			out[filled] = alphabet[int(b)%len(alphabet)]
			filled++
			if filled == suffixLen {
				break
			}
		}
	}
	return prefix + string(out[:]), nil
}

// buildSigV4Pairs links brokered <PREFIX>_ACCESS_KEY_ID + <PREFIX>_SECRET_ACCESS_KEY
// (+ optional <PREFIX>_SESSION_TOKEN) entries indexed by the access key's
// placeholder value.
func buildSigV4Pairs(byVar map[string]*secretEntry) map[string]*sigv4Pair {
	pairs := make(map[string]*sigv4Pair)
	for name, akEntry := range byVar {
		if !strings.HasSuffix(name, sigv4AccessKeySuffix) {
			continue
		}
		prefix := strings.TrimSuffix(name, sigv4AccessKeySuffix)
		if prefix == "" {
			continue
		}
		skEntry, ok := byVar[prefix+sigv4SecretKeySuffix]
		if !ok || skEntry == nil {
			continue
		}
		pairs[akEntry.placeholder] = &sigv4Pair{
			prefix:       prefix,
			accessKey:    akEntry,
			secretKey:    skEntry,
			sessionToken: byVar[prefix+sigv4SessionTokenSuffix],
		}
	}
	return pairs
}

// parseSigV4Authorization parses an AWS SigV4 Authorization header value.
func parseSigV4Authorization(raw string) (sigv4Auth, bool) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, sigv4Algorithm+" ") {
		return sigv4Auth{}, false
	}
	rest := strings.TrimSpace(trimmed[len(sigv4Algorithm)+1:])
	if rest == "" {
		return sigv4Auth{}, false
	}
	var cred, signedRaw, sig string
	for _, part := range strings.Split(rest, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return sigv4Auth{}, false
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Credential":
			if cred != "" {
				return sigv4Auth{}, false
			}
			cred = v
		case "SignedHeaders":
			if signedRaw != "" {
				return sigv4Auth{}, false
			}
			signedRaw = v
		case "Signature":
			if sig != "" {
				return sigv4Auth{}, false
			}
			sig = v
		default:
			return sigv4Auth{}, false
		}
	}
	if cred == "" || signedRaw == "" || sig == "" {
		return sigv4Auth{}, false
	}
	credParts := strings.Split(cred, "/")
	if len(credParts) != 5 {
		return sigv4Auth{}, false
	}
	akid, date, region, service, term := credParts[0], credParts[1], credParts[2], credParts[3], credParts[4]
	if akid == "" || len(date) != 8 || region == "" || service == "" || term != sigv4Terminator {
		return sigv4Auth{}, false
	}
	for i := 0; i < 8; i++ {
		if date[i] < '0' || date[i] > '9' {
			return sigv4Auth{}, false
		}
	}
	var signed []string
	for _, h := range strings.Split(signedRaw, ";") {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return sigv4Auth{}, false
		}
		signed = append(signed, h)
	}
	if len(signed) == 0 {
		return sigv4Auth{}, false
	}
	return sigv4Auth{
		accessKeyID:   akid,
		date:          date,
		region:        region,
		service:       service,
		signedHeaders: signed,
		signature:     sig,
	}, true
}

// parseSigV4VariantCredentials extracts all access key IDs from non-standard
// AWS4 Authorization header algorithms (for example SigV4a
// AWS4-ECDSA-P256-SHA256). Standard AWS4-HMAC-SHA256 headers return nil.
// Every Credential field is scanned so malformed or unrelated leading fields
// cannot hide a managed placeholder.
func parseSigV4VariantCredentials(authHeader string) []string {
	trimmed := strings.TrimSpace(authHeader)
	if trimmed == "" {
		return nil
	}
	algo, rest, hasRest := strings.Cut(trimmed, " ")
	if !strings.HasPrefix(strings.ToUpper(algo), "AWS4-") {
		return nil
	}
	if strings.EqualFold(algo, sigv4Algorithm) || !hasRest {
		return nil
	}
	var akids []string
	for _, part := range strings.Split(rest, ",") {
		k, v, found := strings.Cut(strings.TrimSpace(part), "=")
		if !found || !strings.EqualFold(strings.TrimSpace(k), "Credential") {
			continue
		}
		cred := strings.TrimSpace(v)
		akid, _, hasSlash := strings.Cut(cred, "/")
		akid = strings.TrimSpace(akid)
		if !hasSlash || akid == "" {
			continue
		}
		akids = append(akids, akid)
	}
	return akids
}

// parseSigV4VariantCredential returns the first access key ID from a
// non-standard AWS4 Authorization header, if any.
func parseSigV4VariantCredential(authHeader string) (akid string, ok bool) {
	akids := parseSigV4VariantCredentials(authHeader)
	if len(akids) == 0 {
		return "", false
	}
	return akids[0], true
}

// findMalformedSigV4Pair reports a managed SigV4 pair when an AWS4-*
// Authorization header (including lowercase aws4-hmac-sha256 or malformed
// AWS4-HMAC-SHA256 headers) references one of its access key placeholders.
func findMalformedSigV4Pair(authHeader string, pairs map[string]*sigv4Pair) *sigv4Pair {
	trimmed := strings.TrimSpace(authHeader)
	if !strings.HasPrefix(strings.ToUpper(trimmed), "AWS4-") {
		return nil
	}
	var matched *sigv4Pair
	for akPlaceholder, pair := range pairs {
		if akPlaceholder != "" && strings.Contains(trimmed, akPlaceholder) {
			if matched == nil || pair.prefix < matched.prefix {
				matched = pair
			}
		}
	}
	return matched
}

// parseSigV4PresignedCredentials extracts all access key IDs from
// X-Amz-Credential query parameters on presigned SigV4 URLs so malformed or
// unrelated leading parameters cannot hide a managed placeholder.
func parseSigV4PresignedCredentials(rawQuery string) []string {
	if rawQuery == "" {
		return nil
	}
	var akids []string
	for _, part := range strings.Split(rawQuery, "&") {
		if part == "" {
			continue
		}
		rawK, rawV, _ := strings.Cut(part, "=")
		key, err := url.QueryUnescape(rawK)
		if err != nil {
			key = rawK
		}
		if !strings.EqualFold(key, "X-Amz-Credential") {
			continue
		}
		val, err := url.QueryUnescape(rawV)
		if err != nil {
			val = rawV
		}
		akid, _, hasSlash := strings.Cut(val, "/")
		akid = strings.TrimSpace(akid)
		if !hasSlash || akid == "" {
			continue
		}
		akids = append(akids, akid)
	}
	return akids
}

// parseSigV4PresignedCredential returns the first access key ID from an
// X-Amz-Credential query parameter, if any.
func parseSigV4PresignedCredential(rawQuery string) (akid string, ok bool) {
	akids := parseSigV4PresignedCredentials(rawQuery)
	if len(akids) == 0 {
		return "", false
	}
	return akids[0], true
}

// hasSigV4BodyChecksumHeader reports whether the request carries a body
// checksum header that would become stale after placeholder substitution.
func hasSigV4BodyChecksumHeader(h http.Header) bool {
	if strings.TrimSpace(h.Get("Content-MD5")) != "" {
		return true
	}
	for key, vals := range h {
		if !strings.HasPrefix(strings.ToLower(key), "x-amz-checksum-") {
			continue
		}
		for _, val := range vals {
			if strings.TrimSpace(val) != "" {
				return true
			}
		}
	}
	return false
}

// isUnsupportedSigV4Payload reports whether the request uses AWS streaming /
// aws-chunked payload signing, which the buffered proxy fails closed on.
func isUnsupportedSigV4Payload(h http.Header) (string, bool) {
	if sha := strings.TrimSpace(h.Get("X-Amz-Content-Sha256")); strings.HasPrefix(strings.ToUpper(sha), "STREAMING-") {
		return sigv4UnsupportedReason, true
	}
	for _, val := range h.Values("Content-Encoding") {
		for _, tok := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "aws-chunked") {
				return sigv4UnsupportedReason, true
			}
		}
	}
	return "", false
}

// resignSigV4 recomputes the AWS4-HMAC-SHA256 Authorization header on outReq
// using the real credentials in pair over the final forwarded request metadata
// and buffered body.
func resignSigV4(outReq *http.Request, body []byte, parsed sigv4Auth, pair *sigv4Pair) error {
	if outReq == nil || outReq.URL == nil || pair == nil || pair.accessKey == nil || pair.secretKey == nil {
		return errors.New("invalid SigV4 request state")
	}
	amzDate, err := sigv4RequestTimestamp(outReq.Header)
	if err != nil {
		return err
	}
	if amzDate[:8] != parsed.date {
		return errors.New("SigV4 request timestamp does not match credential scope date")
	}

	payloadHash := sigv4PayloadHash(outReq.Header, body)
	if outReq.Header.Get("X-Amz-Content-Sha256") != "" {
		outReq.Header.Set("X-Amz-Content-Sha256", payloadHash)
	}

	canonicalURI := canonicalSigV4URI(outReq.URL, parsed.service)
	canonicalQuery := canonicalSigV4Query(outReq.URL.RawQuery)
	canonicalHeaders, signedHeadersStr := canonicalSigV4Headers(outReq, parsed.signedHeaders, pair.sessionToken != nil)

	canonicalRequest := strings.Join([]string{
		outReq.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeadersStr,
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonicalRequest))
	scope := parsed.date + "/" + parsed.region + "/" + parsed.service + "/" + sigv4Terminator
	stringToSign := strings.Join([]string{
		sigv4Algorithm,
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	signingKey := sigv4SigningKey(pair.secretKey.value, parsed.date, parsed.region, parsed.service)
	sig := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	authVal := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigv4Algorithm, pair.accessKey.value, scope, signedHeadersStr, sig)
	outReq.Header.Set("Authorization", authVal)
	return nil
}

func sigv4RequestTimestamp(h http.Header) (string, error) {
	if amzDate := strings.TrimSpace(h.Get("X-Amz-Date")); amzDate != "" {
		if len(amzDate) != 16 || amzDate[8] != 'T' || amzDate[15] != 'Z' {
			return "", errors.New("malformed X-Amz-Date header")
		}
		for i := 0; i < 16; i++ {
			if i == 8 || i == 15 {
				continue
			}
			if amzDate[i] < '0' || amzDate[i] > '9' {
				return "", errors.New("malformed X-Amz-Date header")
			}
		}
		return amzDate, nil
	}
	if dateHdr := strings.TrimSpace(h.Get("Date")); dateHdr != "" {
		t, err := http.ParseTime(dateHdr)
		if err != nil {
			return "", errors.New("malformed Date header")
		}
		return t.UTC().Format("20060102T150405Z"), nil
	}
	return "", errors.New("missing X-Amz-Date or Date header")
}

func sigv4PayloadHash(h http.Header, body []byte) string {
	if strings.TrimSpace(h.Get("X-Amz-Content-Sha256")) == "UNSIGNED-PAYLOAD" {
		return "UNSIGNED-PAYLOAD"
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func sigv4SigningKey(secretKey, date, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), date)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, sigv4Terminator)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

// isS3FamilyService reports whether service uses S3-family canonical URI
// encoding (single-encoded path segments without '.'/'..'/'//' normalization).
func isS3FamilyService(service string) bool {
	switch strings.ToLower(service) {
	case "s3", "s3express", "s3-outposts", "s3-object-lambda":
		return true
	default:
		return false
	}
}

// canonicalSigV4URI computes the AWS SigV4 canonical URI from u.
// For S3-family services, path segments are single-encoded without collapsing
// '.'/'..'/'//'. For all other AWS services, the wire path is normalized
// (collapsing '//' and resolving '.'/'..') and URI-encoded per the AWS SigV4
// specification.
func canonicalSigV4URI(u *url.URL, service string) string {
	rawPath := u.RawPath
	if rawPath == "" {
		rawPath = u.EscapedPath()
	}
	if rawPath == "" {
		return "/"
	}
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}
	if isS3FamilyService(service) {
		return encodeS3CanonicalPath(rawPath)
	}
	normalized := normalizeSigV4Path(rawPath)
	return awsURIEncode(normalized, false)
}

func encodeS3CanonicalPath(rawPath string) string {
	var b strings.Builder
	b.Grow(len(rawPath) + 8)
	for i := 0; i < len(rawPath); i++ {
		c := rawPath[i]
		if c == '%' && i+2 < len(rawPath) && isHexByte(rawPath[i+1]) && isHexByte(rawPath[i+2]) {
			b.WriteByte('%')
			b.WriteByte(toUpperHex(rawPath[i+1]))
			b.WriteByte(toUpperHex(rawPath[i+2]))
			i += 2
			continue
		}
		if c == '/' || isAWSUnreserved(c) {
			b.WriteByte(c)
			continue
		}
		writePercentHex(&b, c)
	}
	return b.String()
}

// normalizeSigV4Path resolves '.' and '..' segments and collapses repeated '/'
// while preserving a trailing slash when the original path ended with '/',
// '/.', or '/..'.
func normalizeSigV4Path(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	trailingSlash := strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..")
	parts := strings.Split(p, "/")
	stack := make([]string, 0, len(parts))
	for _, seg := range parts {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		default:
			stack = append(stack, seg)
		}
	}
	if len(stack) == 0 {
		return "/"
	}
	out := "/" + strings.Join(stack, "/")
	if trailingSlash && !strings.HasSuffix(out, "/") {
		out += "/"
	}
	return out
}

func canonicalSigV4Query(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	type kv struct {
		k string
		v string
	}
	rawParts := strings.Split(rawQuery, "&")
	pairs := make([]kv, 0, len(rawParts))
	for _, part := range rawParts {
		if part == "" {
			continue
		}
		rawK, rawV, _ := strings.Cut(part, "=")
		decK, errK := url.PathUnescape(rawK)
		if errK != nil {
			decK = rawK
		}
		decV, errV := url.PathUnescape(rawV)
		if errV != nil {
			decV = rawV
		}
		pairs = append(pairs, kv{
			k: awsURIEncode(decK, true),
			v: awsURIEncode(decV, true),
		})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

func canonicalSigV4Headers(outReq *http.Request, requestedSigned []string, hasSessionToken bool) (string, string) {
	headerMap := make(map[string][]string, len(outReq.Header)+1)
	for k, vals := range outReq.Header {
		lk := strings.ToLower(k)
		headerMap[lk] = append(headerMap[lk], vals...)
	}

	include := make(map[string]struct{}, len(requestedSigned)+3)
	for _, h := range requestedSigned {
		lh := strings.ToLower(strings.TrimSpace(h))
		if lh == "" || lh == "authorization" {
			continue
		}
		if lh == "host" {
			include["host"] = struct{}{}
			continue
		}
		if _, present := headerMap[lh]; present {
			include[lh] = struct{}{}
		}
	}
	include["host"] = struct{}{}
	if _, ok := headerMap["x-amz-date"]; ok {
		include["x-amz-date"] = struct{}{}
	} else if _, ok := headerMap["date"]; ok {
		include["date"] = struct{}{}
	}
	if hasSessionToken {
		if _, ok := headerMap["x-amz-security-token"]; ok {
			include["x-amz-security-token"] = struct{}{}
		}
	}

	names := make([]string, 0, len(include))
	for name := range include {
		names = append(names, name)
	}
	sort.Strings(names)

	var canon strings.Builder
	for _, name := range names {
		canon.WriteString(name)
		canon.WriteByte(':')
		if name == "host" {
			canon.WriteString(sigv4TrimAll(outReq.Host))
		} else {
			vals := headerMap[name]
			for i, v := range vals {
				if i > 0 {
					canon.WriteByte(',')
				}
				canon.WriteString(sigv4TrimAll(v))
			}
		}
		canon.WriteByte('\n')
	}
	return canon.String(), strings.Join(names, ";")
}

// sigv4TrimAll removes leading/trailing ASCII whitespace and collapses internal
// runs of spaces/tabs into a single space per AWS SigV4 Trimall rules.
func sigv4TrimAll(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	inSpace := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(c)
	}
	return b.String()
}

func awsURIEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isAWSUnreserved(c) || (!encodeSlash && c == '/') {
			b.WriteByte(c)
			continue
		}
		writePercentHex(&b, c)
	}
	return b.String()
}

func isAWSUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func toUpperHex(c byte) byte {
	if c >= 'a' && c <= 'f' {
		return c - ('a' - 'A')
	}
	return c
}

func writePercentHex(b *strings.Builder, c byte) {
	const hexDigits = "0123456789ABCDEF"
	b.WriteByte('%')
	b.WriteByte(hexDigits[c>>4])
	b.WriteByte(hexDigits[c&0x0F])
}
