package broker

import (
	"bytes"
	"io"
	"net/url"
	"strings"
	"testing"
)

func FuzzCleanAndUnsafePath(f *testing.F) {
	for _, seed := range []string{
		"/",
		"/v1/models",
		"/v1/models/",
		"/a/../b",
		"/v1//models",
		"/v1\\admin",
		"/v1;admin",
		"/%2e%2e/admin",
		"/a%25b",
		"/a/%2f/b",
		"",
		"plain",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1<<16 {
			t.Skip()
		}
		cleaned := cleanRequestPath(raw)
		if cleaned == "" || cleaned[0] != '/' {
			t.Fatalf("cleanRequestPath(%q) = %q, want leading slash", raw, cleaned)
		}
		unsafe := decodedPathUnsafe(raw)
		if requestPathUnsafe(&url.URL{Path: raw}) != unsafe {
			t.Fatalf("requestPathUnsafe(%q) disagrees with decodedPathUnsafe", raw)
		}
		if strings.ContainsAny(raw, `\;`) && !unsafe {
			t.Fatalf("decodedPathUnsafe(%q) = false for backslash or semicolon", raw)
		}
		for _, segment := range strings.Split(raw, "/") {
			if segment == ".." && !unsafe {
				t.Fatalf("decodedPathUnsafe(%q) = false for traversal segment", raw)
			}
		}
	})
}

func FuzzNormalizeAuthority(f *testing.F) {
	for _, seed := range []string{
		"example.com",
		"example.com:443",
		"EXAMPLE.com.",
		"[::1]:8443",
		"[2001:db8::1]",
		"localhost:80",
		"127.0.0.1:8080",
		"bad:port:extra",
		":443",
		"",
		" user@host ",
		"host:",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1<<12 {
			t.Skip()
		}
		for _, scheme := range []string{"http", "https"} {
			host, port, ok := normalizeAuthority(scheme, raw)
			if !ok {
				if authorityMatches(scheme, raw, raw) {
					t.Fatalf("authorityMatches true for unparsable authority %q", raw)
				}
				continue
			}
			if host == "" || port == "" {
				t.Fatalf("normalizeAuthority(%q, %q) returned empty host/port: %q %q", scheme, raw, host, port)
			}
			if host != strings.ToLower(host) {
				t.Fatalf("normalizeAuthority(%q, %q) host not lowercased: %q", scheme, raw, host)
			}
			if !authorityMatches(scheme, raw, raw) {
				t.Fatalf("authorityMatches(%q, %q, %q) = false, want true", scheme, raw, raw)
			}
			if got := formatUpstreamHost(scheme, raw); got == "" {
				t.Fatalf("formatUpstreamHost(%q, %q) returned empty host", scheme, raw)
			}
		}
		_ = normalizeTargetHost(raw)
	})
}

type fuzzChunkReader struct {
	data []byte
	step int
	pos  int
}

func (r *fuzzChunkReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := r.step
	if n <= 0 {
		n = 1
	}
	if n > len(p) {
		n = len(p)
	}
	if rem := len(r.data) - r.pos; n > rem {
		n = rem
	}
	copy(p, r.data[r.pos:r.pos+n])
	r.pos += n
	return n, nil
}

func FuzzOverlapScrubReader(f *testing.F) {
	const secret = "fuzz-secret-token-1234567890"
	for _, seed := range []string{
		"prefix-" + secret + "-suffix",
		"prefix-" + secret[:7] + "|" + secret[7:] + "-suffix",
		strings.Repeat("a", 200) + secret,
		secret,
		"",
		"suffix-only",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 1<<13 {
			t.Skip()
		}
		patterns := []string{secret, "another-secret-pattern"}
		payload := []byte(s + secret + s)
		src := &fuzzChunkReader{data: payload, step: len(s)%11 + 1}
		reports := 0
		r := newPatternScrubReader(src, patterns, newScrubReplacer(patterns), func() {
			reports++
		})
		out, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if bytes.Contains(out, []byte(secret)) {
			t.Fatalf("scrubbed output leaked secret token: %q", out)
		}
		if !bytes.Contains(out, []byte(redactedMarker)) {
			t.Fatalf("scrubbed output missing redaction marker: %q", out)
		}
		if reports != 1 {
			t.Fatalf("onRedact calls = %d, want 1", reports)
		}
	})
}

func FuzzParseSigV4Authorization(f *testing.F) {
	for _, seed := range []string{
		"AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-date, Signature=fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024",
		"AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE/20240101/eu-west-1/execute-api/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef",
		"AWS4-ECDSA-P256-SHA256 Credential=AKIAEXAMPLE/20240101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef",
		"AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20240101/us-east-1/s3, SignedHeaders=host, Signature=deadbeef",
		"AWS4-HMAC-SHA256",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1<<14 {
			t.Skip()
		}
		auth, ok := parseSigV4Authorization(raw)
		if !ok {
			return
		}
		if auth.accessKeyID == "" || len(auth.date) != 8 || auth.region == "" ||
			auth.service == "" || auth.signature == "" || len(auth.signedHeaders) == 0 {
			t.Fatalf("accepted incomplete SigV4 authorization for %q: %+v", raw, auth)
		}
		for i := 0; i < len(auth.date); i++ {
			if auth.date[i] < '0' || auth.date[i] > '9' {
				t.Fatalf("accepted non-digit SigV4 date %q", auth.date)
			}
		}
		for _, header := range auth.signedHeaders {
			if header == "" || header != strings.ToLower(header) {
				t.Fatalf("accepted unnormalized signed header %q", header)
			}
		}
	})
}
