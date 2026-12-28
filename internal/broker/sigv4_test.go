package broker

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

// TestSigV4OfficialTestVectors validates resignSigV4 against published AWS
// Signature Version 4 Test Suite and AWS S3/IAM documentation vectors.
func TestSigV4OfficialTestVectors(t *testing.T) {
	t.Parallel()
	suitePair := &sigv4Pair{
		prefix:    "AWS",
		accessKey: &secretEntry{varName: "AWS_ACCESS_KEY_ID", value: "AKIDEXAMPLE"},
		secretKey: &secretEntry{varName: "AWS_SECRET_ACCESS_KEY", value: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"},
	}
	docsPair := &sigv4Pair{
		prefix:    "AWS",
		accessKey: &secretEntry{varName: "AWS_ACCESS_KEY_ID", value: "AKIAIOSFODNN7EXAMPLE"},
		secretKey: &secretEntry{varName: "AWS_SECRET_ACCESS_KEY", value: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
	}

	cases := []struct {
		name          string
		pair          *sigv4Pair
		method        string
		rawURL        string
		host          string
		headers       http.Header
		body          string
		date          string
		region        string
		service       string
		signedHeaders []string
		wantAuth      string
	}{
		{
			name:          "aws-suite-get-vanilla",
			pair:          suitePair,
			method:        http.MethodGet,
			rawURL:        "https://example.amazonaws.com/",
			host:          "example.amazonaws.com",
			headers:       http.Header{"X-Amz-Date": {"20150830T123600Z"}},
			date:          "20150830",
			region:        "us-east-1",
			service:       "service",
			signedHeaders: []string{"host", "x-amz-date"},
			wantAuth:      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
		},
		{
			name:          "aws-suite-get-vanilla-query-order-key-case",
			pair:          suitePair,
			method:        http.MethodGet,
			rawURL:        "https://example.amazonaws.com/?Param2=value2&Param1=value1",
			host:          "example.amazonaws.com",
			headers:       http.Header{"X-Amz-Date": {"20150830T123600Z"}},
			date:          "20150830",
			region:        "us-east-1",
			service:       "service",
			signedHeaders: []string{"host", "x-amz-date"},
			wantAuth:      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
		},
		{
			name:          "aws-suite-get-vanilla-empty-query-key",
			pair:          suitePair,
			method:        http.MethodGet,
			rawURL:        "https://example.amazonaws.com/?Param1=value1",
			host:          "example.amazonaws.com",
			headers:       http.Header{"X-Amz-Date": {"20150830T123600Z"}},
			date:          "20150830",
			region:        "us-east-1",
			service:       "service",
			signedHeaders: []string{"host", "x-amz-date"},
			wantAuth:      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb",
		},
		{
			name:          "aws-suite-get-relative-normalized",
			pair:          suitePair,
			method:        http.MethodGet,
			rawURL:        "https://example.amazonaws.com/example1/example2/../..",
			host:          "example.amazonaws.com",
			headers:       http.Header{"X-Amz-Date": {"20150830T123600Z"}},
			date:          "20150830",
			region:        "us-east-1",
			service:       "service",
			signedHeaders: []string{"host", "x-amz-date"},
			wantAuth:      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
		},
		{
			name:   "aws-docs-s3-get-object",
			pair:   docsPair,
			method: http.MethodGet,
			rawURL: "https://examplebucket.s3.amazonaws.com/test.txt",
			host:   "examplebucket.s3.amazonaws.com",
			headers: http.Header{
				"Range":                {"bytes=0-9"},
				"X-Amz-Content-Sha256": {"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
				"X-Amz-Date":           {"20130524T000000Z"},
			},
			date:          "20130524",
			region:        "us-east-1",
			service:       "s3",
			signedHeaders: []string{"host", "range", "x-amz-content-sha256", "x-amz-date"},
			wantAuth:      "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
		},
		{
			name:   "aws-docs-s3-put-object-special-char",
			pair:   docsPair,
			method: http.MethodPut,
			rawURL: "https://examplebucket.s3.amazonaws.com/test$file.text",
			host:   "examplebucket.s3.amazonaws.com",
			headers: http.Header{
				"Date":                 {"Fri, 24 May 2013 00:00:00 GMT"},
				"X-Amz-Content-Sha256": {"44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"},
				"X-Amz-Date":           {"20130524T000000Z"},
				"X-Amz-Storage-Class":  {"REDUCED_REDUNDANCY"},
			},
			body:          "Welcome to Amazon S3.",
			date:          "20130524",
			region:        "us-east-1",
			service:       "s3",
			signedHeaders: []string{"date", "host", "x-amz-content-sha256", "x-amz-date", "x-amz-storage-class"},
			wantAuth:      "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
		},
		{
			name:   "aws-docs-iam-list-users",
			pair:   suitePair,
			method: http.MethodGet,
			rawURL: "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
			host:   "iam.amazonaws.com",
			headers: http.Header{
				"Content-Type": {"application/x-www-form-urlencoded; charset=utf-8"},
				"X-Amz-Date":   {"20150830T123600Z"},
			},
			date:          "20150830",
			region:        "us-east-1",
			service:       "iam",
			signedHeaders: []string{"content-type", "host", "x-amz-date"},
			wantAuth:      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(tc.rawURL)
			if err != nil {
				t.Fatal(err)
			}
			req := &http.Request{
				Method: tc.method,
				URL:    u,
				Host:   tc.host,
				Header: tc.headers.Clone(),
			}
			parsed := sigv4Auth{
				accessKeyID:   "AKIAWH00000000000000",
				date:          tc.date,
				region:        tc.region,
				service:       tc.service,
				signedHeaders: tc.signedHeaders,
				signature:     strings.Repeat("0", 64),
			}
			if err := resignSigV4(req, []byte(tc.body), parsed, tc.pair); err != nil {
				t.Fatalf("resignSigV4: %v", err)
			}
			if got := req.Header.Get("Authorization"); got != tc.wantAuth {
				t.Fatalf("Authorization =\n  %s\nwant:\n  %s", got, tc.wantAuth)
			}
		})
	}
}

func TestCanonicalSigV4URIS3VsNonS3(t *testing.T) {
	t.Parallel()
	// Bedrock / non-S3 double-encodes wire %3A -> %253A and normalizes '..'.
	bedrockURL, _ := url.Parse("https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-v2%3A0/invoke")
	if got := canonicalSigV4URI(bedrockURL, "bedrock"); got != "/model/anthropic.claude-v2%253A0/invoke" {
		t.Fatalf("bedrock canonical URI = %q, want double-encoded", got)
	}

	// S3 single-encodes without double-encoding %20 or %2F and without collapsing '..'.
	s3URL, _ := url.Parse("https://mybucket.s3.us-east-1.amazonaws.com/folder/my%20file%2Fname+1.txt")
	if got := canonicalSigV4URI(s3URL, "s3"); got != "/folder/my%20file%2Fname%2B1.txt" {
		t.Fatalf("s3 canonical URI = %q, want /folder/my%%20file%%2Fname%%2B1.txt", got)
	}
}

func TestCanonicalSigV4URIS3FamilyServices(t *testing.T) {
	t.Parallel()
	u, err := url.Parse("https://bucket.example.amazonaws.com/folder/a%3Ab/../c")
	if err != nil {
		t.Fatal(err)
	}
	const want = "/folder/a%3Ab/../c"
	for _, service := range []string{"s3", "s3express", "s3-outposts", "s3-object-lambda", "S3-Object-Lambda"} {
		if got := canonicalSigV4URI(u, service); got != want {
			t.Fatalf("canonicalSigV4URI(service=%q) = %q, want %q", service, got, want)
		}
	}
	if got := canonicalSigV4URI(u, "bedrock"); got != "/folder/c" {
		t.Fatalf("bedrock canonical URI = %q, want normalized /folder/c", got)
	}
}

func TestCanonicalSigV4QueryPreservesLiteralPlus(t *testing.T) {
	t.Parallel()
	got := canonicalSigV4Query("x=a+b&y=c%20d&z=e%2Bf")
	const want = "x=a%2Bb&y=c%20d&z=e%2Bf"
	if got != want {
		t.Fatalf("canonicalSigV4Query = %q, want %q", got, want)
	}
}

func TestSigV4UnsupportedDetectors(t *testing.T) {
	t.Parallel()
	const akid = "AKIAWH1234567890ABCD"
	const scope = "/20261227/us-east-1/s3/aws4_request"
	const sig = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	for _, hdr := range []string{
		"AWS4-ECDSA-P256-SHA256 Credential=" + akid + scope + ", SignedHeaders=host;x-amz-date, Signature=" + sig,
		"aws4-ecdsa-p256-sha256 Credential=" + akid + scope + ", SignedHeaders=host, Signature=" + sig,
	} {
		got, ok := parseSigV4VariantCredential(hdr)
		if !ok || got != akid {
			t.Fatal("parseSigV4VariantCredential did not extract access key ID")
		}
	}
	if _, ok := parseSigV4VariantCredential("AWS4-HMAC-SHA256 Credential=" + akid + scope + ", SignedHeaders=host, Signature=" + sig); ok {
		t.Fatal("standard AWS4-HMAC-SHA256 header unexpectedly treated as variant")
	}
	if _, ok := parseSigV4VariantCredential("Bearer token"); ok {
		t.Fatal("Bearer header unexpectedly treated as SigV4 variant")
	}

	presigned := "X-Amz-Algorithm=AWS4-HMAC-SHA256&x-amz-credential=" + url.QueryEscape(akid+scope) + "&X-Amz-Signature=" + sig
	if got, ok := parseSigV4PresignedCredential(presigned); !ok || got != akid {
		t.Fatal("parseSigV4PresignedCredential did not extract access key ID")
	}
	if _, ok := parseSigV4PresignedCredential("foo=bar"); ok {
		t.Fatal("unrelated query unexpectedly treated as presigned SigV4")
	}

	for _, kv := range [][2]string{
		{"Content-MD5", "AQIDBA=="},
		{"X-Amz-Checksum-Crc32", "AQIDBA=="},
		{"x-amz-checksum-sha256", "abc"},
	} {
		h := make(http.Header)
		h.Set(kv[0], kv[1])
		if !hasSigV4BodyChecksumHeader(h) {
			t.Fatal("expected checksum header to be detected")
		}
	}
	for _, h := range []http.Header{
		nil,
		{},
		{"Content-Md5": {"  "}},
		{"X-Amz-Checksum-Crc32": {""}},
		{"X-Other": {"abc"}},
	} {
		if hasSigV4BodyChecksumHeader(h) {
			t.Fatal("unexpected checksum header detection")
		}
	}
}

func TestSigV4ParseAndUnsupportedStreaming(t *testing.T) {
	t.Parallel()
	auth, ok := parseSigV4Authorization("AWS4-HMAC-SHA256 Credential=AKIAWH1234567890ABCD/20261227/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + strings.Repeat("a", 64))
	if !ok || auth.accessKeyID != "AKIAWH1234567890ABCD" || auth.service != "s3" || auth.region != "us-east-1" || len(auth.signedHeaders) != 3 {
		t.Fatalf("unexpected parse result: ok=%v auth=%+v", ok, auth)
	}
	if _, ok := parseSigV4Authorization("Bearer sk-test"); ok {
		t.Fatal("Bearer header unexpectedly parsed as SigV4")
	}

	for _, hdr := range []http.Header{
		{"X-Amz-Content-Sha256": {"STREAMING-AWS4-HMAC-SHA256-PAYLOAD"}},
		{"X-Amz-Content-Sha256": {"STREAMING-UNSIGNED-PAYLOAD-TRAILER"}},
		{"Content-Encoding": {"aws-chunked"}},
		{"Content-Encoding": {"gzip, aws-chunked"}},
	} {
		if _, unsupported := isUnsupportedSigV4Payload(hdr); !unsupported {
			t.Fatalf("expected streaming/chunked header %v to be rejected", hdr)
		}
	}
	if _, unsupported := isUnsupportedSigV4Payload(http.Header{"X-Amz-Content-Sha256": {"UNSIGNED-PAYLOAD"}}); unsupported {
		t.Fatal("UNSIGNED-PAYLOAD should be supported")
	}
}

func TestBrokerSigV4EndToEnd(t *testing.T) {
	t.Parallel()
	const (
		realAKID  = "AKIAIOSFODNN7EXAMPLE"
		realSec   = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		realToken = "IQoJb3JpZ2luX2V4YW1wbGVfdG9rZW5fMTIzNDU2Nzg5MA=="
	)
	realPair := &sigv4Pair{
		prefix:       "AWS",
		accessKey:    &secretEntry{varName: "AWS_ACCESS_KEY_ID", value: realAKID},
		secretKey:    &secretEntry{varName: "AWS_SECRET_ACCESS_KEY", value: realSec},
		sessionToken: &secretEntry{varName: "AWS_SESSION_TOKEN", value: realToken},
	}

	var upstreamHits int
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		body, _ := io.ReadAll(r.Body)
		parsed, ok := parseSigV4Authorization(r.Header.Get("Authorization"))
		if !ok {
			http.Error(w, "missing sigv4 auth", http.StatusForbidden)
			return
		}
		if parsed.accessKeyID != realAKID {
			http.Error(w, "wrong access key id", http.StatusForbidden)
			return
		}
		// Recompute expected real signature and verify byte-for-byte.
		verifyReq := r.Clone(r.Context())
		if err := resignSigV4(verifyReq, body, parsed, realPair); err != nil {
			http.Error(w, "verify failed", http.StatusForbidden)
			return
		}
		if got, want := r.Header.Get("Authorization"), verifyReq.Header.Get("Authorization"); got != want {
			http.Error(w, "SignatureDoesNotMatch", http.StatusForbidden)
			return
		}
		// Echo credentials in body to verify response scrubbing.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok:" + realAKID + ":" + realSec + ":" + realToken + ":" + string(body)))
	}))
	defer upstream.Close()

	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	upHost := upURL.Hostname()
	upPool := x509.NewCertPool()
	upPool.AddCert(upstream.Certificate())

	b, err := Start(Options{
		Secrets: []Secret{
			{VarName: "AWS_ACCESS_KEY_ID", Value: realAKID, AllowHosts: []string{upHost}},
			{VarName: "AWS_SECRET_ACCESS_KEY", Value: realSec, AllowHosts: []string{upHost}, AllowMethods: []string{"GET", "POST", "PUT"}},
			{VarName: "AWS_SESSION_TOKEN", Value: realToken, AllowHosts: []string{upHost}},
			{VarName: "R2_ACCESS_KEY_ID", Value: realAKID, AllowHosts: []string{upHost}},
			{VarName: "R2_SECRET_ACCESS_KEY", Value: realSec, AllowHosts: []string{upHost}},
		},
		UpstreamTLSConfig: &tls.Config{RootCAs: upPool},
	})
	if err != nil {
		t.Fatalf("broker.Start: %v", err)
	}
	defer func() { _ = b.Close() }()

	env := b.ChildEnv()
	if env["AWS_EC2_METADATA_DISABLED"] != "true" {
		t.Fatalf("AWS_EC2_METADATA_DISABLED = %q, want true", env["AWS_EC2_METADATA_DISABLED"])
	}
	phAKID := env["AWS_ACCESS_KEY_ID"]
	phSec := env["AWS_SECRET_ACCESS_KEY"]
	phTok := env["AWS_SESSION_TOKEN"]
	if !strings.HasPrefix(phAKID, "ASIAWH") || len(phAKID) != 20 {
		t.Fatalf("STS AWS_ACCESS_KEY_ID placeholder = %q, want 20-char ASIAWH...", phAKID)
	}
	r2AKID := env["R2_ACCESS_KEY_ID"]
	if !strings.HasPrefix(r2AKID, "AKIAWH") || len(r2AKID) != 20 {
		t.Fatalf("R2_ACCESS_KEY_ID placeholder = %q, want 20-char AKIAWH...", r2AKID)
	}

	caPEM, err := os.ReadFile(b.CABundlePath())
	if err != nil {
		t.Fatal(err)
	}
	clientPool := x509.NewCertPool()
	clientPool.AppendCertsFromPEM(caPEM)
	proxyURL, _ := url.Parse(b.ProxyURL())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: clientPool},
		},
	}

	signAsChild := func(req *http.Request, body []byte, akid, sec, tok, service string) {
		req.Header.Set("X-Amz-Date", "20261227T010203Z")
		signed := []string{"host", "x-amz-date"}
		if tok != "" {
			req.Header.Set("X-Amz-Security-Token", tok)
			signed = append(signed, "x-amz-security-token")
		}
		if req.Header.Get("X-Amz-Content-Sha256") != "" {
			signed = append(signed, "x-amz-content-sha256")
		}
		req.Host = req.URL.Host
		childPair := &sigv4Pair{
			accessKey:    &secretEntry{value: akid},
			secretKey:    &secretEntry{value: sec},
			sessionToken: nil,
		}
		if tok != "" {
			childPair.sessionToken = &secretEntry{value: tok}
		}
		if err := resignSigV4(req, body, sigv4Auth{
			accessKeyID:   akid,
			date:          "20261227",
			region:        "us-east-1",
			service:       service,
			signedHeaders: signed,
		}, childPair); err != nil {
			t.Fatalf("child sign: %v", err)
		}
	}

	// 1. S3 PUT with UNSIGNED-PAYLOAD + STS session token -> re-signed & verified; response scrubbed.
	putBody := []byte("hello-s3")
	req, _ := http.NewRequest(http.MethodPut, upstream.URL+"/bucket/my%20key.txt?partNumber=1", strings.NewReader(string(putBody)))
	req.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
	signAsChild(req, putBody, phAKID, phSec, phTok, "s3")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("S3 PUT failed: %v", err)
	}
	respBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("S3 PUT status = %d, body=%q", resp.StatusCode, string(respBytes))
	}
	for _, secret := range []string{realAKID, realSec, realToken} {
		if strings.Contains(string(respBytes), secret) {
			t.Fatalf("response leaked real credential")
		}
	}

	// 2. Non-S3 Bedrock POST with R2/custom prefix -> re-signed & verified.
	postBody := []byte(`{"prompt":"hi"}`)
	req2, _ := http.NewRequest(http.MethodPost, upstream.URL+"/model/claude-v2%3A0/invoke", strings.NewReader(string(postBody)))
	req2.Header.Set("Content-Type", "application/json")
	signAsChild(req2, postBody, r2AKID, env["R2_SECRET_ACCESS_KEY"], "", "bedrock")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("Bedrock POST failed: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("Bedrock POST status = %d, want 200", resp2.StatusCode)
	}

	// 3. Policy on AWS_SECRET_ACCESS_KEY (DELETE not in allow_methods) blocks even though only AKID appeared in Authorization.
	hitsBefore := upstreamHits
	delReq, _ := http.NewRequest(http.MethodDelete, upstream.URL+"/bucket/obj", nil)
	signAsChild(delReq, nil, phAKID, phSec, phTok, "s3")
	delResp, err := client.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE failed: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed DELETE status = %d, want 403", delResp.StatusCode)
	}
	if upstreamHits != hitsBefore {
		t.Fatalf("disallowed DELETE dialed upstream")
	}

	// 4. Streaming chunked payload fails closed with 400 before dialing upstream.
	streamReq, _ := http.NewRequest(http.MethodPut, upstream.URL+"/bucket/stream", strings.NewReader("chunked"))
	signAsChild(streamReq, []byte("chunked"), phAKID, phSec, phTok, "s3")
	streamReq.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
	streamResp, err := client.Do(streamReq)
	if err != nil {
		t.Fatalf("streaming request error: %v", err)
	}
	streamBody, _ := io.ReadAll(streamResp.Body)
	_ = streamResp.Body.Close()
	if streamResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(streamBody), "withhold_broker_sigv4_unsupported") {
		t.Fatalf("streaming status = %d body=%q, want 400 withhold_broker_sigv4_unsupported", streamResp.StatusCode, string(streamBody))
	}
	if upstreamHits != hitsBefore {
		t.Fatalf("streaming request dialed upstream")
	}

	// 5. Duplicate/malformed leading Credential or X-Amz-Credential cannot bypass SigV4a / presigned 400 fail-closed guard.
	dupV4aReq, _ := http.NewRequest(http.MethodGet, upstream.URL+"/bucket/dup-v4a", nil)
	dupV4aReq.Header.Set("Authorization", "AWS4-ECDSA-P256-SHA256 Credential=malformed-no-slash, Credential="+phAKID+"/20260418/s3/aws4_request, SignedHeaders=host, Signature=deadbeef")
	dupV4aResp, err := client.Do(dupV4aReq)
	if err != nil {
		t.Fatalf("dup SigV4a request error: %v", err)
	}
	dupV4aBody, _ := io.ReadAll(dupV4aResp.Body)
	_ = dupV4aResp.Body.Close()
	if dupV4aResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(dupV4aBody), "withhold_broker_sigv4_unsupported") {
		t.Fatalf("dup SigV4a status = %d body=%q, want 400 withhold_broker_sigv4_unsupported", dupV4aResp.StatusCode, string(dupV4aBody))
	}

	dupPresignReq, _ := http.NewRequest(http.MethodGet, upstream.URL+"/bucket/dup-presign?X-Amz-Credential=bad&X-Amz-Credential="+phAKID+"%2F20260418%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=deadbeef", nil)
	dupPresignResp, err := client.Do(dupPresignReq)
	if err != nil {
		t.Fatalf("dup presigned request error: %v", err)
	}
	dupPresignBody, _ := io.ReadAll(dupPresignResp.Body)
	_ = dupPresignResp.Body.Close()
	if dupPresignResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(dupPresignBody), "withhold_broker_sigv4_unsupported") {
		t.Fatalf("dup presigned status = %d body=%q, want 400 withhold_broker_sigv4_unsupported", dupPresignResp.StatusCode, string(dupPresignBody))
	}
	if upstreamHits != hitsBefore {
		t.Fatalf("duplicate-credential unsupported SigV4 requests dialed upstream")
	}

	// 6. Lowercase or malformed AWS4-HMAC-SHA256 headers still enforce pair policy (403 on disallowed method) and fail closed (400 on allowed method).
	lowerDelReq, _ := http.NewRequest(http.MethodDelete, upstream.URL+"/bucket/lower-del", nil)
	lowerDelReq.Header.Set("Authorization", "aws4-hmac-sha256 Credential="+phAKID+"/20260418/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef")
	lowerDelResp, err := client.Do(lowerDelReq)
	if err != nil {
		t.Fatalf("lowercase SigV4 DELETE error: %v", err)
	}
	_ = lowerDelResp.Body.Close()
	if lowerDelResp.StatusCode != http.StatusForbidden {
		t.Fatalf("lowercase SigV4 disallowed DELETE status = %d, want 403", lowerDelResp.StatusCode)
	}

	lowerGetReq, _ := http.NewRequest(http.MethodGet, upstream.URL+"/bucket/lower-get", nil)
	lowerGetReq.Header.Set("Authorization", "aws4-hmac-sha256 Credential="+phAKID+"/20260418/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef")
	lowerGetResp, err := client.Do(lowerGetReq)
	if err != nil {
		t.Fatalf("lowercase SigV4 GET error: %v", err)
	}
	_ = lowerGetResp.Body.Close()
	if lowerGetResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("lowercase SigV4 GET status = %d, want 400", lowerGetResp.StatusCode)
	}

	if upstreamHits != hitsBefore {
		t.Fatalf("lowercase/malformed SigV4 requests dialed upstream")
	}
}
