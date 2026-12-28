package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cquark7/withhold/internal/policy"
)

func TestCleartextHTTPGuard(t *testing.T) {
	t.Parallel()
	const secretVal = "cleartext-guard-secret-value"
	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    "TOKEN",
			Value:      secretVal,
			AllowHosts: []string{"example.com"},
		}},
		TempRoot: t.TempDir(),
	})
	placeholder := b.Placeholders()["TOKEN"]

	dialed := blockUpstreamDials(t, b)
	req, err := http.NewRequest(http.MethodGet, "http://example.com/steal", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+placeholder)
	resp, err := newChildClient(t, b).Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body: %s)", resp.StatusCode, body)
	}
	var errBody struct {
		Error   string `json:"error"`
		Message string `json:"message"`
		VarName string `json:"var_name"`
		Host    string `json:"host"`
		Hint    string `json:"hint"`
	}
	if err := json.Unmarshal(body, &errBody); err != nil {
		t.Fatalf("unmarshal 403 body %q: %v", body, err)
	}
	if errBody.Error != "withhold_broker_blocked" || errBody.VarName != "TOKEN" || errBody.Host != "example.com" {
		t.Fatalf("unexpected 403 payload: %+v", errBody)
	}
	if !strings.Contains(strings.ToLower(errBody.Message), "cleartext") {
		t.Fatalf("403 message should explain cleartext block: %+v", errBody)
	}
	if !strings.Contains(strings.ToLower(errBody.Hint), "cleartext") || !strings.Contains(errBody.Hint, "https://") {
		t.Fatalf("403 hint should mention cleartext HTTP and https://: %+v", errBody)
	}
	if strings.Contains(errBody.Hint, "allow_hosts") {
		t.Fatalf("403 hint should not tell user to add already-allowed host to allow_hosts: %+v", errBody)
	}
	if strings.Contains(string(body), secretVal) {
		t.Fatalf("403 body leaked secret")
	}
	if dialed.Load() != 0 {
		t.Fatalf("broker dialed upstream %d times, want 0", dialed.Load())
	}
	stats := b.Stats()
	if stats.Blocked != 1 || stats.Injected != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if len(stats.Events) != 1 || stats.Events[0].Action != "blocked_exfiltration" || stats.Events[0].Host != "example.com" || !strings.Contains(stats.Events[0].Reason, "cleartext") {
		t.Fatalf("unexpected events: %+v", stats.Events)
	}

	t.Run("cleartext body placeholder gives cleartext hint", func(t *testing.T) {
		bodyReq, err := http.NewRequest(http.MethodPost, "http://example.com/body", strings.NewReader("token="+placeholder))
		if err != nil {
			t.Fatal(err)
		}
		bodyResp, err := newChildClient(t, b).Do(bodyReq)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		defer bodyResp.Body.Close()
		raw, _ := io.ReadAll(bodyResp.Body)
		if bodyResp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (body: %s)", bodyResp.StatusCode, raw)
		}
		var payload struct {
			Hint string `json:"hint"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("unmarshal 403 body %q: %v", raw, err)
		}
		if !strings.Contains(strings.ToLower(payload.Hint), "cleartext") || !strings.Contains(payload.Hint, "https://") || strings.Contains(payload.Hint, "allow_hosts") {
			t.Fatalf("unexpected cleartext body hint: %+v", payload)
		}
	})

	t.Run("loopback http still injects", func(t *testing.T) {
		var mu sync.Mutex
		var gotAuth string
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			gotAuth = r.Header.Get("Authorization")
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}))
		defer upstream.Close()
		b2 := startTestBroker(t, Options{
			Secrets: []Secret{{
				VarName:    "TOKEN",
				Value:      secretVal,
				AllowHosts: []string{"127.0.0.1"},
			}},
			TempRoot: t.TempDir(),
		})
		ph := b2.Placeholders()["TOKEN"]
		req, err := http.NewRequest(http.MethodGet, upstream.URL+"/local", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+ph)
		doOK(t, newChildClient(t, b2), req)
		mu.Lock()
		auth := gotAuth
		mu.Unlock()
		if auth != "Bearer "+secretVal {
			t.Fatalf("upstream auth = %q", auth)
		}
	})
}

func TestLoopbackHostClassification(t *testing.T) {
	t.Parallel()
	for _, host := range []string{"localhost", "LOCALHOST", "127.0.0.1", "127.0.0.2", "::1"} {
		if !policy.IsLoopbackHost(host) {
			t.Errorf("policy.IsLoopbackHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"example.com", "10.0.0.1", "192.168.1.1", "127.0.0.1.example.com"} {
		if policy.IsLoopbackHost(host) {
			t.Errorf("policy.IsLoopbackHost(%q) = true, want false", host)
		}
	}
}

func TestWildcardAllowHosts(t *testing.T) {
	t.Parallel()
	if got, err := policy.NormalizeHostPattern("*.Example.COM."); err != nil || got != "*.example.com" {
		t.Fatalf("NormalizeHostPattern wildcard = %q, %v", got, err)
	}
	if got, err := policy.NormalizeHostPattern("*.s3.us-east-1.amazonaws.com"); err != nil || got != "*.s3.us-east-1.amazonaws.com" {
		t.Fatalf("NormalizeHostPattern multi-label wildcard = %q, %v", got, err)
	}
	for _, bad := range []string{"*", "*.com", "foo.*.bar.com", "*.127.0.0.1", "a.*.example.com", "*.example"} {
		if got, err := policy.NormalizeHostPattern(bad); err == nil {
			t.Fatalf("NormalizeHostPattern(%q) = %q, want error", bad, got)
		}
	}
	allow := hostAllowlist{exact: map[string]struct{}{}, wildcards: []string{"example.com"}}
	for _, host := range []string{"a.example.com", "a.b.example.com"} {
		if !allow.allows(host) {
			t.Fatalf("wildcard allowlist did not allow %q", host)
		}
	}
	for _, host := range []string{"example.com", "evilexample.com", "aexample.com", "a.example.com.evil.com", ".example.com"} {
		if allow.allows(host) {
			t.Fatalf("wildcard allowlist unexpectedly allowed %q", host)
		}
	}

	var mu sync.Mutex
	var dialed []string
	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    "TOKEN",
			Value:      "wildcard-secret-value-1234567890",
			AllowHosts: []string{"*.example.com"},
		}},
		TempRoot: t.TempDir(),
	})
	b.transport = &http.Transport{
		Proxy:              nil,
		DisableCompression: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			return nil, errors.New("test dial blocked")
		},
	}
	client := newChildClient(t, b)
	placeholder := b.Placeholders()["TOKEN"]
	doHost := func(host, reqPath string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "https://"+host+reqPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+placeholder)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do %s: %v", host, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read %s: %v", host, err)
		}
		return resp.StatusCode, string(body)
	}

	for _, host := range []string{"a.example.com", "a.b.example.com"} {
		status, body := doHost(host, "/ok")
		if status == http.StatusForbidden {
			t.Fatalf("allowed wildcard host %s was blocked: %s", host, body)
		}
	}
	for _, host := range []string{"example.com", "evilexample.com"} {
		status, body := doHost(host, "/steal")
		if status != http.StatusForbidden || !strings.Contains(body, "withhold_broker_blocked") {
			t.Fatalf("host %s status=%d body=%s, want 403 blocked", host, status, body)
		}
	}
	mu.Lock()
	gotDialed := append([]string(nil), dialed...)
	mu.Unlock()
	if len(gotDialed) == 0 {
		t.Fatal("allowed wildcard hosts never reached the upstream transport")
	}
	for _, addr := range gotDialed {
		host := normalizeTargetHost(addr)
		if host != "a.example.com" && host != "a.b.example.com" {
			t.Fatalf("blocked host %q was dialed", addr)
		}
	}
	stats := b.Stats()
	if stats.Blocked != 2 {
		t.Fatalf("Blocked = %d, want 2", stats.Blocked)
	}
	for _, ev := range stats.Events {
		if ev.Action == "blocked_exfiltration" && ev.Host != "example.com" && ev.Host != "evilexample.com" {
			t.Fatalf("unexpected blocked event: %+v", ev)
		}
	}
}

func TestMethodAndPathCapabilityRules(t *testing.T) {
	t.Parallel()
	const secretVal = "policy-secret-value-1234567890"
	var hits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:      "TOKEN",
			Value:        secretVal,
			AllowHosts:   []string{"127.0.0.1"},
			AllowMethods: []string{"GET", "POST"},
			AllowPaths:   []string{"/v1/models", "/repos/acme/*", "/allowed/*"},
		}},
		TempRoot:          t.TempDir(),
		UpstreamTLSConfig: upstreamTLSConfig(t, upstream),
	})
	placeholder := b.Placeholders()["TOKEN"]
	client := newChildClient(t, b)
	do := func(method, reqPath string, bodyPlaceholder bool) (int, string) {
		t.Helper()
		var body io.Reader
		if bodyPlaceholder {
			body = strings.NewReader("key=" + placeholder)
		}
		req, err := http.NewRequest(method, upstream.URL+reqPath, body)
		if err != nil {
			t.Fatal(err)
		}
		if !bodyPlaceholder {
			req.Header.Set("Authorization", "Bearer "+placeholder)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, reqPath, err)
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read %s %s: %v", method, reqPath, err)
		}
		return resp.StatusCode, string(got)
	}

	allowed := []struct {
		method, path string
		body         bool
	}{
		{http.MethodGet, "/v1/models", false},
		{http.MethodPost, "/repos/acme/foo/bar", true},
		{http.MethodGet, "/repos/acme/", false},
	}
	var wantHits int32
	for _, tc := range allowed {
		status, body := do(tc.method, tc.path, tc.body)
		if status != http.StatusOK {
			t.Fatalf("allowed %s %s status=%d body=%s", tc.method, tc.path, status, body)
		}
		wantHits++
		if got := hits.Load(); got != wantHits {
			t.Fatalf("upstream hits = %d, want %d after %s %s", got, wantHits, tc.method, tc.path)
		}
	}

	blocked := []struct {
		method, path string
		body         bool
		wantPath     string
	}{
		{http.MethodDelete, "/v1/models", false, "/v1/models"},
		{http.MethodGet, "/v1/other", false, "/v1/other"},
		{http.MethodGet, "/repos/acme2", false, "/repos/acme2"},
		{http.MethodGet, "/allowed/../forbidden", false, "/forbidden"},
		{http.MethodGet, "/allowed/%2e%2e/forbidden", false, "/forbidden"},
		{http.MethodPost, "/v1/other", true, "/v1/other"},
	}
	for _, tc := range blocked {
		status, body := do(tc.method, tc.path, tc.body)
		if status != http.StatusForbidden {
			t.Fatalf("blocked %s %s status=%d body=%s, want 403", tc.method, tc.path, status, body)
		}
		var parsed brokerForbiddenBody
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			t.Fatalf("blocked %s %s body is not valid JSON: %v", tc.method, tc.path, err)
		}
		if parsed.Error != "withhold_broker_policy_blocked" {
			t.Fatalf("blocked %s %s error = %q", tc.method, tc.path, parsed.Error)
		}
		if parsed.VarName != "TOKEN" || parsed.Host != "127.0.0.1" || parsed.Method != tc.method || parsed.Path != tc.wantPath {
			t.Fatalf("blocked %s %s metadata = %+v", tc.method, tc.path, parsed)
		}
		if !strings.Contains(parsed.Hint, "allow_methods") || !strings.Contains(parsed.Hint, "allow_paths") {
			t.Fatalf("blocked %s %s hint = %q", tc.method, tc.path, parsed.Hint)
		}
		if strings.Contains(body, secretVal) || strings.Contains(body, placeholder) {
			t.Fatalf("blocked %s %s body leaked credential material", tc.method, tc.path)
		}
		if got := hits.Load(); got != wantHits {
			t.Fatalf("upstream received %d requests, want %d after blocked %s %s", got, wantHits, tc.method, tc.path)
		}
	}

	stats := b.Stats()
	if stats.Injected != len(allowed) {
		t.Fatalf("Injected = %d, want %d", stats.Injected, len(allowed))
	}
	if stats.Blocked != len(blocked) {
		t.Fatalf("Blocked = %d, want %d", stats.Blocked, len(blocked))
	}
	var policyEvents []Event
	for _, ev := range stats.Events {
		if ev.Action == "blocked_policy" {
			policyEvents = append(policyEvents, ev)
		}
	}
	if len(policyEvents) != len(blocked) {
		t.Fatalf("blocked_policy events = %d, want %d", len(policyEvents), len(blocked))
	}
	for i, ev := range policyEvents {
		if ev.VarName != "TOKEN" || ev.Host != "127.0.0.1" || ev.Method != blocked[i].method || ev.Path != blocked[i].wantPath {
			t.Fatalf("policy event %d = %+v, want method=%s path=%s", i, ev, blocked[i].method, blocked[i].wantPath)
		}
		if ev.Timestamp == "" {
			t.Fatalf("policy event %d missing timestamp: %+v", i, ev)
		}
	}
	if len(stats.Events) > 0 {
		for _, ev := range stats.Events {
			if strings.Contains(ev.Path, secretVal) || strings.Contains(ev.VarName, secretVal) || strings.Contains(ev.Host, secretVal) {
				t.Fatalf("event leaked secret value: %+v", ev)
			}
		}
	}
}

func TestPlainHTTPOverLoopbackCONNECT(t *testing.T) {
	t.Parallel()
	const secretVal = "loopback-connect-secret-value-123456"
	const varName = "TOKEN"

	var (
		mu    sync.Mutex
		hits  int
		auths []string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "plain-connect-ok")
	}))
	defer upstream.Close()
	parsed, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	target := parsed.Host

	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    varName,
			Value:      secretVal,
			AllowHosts: []string{"127.0.0.1"},
		}},
		TempRoot: t.TempDir(),
	})
	placeholder := b.Placeholders()[varName]

	t.Run("injects placeholders over keep-alive", func(t *testing.T) {
		conn, br := dialProxyCONNECT(t, b, target)
		if _, err := fmt.Fprintf(conn, "GET /first HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n\r\n", target, placeholder); err != nil {
			t.Fatalf("write first request: %v", err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read first response: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read first body: %v", err)
		}
		if resp.StatusCode != http.StatusOK || string(body) != "plain-connect-ok" {
			t.Fatalf("first response status=%d body=%q", resp.StatusCode, body)
		}

		if _, err := fmt.Fprintf(conn, "GET /second HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target); err != nil {
			t.Fatalf("write second request: %v", err)
		}
		resp, err = http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read second response: %v", err)
		}
		body, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read second body: %v", err)
		}
		if resp.StatusCode != http.StatusOK || string(body) != "plain-connect-ok" {
			t.Fatalf("second response status=%d body=%q", resp.StatusCode, body)
		}
	})

	mu.Lock()
	gotHits := hits
	gotAuths := append([]string(nil), auths...)
	mu.Unlock()
	if gotHits != 2 {
		t.Fatalf("upstream hits = %d, want 2", gotHits)
	}
	if gotAuths[0] != "Bearer "+secretVal {
		t.Fatalf("first upstream auth = %q", gotAuths[0])
	}
	if gotAuths[1] != "" {
		t.Fatalf("second upstream auth = %q, want empty", gotAuths[1])
	}
	stats := b.Stats()
	if stats.Injected != 1 || stats.Blocked != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	t.Run("blocks placeholder for unapproved host", func(t *testing.T) {
		var blockedHits atomic.Int32
		local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			blockedHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer local.Close()
		parsedLocal, err := url.Parse(local.URL)
		if err != nil {
			t.Fatal(err)
		}
		b2 := startTestBroker(t, Options{
			Secrets: []Secret{{
				VarName:    varName,
				Value:      secretVal,
				AllowHosts: []string{"localhost"},
			}},
			TempRoot: t.TempDir(),
		})
		ph := b2.Placeholders()[varName]
		conn, br := dialProxyCONNECT(t, b2, parsedLocal.Host)
		if _, err := fmt.Fprintf(conn, "GET /blocked HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", parsedLocal.Host, ph); err != nil {
			t.Fatalf("write blocked request: %v", err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read blocked response: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read blocked body: %v", err)
		}
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "withhold_broker_blocked") {
			t.Fatalf("blocked response status=%d body=%q", resp.StatusCode, body)
		}
		if blockedHits.Load() != 0 {
			t.Fatalf("unapproved upstream received %d requests, want 0", blockedHits.Load())
		}
		if stats := b2.Stats(); stats.Blocked != 1 || stats.Injected != 0 {
			t.Fatalf("unexpected stats: %+v", stats)
		}
	})
}

func TestNonLoopbackCONNECTRejectsPlainHTTP(t *testing.T) {
	t.Parallel()
	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    "TOKEN",
			Value:      "non-loopback-connect-secret-value",
			AllowHosts: []string{"example.com"},
		}},
		TempRoot: t.TempDir(),
	})
	dialed := blockUpstreamDials(t, b)
	conn, br := dialProxyCONNECT(t, b, "example.com:80")
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if _, err := io.WriteString(conn, "GET /plain HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write plain request: %v", err)
	}
	data, _ := io.ReadAll(br)
	if strings.Contains(string(data), "HTTP/1.1 200") || strings.Contains(string(data), "withhold_broker") {
		t.Fatalf("non-loopback CONNECT served plain HTTP: %q", data)
	}
	if dialed.Load() != 0 {
		t.Fatalf("broker dialed upstream %d times, want 0", dialed.Load())
	}
}

func TestAllowPathsRejectUnsafePathSyntax(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    "TOKEN",
			Value:      "unsafe-path-secret-value-123456",
			AllowHosts: []string{"127.0.0.1"},
			AllowPaths: []string{"/allowed/*"},
		}},
		TempRoot:          t.TempDir(),
		UpstreamTLSConfig: upstreamTLSConfig(t, upstream),
	})
	placeholder := b.Placeholders()["TOKEN"]
	client := newChildClient(t, b)

	unsafePaths := []string{
		`/allowed\..\forbidden`,
		"/allowed/foo;bar",
		"/allowed/../forbidden",
		"/allowed/..;/forbidden",
		"/allowed/%2e%2e/forbidden",
		"/allowed/%2E%2e/forbidden",
		"/allowed/%2e./forbidden",
		"/allowed/.%2e/forbidden",
		"/allowed%2f..%2fsecret",
		"/allowed/%2e%2e%2fforbidden",
		"/allowed%5c..%5csecret",
		"/allowed/%5c..%5csecret",
		"/allowed/%252e%252e/secret",
		"/allowed/.",
		"/allowed/./sub",
		"/allowed/foo%00bar",
	}
	for _, unsafePath := range unsafePaths {
		t.Run(unsafePath, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, upstream.URL+unsafePath, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+placeholder)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (body: %s)", resp.StatusCode, body)
			}
			if !strings.Contains(string(body), "withhold_broker_policy_blocked") {
				t.Fatalf("unexpected 403 body: %s", body)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}

	for _, raw := range []string{"/a/%zz", "/a/%2", "/a/%25252e%25252e/pad/pad/pad"} {
		if !policy.PathPolicyUnsafe(raw) {
			t.Fatalf("PathPolicyUnsafe(%q) = false, want true", raw)
		}
	}
	if u, err := url.Parse("/v1/search/50%25off"); err != nil || requestPathUnsafe(u) {
		t.Fatalf("requestPathUnsafe(/v1/search/50%%25off) = true (err=%v), want false", err)
	}
}

func TestBrokerSigV4UnsupportedVariantsAndChecksums(t *testing.T) {
	t.Parallel()
	const (
		realAKID = "AKIAIOSFODNN7EXAMPLE"
		realSec  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		checksum = "AQIDBA=="
	)

	var upstreamHits atomic.Int32
	var mu sync.Mutex
	var gotChecksum, gotBody, gotAuth string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotChecksum = r.Header.Get("X-Amz-Checksum-Crc32")
		gotBody = string(body)
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	upHost := upURL.Hostname()
	b := startTestBroker(t, Options{
		Secrets: []Secret{
			{VarName: "AWS_ACCESS_KEY_ID", Value: realAKID, AllowHosts: []string{upHost}},
			{VarName: "AWS_SECRET_ACCESS_KEY", Value: realSec, AllowHosts: []string{upHost}},
		},
		TempRoot:          t.TempDir(),
		UpstreamTLSConfig: upstreamTLSConfig(t, upstream),
	})
	client := newChildClient(t, b)
	env := b.ChildEnv()
	phAKID := env["AWS_ACCESS_KEY_ID"]
	phSec := env["AWS_SECRET_ACCESS_KEY"]
	if !strings.HasPrefix(phAKID, "AKIAWH") || len(phAKID) != 20 {
		t.Fatal("AWS_ACCESS_KEY_ID placeholder has unexpected shape")
	}
	if phSec == "" || phSec == realSec {
		t.Fatal("AWS_SECRET_ACCESS_KEY placeholder missing or equal to real secret")
	}

	doRequest := func(t *testing.T, req *http.Request) (int, []byte) {
		t.Helper()
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read response body: %v", err)
		}
		return resp.StatusCode, body
	}
	assertUnsupported := func(t *testing.T, status int, body []byte) {
		t.Helper()
		if status != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", status)
		}
		if !strings.Contains(string(body), "withhold_broker_sigv4_unsupported") {
			t.Fatal("response missing withhold_broker_sigv4_unsupported")
		}
		if strings.Contains(string(body), realAKID) || strings.Contains(string(body), realSec) {
			t.Fatal("response body leaked real credential")
		}
	}
	assertBlockedPolicy := func(t *testing.T, wantReason string) {
		t.Helper()
		stats := b.Stats()
		if len(stats.Events) == 0 {
			t.Fatal("missing blocked_policy audit event")
		}
		ev := stats.Events[len(stats.Events)-1]
		if ev.Action != "blocked_policy" || ev.VarName != "AWS_SECRET_ACCESS_KEY" || ev.Reason != wantReason {
			t.Fatal("unexpected blocked_policy audit event")
		}
	}
	sigV4aAuth := "AWS4-ECDSA-P256-SHA256 Credential=" + phAKID + "/20261227/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=" + strings.Repeat("a", 64)
	presignedQuery := "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" +
		url.QueryEscape(phAKID+"/20261227/us-east-1/s3/aws4_request") +
		"&X-Amz-Date=20261227T010203Z&X-Amz-SignedHeaders=host&X-Amz-Signature=" + strings.Repeat("b", 64)

	t.Run("sigv4a header fails closed", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, upstream.URL+"/bucket/object", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Amz-Date", "20261227T010203Z")
		req.Header.Set("Authorization", sigV4aAuth)
		status, body := doRequest(t, req)
		assertUnsupported(t, status, body)
		assertBlockedPolicy(t, "AWS SigV4a requests are not supported by the withhold proxy")
	})

	t.Run("presigned query fails closed", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, upstream.URL+"/bucket/object?"+presignedQuery, nil)
		if err != nil {
			t.Fatal(err)
		}
		status, body := doRequest(t, req)
		assertUnsupported(t, status, body)
		assertBlockedPolicy(t, "AWS SigV4 presigned query-string requests are not supported by the withhold proxy")
	})

	for _, tc := range []struct {
		name   string
		header string
	}{
		{"placeholder body with Content-MD5 fails closed", "Content-MD5"},
		{"placeholder body with X-Amz-Checksum-Crc32 fails closed", "X-Amz-Checksum-Crc32"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bodyBytes := []byte("secret=" + phSec)
			req, err := http.NewRequest(http.MethodPut, upstream.URL+"/bucket/checksum", bytes.NewReader(bodyBytes))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(tc.header, checksum)
			signTestSigV4(t, req, bodyBytes, phAKID, phSec, "s3")
			status, respBody := doRequest(t, req)
			assertUnsupported(t, status, respBody)
			assertBlockedPolicy(t, "AWS SigV4 body checksum headers cannot be updated after placeholder substitution")
		})
	}

	unauthorizedURL := strings.Replace(upstream.URL, "127.0.0.1", "localhost", 1)
	t.Run("sigv4a unauthorized host returns 403", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, unauthorizedURL+"/bucket/object", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Amz-Date", "20261227T010203Z")
		req.Header.Set("Authorization", sigV4aAuth)
		status, body := doRequest(t, req)
		if status != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", status)
		}
		if !strings.Contains(string(body), "withhold_broker_blocked") || strings.Contains(string(body), "withhold_broker_sigv4_unsupported") {
			t.Fatal("unauthorized SigV4a request did not fail with blocked_exfiltration")
		}
	})

	t.Run("presigned query unauthorized host returns 403", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, unauthorizedURL+"/bucket/object?"+presignedQuery, nil)
		if err != nil {
			t.Fatal(err)
		}
		status, body := doRequest(t, req)
		if status != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", status)
		}
		if !strings.Contains(string(body), "withhold_broker_blocked") || strings.Contains(string(body), "withhold_broker_sigv4_unsupported") {
			t.Fatal("unauthorized presigned request did not fail with blocked_exfiltration")
		}
	})

	if got := upstreamHits.Load(); got != 0 {
		t.Fatalf("upstream received %d requests before success case, want 0", got)
	}

	successBody := []byte("plain-sigv4-body")
	req, err := http.NewRequest(http.MethodPut, upstream.URL+"/bucket/plain", bytes.NewReader(successBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Checksum-Crc32", checksum)
	signTestSigV4(t, req, successBody, phAKID, phSec, "s3")
	status, respBody := doRequest(t, req)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if strings.Contains(string(respBody), realAKID) || strings.Contains(string(respBody), realSec) {
		t.Fatal("success response leaked real credential")
	}
	if got := upstreamHits.Load(); got != 1 {
		t.Fatalf("upstream hits = %d, want 1", got)
	}
	mu.Lock()
	seenChecksum, seenBody, seenAuth := gotChecksum, gotBody, gotAuth
	mu.Unlock()
	if seenChecksum != checksum {
		t.Fatalf("upstream checksum header = %q, want %q", seenChecksum, checksum)
	}
	if seenBody != string(successBody) {
		t.Fatal("upstream body did not match unmodified SigV4 payload")
	}
	if !strings.Contains(seenAuth, "Credential="+realAKID+"/20261227/us-east-1/s3/aws4_request") {
		t.Fatal("upstream Authorization was not re-signed with real access key ID")
	}
}

func TestAllowPathsExactRejectsDotSegmentAndStaleChecksum(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    "API_KEY",
			Value:      "dot-segment-secret-value-12345",
			AllowHosts: []string{"127.0.0.1"},
			AllowPaths: []string{"/v1/models"},
		}},
		TempRoot:          t.TempDir(),
		UpstreamTLSConfig: upstreamTLSConfig(t, upstream),
	})
	ph := b.Placeholders()["API_KEY"]
	client := newChildClient(t, b)

	req, err := http.NewRequest(http.MethodGet, upstream.URL+"/v1/models/.", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+ph)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do dot-segment: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("dot-segment status = %d, want 403", resp.StatusCode)
	}

	req2, err := http.NewRequest(http.MethodPost, upstream.URL+"/v1/models", strings.NewReader("token="+ph))
	if err != nil {
		t.Fatal(err)
	}
	req2.Header.Set("Content-MD5", "1B2M2Y8AsgTpgAmY7PhCfg==")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("Do stale checksum: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-SigV4 stale Content-MD5 status = %d, want 400", resp2.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d hits, want 0", hits.Load())
	}
}
