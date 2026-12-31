package broker

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPSAllowlistedHostInjection(t *testing.T) {
	t.Parallel()
	const secretVal = "sk-real-secret-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	const varName = "OPENAI_API_KEY"

	type capture struct {
		auth         string
		decodedBasic string
		custom       string
		query        string
		body         string
	}
	var mu sync.Mutex
	captures := make(map[string]capture)

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		auth := r.Header.Get("Authorization")
		decoded := ""
		if d, ok := testDecodeBasic(auth); ok {
			decoded = d
		}
		mu.Lock()
		captures[r.URL.Path] = capture{
			auth:         auth,
			decodedBasic: decoded,
			custom:       r.Header.Get("X-Custom"),
			query:        r.URL.Query().Get("key"),
			body:         string(body),
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	b := startSingleSecretTLSBroker(t, varName, secretVal, upstreamTLSConfig(t, upstream))
	placeholder := b.Placeholders()[varName]
	if !strings.HasPrefix(placeholder, "sk-wh_tok_") || len(placeholder) != len("sk-wh_tok_")+32 {
		t.Fatalf("unexpected placeholder %q", placeholder)
	}
	client := newChildClient(t, b)

	t.Run("bearer header", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, upstream.URL+"/bearer", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+placeholder)
		doOK(t, client, req)
		mu.Lock()
		got := captures["/bearer"]
		mu.Unlock()
		if got.auth != "Bearer "+secretVal {
			t.Fatalf("upstream auth = %q", got.auth)
		}
	})

	t.Run("custom header", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, upstream.URL+"/custom", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Custom", placeholder)
		doOK(t, client, req)
		mu.Lock()
		got := captures["/custom"]
		mu.Unlock()
		if got.custom != secretVal {
			t.Fatalf("upstream custom = %q", got.custom)
		}
	})

	t.Run("basic auth", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, upstream.URL+"/basic", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("user:"+placeholder)))
		doOK(t, client, req)
		mu.Lock()
		got := captures["/basic"]
		mu.Unlock()
		if got.decodedBasic != "user:"+secretVal {
			t.Fatalf("upstream decoded basic = %q", got.decodedBasic)
		}
	})

	t.Run("query parameter", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, upstream.URL+"/query?key="+url.QueryEscape(placeholder), nil)
		if err != nil {
			t.Fatal(err)
		}
		doOK(t, client, req)
		mu.Lock()
		got := captures["/query"]
		mu.Unlock()
		if got.query != secretVal {
			t.Fatalf("upstream query = %q", got.query)
		}
	})

	t.Run("json body", func(t *testing.T) {
		body := `{"api_key":"` + placeholder + `"}`
		req, err := http.NewRequest(http.MethodPost, upstream.URL+"/body", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		doOK(t, client, req)
		mu.Lock()
		got := captures["/body"]
		mu.Unlock()
		if got.body != `{"api_key":"`+secretVal+`"}` {
			t.Fatalf("upstream body = %q", got.body)
		}
	})

	stats := b.Stats()
	if stats.Blocked != 0 {
		t.Fatalf("Blocked = %d, want 0", stats.Blocked)
	}
	if stats.Injected < 5 {
		t.Fatalf("Injected = %d, want >= 5", stats.Injected)
	}
	sawQueryEvent := false
	for _, ev := range stats.Events {
		if ev.Action != "injected" {
			t.Fatalf("unexpected event action %q", ev.Action)
		}
		if ev.VarName != varName || ev.Host != "127.0.0.1" {
			t.Fatalf("unexpected event: %+v", ev)
		}
		if strings.Contains(ev.Path, "?") {
			t.Fatalf("event path includes query string: %q", ev.Path)
		}
		if strings.Contains(ev.Path, secretVal) || strings.Contains(ev.VarName, secretVal) || strings.Contains(ev.Host, secretVal) {
			t.Fatalf("event leaked secret value: %+v", ev)
		}
		if ev.Path == "/query" {
			sawQueryEvent = true
		}
	}
	if !sawQueryEvent {
		t.Fatal("missing query injection event")
	}
}

func TestExfiltrationBlockedForUnapprovedHost(t *testing.T) {
	t.Parallel()
	const secretVal = "unapproved-secret-value-0001"
	const varName = "OPENAI_API_KEY"

	var httpHits atomic.Int32
	unapprovedHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "should not be reached")
	}))
	defer unapprovedHTTP.Close()

	var tlsHits atomic.Int32
	unapprovedTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "should not be reached")
	}))
	defer unapprovedTLS.Close()

	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    varName,
			Value:      secretVal,
			AllowHosts: []string{"localhost"},
		}},
		TempRoot:          t.TempDir(),
		UpstreamTLSConfig: upstreamTLSConfig(t, unapprovedTLS),
	})
	placeholder := b.Placeholders()[varName]
	client := newChildClient(t, b)

	assertBlocked := func(t *testing.T, req *http.Request) {
		t.Helper()
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (body: %s)", resp.StatusCode, body)
		}
		if !strings.Contains(string(body), "withhold_broker_blocked") {
			t.Fatalf("unexpected 403 body: %s", body)
		}
	}

	t.Run("http header", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, unapprovedHTTP.URL+"/steal-header", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+placeholder)
		assertBlocked(t, req)
	})

	t.Run("http query", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, unapprovedHTTP.URL+"/steal-query?q="+url.QueryEscape(placeholder), nil)
		if err != nil {
			t.Fatal(err)
		}
		assertBlocked(t, req)
	})

	t.Run("http body", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, unapprovedHTTP.URL+"/steal-body", strings.NewReader("key="+placeholder))
		if err != nil {
			t.Fatal(err)
		}
		assertBlocked(t, req)
	})

	t.Run("https combined surfaces", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, unapprovedTLS.URL+"/steal-all?q="+url.QueryEscape(placeholder), strings.NewReader("key="+placeholder))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+placeholder)
		assertBlocked(t, req)
	})

	if got := httpHits.Load(); got != 0 {
		t.Fatalf("unapproved HTTP upstream received %d requests, want 0", got)
	}
	if got := tlsHits.Load(); got != 0 {
		t.Fatalf("unapproved TLS upstream received %d requests, want 0", got)
	}

	stats := b.Stats()
	if stats.Injected != 0 {
		t.Fatalf("Injected = %d, want 0", stats.Injected)
	}
	if stats.Blocked != 4 {
		t.Fatalf("Blocked = %d, want 4", stats.Blocked)
	}
	for _, ev := range stats.Events {
		if ev.Action != "blocked_exfiltration" {
			t.Fatalf("unexpected event action %q", ev.Action)
		}
		if ev.VarName != varName || ev.Host != "127.0.0.1" {
			t.Fatalf("unexpected event: %+v", ev)
		}
		if strings.Contains(ev.Path, "?") || strings.Contains(ev.Path, secretVal) {
			t.Fatalf("event path leaked query or secret: %q", ev.Path)
		}
	}
}

func TestPassthroughWithoutPlaceholders(t *testing.T) {
	t.Parallel()
	const varName = "OPENAI_API_KEY"
	const secretVal = "some-real-secret-value-1234"

	var httpHits atomic.Int32
	upstreamHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "passthrough-ok")
	}))
	defer upstreamHTTP.Close()

	var tlsHits atomic.Int32
	upstreamTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "tls-passthrough-ok")
	}))
	defer upstreamTLS.Close()

	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    varName,
			Value:      secretVal,
			AllowHosts: []string{"localhost"},
		}},
		TempRoot:          t.TempDir(),
		UpstreamTLSConfig: upstreamTLSConfig(t, upstreamTLS),
	})
	client := newChildClient(t, b)

	t.Run("http", func(t *testing.T) {
		resp, err := client.Get(upstreamHTTP.URL + "/plain")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "passthrough-ok" {
			t.Fatalf("status=%d body=%q", resp.StatusCode, body)
		}
	})

	t.Run("https", func(t *testing.T) {
		resp, err := client.Get(upstreamTLS.URL + "/tls-plain")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "tls-passthrough-ok" {
			t.Fatalf("status=%d body=%q", resp.StatusCode, body)
		}
	})

	if httpHits.Load() != 1 {
		t.Fatalf("HTTP hits = %d, want 1", httpHits.Load())
	}
	if tlsHits.Load() != 1 {
		t.Fatalf("TLS hits = %d, want 1", tlsHits.Load())
	}
	stats := b.Stats()
	if stats.Injected != 0 || stats.Blocked != 0 || stats.Scrubbed != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestProxyAuthenticationEnforced(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    "OPENAI_API_KEY",
			Value:      "secret-value-for-auth-test",
			AllowHosts: []string{"127.0.0.1"},
		}},
		TempRoot: t.TempDir(),
	})
	placeholder := b.Placeholders()["OPENAI_API_KEY"]
	parsed, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	hostPort := parsed.Host

	check407 := func(t *testing.T, requestText string) {
		t.Helper()
		status, header, _ := rawProxyRequest(t, b.addr, requestText)
		if status != http.StatusProxyAuthRequired {
			t.Fatalf("status = %d, want 407", status)
		}
		if got := header.Get("Proxy-Authenticate"); got != `Basic realm="withhold-broker"` {
			t.Fatalf("Proxy-Authenticate = %q", got)
		}
	}

	wrongAuth := base64.StdEncoding.EncodeToString([]byte("withhold:wrong-password"))

	t.Run("http missing auth", func(t *testing.T) {
		check407(t, fmt.Sprintf("GET %s/leak HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", upstream.URL, hostPort, placeholder))
	})
	t.Run("http wrong auth", func(t *testing.T) {
		check407(t, fmt.Sprintf("GET %s/leak HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", upstream.URL, hostPort, wrongAuth))
	})
	t.Run("connect missing auth", func(t *testing.T) {
		check407(t, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nConnection: close\r\n\r\n")
	})
	t.Run("connect wrong auth", func(t *testing.T) {
		check407(t, fmt.Sprintf("CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", wrongAuth))
	})

	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	stats := b.Stats()
	if stats.Injected != 0 || stats.Blocked != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestLifecycleAndResourceWipe(t *testing.T) {
	t.Parallel()
	tempRoot := t.TempDir()
	secrets := []Secret{
		{VarName: "OPENAI_API_KEY", Value: "real-openai-secret-123456", AllowHosts: []string{"localhost"}},
		{VarName: "ANTHROPIC_API_KEY", Value: "real-anthropic-secret-7890", AllowHosts: []string{"example.com"}},
	}
	b := startTestBroker(t, Options{Secrets: secrets, TempRoot: tempRoot})

	caPath := b.CAPath()
	info, err := os.Stat(caPath)
	if err != nil {
		t.Fatalf("stat CA path: %v", err)
	}
	if info.IsDir() {
		t.Fatal("CA path is a directory")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("CA file mode = %o, want 0600", info.Mode().Perm())
	}
	caDir := filepath.Dir(caPath)
	if !strings.HasPrefix(filepath.Base(caDir), "withhold-broker-") {
		t.Fatalf("CA dir base = %q, want withhold-broker-*", filepath.Base(caDir))
	}
	if fi, err := os.Stat(caDir); err != nil || !fi.IsDir() {
		t.Fatalf("CA dir not present: %v", err)
	}
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	if strings.Contains(string(pemBytes), "PRIVATE KEY") {
		t.Fatal("CA private key material written to disk")
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("unexpected CA PEM block: %+v", block)
	}
	bundlePath := b.CABundlePath()
	bundleInfo, err := os.Stat(bundlePath)
	if err != nil {
		t.Fatalf("stat CA bundle path: %v", err)
	}
	if bundleInfo.IsDir() {
		t.Fatal("CA bundle path is a directory")
	}
	if runtime.GOOS != "windows" && bundleInfo.Mode().Perm() != 0600 {
		t.Fatalf("CA bundle file mode = %o, want 0600", bundleInfo.Mode().Perm())
	}
	bundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("read CA bundle: %v", err)
	}
	if strings.Contains(string(bundleBytes), "PRIVATE KEY") {
		t.Fatal("CA bundle private key material written to disk")
	}
	if !bytes.Contains(bundleBytes, pemBytes) {
		t.Fatal("CA bundle does not include the ephemeral CA certificate")
	}

	proxyURL := b.ProxyURL()
	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatalf("parse ProxyURL: %v", err)
	}
	if parsedProxy.Scheme != "http" || parsedProxy.Host != b.addr {
		t.Fatalf("unexpected ProxyURL %q", proxyURL)
	}
	if parsedProxy.User == nil || parsedProxy.User.Username() != "withhold" {
		t.Fatalf("unexpected ProxyURL user: %q", proxyURL)
	}
	pass, ok := parsedProxy.User.Password()
	if !ok || len(pass) != 32 {
		t.Fatalf("unexpected proxy password length: %q", pass)
	}

	env := b.ChildEnv()
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if env[key] != proxyURL {
			t.Fatalf("%s = %q, want %q", key, env[key], proxyURL)
		}
	}
	if env["NODE_USE_ENV_PROXY"] != "1" {
		t.Fatalf("NODE_USE_ENV_PROXY = %q, want 1", env["NODE_USE_ENV_PROXY"])
	}
	if env["NODE_EXTRA_CA_CERTS"] != caPath {
		t.Fatalf("NODE_EXTRA_CA_CERTS = %q, want %q", env["NODE_EXTRA_CA_CERTS"], caPath)
	}
	for _, key := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "DENO_CERT", "GIT_SSL_CAINFO"} {
		if env[key] != bundlePath {
			t.Fatalf("%s = %q, want %q", key, env[key], bundlePath)
		}
	}
	wantPrefixes := map[string]string{
		"OPENAI_API_KEY":    "sk-wh_tok_",
		"ANTHROPIC_API_KEY": "sk-ant-wh_tok_",
	}
	placeholders := b.Placeholders()
	for _, secret := range secrets {
		ph := placeholders[secret.VarName]
		wantPrefix := wantPrefixes[secret.VarName]
		if !strings.HasPrefix(ph, wantPrefix) || len(ph) != len(wantPrefix)+32 {
			t.Fatalf("placeholder for %s = %q, want %s<32-hex>", secret.VarName, ph, wantPrefix)
		}
		if env[secret.VarName] != ph {
			t.Fatalf("ChildEnv[%s] = %q, want %q", secret.VarName, env[secret.VarName], ph)
		}
		for _, v := range env {
			if v == secret.Value {
				t.Fatalf("ChildEnv leaked real secret for %s", secret.VarName)
			}
		}
	}

	placeholders["INJECTED"] = "changed"
	if _, ok := b.Placeholders()["INJECTED"]; ok {
		t.Fatal("Placeholders returned internal map")
	}

	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(caPath); !os.IsNotExist(err) {
		t.Fatalf("CA file still exists after Close: %v", err)
	}
	if _, err := os.Stat(bundlePath); !os.IsNotExist(err) {
		t.Fatalf("CA bundle file still exists after Close: %v", err)
	}
	if _, err := os.Stat(caDir); !os.IsNotExist(err) {
		t.Fatalf("CA dir still exists after Close: %v", err)
	}
	if _, err := os.Stat(tempRoot); err != nil {
		t.Fatalf("temp root was removed: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestSecretValidation(t *testing.T) {
	t.Parallel()
	valid := Secret{VarName: "OPENAI_API_KEY", Value: "secret-value", AllowHosts: []string{"localhost"}}

	tests := []struct {
		name    string
		secrets []Secret
	}{
		{
			name:    "empty var name",
			secrets: []Secret{{VarName: "", Value: valid.Value, AllowHosts: valid.AllowHosts}},
		},
		{
			name:    "empty value",
			secrets: []Secret{{VarName: valid.VarName, Value: "", AllowHosts: valid.AllowHosts}},
		},
		{
			name:    "empty allow hosts",
			secrets: []Secret{{VarName: valid.VarName, Value: valid.Value, AllowHosts: nil}},
		},
		{
			name: "duplicate var name",
			secrets: []Secret{
				{VarName: valid.VarName, Value: "one-secret", AllowHosts: []string{"localhost"}},
				{VarName: valid.VarName, Value: "two-secret", AllowHosts: []string{"localhost"}},
			},
		},
		{
			name:    "bare wildcard host",
			secrets: []Secret{{VarName: valid.VarName, Value: valid.Value, AllowHosts: []string{"*"}}},
		},
		{
			name:    "wildcard over single label",
			secrets: []Secret{{VarName: valid.VarName, Value: valid.Value, AllowHosts: []string{"*.com"}}},
		},
		{
			name:    "nested wildcard host",
			secrets: []Secret{{VarName: valid.VarName, Value: valid.Value, AllowHosts: []string{"foo.*.bar.com"}}},
		},
		{
			name:    "wildcard IP host",
			secrets: []Secret{{VarName: valid.VarName, Value: valid.Value, AllowHosts: []string{"*.127.0.0.1"}}},
		},
		{
			name: "invalid allow method",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				AllowMethods: []string{"GET POST"},
			}},
		},
		{
			name: "lowercase allow method",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				AllowMethods: []string{"get"},
			}},
		},
		{
			name: "invalid allow path without slash",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				AllowPaths: []string{"v1/models"},
			}},
		},
		{
			name: "invalid allow path query",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				AllowPaths: []string{"/v1/models?x=1"},
			}},
		},
		{
			name: "invalid allow path wildcard",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				AllowPaths: []string{"/v1/*/models"},
			}},
		},
		{
			name: "invalid allow path traversal",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				AllowPaths: []string{"/v1/../admin"},
			}},
		},
		{
			name: "invalid allow path backslash",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				AllowPaths: []string{`/v1\admin`},
			}},
		},
		{
			name: "invalid allow path semicolon",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				AllowPaths: []string{"/v1;admin"},
			}},
		},
		{
			name:    "host with port",
			secrets: []Secret{{VarName: valid.VarName, Value: valid.Value, AllowHosts: []string{"localhost:443"}}},
		},
		{
			name:    "host with scheme",
			secrets: []Secret{{VarName: valid.VarName, Value: valid.Value, AllowHosts: []string{"https://example.com"}}},
		},
		{
			name:    "blank host",
			secrets: []Secret{{VarName: valid.VarName, Value: valid.Value, AllowHosts: []string{"  "}}},
		},
		{
			name: "placeholder template without star",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				Placeholder: "sk-",
			}},
		},
		{
			name: "placeholder template with two stars",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				Placeholder: "sk-**",
			}},
		},
		{
			name: "placeholder template with whitespace",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				Placeholder: "sk-* x",
			}},
		},
		{
			name: "placeholder template too long",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				Placeholder: strings.Repeat("a", 128) + "*",
			}},
		},
		{
			name: "invalid approve method",
			secrets: []Secret{{
				VarName: valid.VarName, Value: valid.Value, AllowHosts: valid.AllowHosts,
				ApproveMethods: []string{"post"},
			}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Start(Options{Secrets: tc.secrets, TempRoot: t.TempDir()})
			if err == nil {
				if b != nil {
					_ = b.Close()
				}
				t.Fatal("Start succeeded, want validation error")
			}
			if b != nil {
				t.Fatal("Start returned broker alongside error")
			}
		})
	}
}

func TestBrokerRejectsHostAuthorityMismatch(t *testing.T) {
	t.Parallel()
	const secretVal = "sk-host-mismatch-secret-99999"
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsUpstream.Close()

	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    "API_KEY",
			Value:      secretVal,
			AllowHosts: []string{"127.0.0.1"},
		}},
		TempRoot:          t.TempDir(),
		UpstreamTLSConfig: upstreamTLSConfig(t, tlsUpstream),
	})
	ph := b.Placeholders()["API_KEY"]

	t.Run("absolute URI host mismatch rejected directly", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, upstream.URL+"/v1", nil)
		req.Host = "evil-tenant.example.com"
		req.Header.Set("Authorization", "Bearer "+ph)
		proxyURL, err := url.Parse(b.ProxyURL())
		if err != nil {
			t.Fatal(err)
		}
		auth := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.String()))
		req.Header.Set("Proxy-Authorization", "Basic "+auth)
		rr := httptest.NewRecorder()
		b.handleServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400 (body: %s)", rr.Code, rr.Body.String())
		}
		if !strings.Contains(rr.Body.String(), "withhold_broker_host_mismatch") {
			t.Fatalf("unexpected body: %s", rr.Body.String())
		}
	})

	t.Run("CONNECT tunnel host mismatch", func(t *testing.T) {
		tlsURL, err := url.Parse(tlsUpstream.URL)
		if err != nil {
			t.Fatal(err)
		}
		conn, br := dialProxyCONNECT(t, b, tlsURL.Host)
		defer conn.Close()
		if _, err := fmt.Fprintf(conn, "GET /v1 HTTP/1.1\r\nHost: evil-tenant.example.com\r\nAuthorization: Bearer %s\r\n\r\n", ph); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("status = %d, want 421 (body: %s)", resp.StatusCode, body)
		}
		if !strings.Contains(string(body), "withhold_broker_host_mismatch") {
			t.Fatalf("unexpected body: %s", body)
		}
	})

	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream received %d requests despite host mismatch", upstreamHits.Load())
	}
}

func TestFormatUpstreamHostStripsDefaultPorts(t *testing.T) {
	t.Parallel()
	cases := []struct {
		scheme   string
		hostPort string
		want     string
	}{
		{"https", "api.openai.com:443", "api.openai.com"},
		{"http", "api.example.test:80", "api.example.test"},
		{"https", "api.openai.com:8443", "api.openai.com:8443"},
		{"http", "127.0.0.1:8080", "127.0.0.1:8080"},
		{"https", "[::1]:443", "[::1]"},
		{"https", "[::1]:8443", "[::1]:8443"},
	}
	for _, tc := range cases {
		if got := formatUpstreamHost(tc.scheme, tc.hostPort); got != tc.want {
			t.Fatalf("formatUpstreamHost(%q, %q) = %q, want %q", tc.scheme, tc.hostPort, got, tc.want)
		}
	}
}

func TestCloseRaceWithConcurrentCONNECT(t *testing.T) {
	t.Parallel()
	b, err := Start(Options{
		Secrets: []Secret{{
			VarName:    "TOKEN",
			Value:      "close-race-secret-value-12345",
			AllowHosts: []string{"127.0.0.1"},
		}},
		TempRoot: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Open several idle CONNECT tunnels concurrently while closing the broker.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", b.addr, time.Second)
			if err != nil {
				return
			}
			defer conn.Close()
			auth := base64.StdEncoding.EncodeToString([]byte("withhold:" + b.proxyPass))
			_, _ = fmt.Fprintf(conn, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nProxy-Authorization: Basic %s\r\n\r\n", auth)
			_, _ = io.Copy(io.Discard, conn)
		}()
	}
	time.Sleep(15 * time.Millisecond)

	closed := make(chan error, 1)
	go func() {
		closed <- b.Close()
	}()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Broker.Close hung waiting for hijacked CONNECT tunnel")
	}
	wg.Wait()
}
