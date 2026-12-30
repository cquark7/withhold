package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cquark7/withhold/internal/broker"
)

const proxyTestSecret = "proxy-real-secret-token-9f8e7d6c5b4a"

const proxyContract = `schema = 1
project = "proxy-demo"

[profiles.dev]
store = "vault"

[profiles.agent]
extends = "dev"
proxy_only = true

[secrets.API_TOKEN]
description = "API token"
allow_hosts = ["127.0.0.1"]
`

const proxyClientSource = `package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "helper: "+format+"\n", args...)
	os.Exit(1)
}

func client() *http.Client {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	caFile := os.Getenv("SSL_CERT_FILE")
	if caFile == "" {
		fail("SSL_CERT_FILE is empty")
	}
	pemData, err := os.ReadFile(caFile)
	if err != nil {
		fail("read SSL_CERT_FILE: %v", err)
	}
	if !roots.AppendCertsFromPEM(pemData) {
		fail("parse SSL_CERT_FILE")
	}
	proxyRaw := os.Getenv("HTTPS_PROXY")
	if proxyRaw == "" {
		proxyRaw = os.Getenv("HTTP_PROXY")
	}
	proxyURL, err := url.Parse(proxyRaw)
	if err != nil || proxyURL.Scheme == "" {
		fail("bad proxy env: %v", err)
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: false,
	}
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

func main() {
	if len(os.Args) < 2 {
		fail("missing command")
	}
	switch os.Args[1] {
	case "noop":
		fmt.Println("CHILD_RAN")
	case "badca":
		if len(os.Args) < 3 {
			fail("missing url")
		}
		proxyRaw := os.Getenv("HTTPS_PROXY")
		proxyURL, err := url.Parse(proxyRaw)
		if err != nil || proxyURL.Scheme == "" {
			fail("bad proxy env: %v", err)
		}
		tr := &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: false,
		}
		c := &http.Client{Transport: tr, Timeout: 10 * time.Second}
		if _, err := c.Get(os.Args[2]); err != nil {
			if len(os.Args) > 3 && os.Args[3] == "ignore" {
				return
			}
			fail("badca request: %v", err)
		}
	case "envget":
		if len(os.Args) < 3 {
			fail("missing url")
		}
		target := os.Args[2]
		for _, name := range []string{
			"WITHHOLD_MODE", "WITHHOLD_RESTRICT", "API_TOKEN",
			"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
			"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
			"CURL_CA_BUNDLE", "AWS_CA_BUNDLE", "PIP_CERT", "CARGO_HTTP_CAINFO",
			"npm_config_cafile", "DENO_CERT", "GIT_SSL_CAINFO",
		} {
			fmt.Printf("%s=%s\n", name, os.Getenv(name))
		}
		if ca := os.Getenv("SSL_CERT_FILE"); ca != "" {
			if _, err := os.Stat(filepath.Dir(ca)); err == nil {
				fmt.Println("CA_DIR_EXISTS=true")
			} else {
				fmt.Println("CA_DIR_EXISTS=false")
			}
		}
		token := os.Getenv("API_TOKEN")
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			fail("build request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		query := req.URL.Query()
		query.Set("key", token)
		req.URL.RawQuery = query.Encode()
		resp, err := client().Do(req)
		if err != nil {
			fail("request: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		fmt.Printf("STATUS=%d\n", resp.StatusCode)
		fmt.Printf("ECHO_HEADER=%s\n", resp.Header.Get("X-Echo"))
		fmt.Printf("ECHO_BODY=%s\n", strings.TrimSpace(string(body)))
	case "twice":
		if len(os.Args) < 3 {
			fail("missing url")
		}
		target := os.Args[2]
		token := os.Getenv("API_TOKEN")
		c := client()
		for i := 1; i <= 2; i++ {
			req, err := http.NewRequest(http.MethodGet, target, nil)
			if err != nil {
				fail("build request %d: %v", i, err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := c.Do(req)
			if err != nil {
				fail("request %d: %v", i, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			fmt.Printf("STATUS%d=%d\n", i, resp.StatusCode)
			fmt.Printf("BODY%d=%s\n", i, strings.TrimSpace(string(body)))
		}
	case "policy":
		if len(os.Args) < 4 {
			fail("need url and method")
		}
		target := os.Args[2]
		method := os.Args[3]
		token := os.Getenv("API_TOKEN")
		req, err := http.NewRequest(method, target+"?key="+token, nil)
		if err != nil {
			fail("build policy request: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client().Do(req)
		if err != nil {
			fail("policy request: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		fmt.Printf("STATUS=%d\n", resp.StatusCode)
		fmt.Printf("BODY=%s\n", strings.TrimSpace(string(body)))
	case "evil":
		if len(os.Args) < 5 {
			fail("need urls")
		}
		c := client()
		token := os.Getenv("API_TOKEN")
		for i, label := range []string{"HTTP", "HTTPS_LOCAL", "HTTPS_EVIL"} {
			target := os.Args[2+i]
			req, err := http.NewRequest(http.MethodGet, target, nil)
			if err != nil {
				fail("build %s: %v", label, err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := c.Do(req)
			if err != nil {
				fail("%s request: %v", label, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			fmt.Printf("%s_STATUS=%d\n", label, resp.StatusCode)
			fmt.Printf("%s_BODY=%s\n", label, strings.TrimSpace(string(body)))
		}
	default:
		fail("unknown command %q", os.Args[1])
	}
}
`

func buildProxyClient(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	writeTestFile(t, src, proxyClientSource)
	bin := filepath.Join(dir, executableName("proxy-client"))
	cmd := exec.Command("go", "build", "-o", bin, src)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build proxy client: %v\n%s", err, output)
	}
	return bin
}

func writeServerCertPEM(t *testing.T, server *httptest.Server) string {
	t.Helper()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	path := filepath.Join(t.TempDir(), "upstream-ca.pem")
	writeTestFile(t, path, string(certPEM))
	return path
}

func TestProxyHTTPSInjection(t *testing.T) {
	t.Parallel()
	clientBin := buildProxyClient(t)
	dir := t.TempDir()
	state := t.TempDir()
	tempRoot := t.TempDir()
	writeContract(t, dir, proxyContract)
	setTestSecret(t, dir, state, "dev", "API_TOKEN", proxyTestSecret)
	if _, stderr, code := runBinaryInDir(t, dir, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust approve: code=%d stderr=%q", code, stderr)
	}

	type capture struct {
		auth  string
		query string
	}
	var mu sync.Mutex
	var captures []capture
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		captures = append(captures, capture{auth: r.Header.Get("Authorization"), query: r.URL.Query().Get("key")})
		mu.Unlock()
		w.Header().Set("X-Echo", proxyTestSecret)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"echo":"`+proxyTestSecret+`"}`)
	}))
	defer upstream.Close()
	upstreamCAFile := writeServerCertPEM(t, upstream)
	runEnv := vaultTestEnv(map[string]string{
		"SSL_CERT_FILE": upstreamCAFile,
		"TMPDIR":        tempRoot,
	})

	for _, test := range []struct {
		name string
		args []string
	}{
		{"automatic proxy via allow_hosts on dev", []string{"run", "-p", "dev", "--dir", state, "--", clientBin, "envget", upstream.URL + "/echo"}},
		{"proxy_only profile inheriting dev", []string{"run", "-p", "agent", "--dir", state, "--", clientBin, "envget", upstream.URL + "/echo"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			mu.Lock()
			captures = nil
			mu.Unlock()

			stdout, stderr, code := runBinaryInDir(t, dir, runEnv, "", test.args...)
			if code != 0 {
				t.Fatalf("proxy run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			if strings.Contains(stdout+stderr, proxyTestSecret) {
				t.Fatalf("proxy run leaked secret: stdout=%q stderr=%q", stdout, stderr)
			}

			mu.Lock()
			got := append([]capture(nil), captures...)
			mu.Unlock()
			if len(got) != 1 {
				t.Fatalf("upstream saw %d requests, want 1", len(got))
			}
			if got[0].auth != "Bearer "+proxyTestSecret {
				t.Fatalf("upstream Authorization = %q", got[0].auth)
			}
			if got[0].query != proxyTestSecret {
				t.Fatalf("upstream query key = %q", got[0].query)
			}

			values := parseEnvLines(t, stdout)
			if values["WITHHOLD_MODE"] != "live" {
				t.Fatalf("WITHHOLD_MODE = %q, want live", values["WITHHOLD_MODE"])
			}
			if values["WITHHOLD_RESTRICT"] != "proxy" {
				t.Fatalf("WITHHOLD_RESTRICT = %q, want proxy", values["WITHHOLD_RESTRICT"])
			}
			placeholder := values["API_TOKEN"]
			if !strings.HasPrefix(placeholder, "wh_tok_") || len(placeholder) != len("wh_tok_")+32 || placeholder == proxyTestSecret {
				t.Fatalf("child API_TOKEN = %q, want opaque wh_tok_ placeholder", placeholder)
			}
			for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY"} {
				if !strings.HasPrefix(values[key], "http://withhold:") || !strings.Contains(values[key], "@127.0.0.1:") {
					t.Fatalf("child %s = %q", key, values[key])
				}
			}
			caPath := values["NODE_EXTRA_CA_CERTS"]
			if filepath.Base(caPath) != "broker-ca.pem" || !strings.HasPrefix(filepath.Base(filepath.Dir(caPath)), "withhold-broker-") {
				t.Fatalf("child NODE_EXTRA_CA_CERTS = %q", caPath)
			}
			bundlePath := values["SSL_CERT_FILE"]
			if filepath.Base(bundlePath) != "broker-ca-bundle.pem" || filepath.Dir(bundlePath) != filepath.Dir(caPath) {
				t.Fatalf("child SSL_CERT_FILE = %q, want bundle in %q", bundlePath, filepath.Dir(caPath))
			}
			for _, key := range []string{"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "AWS_CA_BUNDLE", "PIP_CERT", "CARGO_HTTP_CAINFO", "npm_config_cafile", "DENO_CERT", "GIT_SSL_CAINFO"} {
				if values[key] != bundlePath {
					t.Fatalf("child %s = %q, want %q", key, values[key], bundlePath)
				}
			}
			if values["CA_DIR_EXISTS"] != "true" {
				t.Fatalf("proxy CA directory not present during run: %v", values)
			}
			if values["STATUS"] != "200" {
				t.Fatalf("child HTTP status = %q, stdout=%q stderr=%q", values["STATUS"], stdout, stderr)
			}
			if values["ECHO_HEADER"] != "[WITHHELD]" {
				t.Fatalf("echoed response header = %q, want [WITHHELD]", values["ECHO_HEADER"])
			}
			if values["ECHO_BODY"] != `{"echo":"[WITHHELD]"}` {
				t.Fatalf("echoed response body = %q, want scrubbed JSON", values["ECHO_BODY"])
			}
			if _, err := os.Stat(filepath.Dir(caPath)); !os.IsNotExist(err) {
				t.Fatalf("proxy CA directory still exists after exit: %v", err)
			}
			entries, err := os.ReadDir(tempRoot)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), "withhold-broker-") {
					t.Fatalf("orphaned proxy directory %q remains in temp root", entry.Name())
				}
			}
		})
	}
}

func TestProxyShapedPlaceholderApprovalAndTrace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	clientBin := buildProxyClient(t)
	const approvalSecret = "approval-real-secret-token-1234567890"
	repo := t.TempDir()
	state := t.TempDir()
	t.Setenv("TMPDIR", t.TempDir())
	writeContract(t, repo, `schema = 1
project = "approval-demo"

[profiles.dev]
store = "vault"

[secrets.API_TOKEN]
allow_hosts = ["127.0.0.1"]
placeholder = "sk-*"
approve = true
`)
	setTestSecret(t, repo, state, "dev", "API_TOKEN", approvalSecret)
	if _, stderr, code := runBinaryInDir(t, repo, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust: code=%d stderr=%q", code, stderr)
	}

	var (
		mu       sync.Mutex
		hits     int
		gotAuths []string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		gotAuths = append(gotAuths, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"echo":"`+approvalSecret+`"}`)
	}))
	defer upstream.Close()

	target := upstream.URL + "/echo"
	t.Chdir(repo)

	origApprover := runBrokerApprover
	defer func() { runBrokerApprover = origApprover }()
	getenv := func(key string) string {
		if key == "WITHHOLD_VAULT_PASSPHRASE" {
			return vaultTestPassphrase
		}
		return os.Getenv(key)
	}
	runInProcess := func(args ...string) (string, string, int) {
		var outBuf, errBuf bytes.Buffer
		code := runCommand(&outBuf, &errBuf, nil, args, getenv)
		return outBuf.String(), errBuf.String(), code
	}

	t.Run("shaped placeholder, allow-once approval, and proxy trace", func(t *testing.T) {
		var requests []broker.ApprovalRequest
		runBrokerApprover = func(ctx context.Context, req broker.ApprovalRequest) (broker.ApprovalDecision, error) {
			requests = append(requests, req)
			return broker.ApprovalAllowOnce, nil
		}
		stdout, stderr, code := runInProcess("-p", "dev", "--dir", state, "--store", "vault", "--proxy-trace", "--",
			clientBin, "envget", target)
		if code != 0 || strings.Contains(stdout+stderr, approvalSecret) {
			t.Fatalf("approval run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		values := parseEnvLines(t, stdout)
		placeholder := values["API_TOKEN"]
		if !strings.HasPrefix(placeholder, "sk-") || !strings.Contains(placeholder, "wh_tok_") {
			t.Fatalf("shaped placeholder = %q, want sk- prefix with bracketed token", placeholder)
		}
		if values["STATUS"] != "200" {
			t.Fatalf("child HTTP status = %q, stdout=%q stderr=%q", values["STATUS"], stdout, stderr)
		}
		if len(requests) != 1 || requests[0].VarName != "API_TOKEN" || requests[0].Host != "127.0.0.1" || requests[0].Method != "GET" || requests[0].Path != "/echo" {
			t.Fatalf("approval requests = %+v", requests)
		}
		if !strings.Contains(stderr, "[proxy] GET 127.0.0.1/echo -> 200 (injected: API_TOKEN)") {
			t.Fatalf("proxy trace missing injected line: stderr=%q", stderr)
		}
		if strings.Contains(stderr, placeholder) || strings.Contains(stderr, "wh_tok_") || strings.Contains(stderr, approvalSecret) {
			t.Fatalf("proxy trace leaked a secret or placeholder: stderr=%q", stderr)
		}
		mu.Lock()
		gotHits := hits
		var lastAuth string
		if len(gotAuths) > 0 {
			lastAuth = gotAuths[len(gotAuths)-1]
		}
		mu.Unlock()
		if gotHits != 1 || lastAuth != "Bearer "+approvalSecret {
			t.Fatalf("upstream hits=%d auth=%q", gotHits, lastAuth)
		}
	})

	t.Run("allow-session approves repeated requests once", func(t *testing.T) {
		mu.Lock()
		before := hits
		mu.Unlock()
		calls := 0
		runBrokerApprover = func(ctx context.Context, req broker.ApprovalRequest) (broker.ApprovalDecision, error) {
			calls++
			if calls == 1 {
				return broker.ApprovalAllowSession, nil
			}
			return broker.ApprovalDeny, nil
		}
		stdout, stderr, code := runInProcess("-p", "dev", "--dir", state, "--store", "vault", "--",
			clientBin, "twice", target)
		if code != 0 || strings.Contains(stdout+stderr, approvalSecret) {
			t.Fatalf("session approval run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		values := parseEnvLines(t, stdout)
		if values["STATUS1"] != "200" || values["STATUS2"] != "200" {
			t.Fatalf("repeated request statuses = %v, stdout=%q stderr=%q", values, stdout, stderr)
		}
		if calls != 1 {
			t.Fatalf("approval calls = %d, want 1 for session approval", calls)
		}
		mu.Lock()
		after := hits
		mu.Unlock()
		if after-before != 2 {
			t.Fatalf("upstream hits delta = %d, want 2", after-before)
		}
	})

	t.Run("deny returns 403 with actionable stderr hint", func(t *testing.T) {
		calls := 0
		runBrokerApprover = func(ctx context.Context, req broker.ApprovalRequest) (broker.ApprovalDecision, error) {
			calls++
			return broker.ApprovalDeny, nil
		}
		stdout, stderr, code := runInProcess("-p", "dev", "--dir", state, "--store", "vault", "--",
			clientBin, "envget", target)
		if code != 0 || strings.Contains(stdout+stderr, approvalSecret) {
			t.Fatalf("denied approval run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		values := parseEnvLines(t, stdout)
		if values["STATUS"] != "403" || !strings.Contains(values["ECHO_BODY"], "withhold_broker_approval_denied") {
			t.Fatalf("denied response = %v, stdout=%q stderr=%q", values, stdout, stderr)
		}
		wantHint := "withhold: proxy denied GET 127.0.0.1/echo for API_TOKEN (approval denied, timed out, or non-interactive)"
		if !strings.Contains(stderr, wantHint) {
			t.Fatalf("stderr missing %q: %q", wantHint, stderr)
		}
		if calls != 1 {
			t.Fatalf("approval calls = %d, want 1", calls)
		}
	})
}

func TestProxyBlocksExfiltration(t *testing.T) {
	t.Parallel()
	clientBin := buildProxyClient(t)
	dir := t.TempDir()
	state := t.TempDir()
	tempRoot := t.TempDir()
	writeContract(t, dir, proxyContract)
	setTestSecret(t, dir, state, "dev", "API_TOKEN", proxyTestSecret)
	if _, stderr, code := runBinaryInDir(t, dir, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust approve: code=%d stderr=%q", code, stderr)
	}

	var httpHits atomic.Int32
	evilHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilHTTP.Close()
	var tlsHits atomic.Int32
	evilTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilTLS.Close()
	evilTLSCA := writeServerCertPEM(t, evilTLS)

	httpURLParsed, err := url.Parse(evilHTTP.URL)
	if err != nil {
		t.Fatal(err)
	}
	tlsURLParsed, err := url.Parse(evilTLS.URL)
	if err != nil {
		t.Fatal(err)
	}
	httpTarget := "http://localhost:" + httpURLParsed.Port() + "/steal"
	tlsLocalTarget := "https://localhost:" + tlsURLParsed.Port() + "/steal"
	tlsEvilTarget := "https://evil.example/steal"

	runEnv := vaultTestEnv(map[string]string{
		"SSL_CERT_FILE": evilTLSCA,
		"TMPDIR":        tempRoot,
	})
	stdout, stderr, code := runBinaryInDir(t, dir, runEnv, "", "run", "-p", "dev", "--dir", state, "--", clientBin, "evil", httpTarget, tlsLocalTarget, tlsEvilTarget)
	if code != 0 {
		t.Fatalf("exfiltration run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, proxyTestSecret) {
		t.Fatalf("exfiltration run leaked secret: stdout=%q stderr=%q", stdout, stderr)
	}
	if httpHits.Load() != 0 || tlsHits.Load() != 0 {
		t.Fatalf("unapproved servers received requests: http=%d tls=%d", httpHits.Load(), tlsHits.Load())
	}
	values := parseEnvLines(t, stdout)
	for _, key := range []string{"HTTP_STATUS", "HTTPS_LOCAL_STATUS", "HTTPS_EVIL_STATUS"} {
		if values[key] != "403" {
			t.Fatalf("%s = %q, want 403; stdout=%q stderr=%q", key, values[key], stdout, stderr)
		}
	}
	for _, want := range []string{
		"proxy blocked placeholder for API_TOKEN to unapproved host localhost",
		`add "localhost" to allow_hosts if expected`,
		"proxy blocked placeholder for API_TOKEN to unapproved host evil.example",
		`add "evil.example" to allow_hosts if expected`,
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("stderr missing %q: %q", want, stderr)
		}
	}
}

func TestProxyFailClosedValidations(t *testing.T) {
	t.Parallel()
	clientBin := buildProxyClient(t)

	t.Run("proxy-only flag with fake profile", func(t *testing.T) {
		dir := t.TempDir()
		env := map[string]string{"WITHHOLD_DIR": t.TempDir()}
		writeContract(t, dir, `schema = 1
project = "proxy-fake"

[profiles.test]
fake = true

[secrets.API_TOKEN]
fake = "wh_fake_token"
`)
		stdout, stderr, code := runBinaryInDir(t, dir, env, "", "run", "-p", "test", "--proxy-only", "--", clientBin, "noop")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "--proxy-only cannot be used with fake profile") || strings.Contains(stdout+stderr, "CHILD_RAN") {
			t.Fatalf("--proxy-only fake: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("mutually exclusive run mode flags", func(t *testing.T) {
		dir := t.TempDir()
		env := map[string]string{"WITHHOLD_DIR": t.TempDir()}
		writeContract(t, dir, proxyContract)
		for _, flags := range [][]string{
			{"--fake", "--proxy-only"},
			{"--fake", "--no-proxy"},
			{"--proxy-only", "--no-proxy"},
		} {
			args := append(append([]string{"run"}, flags...), "--", clientBin, "noop")
			stdout, stderr, code := runBinaryInDir(t, dir, env, "", args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, "cannot be combined") || strings.Contains(stdout+stderr, "CHILD_RAN") {
				t.Fatalf("%v: code=%d stdout=%q stderr=%q", flags, code, stdout, stderr)
			}
		}
		// --proxy-trace and --audit-log cannot be used with --fake or --no-proxy.
		auditPath := filepath.Join(dir, "audit.jsonl")
		for _, flags := range [][]string{
			{"--fake", "--proxy-trace"},
			{"--no-proxy", "--proxy-trace"},
			{"--fake", "--audit-log", auditPath},
			{"--no-proxy", "--audit-log", auditPath},
		} {
			args := append(append([]string{"run"}, flags...), "--", clientBin, "noop")
			stdout, stderr, code := runBinaryInDir(t, dir, env, "", args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, "cannot be used with fake or --no-proxy") || strings.Contains(stdout+stderr, "CHILD_RAN") {
				t.Fatalf("%v: code=%d stdout=%q stderr=%q", flags, code, stdout, stderr)
			}
		}
	})

	t.Run("no-proxy fails closed on strict_egress profile in live and dry-run", func(t *testing.T) {
		dir := t.TempDir()
		state := t.TempDir()
		writeContract(t, dir, `schema = 1
project = "strict-no-proxy"

[profiles.dev]
store = "vault"
strict_egress = true

[secrets.API_TOKEN]
allow_hosts = ["api.example.com"]
`)
		wantErr := `profile "dev" enables strict_egress and cannot be run with --no-proxy; use a profile without strict_egress or edit withhold.toml`
		stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "run", "-p", "dev", "--no-proxy", "--dir", state, "--", clientBin, "noop")
		if code != 2 || stdout != "" || !strings.Contains(stderr, wantErr) || strings.Contains(stdout+stderr, "CHILD_RAN") {
			t.Fatalf("live --no-proxy strict_egress: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "run", "-p", "dev", "--no-proxy", "--dry-run", "--dir", state)
		if code != 2 || stdout != "" || !strings.Contains(stderr, wantErr) {
			t.Fatalf("dry-run --no-proxy strict_egress: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("file secret with allow_hosts is rejected at contract load", func(t *testing.T) {
		dir := t.TempDir()
		state := t.TempDir()
		writeContract(t, dir, `schema = 1
project = "proxy-file-secret"

[profiles.dev]
store = "vault"

[secrets.FILE_SECRET]
type = "file"
allow_hosts = ["127.0.0.1"]
`)
		stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "run", "-p", "dev", "--dir", state, "--", clientBin, "noop")
		if code != 2 || stdout != "" || !strings.Contains(stderr, `type "file" cannot declare allow_hosts`) || strings.Contains(stdout+stderr, "CHILD_RAN") {
			t.Fatalf("file secret with allow_hosts: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("mixed live run proxies allow_hosts and injects direct secret, --no-proxy disables proxy", func(t *testing.T) {
		requireSh(t)
		dir := t.TempDir()
		state := t.TempDir()
		writeContract(t, dir, `schema = 1
project = "mixed-live"

[profiles.dev]
store = "vault"

[secrets.API_TOKEN]
allow_hosts = ["127.0.0.1"]

[secrets.DB_PASSWORD]
fake = "wh_fake_db"
`)
		const dbSecret = "real-db-secret-mixed-12345"
		setTestSecret(t, dir, state, "dev", "API_TOKEN", proxyTestSecret)
		setTestSecret(t, dir, state, "dev", "DB_PASSWORD", dbSecret)
		if _, stderr, code := runBinaryInDir(t, dir, nil, "", "trust", "--dir", state); code != 0 {
			t.Fatalf("trust: code=%d stderr=%q", code, stderr)
		}
		// Default live run: API_TOKEN is a wh_tok_ placeholder, DB_PASSWORD is real (scrubbed if echoed).
		stdout, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "run", "-p", "dev", "--dir", state, "--", "/bin/sh", "-c",
			`printf 'API=%s\nDB_OK=%s\nRESTRICT=%s\n' "$API_TOKEN" "$(if [ "$DB_PASSWORD" = "`+dbSecret+`" ]; then echo yes; else echo no; fi)" "${WITHHOLD_RESTRICT:-none}"`)
		if code != 0 || strings.Contains(stdout+stderr, proxyTestSecret) || strings.Contains(stdout+stderr, dbSecret) {
			t.Fatalf("mixed live run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		vals := parseEnvLines(t, stdout)
		if !strings.HasPrefix(vals["API"], "wh_tok_") || vals["DB_OK"] != "yes" || vals["RESTRICT"] != "none" {
			t.Fatalf("mixed live env = %v", vals)
		}

		// --no-proxy injects API_TOKEN directly (no wh_tok_, no HTTPS_PROXY).
		stdout, stderr, code = runBinaryInDir(t, dir, vaultTestEnv(nil), "", "run", "-p", "dev", "--no-proxy", "--dir", state, "--", "/bin/sh", "-c",
			`printf 'API_OK=%s\nPROXY=%s\n' "$(if [ "$API_TOKEN" = "`+proxyTestSecret+`" ]; then echo yes; else echo no; fi)" "${HTTPS_PROXY:-none}"`)
		if code != 0 || strings.Contains(stdout+stderr, proxyTestSecret) {
			t.Fatalf("--no-proxy run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		vals = parseEnvLines(t, stdout)
		if vals["API_OK"] != "yes" || vals["PROXY"] != "none" {
			t.Fatalf("--no-proxy env = %v", vals)
		}
	})
}

func TestProxyHelp(t *testing.T) {
	t.Parallel()
	stdout, stderr, code := runBinaryInDir(t, t.TempDir(), nil, "", "run", "--help")
	if code != 0 {
		t.Fatalf("run --help: code=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"--fake", "--proxy-only", "--no-proxy", "allow_hosts", `type = "file"`, "OS trust stores"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("run help missing %q:\n%s", want, stdout)
		}
	}
}

func TestPromptBrokerApproval(t *testing.T) {
	req := broker.ApprovalRequest{
		VarName: "STRIPE_SECRET_KEY",
		Host:    "api.stripe.com",
		Method:  "POST",
		Path:    "/v1/charges",
	}

	for _, tc := range []struct {
		name  string
		input string
		want  broker.ApprovalDecision
	}{
		{name: "y allows once", input: "y\n", want: broker.ApprovalAllowOnce},
		{name: "yes allows once", input: "YES\r\n", want: broker.ApprovalAllowOnce},
		{name: "s allows session", input: "s\n", want: broker.ApprovalAllowSession},
		{name: "session allows session", input: "Session\n", want: broker.ApprovalAllowSession},
		{name: "n denies", input: "n\n", want: broker.ApprovalDeny},
		{name: "empty denies", input: "\n", want: broker.ApprovalDeny},
		{name: "eof denies", input: "", want: broker.ApprovalDeny},
		{name: "partial yes with eof denies", input: "y", want: broker.ApprovalDeny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inR, inW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			outR, outW, err := os.Pipe()
			if err != nil {
				_ = inR.Close()
				_ = inW.Close()
				t.Fatal(err)
			}
			defer outR.Close()

			if _, err := io.WriteString(inW, tc.input); err != nil {
				t.Fatal(err)
			}
			_ = inW.Close()

			origOpen := openApprovalTTY
			openApprovalTTY = func() (*ttyIO, error) {
				return &ttyIO{in: inR, out: outW}, nil
			}
			t.Cleanup(func() { openApprovalTTY = origOpen })

			got, err := promptBrokerApproval(context.Background(), req)
			if err != nil {
				t.Fatalf("promptBrokerApproval error = %v", err)
			}
			if got != tc.want {
				t.Fatalf("decision = %v, want %v", got, tc.want)
			}
			promptBytes, err := io.ReadAll(outR)
			if err != nil {
				t.Fatal(err)
			}
			prompt := string(promptBytes)
			for _, want := range []string{"POST", "api.stripe.com/v1/charges", "STRIPE_SECRET_KEY", "[y]es / [s]ession (all POST api.stripe.com) / [n]o:"} {
				if !strings.Contains(prompt, want) {
					t.Fatalf("prompt missing %q: %q", want, prompt)
				}
			}
		})
	}

	t.Run("no controlling tty fails closed", func(t *testing.T) {
		origOpen := openApprovalTTY
		openApprovalTTY = func() (*ttyIO, error) {
			return nil, errors.New("no interactive terminal")
		}
		t.Cleanup(func() { openApprovalTTY = origOpen })

		got, err := promptBrokerApproval(context.Background(), req)
		if err == nil || got != broker.ApprovalDeny {
			t.Fatalf("no tty = (%v, %v), want (ApprovalDeny, non-nil error)", got, err)
		}
	})

	t.Run("context timeout unblocks and denies", func(t *testing.T) {
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer inW.Close()
		outR, outW, err := os.Pipe()
		if err != nil {
			_ = inR.Close()
			t.Fatal(err)
		}
		defer outR.Close()

		origOpen := openApprovalTTY
		openApprovalTTY = func() (*ttyIO, error) {
			return &ttyIO{in: inR, out: outW}, nil
		}
		t.Cleanup(func() { openApprovalTTY = origOpen })

		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		got, err := promptBrokerApproval(ctx, req)
		if !errors.Is(err, context.DeadlineExceeded) || got != broker.ApprovalDeny {
			t.Fatalf("timeout = (%v, %v), want (ApprovalDeny, DeadlineExceeded)", got, err)
		}
	})

	t.Run("openControllingTTY fails closed when stdio is non-interactive", func(t *testing.T) {
		origStdio := ttyHasInteractiveStdio
		ttyHasInteractiveStdio = func() bool { return false }
		t.Cleanup(func() { ttyHasInteractiveStdio = origStdio })

		tty, err := openControllingTTY()
		if err == nil || tty != nil {
			if tty != nil {
				_ = tty.Close()
			}
			t.Fatalf("openControllingTTY with non-interactive stdio = (%v, %v), want nil + error", tty, err)
		}
	})
}

func TestRunProfileStumbleGuardOnExecNotFound(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	writeContract(t, repo, `schema = 1
project = "stumble-demo"
default_profile = "test"

[profiles.test]
[profiles.staging]
fake = true
`)
	_, stderr, code := runBinaryInDir(t, repo, nil, "", "run", "staging", "echo", "hi")
	if code != 2 {
		t.Fatalf("stumble exit code = %d, want 2 (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stderr, "withhold run -p staging echo hi") {
		t.Fatalf("expected -p staging stumble hint, got stderr=%q", stderr)
	}
}

func TestProxyTLSHandshakeFailureHint(t *testing.T) {
	t.Parallel()
	clientBin := buildProxyClient(t)
	dir := t.TempDir()
	state := t.TempDir()
	writeContract(t, dir, proxyContract)
	setTestSecret(t, dir, state, "dev", "API_TOKEN", proxyTestSecret)
	if _, stderr, code := runBinaryInDir(t, dir, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust approve: code=%d stderr=%q", code, stderr)
	}

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	caFile := writeServerCertPEM(t, upstream)
	runEnv := vaultTestEnv(map[string]string{"SSL_CERT_FILE": caFile})

	// Non-zero exit after rejecting ephemeral CA prints a single --no-proxy hint.
	stdout, stderr, code := runBinaryInDir(t, dir, runEnv, "", "run", "-p", "dev", "--dir", state, "--", clientBin, "badca", upstream.URL)
	if code == 0 {
		t.Fatalf("expected non-zero exit when child rejects proxy CA; stdout=%q stderr=%q", stdout, stderr)
	}
	if !strings.Contains(stderr, "local proxy TLS handshake failed") || !strings.Contains(stderr, "--no-proxy") {
		t.Fatalf("expected TLS handshake failure hint on stderr, got: %q", stderr)
	}
	if strings.Contains(stdout+stderr, proxyTestSecret) {
		t.Fatalf("secret leaked in TLS handshake failure output")
	}

	// Exit 0 stays silent even if a handled TLS handshake error occurred.
	stdout, stderr, code = runBinaryInDir(t, dir, runEnv, "", "run", "-p", "dev", "--dir", state, "--", clientBin, "badca", upstream.URL, "ignore")
	if code != 0 {
		t.Fatalf("expected exit 0 when child ignores TLS error; code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stderr, "local proxy TLS handshake failed") {
		t.Fatalf("unexpected TLS handshake hint on exit 0: stderr=%q", stderr)
	}
}

func TestBrokerAuditHandlerCleartextVsUnapprovedHost(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	handler := brokerAuditHandler(nil, &buf, false)

	handler(broker.Event{
		Action:  "blocked_exfiltration",
		VarName: "OPENAI_API_KEY",
		Host:    "api.openai.com",
		Method:  "GET",
		Path:    "/v1/models",
		Reason:  "cleartext HTTP is blocked for non-loopback hosts",
	})
	cleartextMsg := buf.String()
	if !strings.Contains(cleartextMsg, "cleartext HTTP") || !strings.Contains(cleartextMsg, "https://") {
		t.Fatalf("expected cleartext HTTP hint on stderr, got: %q", cleartextMsg)
	}
	if strings.Contains(cleartextMsg, "allow_hosts") {
		t.Fatalf("cleartext stderr message should not suggest allow_hosts: %q", cleartextMsg)
	}

	buf.Reset()
	handler(broker.Event{
		Action:  "blocked_exfiltration",
		VarName: "OPENAI_API_KEY",
		Host:    "evil.example",
		Method:  "POST",
		Path:    "/steal",
	})
	unapprovedMsg := buf.String()
	if !strings.Contains(unapprovedMsg, "unapproved host") || !strings.Contains(unapprovedMsg, "allow_hosts") {
		t.Fatalf("expected unapproved host hint on stderr, got: %q", unapprovedMsg)
	}

	for _, reason := range []string{
		"AWS SigV4a requests are not supported by the withhold proxy",
		"AWS SigV4 presigned query-string requests are not supported by the withhold proxy",
		"AWS SigV4 body checksum headers cannot be updated after placeholder substitution",
	} {
		buf.Reset()
		handler(broker.Event{
			Action:  "blocked_policy",
			VarName: "AWS_SECRET_ACCESS_KEY",
			Host:    "bucket.s3.us-east-1.amazonaws.com",
			Method:  "PUT",
			Path:    "/obj",
			Reason:  reason,
		})
		sigv4Msg := buf.String()
		if !strings.Contains(sigv4Msg, "--no-proxy") || strings.Contains(sigv4Msg, "allow_methods") {
			t.Fatalf("unexpected SigV4 audit message for %q: %q", reason, sigv4Msg)
		}
	}

	// strict_egress profiles reject --no-proxy, so the hint must name the
	// compatible profile instead of recommending --no-proxy bare.
	buf.Reset()
	strictHandler := brokerAuditHandler(nil, &buf, true)
	strictHandler(broker.Event{
		Action:  "blocked_policy",
		VarName: "AWS_SECRET_ACCESS_KEY",
		Host:    "bucket.s3.us-east-1.amazonaws.com",
		Method:  "PUT",
		Path:    "/obj",
		Reason:  "AWS SigV4a requests are not supported by the withhold proxy",
	})
	if msg := buf.String(); !strings.Contains(msg, "profile without strict_egress") || strings.Contains(msg, "or run with --no-proxy") {
		t.Fatalf("strict_egress SigV4 audit message should not recommend bare --no-proxy: %q", msg)
	}
}

func TestReportBrokerFailureHintsZeroTraffic(t *testing.T) {
	t.Parallel()
	startBroker := func(t *testing.T, secrets []broker.Secret, strict bool) *broker.Broker {
		t.Helper()
		b, err := broker.Start(broker.Options{
			Secrets:      secrets,
			StrictEgress: strict,
		})
		if err != nil {
			t.Fatalf("broker.Start: %v", err)
		}
		t.Cleanup(func() { _ = b.Close() })
		return b
	}
	proxiedSecret := []broker.Secret{{
		VarName:    "OPENAI_API_KEY",
		Value:      "sk-zero-traffic-test-value",
		AllowHosts: []string{"api.openai.com"},
	}}

	// 1. Clean non-zero exit (1) with 0 requests and proxied secrets emits the note.
	var buf bytes.Buffer
	b1 := startBroker(t, proxiedSecret, false)
	reportBrokerFailureHints(&buf, b1, 1, nil, false)
	if !strings.Contains(buf.String(), "0 requests reached the local proxy") || !strings.Contains(buf.String(), "HTTPS_PROXY") {
		t.Fatalf("expected 0-request note on exit 1, got: %q", buf.String())
	}

	// 2. Exit 0 stays silent.
	buf.Reset()
	b2 := startBroker(t, proxiedSecret, false)
	reportBrokerFailureHints(&buf, b2, 0, nil, false)
	if buf.Len() != 0 {
		t.Fatalf("unexpected hint on exit 0: %q", buf.String())
	}

	// 3. Signal exit (e.g. Ctrl-C 130) and command-not-found (127 / runErr != nil) stay silent.
	for _, tc := range []struct {
		code int
		err  error
	}{
		{code: 130, err: nil},
		{code: 143, err: nil},
		{code: 126, err: nil},
		{code: 127, err: errors.New("not found")},
		{code: 1, err: errors.New("start error")},
	} {
		buf.Reset()
		b := startBroker(t, proxiedSecret, false)
		reportBrokerFailureHints(&buf, b, tc.code, tc.err, false)
		if buf.Len() != 0 {
			t.Fatalf("unexpected hint for exit=%d err=%v: %q", tc.code, tc.err, buf.String())
		}
	}

	// 4. strict_egress-only broker with zero proxied secrets stays silent.
	buf.Reset()
	bStrict := startBroker(t, nil, true)
	reportBrokerFailureHints(&buf, bStrict, 1, nil, true)
	if buf.Len() != 0 {
		t.Fatalf("unexpected 0-request hint on strict_egress-only broker: %q", buf.String())
	}

	// 5. strict_egress with proxied secrets must not recommend bare --no-proxy.
	buf.Reset()
	bStrictProxied := startBroker(t, proxiedSecret, true)
	reportBrokerFailureHints(&buf, bStrictProxied, 1, nil, true)
	if !strings.Contains(buf.String(), "strict_egress profiles reject --no-proxy") {
		t.Fatalf("expected strict_egress-aware hint, got: %q", buf.String())
	}

	// 6. After at least one request reaches the proxy, exit 1 stays silent.
	bUsed := startBroker(t, proxiedSecret, false)
	proxyURL, err := url.Parse(bUsed.ProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	req, _ := http.NewRequest(http.MethodGet, "http://evil.example/test", nil)
	req.Header.Set("Authorization", "Bearer "+bUsed.Placeholders()["OPENAI_API_KEY"])
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	_ = resp.Body.Close()
	buf.Reset()
	reportBrokerFailureHints(&buf, bUsed, 1, nil, false)
	if buf.Len() != 0 {
		t.Fatalf("unexpected 0-request hint after request hit proxy: %q", buf.String())
	}
}
