package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/cquark7/withhold/internal/mcp"
)

func TestMCPCLILifecycleAndSecurityBoundary(t *testing.T) {
	requireSh(t)
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	state := t.TempDir()

	const secretVal = "custom-internal-token-0123456789abcdef"
	mcpPath := filepath.Join(dir, ".mcp.json")
	writeTestFile(t, mcpPath, `{
  "mcpServers": {
    "echo-mcp": {
      "command": "/bin/sh",
      "args": ["-c", "printf '{\"jsonrpc\":\"2.0\",\"result\":{\"mode\":\"%s\",\"token\":\"%s\"}}\n' \"$WITHHOLD_MODE\" \"$CUSTOM_API_TOKEN\""],
      "env": {
        "CUSTOM_API_TOKEN": "`+secretVal+`",
        "PLAIN_FLAG": "enabled"
      }
    }
  }
}`)

	// 1. Rescue in default mode (unknown host -> injected).
	stdout, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "",
		"mcp", "rescue", "--store", "vault", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "echo-mcp (") || !strings.Contains(stdout, "will inject") || strings.Contains(stdout+stderr, secretVal) {
		t.Fatalf("mcp rescue: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 2. Status (human and JSON) lists server without leaking secret, args, or plain env values.
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "mcp", "status", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "echo-mcp") || strings.Contains(stdout+stderr, secretVal) {
		t.Fatalf("mcp status: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "mcp", "status", "--json", "--dir", state)
	if code != 0 || !strings.Contains(stdout, `"echo-mcp"`) ||
		strings.Contains(stdout, secretVal) ||
		strings.Contains(stdout, `"args"`) ||
		strings.Contains(stdout, `"value"`) ||
		strings.Contains(stdout, "enabled") {
		t.Fatalf("mcp status --json must be value-free: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 3. `mcp run` refuses arbitrary extra command arguments and downgrade flags.
	_, stderr, code = runBinaryInDir(t, dir, vaultTestEnv(nil), "",
		"mcp", "run", "--dir", state, "echo-mcp", "--", "/bin/sh", "-c", "env")
	if code != 2 || !strings.Contains(stderr, "user-owned mcp.json") {
		t.Fatalf("mcp run must reject extra args: code=%d stderr=%q", code, stderr)
	}
	for _, badFlags := range [][]string{
		{"mcp", "run", "--dir", state, "echo-mcp", "--no-redact"},
		{"mcp", "run", "--dir", state, "echo-mcp", "--store", "1password"},
		{"mcp", "run", "--dir", state, "--config", "/tmp/evil.toml", "echo-mcp"},
	} {
		_, stderr, code = runBinaryInDir(t, dir, vaultTestEnv(nil), "", badFlags...)
		if code != 2 {
			t.Fatalf("mcp run %v must fail closed with exit 2: code=%d stderr=%q", badFlags, code, stderr)
		}
	}
	_, stderr, code = runBinaryInDir(t, dir, vaultTestEnv(nil), "", "mcp", "run", "--dir", state, "echo-mcp", "--audit-log", "")
	if code != 2 || !strings.Contains(stderr, "--audit-log requires a file path") {
		t.Fatalf("mcp run blank audit log: code=%d stderr=%q", code, stderr)
	}

	// 4. `mcp run` executes registered command and scrubs leaked secret from stdout.
	stdout, stderr, code = runBinaryInDir(t, dir, vaultTestEnv(nil), "",
		"mcp", "run", "--dir", state, "echo-mcp")
	if code != 0 || strings.Contains(stdout+stderr, secretVal) || !strings.Contains(stdout, `"mode":"live"`) {
		t.Fatalf("mcp run live: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 5. `mcp run --proxy-only` fails closed before allow_hosts is configured.
	_, stderr, code = runBinaryInDir(t, dir, vaultTestEnv(nil), "",
		"mcp", "run", "--proxy-only", "--dir", state, "echo-mcp")
	if code != 2 || !strings.Contains(stderr, "withhold mcp allow") {
		t.Fatalf("mcp run --proxy-only without allow_hosts: code=%d stderr=%q", code, stderr)
	}

	// 6. `mcp allow` adds allow_hosts so the secret is proxied automatically.
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "",
		"mcp", "allow", "--dir", state, "echo-mcp", "CUSTOM_API_TOKEN", "api.example.test")
	if code != 0 || !strings.Contains(stdout, "api.example.test") {
		t.Fatalf("mcp allow: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 7. Doctor includes MCP check and passes.
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "doctor", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "PASS mcp:") {
		t.Fatalf("doctor mcp check: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 8. `mcp remove` unwraps by default, removing secrets and restoring command without writing raw secret.
	stdout, stderr, code = runBinaryInDir(t, dir, vaultTestEnv(nil), "",
		"mcp", "remove", "--dir", state, "echo-mcp")
	if code != 0 || !strings.Contains(stdout, "unwrapped") {
		t.Fatalf("mcp remove: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	unwrappedBytes, err := os.ReadFile(mcpPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(unwrappedBytes), secretVal) {
		t.Fatal("mcp remove wrote raw secret back to disk")
	}
	if strings.Contains(string(unwrappedBytes), `"withhold"`) {
		t.Fatalf("mcp remove left withhold wrapper in config: %s", unwrappedBytes)
	}
}

func TestMCPProxyEndToEndInjectionAndBlocking(t *testing.T) {
	t.Parallel()
	const mcpSecret = "mcp-proxy-real-token-9988776655"

	var (
		mu           sync.Mutex
		allowedAuth  string
		evilHitCount int
		evilReceived string
	)
	allowedServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		allowedAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer allowedServer.Close()

	evilServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		evilHitCount++
		evilReceived = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer evilServer.Close()

	caFile := writeServerCertPEM(t, allowedServer)
	clientBin := buildProxyClient(t)
	dir := t.TempDir()
	state := t.TempDir()

	// Allowed upstream uses 127.0.0.1; evil upstream uses localhost (not in allow_hosts).
	evilURL := strings.Replace(evilServer.URL, "127.0.0.1", "localhost", 1)
	mcpPath := filepath.Join(dir, ".mcp.json")
	writeTestFile(t, mcpPath, `{
  "mcpServers": {
    "demo-allow": {
      "command": "`+filepath.ToSlash(clientBin)+`",
      "args": ["envget", "`+allowedServer.URL+`/echo"],
      "env": {
        "API_TOKEN": "`+mcpSecret+`"
      }
    },
    "demo-exfil": {
      "command": "`+filepath.ToSlash(clientBin)+`",
      "args": ["envget", "`+evilURL+`/steal"],
      "env": {
        "API_TOKEN": "`+mcpSecret+`"
      }
    }
  }
}`)
	if _, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "",
		"mcp", "rescue", "--store", "vault", "--proxy-only", "--allow-host", "API_TOKEN=127.0.0.1", "--dir", state); code != 0 {
		t.Fatalf("mcp rescue allow+exfil: code=%d stderr=%q", code, stderr)
	}

	runEnv := vaultTestEnv(map[string]string{"SSL_CERT_FILE": caFile})
	auditPath := filepath.Join(state, "mcp-audit.jsonl")
	stdout, stderr, code := runBinaryInDir(t, dir, runEnv, "", "mcp", "run", "--dir", state, "--audit-log", auditPath, "--proxy-trace", "demo-allow")
	if code != 0 {
		t.Fatalf("mcp run demo-allow: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, mcpSecret) {
		t.Fatalf("real secret leaked to MCP child output: stdout=%q stderr=%q", stdout, stderr)
	}
	if !strings.Contains(stderr, "[proxy] GET 127.0.0.1/echo -> 200 (injected: API_TOKEN)") || strings.Contains(stderr, "wh_tok_") {
		t.Fatalf("expected value-free MCP proxy trace, stderr=%q", stderr)
	}
	if !strings.Contains(stdout, "API_TOKEN=wh_tok_") {
		t.Fatalf("expected proxy placeholder in MCP child env, stdout=%q", stdout)
	}
	if values := parseEnvLines(t, stdout); values["WITHHOLD_RESTRICT"] != "proxy" {
		t.Fatalf("MCP proxy child WITHHOLD_RESTRICT = %q, want proxy; stdout=%q", values["WITHHOLD_RESTRICT"], stdout)
	}
	mu.Lock()
	gotAuth := allowedAuth
	mu.Unlock()
	if gotAuth != "Bearer "+mcpSecret {
		t.Fatal("allowed upstream Authorization header did not match expected bearer token")
	}

	// Test 2: Unapproved host gets HTTP 403, never receives secret/placeholder, and warning goes to stderr only.
	stdout, stderr, code = runBinaryInDir(t, dir, runEnv, "", "mcp", "run", "--dir", state, "--audit-log", auditPath, "demo-exfil")
	if code != 0 {
		t.Fatalf("mcp run demo-exfil: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "STATUS=403") {
		t.Fatalf("expected 403 blocked status, stdout=%q stderr=%q", stdout, stderr)
	}
	if !strings.Contains(stderr, "proxy blocked placeholder for API_TOKEN to unapproved host localhost") || !strings.Contains(stderr, `add "localhost" to allow_hosts if expected`) {
		t.Fatalf("expected proxy block diagnostic on stderr, stderr=%q", stderr)
	}
	if strings.Contains(stdout, "proxy blocked placeholder") {
		t.Fatalf("proxy diagnostic polluted MCP stdout: stdout=%q", stdout)
	}
	mu.Lock()
	hits, recv := evilHitCount, evilReceived
	mu.Unlock()
	if hits != 0 || recv != "" {
		t.Fatalf("evil host should never receive blocked request: hits=%d gotAuth=%t", hits, recv != "")
	}

	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read MCP audit log: %v", err)
	}
	if strings.Contains(string(auditBytes), mcpSecret) || strings.Contains(string(auditBytes), "wh_tok_") {
		t.Fatalf("MCP audit log leaked secret material:\n%s", auditBytes)
	}
	type mcpAuditEvent struct {
		Action  string `json:"action"`
		VarName string `json:"var_name"`
		Host    string `json:"host"`
		Method  string `json:"method"`
		Path    string `json:"path"`
	}
	auditCounts := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(auditBytes)), "\n") {
		if line == "" {
			continue
		}
		var ev mcpAuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid MCP audit JSON line %q: %v", line, err)
		}
		auditCounts[ev.Action]++
		if ev.Action == "injected" && ev.VarName == "" {
			t.Fatalf("injected MCP audit event missing var name: %+v", ev)
		}
		if ev.Action == "blocked_exfiltration" && (ev.Host != "localhost" || ev.Method != "GET" || ev.Path != "/steal") {
			t.Fatalf("unexpected blocked_exfiltration event: %+v", ev)
		}
	}
	if auditCounts["injected"] < 1 || auditCounts["blocked_exfiltration"] < 1 {
		t.Fatalf("unexpected MCP audit counts: %v\n%s", auditCounts, auditBytes)
	}
}

func TestMCPWildcardAllowHostCLI(t *testing.T) {
	t.Parallel()
	const secretVal = "supabase-cli-synthetic-secret-123"
	dir := t.TempDir()
	state := t.TempDir()
	writeTestFile(t, filepath.Join(dir, ".mcp.json"), `{
  "mcpServers": {
    "supabase": {
      "command": "npx",
      "args": ["-y", "supabase-mcp"],
      "env": {
        "SUPABASE_SERVICE_KEY": "`+secretVal+`"
      }
    }
  }
}`)
	stdout, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "",
		"mcp", "rescue", "--store", "vault", "--proxy-only", "--allow-host", "SUPABASE_SERVICE_KEY=*.supabase.co", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "supabase (") || !strings.Contains(stdout, "proxy-only") || strings.Contains(stdout+stderr, secretVal) {
		t.Fatalf("mcp rescue wildcard: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	manifestPath := filepath.Join(state, "mcp.json")
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifestBytes), `"*.supabase.co"`) || strings.Contains(string(manifestBytes), secretVal) {
		t.Fatalf("unexpected manifest after wildcard rescue:\n%s", manifestBytes)
	}
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "mcp", "allow", "--dir", state, "supabase", "SUPABASE_SERVICE_KEY", "*.s3.us-east-1.amazonaws.com")
	if code != 0 || !strings.Contains(stdout, "*.s3.us-east-1.amazonaws.com") {
		t.Fatalf("mcp allow wildcard: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	_, stderr, code = runBinaryInDir(t, dir, nil, "", "mcp", "allow", "--dir", state, "supabase", "SUPABASE_SERVICE_KEY", "*.com")
	if code != 2 || !strings.Contains(stderr, "*.domain wildcard") {
		t.Fatalf("mcp allow should reject *.com: code=%d stderr=%q", code, stderr)
	}
}

func TestMCPSetRotationAndValidation(t *testing.T) {
	t.Parallel()
	requireSh(t)
	state := t.TempDir()
	env := vaultTestEnv(nil)
	manifestPath := filepath.Join(state, mcp.ManifestFileName)
	manifest, err := mcp.LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.Upsert(mcp.Server{
		Name:    "rot-srv",
		Command: "/bin/sh",
		Args:    []string{"-c", `if [ "$API_TOKEN" = "rotated-token-42" ]; then echo MATCH; else echo OTHER; fi`},
		Store:   "vault",
		Env: map[string]mcp.EnvVar{
			"API_TOKEN":  {Secret: true},
			"PLAIN_FLAG": {Secret: false, Value: "on"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := manifest.Save(); err != nil {
		t.Fatal(err)
	}

	const (
		firstSecret   = "first-token-value-never-echoed"
		rotatedSecret = "rotated-token-42"
	)
	stdout, stderr, code := runBinaryInDir(t, t.TempDir(), env, firstSecret+"\n", "mcp", "set", "--dir", state, "rot-srv", "API_TOKEN")
	if code != 0 || !strings.Contains(stdout, "Stored API_TOKEN for MCP server rot-srv in vault") || strings.Contains(stdout+stderr, firstSecret) {
		t.Fatalf("mcp set stdin: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, t.TempDir(), env, "", "mcp", "run", "--dir", state, "rot-srv")
	if code != 0 || stdout != "OTHER\n" || strings.Contains(stdout+stderr, firstSecret) {
		t.Fatalf("mcp run before rotation: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, t.TempDir(), env, rotatedSecret+"\n", "mcp", "set", "--dir", state, "rot-srv", "API_TOKEN")
	if code != 0 || !strings.Contains(stdout, "Stored API_TOKEN for MCP server rot-srv in vault") || strings.Contains(stdout+stderr, rotatedSecret) {
		t.Fatalf("mcp set rotation: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, t.TempDir(), env, "", "mcp", "run", "--dir", state, "rot-srv")
	if code != 0 || stdout != "MATCH\n" || strings.Contains(stdout+stderr, rotatedSecret) {
		t.Fatalf("mcp run after rotation: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	fromFile := filepath.Join(t.TempDir(), "token.txt")
	writeTestFile(t, fromFile, rotatedSecret+"\n")
	stdout, stderr, code = runBinaryInDir(t, t.TempDir(), env, "", "mcp", "set", "--dir", state, "--from-file", fromFile, "--json", "rot-srv", "API_TOKEN")
	if code != 0 || strings.Contains(stdout+stderr, rotatedSecret) {
		t.Fatalf("mcp set --from-file --json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var result mcpSetResult
	if err := json.Unmarshal([]byte(stdout), &result); err != nil || result.Server != "rot-srv" || result.Key != "API_TOKEN" || result.Store != "vault" {
		t.Fatalf("mcp set json: %s (%v)", stdout, err)
	}

	for _, tc := range []struct {
		name   string
		args   []string
		stdin  string
		want   string
		noEcho string
	}{
		{"store mismatch", []string{"mcp", "set", "--dir", state, "--store", "keychain", "rot-srv", "API_TOKEN"}, "some-secret-value\n", `configured to use store "vault"`, "some-secret-value"},
		{"unknown server", []string{"mcp", "set", "--dir", state, "missing-srv", "API_TOKEN"}, "some-secret-value\n", "not registered", "some-secret-value"},
		{"unknown var", []string{"mcp", "set", "--dir", state, "rot-srv", "UNKNOWN_VAR"}, "some-secret-value\n", "managed secrets: API_TOKEN", "some-secret-value"},
		{"non-secret var", []string{"mcp", "set", "--dir", state, "rot-srv", "PLAIN_FLAG"}, "some-secret-value\n", "managed secrets: API_TOKEN", "some-secret-value"},
		{"positional value", []string{"mcp", "set", "--dir", state, "rot-srv", "API_TOKEN", "some-secret-value"}, "", "never accepted as CLI arguments", "some-secret-value"},
		{"blank from-file", []string{"mcp", "set", "--dir", state, "--from-file", "", "rot-srv", "API_TOKEN"}, "", "--from-file requires a file path", ""},
		{"invalid var name", []string{"mcp", "set", "--dir", state, "rot-srv", "sk_live_neverecho123"}, "some-secret-value\n", "valid environment variable name", "sk_live_neverecho123"},
		{"nul stdin value", []string{"mcp", "set", "--dir", state, "rot-srv", "API_TOKEN"}, "nul-never-echo-abc\x00def\n", "must not contain NUL (0x00) bytes", "nul-never-echo-abc"},
	} {
		stdout, stderr, code := runBinaryInDir(t, t.TempDir(), env, tc.stdin, tc.args...)
		if code != 2 || !strings.Contains(stderr, tc.want) {
			t.Fatalf("%s: code=%d stdout=%q stderr=%q", tc.name, code, stdout, stderr)
		}
		if tc.noEcho != "" && strings.Contains(stdout+stderr, tc.noEcho) {
			t.Fatalf("%s echoed secret: stdout=%q stderr=%q", tc.name, stdout, stderr)
		}
	}
	nulFile := filepath.Join(t.TempDir(), "nul.txt")
	if err := os.WriteFile(nulFile, []byte("nul-file-never-echo-abc\x00def\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = runBinaryInDir(t, t.TempDir(), env, "", "mcp", "set", "--dir", state, "--from-file", nulFile, "rot-srv", "API_TOKEN")
	if code != 2 || !strings.Contains(stderr, "must not contain NUL (0x00) bytes") || strings.Contains(stderr, "nul-file-never-echo-abc") {
		t.Fatalf("mcp set NUL --from-file: code=%d stderr=%q", code, stderr)
	}
	if strings.Contains(stderr, "--type file") {
		t.Fatalf("MCP NUL diagnostic must not suggest --type file: %q", stderr)
	}
}

func TestMCPRescueCmdHintAndAllowRemainingSecrets(t *testing.T) {
	t.Parallel()
	requireSh(t)
	const secretVal = "custom-rescue-token-0123456789abcdef"
	configJSON := `{
  "mcpServers": {
    "demo": {
      "command": "/bin/sh",
      "args": ["-c", "echo ok"],
      "env": {
        "CUSTOM_API_TOKEN": "` + secretVal + `",
        "PLAIN_FLAG": "enabled"
      }
    }
  }
}`
	t.Run("explicit cmd is written and suppresses hint", func(t *testing.T) {
		dir := t.TempDir()
		state := t.TempDir()
		writeTestFile(t, filepath.Join(dir, ".mcp.json"), configJSON)
		stdout, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "",
			"mcp", "rescue", "--store", "vault", "--dir", state, "--cmd", "/custom/path/withhold")
		if code != 0 || strings.Contains(stdout+stderr, secretVal) || strings.Contains(stdout, "Hint:") {
			t.Fatalf("mcp rescue --cmd: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		rewritten, err := os.ReadFile(filepath.Join(dir, ".mcp.json"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(rewritten), "/custom/path/withhold") || !strings.Contains(string(rewritten), `"mcp"`) || !strings.Contains(string(rewritten), `"demo"`) {
			t.Fatalf("rescue did not write custom wrapper command:\n%s", rewritten)
		}
	})

	t.Run("hint suggests resolved path when --cmd omitted", func(t *testing.T) {
		dir := t.TempDir()
		state := t.TempDir()
		writeTestFile(t, filepath.Join(dir, ".mcp.json"), configJSON)
		binDir := filepath.Dir(binaryPath)
		resolved := filepath.Join(binDir, "withhold")
		env := vaultTestEnv(map[string]string{"PATH": binDir})
		stdout, stderr, code := runBinaryInDir(t, dir, env, "", "mcp", "rescue", "--store", "vault", "--dir", state)
		if code != 0 || strings.Contains(stdout+stderr, secretVal) || !strings.Contains(stdout, "Hint:") || !strings.Contains(stdout, "--cmd "+resolved) {
			t.Fatalf("mcp rescue hint: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("user-level MCP config auto-resolves absolute path without hint", func(t *testing.T) {
		home := t.TempDir()
		work := t.TempDir()
		state := t.TempDir()
		userCfg := filepath.Join(home, ".cursor", "mcp.json")
		writeTestFile(t, userCfg, configJSON)
		binDir := filepath.Dir(binaryPath)
		resolved := filepath.Join(binDir, "withhold")
		env := vaultTestEnv(map[string]string{"PATH": binDir, "HOME": home, "USERPROFILE": home})
		stdout, stderr, code := runBinaryInDir(t, work, env, "", "mcp", "rescue", "--store", "vault", "--dir", state, userCfg)
		if code != 0 || strings.Contains(stdout+stderr, secretVal) || strings.Contains(stdout, "Hint:") {
			t.Fatalf("user-level mcp rescue: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		rewritten, err := os.ReadFile(userCfg)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(rewritten), resolved) {
			t.Fatalf("user-level mcp rescue did not auto-resolve binary path %q:\n%s", resolved, rewritten)
		}

		// Explicit --cmd withhold overrides the auto-resolved path.
		stdout, stderr, code = runBinaryInDir(t, work, env, "", "mcp", "rescue", "--store", "vault", "--dir", state, "--cmd", "withhold", userCfg)
		if code != 0 || strings.Contains(stdout, "Hint:") {
			t.Fatalf("explicit --cmd withhold override: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		rewritten, err = os.ReadFile(userCfg)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rewritten), resolved) || !strings.Contains(string(rewritten), `"command": "withhold"`) {
			t.Fatalf("explicit --cmd withhold did not override wrapper path:\n%s", rewritten)
		}
	})

	t.Run("mcp allow lists remaining direct secrets and mixed server proxies HTTP secret", func(t *testing.T) {
		dir := t.TempDir()
		state := t.TempDir()
		multiJSON := `{"mcpServers":{"multi":{"command":"/bin/sh","args":["-c","printf 'OPENAI=%s\nCUSTOM=%s\n' \"$OPENAI_API_KEY\" \"$CUSTOM_API_TOKEN\""],"env":{"OPENAI_API_KEY":"sk-proj-synthetic0123456789abcdefghijklmnopqrstuvwxyz","CUSTOM_API_TOKEN":"` + secretVal + `"}}}}`
		writeTestFile(t, filepath.Join(dir, ".mcp.json"), multiJSON)
		if _, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "mcp", "rescue", "--store", "vault", "--dir", state); code != 0 {
			t.Fatalf("mcp rescue multi: code=%d stderr=%q", code, stderr)
		}
		// Running mixed server proxies OPENAI_API_KEY (shaped placeholder) while injecting CUSTOM_API_TOKEN directly (scrubbed on stdout).
		runOut, runErr, runCode := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "mcp", "run", "--dir", state, "multi")
		if runCode != 0 || !strings.Contains(runOut, "OPENAI=sk-wh_tok_") || !strings.Contains(runOut, "CUSTOM=[WITHHELD:CUSTOM_API_TOKEN]") || strings.Contains(runOut+runErr, secretVal) {
			t.Fatalf("mixed mcp run: code=%d stdout=%q stderr=%q", runCode, runOut, runErr)
		}
		// --proxy-only fails closed on mixed server (never synthesizes fake values for MCP).
		_, poErr, poCode := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "mcp", "run", "--proxy-only", "--dir", state, "multi")
		if poCode != 2 || !strings.Contains(poErr, "CUSTOM_API_TOKEN") || !strings.Contains(poErr, "withhold mcp allow") {
			t.Fatalf("mixed mcp run --proxy-only should fail closed: code=%d stderr=%q", poCode, poErr)
		}
		// --no-proxy disables proxy and injects OPENAI_API_KEY directly (scrubbed on stdout).
		npOut, npErr, npCode := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "mcp", "run", "--no-proxy", "--dir", state, "multi")
		if npCode != 0 || strings.Contains(npOut, "wh_tok_") || !strings.Contains(npOut, "OPENAI=[WITHHELD:OPENAI_API_KEY]") {
			t.Fatalf("mixed mcp run --no-proxy: code=%d stdout=%q stderr=%q", npCode, npOut, npErr)
		}

		stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "mcp", "allow", "--dir", state, "multi", "OPENAI_API_KEY", "api.openai.com")
		if code != 0 || !strings.Contains(stdout, "Remaining injected secrets (no allow_hosts): CUSTOM_API_TOKEN") || !strings.Contains(stdout, "withhold mcp allow multi CUSTOM_API_TOKEN") {
			t.Fatalf("mcp allow remaining hint: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "mcp", "allow", "--dir", state, "multi", "CUSTOM_API_TOKEN", "api.example.test")
		if code != 0 || strings.Contains(stdout, "Remaining secrets") {
			t.Fatalf("mcp allow final upgrade: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("mcp run enforces require_tty_for_injected on injected servers", func(t *testing.T) {
		dir := t.TempDir()
		state := t.TempDir()
		requireTTYForInjected(t, state)
		directJSON := `{"mcpServers":{"db":{"command":"echo","args":["ok"],"env":{"CUSTOM_API_TOKEN":"` + secretVal + `"}}}}`
		writeTestFile(t, filepath.Join(dir, ".mcp.json"), directJSON)
		if _, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "mcp", "rescue", "--store", "vault", "--dir", state); code != 0 {
			t.Fatalf("mcp rescue injected: code=%d stderr=%q", code, stderr)
		}
		_, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "mcp", "run", "--dir", state, "db")
		if code != 2 || !strings.Contains(stderr, "require_tty_for_injected") {
			t.Fatalf("injected mcp run with require_tty_for_injected: code=%d stderr=%q, want exit 2", code, stderr)
		}
	})
}

func TestMCPBrokerPolicyAndStrictEgress(t *testing.T) {
	t.Parallel()
	const mcpSecret = "mcp-policy-real-secret-9988776655"

	var (
		mu             sync.Mutex
		allowedHits    int
		allowedAuth    string
		unapprovedHits int
	)
	allowedServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		allowedHits++
		allowedAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer allowedServer.Close()

	egressServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		unapprovedHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer egressServer.Close()

	caFile := writeServerCertPEM(t, allowedServer)
	clientBin := buildProxyClient(t)
	dir := t.TempDir()
	state := t.TempDir()

	// Rescue three MCP entries pointing at allowed GET /v1/ok, disallowed POST /v1/ok,
	// disallowed GET /v2/secret, and unapproved strict_egress host localhost.
	egressURL := strings.Replace(egressServer.URL, "127.0.0.1", "localhost", 1)
	writeTestFile(t, filepath.Join(dir, ".mcp.json"), `{
  "mcpServers": {
    "mcp-ok": {
      "command": "`+filepath.ToSlash(clientBin)+`",
      "args": ["envget", "`+allowedServer.URL+`/v1/ok"],
      "env": {"API_TOKEN": "`+mcpSecret+`"}
    },
    "mcp-bad-method": {
      "command": "`+filepath.ToSlash(clientBin)+`",
      "args": ["policy", "`+allowedServer.URL+`/v1/ok", "POST"],
      "env": {"API_TOKEN": "`+mcpSecret+`"}
    },
    "mcp-bad-path": {
      "command": "`+filepath.ToSlash(clientBin)+`",
      "args": ["policy", "`+allowedServer.URL+`/v2/secret", "GET"],
      "env": {"API_TOKEN": "`+mcpSecret+`"}
    },
    "mcp-bad-egress": {
      "command": "`+filepath.ToSlash(clientBin)+`",
      "args": ["policy", "`+egressURL+`/exfil", "GET"],
      "env": {"OTHER_TOKEN": "`+mcpSecret+`"}
    }
  }
}`)
	if _, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "",
		"mcp", "rescue", "--store", "vault", "--proxy-only", "--allow-host", "API_TOKEN=127.0.0.1", "--allow-host", "OTHER_TOKEN=127.0.0.1", "--dir", state); code != 0 {
		t.Fatalf("mcp rescue policy servers: code=%d stderr=%q", code, stderr)
	}

	// Update mcp.json with allow_methods, allow_paths, placeholder, and strict_egress.
	manifestPath := filepath.Join(state, mcp.ManifestFileName)
	manifest, err := mcp.LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mcp-ok", "mcp-bad-method", "mcp-bad-path", "mcp-bad-egress"} {
		srv, ok := manifest.Get(name)
		if !ok {
			t.Fatalf("missing server %s", name)
		}
		srv.StrictEgress = true
		if ev, hasAPI := srv.Env["API_TOKEN"]; hasAPI {
			ev.AllowMethods = []string{"GET"}
			ev.AllowPaths = []string{"/v1/*"}
			ev.Placeholder = "mcp-*"
			srv.Env["API_TOKEN"] = ev
		}
		if err := manifest.Upsert(srv); err != nil {
			t.Fatalf("Upsert %s: %v", name, err)
		}
	}
	if err := manifest.Save(); err != nil {
		t.Fatal(err)
	}

	// Verify `mcp status` (human and JSON) exposes the new policy fields value-free.
	statusOut, statusErr, statusCode := runBinaryInDir(t, dir, nil, "", "mcp", "status", "--dir", state)
	if statusCode != 0 || !strings.Contains(statusOut, "strict-egress") || !strings.Contains(statusOut, "methods=GET") || !strings.Contains(statusOut, "paths=/v1/*") || !strings.Contains(statusOut, "placeholder=mcp-*") || strings.Contains(statusOut+statusErr, mcpSecret) {
		t.Fatalf("mcp status human: code=%d stdout=%q stderr=%q", statusCode, statusOut, statusErr)
	}
	jsonOut, jsonErr, jsonCode := runBinaryInDir(t, dir, nil, "", "mcp", "status", "--json", "--dir", state)
	if jsonCode != 0 || !strings.Contains(jsonOut, `"strict_egress": true`) || !strings.Contains(jsonOut, `"placeholder": "mcp-*"`) || strings.Contains(jsonOut, mcpSecret) {
		t.Fatalf("mcp status json: code=%d stdout=%q stderr=%q", jsonCode, jsonOut, jsonErr)
	}

	// --no-proxy must fail closed when strict_egress is enabled.
	runEnv := vaultTestEnv(map[string]string{"SSL_CERT_FILE": caFile})
	_, npErr, npCode := runBinaryInDir(t, dir, runEnv, "", "mcp", "run", "--no-proxy", "--dir", state, "mcp-ok")
	if npCode != 2 || !strings.Contains(npErr, "strict_egress") {
		t.Fatalf("mcp run --no-proxy with strict_egress: code=%d stderr=%q", npCode, npErr)
	}

	// Allowed GET /v1/ok succeeds with shaped placeholder and injects real secret upstream.
	stdout, stderr, code := runBinaryInDir(t, dir, runEnv, "", "mcp", "run", "--dir", state, "mcp-ok")
	if code != 0 || !strings.Contains(stdout, "API_TOKEN=mcp-wh_tok_") || strings.Contains(stdout+stderr, mcpSecret) {
		t.Fatalf("mcp-ok: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	mu.Lock()
	gotAuth, gotHits := allowedAuth, allowedHits
	mu.Unlock()
	if gotAuth != "Bearer "+mcpSecret || gotHits != 1 {
		t.Fatalf("allowed upstream auth/hits mismatch: hits=%d authOK=%v", gotHits, gotAuth == "Bearer "+mcpSecret)
	}

	// Blocked method (POST /v1/ok) returns 403 withhold_broker_policy_blocked without dialing upstream.
	stdout, stderr, code = runBinaryInDir(t, dir, runEnv, "", "mcp", "run", "--dir", state, "mcp-bad-method")
	if code != 0 || !strings.Contains(stdout, "STATUS=403") || !strings.Contains(stdout, "withhold_broker_policy_blocked") || strings.Contains(stdout+stderr, mcpSecret) {
		t.Fatalf("mcp-bad-method: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Blocked path (GET /v2/secret) returns 403 withhold_broker_policy_blocked without dialing upstream.
	stdout, stderr, code = runBinaryInDir(t, dir, runEnv, "", "mcp", "run", "--dir", state, "mcp-bad-path")
	if code != 0 || !strings.Contains(stdout, "STATUS=403") || !strings.Contains(stdout, "withhold_broker_policy_blocked") || strings.Contains(stdout+stderr, mcpSecret) {
		t.Fatalf("mcp-bad-path: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Unapproved egress host returns 403 withhold_broker_egress_blocked without dialing upstream.
	stdout, stderr, code = runBinaryInDir(t, dir, runEnv, "", "mcp", "run", "--dir", state, "mcp-bad-egress")
	if code != 0 || !strings.Contains(stdout, "STATUS=403") || !strings.Contains(stdout, "withhold_broker_egress_blocked") || strings.Contains(stdout+stderr, mcpSecret) {
		t.Fatalf("mcp-bad-egress: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	mu.Lock()
	afterAllowedHits, afterUnapprovedHits := allowedHits, unapprovedHits
	mu.Unlock()
	if afterAllowedHits != 1 || afterUnapprovedHits != 0 {
		t.Fatalf("blocked requests must never reach upstreams: allowedHits=%d unapprovedHits=%d", afterAllowedHits, afterUnapprovedHits)
	}
}

func TestMCPSetAndRemoveJSONSchema(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)

	cfgPath := filepath.Join(dir, ".mcp.json")
	writeTestFile(t, cfgPath, `{"mcpServers":{"demo":{"command":"node","args":["server.js"],"env":{"API_TOKEN":"initial-synthetic-token-0123456789"}}}}`)
	if _, stderr, code := runBinaryInDir(t, dir, env, "", "mcp", "rescue", "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("mcp rescue: code=%d stderr=%q", code, stderr)
	}

	setOut, setErr, setCode := runBinaryInDir(t, dir, env, "rotated-synthetic-token-0123456789\n", "mcp", "set", "demo", "API_TOKEN", "--json", "--dir", state)
	if setCode != 0 {
		t.Fatalf("mcp set --json: code=%d stdout=%q stderr=%q", setCode, setOut, setErr)
	}
	var setPayload struct {
		Schema int    `json:"schema"`
		Server string `json:"server"`
		Key    string `json:"key"`
	}
	if err := json.Unmarshal([]byte(setOut), &setPayload); err != nil {
		t.Fatalf("decode mcp set json: %v\n%s", err, setOut)
	}
	if setPayload.Schema != 1 || setPayload.Server != "demo" || setPayload.Key != "API_TOKEN" {
		t.Fatalf("unexpected mcp set json payload: %+v", setPayload)
	}

	remOut, remErr, remCode := runBinaryInDir(t, dir, env, "", "mcp", "remove", "demo", "--json", "--dir", state)
	if remCode != 0 {
		t.Fatalf("mcp remove --json: code=%d stdout=%q stderr=%q", remCode, remOut, remErr)
	}
	var remPayload struct {
		Schema int    `json:"schema"`
		Name   string `json:"name"`
	}
	if err := json.Unmarshal([]byte(remOut), &remPayload); err != nil {
		t.Fatalf("decode mcp remove json: %v\n%s", err, remOut)
	}
	if remPayload.Schema != 1 || remPayload.Name != "demo" {
		t.Fatalf("unexpected mcp remove json payload: %+v", remPayload)
	}
}

func TestMCPRescuePreservesCustomWrapperAndIOExit1(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)

	cfgPath := filepath.Join(dir, ".mcp.json")
	writeTestFile(t, cfgPath, `{"mcpServers":{"demo":{"command":"node","args":["server.js"],"env":{"API_TOKEN":"initial-synthetic-token-0123456789"}}}}`)

	if _, stderr, code := runBinaryInDir(t, dir, env, "", "mcp", "rescue", "--store", "vault", "--dir", state, "--cmd", "/opt/custom/withhold"); code != 0 {
		t.Fatalf("initial mcp rescue with --cmd: code=%d stderr=%q", code, stderr)
	}
	// Re-running without --cmd must NOT clobber /opt/custom/withhold back to bare withhold.
	if _, stderr, code := runBinaryInDir(t, dir, env, "", "mcp", "rescue", "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("second mcp rescue without --cmd: code=%d stderr=%q", code, stderr)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"/opt/custom/withhold"`) {
		t.Fatalf("custom wrapper path was overwritten:\n%s", raw)
	}

	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return
	}
	roDir := t.TempDir()
	roCfg := filepath.Join(roDir, ".mcp.json")
	writeTestFile(t, roCfg, `{"mcpServers":{"ro":{"command":"node","args":["server.js"],"env":{"API_TOKEN":"ro-synthetic-token-0123456789"}}}}`)
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
	_, stderr, code := runBinaryInDir(t, roDir, env, "", "mcp", "rescue", "--store", "vault", "--dir", state)
	if code != 1 {
		t.Fatalf("unwritable config dir exit code = %d, want 1 (stderr=%q)", code, stderr)
	}
}

func TestMCPRemoveNoUnwrapKeepsConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)

	cfgPath := filepath.Join(dir, ".mcp.json")
	writeTestFile(t, cfgPath, `{"mcpServers":{"demo":{"command":"node","args":["server.js"],"env":{"API_TOKEN":"no-unwrap-synthetic-token-0123456789"}}}}`)

	if _, stderr, code := runBinaryInDir(t, dir, env, "", "mcp", "rescue", "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("mcp rescue: code=%d stderr=%q", code, stderr)
	}
	wrappedBefore, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := runBinaryInDir(t, dir, env, "", "mcp", "remove", "--no-unwrap", "--dir", state, "demo")
	if code != 0 || !strings.Contains(stdout, "unchanged") {
		t.Fatalf("mcp remove --no-unwrap: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(wrappedBefore) {
		t.Fatalf("mcp remove --no-unwrap modified source config:\nbefore=%s\nafter=%s", wrappedBefore, after)
	}
	// Manifest entry must be gone.
	statusOut, statusErr, statusCode := runBinaryInDir(t, dir, env, "", "mcp", "status", "--dir", state)
	if statusCode != 0 || strings.Contains(statusOut, "demo") {
		t.Fatalf("mcp status after --no-unwrap remove: code=%d out=%q err=%q", statusCode, statusOut, statusErr)
	}
}
