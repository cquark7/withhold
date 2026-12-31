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
	"sync/atomic"
	"testing"
)

func TestRunDefaultProfileAndTTYGate(t *testing.T) {
	t.Parallel()
	requireSh(t)
	repo := t.TempDir()
	writeContract(t, repo, `schema = 1
project = "default-demo"
default_profile = "dev"

[profiles.peer]
fake = true

[profiles.agent]
extends = "dev"
proxy_only = true

[profiles.dev]
store = "vault"

[secrets.DB_PASSWORD]
fake = "wh_fake_db"

[vars.GREETING]
default = "hello"
`)
	strictState := t.TempDir()
	requireTTYForInjected(t, strictState)
	defaultState := t.TempDir()
	env := vaultTestEnv(nil)
	for _, state := range []string{strictState, defaultState} {
		setTestSecret(t, repo, state, "dev", "DB_PASSWORD", "real-db-pass-123")
		if _, stderr, code := runBinaryInDir(t, repo, nil, "", "trust", "--dir", state); code != 0 {
			t.Fatalf("trust %s: code=%d stderr=%q", state, code, stderr)
		}
	}

	// Direct secret under require_tty_for_injected = true is refused non-interactively.
	stdout, stderr, code := runBinaryInDir(t, repo, env, "", "run", "--dir", strictState, "--", "/bin/sh", "-c", "echo CHILD_RAN")
	if code != 2 || stdout != "" || !strings.Contains(stderr, `refusing non-interactive injected secret "DB_PASSWORD"`) || !strings.Contains(stderr, "require_tty_for_injected = false") || strings.Contains(stdout+stderr, "CHILD_RAN") {
		t.Fatalf("non-interactive direct: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// --no-redact under require_tty_for_injected = true is refused non-interactively even on proxy_only.
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "-p", "agent", "--dir", strictState, "--no-redact", "--", "/bin/sh", "-c", "echo CHILD_RAN")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "refusing non-interactive --no-redact run") || !strings.Contains(stderr, "require_tty_for_injected = false") || strings.Contains(stdout+stderr, "CHILD_RAN") {
		t.Fatalf("non-interactive --no-redact: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// proxy_only substitutes fake value for DB_PASSWORD, so it passes even with require_tty_for_injected = true.
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "-p", "agent", "--dir", strictState, "--", "/bin/sh", "-c",
		`printf '%s|%s|%s|%s' "$GREETING" "$DB_PASSWORD" "$WITHHOLD_MODE" "$WITHHOLD_RESTRICT"`)
	if code != 0 || stdout != "hello|wh_fake_db|live|proxy" {
		t.Fatalf("proxy_only with require_tty_for_injected: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Default config allows direct secrets non-interactively.
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "run", "--dir", defaultState, "--", "/bin/sh", "-c",
		`printf '%s|%s|%s|%s' "$GREETING" "$WITHHOLD_PROFILE" "$WITHHOLD_MODE" "${WITHHOLD_RESTRICT:-none}"`)
	if code != 0 || stdout != "hello|dev|live|none" {
		t.Fatalf("default_profile live run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "run", "-p", "dev", "--dir", defaultState, "--no-redact", "--", "/bin/sh", "-c", `printf '%s' "$GREETING"`)
	if code != 0 || stdout != "hello" {
		t.Fatalf("default live --no-redact: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "-p", "agent", "--dir", defaultState, "--no-redact", "--", "/bin/sh", "-c",
		`printf '%s|%s|%s' "$WITHHOLD_MODE" "$WITHHOLD_RESTRICT" "$GREETING"`)
	if code != 0 || stdout != "live|proxy|hello" {
		t.Fatalf("default agent --no-redact: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestRunSharedZeroTOMLAndPolicy(t *testing.T) {
	t.Parallel()
	requireSh(t)
	const (
		sharedOpenAI = "sk-proj-shared-openai-test-value-123456"
		sharedDB     = "shared-db-secret-test-value-123456"
	)
	work := t.TempDir()
	state := t.TempDir()
	writeTestFile(t, filepath.Join(state, "config.toml"), `schema = 1

[shared.OPENAI_API_KEY]
allow_hosts = ["api.openai.com"]
allow_methods = ["GET", "POST"]
allow_paths = ["/v1/*"]

[shared.DB_PASSWORD]
`)
	for key, value := range map[string]string{"OPENAI_API_KEY": sharedOpenAI, "DB_PASSWORD": sharedDB} {
		if _, stderr, code := runBinaryInDir(t, work, vaultTestEnv(nil), value+"\n",
			"set", key, "--shared", "--store", "vault", "--dir", state); code != 0 {
			t.Fatalf("set shared %s: code=%d stderr=%q", key, code, stderr)
		}
	}

	t.Run("explicit shared policy and direct secret", func(t *testing.T) {
		tempRoot := t.TempDir()
		env := vaultTestEnv(map[string]string{"TMPDIR": tempRoot})
		script := `printf 'MODE=%s\nRESTRICT=%s\nKEY=%s\nDIRECT=%s\n' "$WITHHOLD_MODE" "${WITHHOLD_RESTRICT:-none}" "$OPENAI_API_KEY" "$(if [ "$DB_PASSWORD" = "` + sharedDB + `" ]; then echo ok; else echo bad; fi)"`
		stdout, stderr, code := runBinaryInDir(t, work, env, "", "run", "--shared", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c", script)
		if code != 0 {
			t.Fatalf("shared run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, sharedOpenAI) || strings.Contains(stdout+stderr, sharedDB) {
			t.Fatalf("shared run leaked a secret: stdout=%q stderr=%q", stdout, stderr)
		}
		values := parseEnvLines(t, stdout)
		if values["MODE"] != "live" || values["RESTRICT"] != "none" || values["DIRECT"] != "ok" {
			t.Fatalf("unexpected shared run env: %v", values)
		}
		if key := values["KEY"]; !strings.HasPrefix(key, "sk-wh_tok_") || len(key) != len("sk-wh_tok_")+32 {
			t.Fatalf("shared OPENAI_API_KEY = %q, want shaped placeholder", key)
		}
	})

	t.Run("var narrows selection, --proxy-only fails closed on direct, --no-proxy disables proxy", func(t *testing.T) {
		stdout, stderr, code := runBinaryInDir(t, work, vaultTestEnv(nil), "", "run", "--shared", "--var", "OPENAI_API_KEY", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c",
			`printf 'DB=%s\nKEY=%s\nRESTRICT=%s\n' "${DB_PASSWORD:-unset}" "${OPENAI_API_KEY:-unset}" "$WITHHOLD_RESTRICT"`)
		if code != 0 || strings.Contains(stdout+stderr, sharedOpenAI) || strings.Contains(stdout+stderr, sharedDB) {
			t.Fatalf("shared --var OPENAI_API_KEY: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		values := parseEnvLines(t, stdout)
		if values["DB"] != "unset" || !strings.HasPrefix(values["KEY"], "sk-wh_tok_") || values["RESTRICT"] != "proxy" {
			t.Fatalf("unexpected narrowed env: %v", values)
		}

		// --proxy-only fails closed when a selected shared secret has no allow_hosts.
		_, stderr, code = runBinaryInDir(t, work, vaultTestEnv(nil), "", "run", "--shared", "--proxy-only", "--var", "DB_PASSWORD", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c", "echo CHILD_RAN")
		if code != 2 || !strings.Contains(stderr, `shared secret "DB_PASSWORD" has no allow_hosts for --proxy-only`) {
			t.Fatalf("shared --proxy-only on direct secret: code=%d stderr=%q", code, stderr)
		}

		// --no-proxy injects OPENAI_API_KEY directly and scrubs stdout.
		stdout, stderr, code = runBinaryInDir(t, work, vaultTestEnv(nil), "", "run", "--shared", "--no-proxy", "--var", "OPENAI_API_KEY", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c", `printf '%s' "$OPENAI_API_KEY"`)
		if code != 0 || stdout != "[WITHHELD:OPENAI_API_KEY]" || strings.Contains(stdout+stderr, sharedOpenAI) {
			t.Fatalf("shared --no-proxy scrub: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		stdout, stderr, code = runBinaryInDir(t, work, vaultTestEnv(nil), "", "run", "--shared", "--var", "DB_PASSWORD", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c", `printf '%s' "$DB_PASSWORD"`)
		if code != 0 || stdout != "[WITHHELD:DB_PASSWORD]" || strings.Contains(stdout+stderr, sharedDB) {
			t.Fatalf("shared direct secret scrub: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("proxied shared secret is allowed under proxy restriction", func(t *testing.T) {
		env := vaultTestEnv(map[string]string{"WITHHOLD_RESTRICT": "proxy"})
		stdout, stderr, code := runBinaryInDir(t, work, env, "", "run", "--shared", "--var", "OPENAI_API_KEY", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c",
			`printf 'KEY=%s|RESTRICT=%s' "$OPENAI_API_KEY" "$WITHHOLD_RESTRICT"`)
		if code != 0 || strings.Contains(stdout+stderr, sharedOpenAI) || !strings.Contains(stdout, "RESTRICT=proxy") || !strings.Contains(stdout, "KEY=sk-wh_tok_") {
			t.Fatalf("shared proxy under restriction: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("direct shared secret TTY and restriction gates", func(t *testing.T) {
		directState := t.TempDir()
		writeTestFile(t, filepath.Join(directState, "config.toml"), `schema = 1

[run]
require_tty_for_injected = true

[shared.DB_PASSWORD]
`)
		if _, stderr, code := runBinaryInDir(t, work, vaultTestEnv(nil), sharedDB+"\n",
			"set", "DB_PASSWORD", "--shared", "--store", "vault", "--dir", directState); code != 0 {
			t.Fatalf("set direct shared secret: code=%d stderr=%q", code, stderr)
		}
		stdout, stderr, code := runBinaryInDir(t, work, vaultTestEnv(nil), "", "run", "--shared", "--store", "vault", "--dir", directState, "--", "/bin/sh", "-c", "echo CHILD_RAN")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "refusing non-interactive injected shared secret") || !strings.Contains(stderr, "require_tty_for_injected = false") || strings.Contains(stdout+stderr, "CHILD_RAN") {
			t.Fatalf("shared direct non-TTY: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		restricted := vaultTestEnv(map[string]string{"WITHHOLD_RESTRICT": "proxy"})
		stdout, stderr, code = runBinaryInDir(t, work, restricted, "", "run", "--shared", "--var", "DB_PASSWORD", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c", "echo CHILD_RAN")
		if code != 2 || stdout != "" || !strings.Contains(stderr, `shared secret "DB_PASSWORD" has no allow_hosts and would be injected into the command`) || strings.Contains(stdout+stderr, "CHILD_RAN") {
			t.Fatalf("restricted shared direct: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		restricted["WITHHOLD_RESTRICT"] = "fake"
		stdout, stderr, code = runBinaryInDir(t, work, restricted, "", "run", "--shared", "--var", "DB_PASSWORD", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c", "echo CHILD_RAN")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "cannot escalate to live run inside a fake-only withhold session; use --fake") || strings.Contains(stdout+stderr, "CHILD_RAN") {
			t.Fatalf("fake-restricted shared live: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		restricted["WITHHOLD_RESTRICT"] = "proxy"
		stdout, stderr, code = runBinaryInDir(t, work, restricted, "", "run", "--shared", "--no-redact", "--var", "DB_PASSWORD", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c", "echo CHILD_RAN")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "cannot disable redaction inside a restricted withhold session") || strings.Contains(stdout+stderr, "CHILD_RAN") {
			t.Fatalf("restricted shared --no-redact: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("usage config and missing errors", func(t *testing.T) {
		emptyState := t.TempDir()
		stdout, stderr, code := runBinaryInDir(t, work, vaultTestEnv(nil), "", "run", "--shared", "--store", "vault", "--dir", emptyState, "--", "/bin/sh", "-c", "echo CHILD_RAN")
		wantHint := "withhold: no shared secrets stored; store one with 'withhold set <VAR_NAME> --shared --store vault'"
		if code != 2 || stdout != "" || !strings.Contains(stderr, wantHint) || strings.Contains(stdout+stderr, "CHILD_RAN") {
			t.Fatalf("shared no secrets hint: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		for _, tc := range []struct {
			name   string
			args   []string
			want   string
			noEcho string
		}{
			{"invalid var", []string{"run", "--shared", "--var", "sk-proj-NeverEchoMe999", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c", "true"}, "invalid variable name", "sk-proj-NeverEchoMe999"},
			{"live key var", []string{"set", "AKIA4X7Q2W3K7MNDZBXP", "--shared", "--store", "vault", "--dir", state}, "looks like a credential value", "AKIA4X7Q2W3K7MNDZBXP"},
			{"secret pasted to set", []string{"set", "sk-proj-NeverEchoMe999", "--shared", "--store", "vault", "--dir", state}, "invalid variable name", "sk-proj-NeverEchoMe999"},
			{"withhold var", []string{"run", "--shared", "--var", "WITHHOLD_EVIL", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c", "true"}, "must not start with WITHHOLD_", ""},
			{"profile combined", []string{"run", "-p", "dev", "--shared", "--", "/bin/sh", "-c", "true"}, "--shared cannot be combined with -p/--profile", ""},
		} {
			_, stderr, code := runBinaryInDir(t, work, nil, "", tc.args...)
			if code != 2 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("%s: code=%d stderr=%q", tc.name, code, stderr)
			}
			if tc.noEcho != "" && strings.Contains(stderr, tc.noEcho) {
				t.Fatalf("%s echoed raw input in stderr: %q", tc.name, stderr)
			}
		}

		missingState := t.TempDir()
		writeTestFile(t, filepath.Join(missingState, "config.toml"), `schema = 1

[shared.MISSING_TOKEN]
allow_hosts = ["api.example.test"]
`)
		stdout, stderr, code = runBinaryInDir(t, work, vaultTestEnv(nil), "", "run", "--shared", "--var", "MISSING_TOKEN", "--store", "vault", "--dir", missingState, "--", "/bin/sh", "-c", "echo CHILD_RAN")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "missing shared secrets in vault: MISSING_TOKEN") || !strings.Contains(stderr, "'withhold set MISSING_TOKEN --shared --store vault'") || strings.Contains(stdout+stderr, "CHILD_RAN") {
			t.Fatalf("shared missing secret: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		badState := t.TempDir()
		writeTestFile(t, filepath.Join(badState, "config.toml"), `schema = 1

[shared.BAD_TOKEN]
allow_methods = ["GET"]
`)
		stdout, stderr, code = runBinaryInDir(t, work, nil, "", "run", "--shared", "--store", "vault", "--dir", badState, "--", "/bin/sh", "-c", "echo CHILD_RAN")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "shared.BAD_TOKEN proxy policy fields") || strings.Contains(stdout+stderr, "CHILD_RAN") {
			t.Fatalf("invalid shared config: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
}

func TestRunRestrictionEscalation(t *testing.T) {
	t.Parallel()
	requireSh(t)
	repo := t.TempDir()
	writeContract(t, repo, `schema = 1
project = "restrict-demo"

[profiles.fake]
fake = true

[profiles.dev]
store = "vault"

[profiles.agent]
extends = "dev"
proxy_only = true

[secrets.DIRECT_TOKEN]
fake = "wh_fake_token"
`)
	state := t.TempDir()
	if _, stderr, code := runBinaryInDir(t, repo, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust: code=%d stderr=%q", code, stderr)
	}

	// Under proxy restriction fake runs are allowed and reset the marker to fake.
	env := map[string]string{"WITHHOLD_RESTRICT": "proxy"}
	stdout, stderr, code := runBinaryInDir(t, repo, env, "", "run", "-p", "fake", "--dir", state, "--", "/bin/sh", "-c",
		`printf '%s|%s' "$WITHHOLD_MODE" "$WITHHOLD_RESTRICT"`)
	if code != 0 || stdout != "fake|fake" {
		t.Fatalf("nested fake under proxy restriction: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Under proxy restriction --proxy-only / agent profile is allowed (substitutes fake for direct secrets).
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "run", "-p", "agent", "--dir", state, "--", "/bin/sh", "-c",
		`printf '%s|%s|%s' "$WITHHOLD_MODE" "$WITHHOLD_RESTRICT" "$DIRECT_TOKEN"`)
	if code != 0 || stdout != "live|proxy|wh_fake_token" {
		t.Fatalf("nested agent under proxy restriction: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// --no-redact is refused inside a restricted session, including fake mode.
	env["WITHHOLD_RESTRICT"] = "fake"
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "run", "-p", "fake", "--dir", state, "--no-redact", "--", "/bin/sh", "-c", "echo CHILD_RAN")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "cannot disable redaction inside a restricted withhold session") || strings.Contains(stdout+stderr, "CHILD_RAN") {
		t.Fatalf("restricted fake --no-redact: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// --no-proxy is refused under proxy restriction.
	env["WITHHOLD_RESTRICT"] = "proxy"
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "run", "-p", "dev", "--no-proxy", "--dir", state, "--", "/bin/sh", "-c", "echo CHILD_RAN")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "cannot disable proxy inside a restricted withhold session") || strings.Contains(stdout+stderr, "CHILD_RAN") {
		t.Fatalf("--no-proxy under proxy restriction: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Direct secret on dev is refused under proxy restriction.
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "run", "-p", "dev", "--dir", state, "--", "/bin/sh", "-c", "echo CHILD_RAN")
	if code != 2 || stdout != "" || !strings.Contains(stderr, `secret "DIRECT_TOKEN" has no allow_hosts and would be injected into the command`) || strings.Contains(stdout+stderr, "CHILD_RAN") {
		t.Fatalf("direct secret under proxy restriction: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Any live run (even proxy_only agent) is refused under fake restriction.
	env["WITHHOLD_RESTRICT"] = "fake"
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "run", "-p", "agent", "--dir", state, "--", "/bin/sh", "-c", "echo CHILD_RAN")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "cannot escalate to live run inside a fake-only withhold session; use --fake") || strings.Contains(stdout+stderr, "CHILD_RAN") {
		t.Fatalf("agent under fake restriction: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// --no-redact under proxy restriction reports the redaction restriction first.
	env["WITHHOLD_RESTRICT"] = "proxy"
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "run", "-p", "dev", "--dir", state, "--no-redact", "--", "/bin/sh", "-c", "echo CHILD_RAN")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "cannot disable redaction inside a restricted withhold session") || strings.Contains(stdout+stderr, "CHILD_RAN") {
		t.Fatalf("restricted dev --no-redact: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestRunAuditLogAndMethodPathPolicy(t *testing.T) {
	t.Parallel()
	requireSh(t)
	const auditSecret = "audit-real-secret-token-0123456789abcdef"
	clientBin := buildProxyClient(t)
	repo := t.TempDir()
	state := t.TempDir()
	tempRoot := t.TempDir()
	writeContract(t, repo, `schema = 1
project = "audit-demo"

[profiles.dev]
store = "vault"

[secrets.API_TOKEN]
allow_hosts = ["127.0.0.1"]
allow_methods = ["GET"]
allow_paths = ["/allowed/*"]
`)
	setTestSecret(t, repo, state, "dev", "API_TOKEN", auditSecret)
	if _, stderr, code := runBinaryInDir(t, repo, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust: code=%d stderr=%q", code, stderr)
	}

	var (
		hits                      atomic.Int32
		mu                        sync.Mutex
		allowedAuth, allowedQuery string
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		allowedAuth = r.Header.Get("Authorization")
		allowedQuery = r.URL.Query().Get("key")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"echo":"`+auditSecret+`"}`)
	}))
	defer upstream.Close()
	caFile := writeServerCertPEM(t, upstream)
	runEnv := vaultTestEnv(map[string]string{
		"SSL_CERT_FILE": caFile,
		"TMPDIR":        tempRoot,
	})
	auditPath := filepath.Join(state, "audit.jsonl")

	stdout, stderr, code := runBinaryInDir(t, repo, runEnv, "", "run", "-p", "dev", "--dir", state, "--audit-log", auditPath, "--",
		clientBin, "policy", upstream.URL+"/allowed/ok", "GET")
	if code != 0 || strings.Contains(stdout+stderr, auditSecret) || !strings.Contains(stdout, "STATUS=200") || !strings.Contains(stdout, `{"echo":"[WITHHELD]"}`) {
		t.Fatalf("audited allowed request: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if hits.Load() != 1 {
		t.Fatalf("allowed request upstream hits = %d, want 1", hits.Load())
	}
	mu.Lock()
	gotAuth, gotQuery := allowedAuth, allowedQuery
	mu.Unlock()
	if gotAuth != "Bearer "+auditSecret || gotQuery != auditSecret {
		t.Fatalf("upstream saw auth=%q query=%q", gotAuth, gotQuery)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, runEnv, "", "run", "-p", "dev", "--dir", state, "--audit-log", auditPath, "--",
		clientBin, "policy", upstream.URL+"/forbidden", "GET")
	if code != 0 || !strings.Contains(stdout, "STATUS=403") || !strings.Contains(stdout, "withhold_broker_policy_blocked") || strings.Contains(stdout, "proxy blocked placeholder") || !strings.Contains(stderr, "proxy blocked placeholder for API_TOKEN by method/path policy (GET /forbidden on 127.0.0.1) — adjust allow_methods or allow_paths if expected") || strings.Contains(stdout+stderr, auditSecret) {
		t.Fatalf("audited forbidden path: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, runEnv, "", "run", "-p", "dev", "--dir", state, "--audit-log", auditPath, "--",
		clientBin, "policy", upstream.URL+"/allowed/ok", "POST")
	if code != 0 || !strings.Contains(stdout, "STATUS=403") || !strings.Contains(stdout, "withhold_broker_policy_blocked") || !strings.Contains(stderr, "proxy blocked placeholder for API_TOKEN by method/path policy (POST /allowed/ok on 127.0.0.1) — adjust allow_methods or allow_paths if expected") || strings.Contains(stdout+stderr, auditSecret) {
		t.Fatalf("audited forbidden method: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if hits.Load() != 1 {
		t.Fatalf("blocked requests reached upstream: hits=%d", hits.Load())
	}

	rawAudit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("audit log mode = %o, want 0600", info.Mode().Perm())
		}
	}
	auditText := string(rawAudit)
	for _, forbidden := range []string{auditSecret, "wh_tok_", "key=", "Authorization", "Bearer"} {
		if strings.Contains(auditText, forbidden) {
			t.Fatalf("audit log leaked %q:\n%s", forbidden, auditText)
		}
	}
	type auditEvent struct {
		Timestamp string `json:"timestamp"`
		Action    string `json:"action"`
		VarName   string `json:"var_name"`
		Host      string `json:"host"`
		Method    string `json:"method"`
		Path      string `json:"path"`
	}
	counts := map[string]int{}
	sawForbiddenPath, sawForbiddenMethod := false, false
	for _, line := range strings.Split(strings.TrimSpace(auditText), "\n") {
		if line == "" {
			continue
		}
		var ev auditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid audit JSON line %q: %v", line, err)
		}
		if ev.Timestamp == "" || ev.Action == "" || ev.Host != "127.0.0.1" || ev.Method == "" || ev.Path == "" || strings.Contains(ev.Path, "?") {
			t.Fatalf("audit event missing fields or unclean path: %+v", ev)
		}
		counts[ev.Action]++
		if ev.Action == "blocked_policy" {
			if ev.VarName != "API_TOKEN" {
				t.Fatalf("blocked_policy event missing var name: %+v", ev)
			}
			if ev.Method == "GET" && ev.Path == "/forbidden" {
				sawForbiddenPath = true
			}
			if ev.Method == "POST" && ev.Path == "/allowed/ok" {
				sawForbiddenMethod = true
			}
		}
	}
	if counts["injected"] < 1 || counts["response_scrubbed"] < 1 || counts["blocked_policy"] < 2 || !sawForbiddenPath || !sawForbiddenMethod {
		t.Fatalf("unexpected audit event counts/detail: counts=%v path=%v method=%v audit=%s", counts, sawForbiddenPath, sawForbiddenMethod, auditText)
	}

	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "-p", "dev", "--dir", state, "--audit-log", "", "--", "/bin/sh", "-c", "echo CHILD_RAN")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "--audit-log requires a file path") || strings.Contains(stdout+stderr, "CHILD_RAN") {
		t.Fatalf("blank run audit log: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestRunSharedWithContractWorksWithoutDoubleDash(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	repo := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)
	contractData := `schema = 1
project = "mixed-proxy-app"
default_profile = "dev"

[profiles.dev]
store = "vault"
`
	if err := os.WriteFile(filepath.Join(repo, "withhold.toml"), []byte(contractData), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runBinaryInDir(t, repo, env, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust: code=%d stderr=%q", code, stderr)
	}

	// Shared run without "--" separator must treat the first command token as command, not profile.
	if _, stderr, code := runBinaryInDir(t, repo, env, "wh_shared_nodash_secret\n", "set", "OPENAI_API_KEY", "--shared", "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("set --shared: code=%d stderr=%q", code, stderr)
	}
	stdout, stderr, code := runBinaryInDir(t, repo, env, "", "run", "--shared", "--store", "vault", "--dir", state, "/bin/sh", "-c", "printf '%s' \"$WITHHOLD_RESTRICT\"")
	if code != 0 || stdout != "proxy" {
		t.Fatalf("run --shared without --: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestMCPRunRespectsWithholdRestrict(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	repo := t.TempDir()
	state := t.TempDir()
	env := map[string]string{"WITHHOLD_VAULT_PASSPHRASE": "mcp-restrict-pass"}

	cfg := `{"mcpServers":{"directsrv":{"command":"/bin/sh","args":["-c","echo DIRECT_RAN"],"env":{"CUSTOM_API_SECRET":"sk_custom_noninferred_secret_123456"}},"proxysrv":{"command":"/bin/sh","args":["-c","echo PROXY_RAN"],"env":{"OPENAI_API_KEY":"sk-proj-synthetic0123456789abcdefghijklmnopqrstuvwxyz"}}}}`
	if err := os.WriteFile(filepath.Join(repo, ".mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runBinaryInDir(t, repo, env, "", "mcp", "rescue", "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("mcp rescue: code=%d stderr=%q", code, stderr)
	}

	// Under WITHHOLD_RESTRICT=proxy, direct MCP server must be blocked.
	proxyRestricted := map[string]string{
		"WITHHOLD_VAULT_PASSPHRASE": "mcp-restrict-pass",
		"WITHHOLD_RESTRICT":         "proxy",
	}
	stdout, stderr, code := runBinaryInDir(t, repo, proxyRestricted, "", "mcp", "run", "--dir", state, "directsrv")
	if code != 2 || strings.Contains(stdout+stderr, "DIRECT_RAN") || !strings.Contains(stderr, `cannot inject secret(s) (CUSTOM_API_SECRET) into MCP server "directsrv" inside a restricted withhold session`) {
		t.Fatalf("expected direct MCP block under WITHHOLD_RESTRICT=proxy: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Under WITHHOLD_RESTRICT=fake, proxied MCP server must also be blocked.
	fakeRestricted := map[string]string{
		"WITHHOLD_VAULT_PASSPHRASE": "mcp-restrict-pass",
		"WITHHOLD_RESTRICT":         "fake",
	}
	stdout, stderr, code = runBinaryInDir(t, repo, fakeRestricted, "", "mcp", "run", "--dir", state, "proxysrv")
	if code != 2 || strings.Contains(stdout+stderr, "PROXY_RAN") || !strings.Contains(stderr, `cannot escalate to MCP server "proxysrv" inside a fake-only withhold session`) {
		t.Fatalf("expected proxied MCP block under WITHHOLD_RESTRICT=fake: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// A nested live run with zero secrets must still preserve WITHHOLD_RESTRICT=proxy.
	zeroRepo := t.TempDir()
	writeContract(t, zeroRepo, `project = "zero-secrets"
[vars]
LOG_LEVEL = "info"
`)
	if _, stderr, code := runBinaryInDir(t, zeroRepo, nil, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust zero-secrets: code=%d stderr=%q", code, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, zeroRepo, proxyRestricted, "", "run", "--dir", state, "--", "/bin/sh", "-c", `printf "%s" "$WITHHOLD_RESTRICT"`)
	if code != 0 || stdout != "proxy" {
		t.Fatalf("nested zero-secret run dropped WITHHOLD_RESTRICT: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestRunFakeFileVarMaterializationAndCleanup(t *testing.T) {
	t.Parallel()
	requireSh(t)
	repo := t.TempDir()
	state := t.TempDir()
	tempRoot := t.TempDir()
	const fakeFileContent = "fake-file-contents-never-raw-env"
	writeContract(t, repo, `schema = 1
project = "fake-file-demo"

[profiles.test]
fake = true

[secrets.GCP_CREDENTIALS]
type = "file"
fake = "`+fakeFileContent+`"

[secrets.API_TOKEN]
fake = "wh_fake_token"
`)
	script := `p="$GCP_CREDENTIALS"; if [ -f "$p" ]; then echo "FILE=yes"; else echo "FILE=no"; fi; if [ "$(cat "$p")" = "` + fakeFileContent + `" ]; then echo "CONTENT=ok"; else echo "CONTENT=bad"; fi; if [ "$API_TOKEN" = "wh_fake_token" ]; then echo "TOKEN=ok"; else echo "TOKEN=bad"; fi; if stat -c %a "$p" >/dev/null 2>&1; then echo "MODE=$(stat -c %a "$p")"; else echo "MODE=$(stat -f %Lp "$p")"; fi; printf 'PATH=%s\n' "$p"`
	stdout, stderr, code := runBinaryInDir(t, repo, map[string]string{"TMPDIR": tempRoot}, "", "run", "-p", "test", "--dir", state, "--", "/bin/sh", "-c", script)
	if code != 0 {
		t.Fatalf("fake file run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	values := parseEnvLines(t, stdout)
	if values["FILE"] != "yes" || values["CONTENT"] != "ok" || values["TOKEN"] != "ok" {
		t.Fatalf("fake file var was not materialized: stdout=%q stderr=%q", stdout, stderr)
	}
	if runtime.GOOS != "windows" && values["MODE"] != "600" {
		t.Fatalf("fake file mode=%q, want 600", values["MODE"])
	}
	filePath := values["PATH"]
	runDir := filepath.Dir(filepath.Dir(filePath))
	if filePath == "" || filepath.Base(filePath) != "GCP_CREDENTIALS" || !strings.HasPrefix(filepath.Base(runDir), "withhold-run-") {
		t.Fatalf("unexpected materialized file path %q", filePath)
	}
	if _, err := os.Stat(filePath); !os.IsNotExist(err) {
		t.Fatalf("ephemeral fake file still exists: %v", err)
	}
	if _, err := os.Stat(runDir); !os.IsNotExist(err) {
		t.Fatalf("ephemeral fake run directory still exists: %v", err)
	}
	entries, err := os.ReadDir(tempRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("temporary run directory was not cleaned up: %v", entries)
	}
}

func TestRunProfileSelectionSyntaxAndDotEnvNudge(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `schema = 1
project = "hint-demo"
default_profile = "dev"

[profiles.dev]
fake = true

[profiles.test]
fake = true
`)

	// default_profile works without -- or -p.
	stdout, stderr, code := runBinaryInDir(t, repo, nil, "", "run", "--dir", state, "echo", "hello")
	if code != 0 || stdout != "hello\n" || stderr != "" {
		t.Fatalf("default_profile run without --: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// -p and --profile select a profile explicitly.
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "-p", "test", "--dir", state, "echo", "ok")
	if code != 0 || stdout != "ok\n" || stderr != "" {
		t.Fatalf("run -p test: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "--profile", "test", "--dir", state, "--", "echo", "ok")
	if code != 0 || stdout != "ok\n" || stderr != "" {
		t.Fatalf("run --profile test: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Old positional profile syntax returns a crisp -p selection hint.
	_, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "--dir", state, "dev", "--", "echo", "hello")
	if code != 2 || !strings.Contains(stderr, `is a profile, not a command`) || !strings.Contains(stderr, "withhold run -p dev echo hello") {
		t.Fatalf("old positional syntax hint: code=%d stderr=%q", code, stderr)
	}

	// Explicit `--` disables the profile-name typo heuristic so commands like `test 1 = 1` run verbatim.
	stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "--dir", state, "--", "test", "1", "=", "1")
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("run -- test 1 = 1: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// --strict cannot be combined with --shared (exit 2).
	if _, stderr, code = runBinaryInDir(t, repo, nil, "", "run", "--strict", "--shared", "--dir", state, "--", "echo", "hi"); code != 2 || !strings.Contains(stderr, "--strict") {
		t.Fatalf("run --strict --shared: code=%d stderr=%q", code, stderr)
	}

	// --proxy-trace emits a stderr note when no secrets declare allow_hosts (proxy doesn't start),
	// whereas --audit-log alone keeps stderr quiet while still creating the log file.
	t.Run("proxy_trace_note_vs_quiet_audit_log_without_broker", func(t *testing.T) {
		requireSh(t)
		directRepo := t.TempDir()
		directState := t.TempDir()
		directEnv := vaultTestEnv(nil)
		writeContract(t, directRepo, `project = "direct-only"

[profiles.dev]
store = "vault"

[secrets]
API_TOKEN = {}
`)
		if _, setErr, setCode := runBinaryInDir(t, directRepo, directEnv, "direct-secret-12345\n",
			"set", "API_TOKEN", "-p", "dev", "--store", "vault", "--dir", directState); setCode != 0 {
			t.Fatalf("set API_TOKEN: code=%d stderr=%q", setCode, setErr)
		}
		if _, trustErr, trustCode := runBinaryInDir(t, directRepo, directEnv, "",
			"trust", "--dir", directState); trustCode != 0 {
			t.Fatalf("trust: code=%d stderr=%q", trustCode, trustErr)
		}

		stdout, stderr, code := runBinaryInDir(t, directRepo, directEnv, "",
			"run", "-p", "dev", "--proxy-trace", "--dir", directState, "--", "/bin/sh", "-c", "printf ok")
		if code != 0 || stdout != "ok" || !strings.Contains(stderr, "local proxy did not start") {
			t.Fatalf("run --proxy-trace without broker: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		stdout, stderr, code = runBinaryInDir(t, directRepo, directEnv, "",
			"run", "-p", "dev", "--audit-log", auditPath, "--dir", directState, "--", "/bin/sh", "-c", "printf ok")
		if code != 0 || stdout != "ok" || stderr != "" {
			t.Fatalf("run --audit-log without --proxy-trace should stay quiet on stderr: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if _, err := os.Stat(auditPath); err != nil {
			t.Fatalf("audit log file was not created: %v", err)
		}
	})

	// Without explicit default_profile, built-in dev is the default profile; a
	// leading profile name still gets a crisp -p selection hint, while a regular
	// command runs directly under dev.
	noDefault := t.TempDir()
	env := map[string]string{"WITHHOLD_DIR": state}
	writeContract(t, noDefault, `project = "hint-demo"

[profiles.dev]
fake = true
`)
	_, stderr, code = runBinaryInDir(t, noDefault, env, "", "run", "dev", "echo", "hi")
	if code != 2 || !strings.Contains(stderr, "withhold run -p dev echo hi") {
		t.Fatalf("positional profile hint with built-in default: code=%d stderr=%q", code, stderr)
	}
	// Positional `withhold run test pytest` must not silently run /bin/test against dev.
	_, stderr, code = runBinaryInDir(t, noDefault, env, "", "run", "test", "pytest")
	if code != 2 || !strings.Contains(stderr, "withhold run -p test pytest") {
		t.Fatalf("positional test profile guard: code=%d stderr=%q", code, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, noDefault, env, "", "run", "echo", "hi")
	if code != 0 || stdout != "hi\n" || stderr != "" {
		t.Fatalf("built-in dev default run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Missing withhold.toml with stray .env files nudges toward init.
	missing := t.TempDir()
	writeTestFile(t, filepath.Join(missing, ".env"), "SECRET_VALUE=never-printed\n")
	_, stderr, code = runBinaryInDir(t, missing, env, "", "run", "echo", "hi")
	if code != 2 || !strings.Contains(stderr, "withhold.toml not found (found .env* files: .env)") || !strings.Contains(stderr, "withhold init --dry-run") || !strings.Contains(stderr, "withhold init") || strings.Contains(stderr, "never-printed") {
		t.Fatalf("missing contract dotenv nudge: code=%d stderr=%q", code, stderr)
	}

	// Top-level live run with zero live secrets sets WITHHOLD_RESTRICT=proxy,
	// and --audit-log open failures return contract exit 1.
	zeroRepo := t.TempDir()
	zeroState := t.TempDir()
	writeContract(t, zeroRepo, `project = "zero-secrets-live"

[vars]
GREETING = "hello"
`)
	if _, trustErr, trustCode := runBinaryInDir(t, zeroRepo, map[string]string{"WITHHOLD_DIR": zeroState}, "", "trust"); trustCode != 0 {
		t.Fatalf("trust zeroRepo: code=%d stderr=%q", trustCode, trustErr)
	}
	stdout, stderr, code = runBinaryInDir(t, zeroRepo, map[string]string{"WITHHOLD_DIR": zeroState}, "",
		"run", "--", currentTestBinary(t), "-test.run=^TestHelperProcessEnv$")
	if code != 0 || parseEnvLines(t, stdout)["WITHHOLD_RESTRICT"] != "proxy" {
		t.Fatalf("top-level zero-secret live run WITHHOLD_RESTRICT = %q (code=%d stderr=%q), want proxy", stdout, code, stderr)
	}
	dryOut, dryErr, dryCode := runBinaryInDir(t, zeroRepo, map[string]string{"WITHHOLD_DIR": zeroState}, "",
		"run", "--dry-run", "--json")
	if dryCode != 0 || !strings.Contains(dryOut, `"restrict": "proxy"`) {
		t.Fatalf("zero-secret dry-run json: code=%d stdout=%q stderr=%q", dryCode, dryOut, dryErr)
	}
	badAuditPath := filepath.Join(zeroRepo, "withhold.toml", "audit.jsonl") // file as parent dir -> ENOTDIR
	_, auditErr, auditCode := runBinaryInDir(t, zeroRepo, map[string]string{"WITHHOLD_DIR": zeroState}, "",
		"run", "--audit-log", badAuditPath, "--", currentTestBinary(t), "-test.run=^TestHelperProcessEnv$")
	if auditCode != 1 || !strings.Contains(auditErr, "cannot open audit log") {
		t.Fatalf("unopenable --audit-log: code=%d want 1; stderr=%q", auditCode, auditErr)
	}
}

func TestRunRestrictedOrderingPlaceholderInferenceAndUnsetSharedHint(t *testing.T) {
	t.Parallel()
	requireSh(t)
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `project = "ux-fixes-demo"

[secrets.OPENAI_API_KEY]
allow_hosts = ["api.openai.com"]

[secrets.SHARED_KEY]
shared = true
required = false
`)

	// 1. WITHHOLD_RESTRICT=fake rejects nested live run BEFORE checking repo trust.
	restrictedEnv := vaultTestEnv(map[string]string{"WITHHOLD_RESTRICT": "fake"})
	_, stderr, code := runBinaryInDir(t, repo, restrictedEnv, "", "run", "-p", "dev", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c", "echo CHILD_RAN")
	if code != 2 || !strings.Contains(stderr, "cannot escalate to live run inside a fake-only withhold session") || strings.Contains(stderr, "not trusted") || strings.Contains(stderr, "CHILD_RAN") {
		t.Fatalf("restricted untrusted live run: code=%d stderr=%q", code, stderr)
	}

	// 2. Project run and --dry-run infer sk-* placeholder for OPENAI_API_KEY without explicit placeholder field.
	dryOut, dryErr, dryCode := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "run", "-p", "dev", "--dry-run", "--json", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c", "true")
	if dryCode != 0 || !strings.Contains(dryOut, `"placeholder_shape": "sk-*"`) {
		t.Fatalf("project dry-run inferred placeholder: code=%d stdout=%q stderr=%q", dryCode, dryOut, dryErr)
	}

	if _, errOut, trustCode := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "trust", "--dir", state); trustCode != 0 {
		t.Fatalf("trust: code=%d stderr=%q", trustCode, errOut)
	}
	if _, errOut, setCode := runBinaryInDir(t, repo, vaultTestEnv(nil), "sk-proj-synthetic-openai-value-123456\n", "set", "OPENAI_API_KEY", "-p", "dev", "--store", "vault", "--dir", state); setCode != 0 {
		t.Fatalf("set OPENAI_API_KEY: code=%d stderr=%q", setCode, errOut)
	}
	stdout, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "run", "-p", "dev", "--store", "vault", "--dir", state, "--", "/bin/sh", "-c", `printf 'KEY=%s\n' "$OPENAI_API_KEY"`)
	if code != 0 || !strings.HasPrefix(parseEnvLines(t, stdout)["KEY"], "sk-wh_tok_") {
		t.Fatalf("project run OPENAI_API_KEY placeholder: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 3. unset on a shared = true secret suggests --shared (preserving --store vault).
	if _, errOut, setCode := runBinaryInDir(t, repo, vaultTestEnv(nil), "shared-secret-value-123456\n", "set", "SHARED_KEY", "--shared", "--store", "vault", "--dir", state); setCode != 0 {
		t.Fatalf("set SHARED_KEY --shared: code=%d stderr=%q", setCode, errOut)
	}
	_, unsetErr, unsetCode := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "unset", "SHARED_KEY", "-p", "dev", "--store", "vault", "--dir", state)
	if unsetCode != 1 || !strings.Contains(unsetErr, "withhold unset SHARED_KEY --shared --store vault") {
		t.Fatalf("unset shared key hint: code=%d stderr=%q", unsetCode, unsetErr)
	}
}
