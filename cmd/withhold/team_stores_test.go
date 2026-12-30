package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func storeTestContract(project, store string) string {
	return fmt.Sprintf(`schema = 1
project = %q

[profiles.dev]
store = %q

[profiles.dev.vars]
APP_NAME = "demo-app"

[secrets.API_TOKEN]
description = "API token"

[secrets.LIVE_KEY]
description = "Live key"
required = false

[vars.APP_NAME]
description = "Application name"
`, project, store)
}

type openBaoMock struct {
	mu            sync.Mutex
	expectedToken string
	items         map[string]map[string]string
	versions      map[string]int
	deleted       map[string]bool
}

func newOpenBaoMock(token string) *openBaoMock {
	return &openBaoMock{
		expectedToken: token,
		items:         make(map[string]map[string]string),
		versions:      make(map[string]int),
		deleted:       make(map[string]bool),
	}
}

func (m *openBaoMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") != m.expectedToken {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	const dataPrefix = "/v1/secret/data/withhold/"
	switch {
	case strings.HasPrefix(r.URL.Path, dataPrefix):
		key := strings.TrimPrefix(r.URL.Path, dataPrefix)
		switch r.Method {
		case http.MethodGet:
			m.mu.Lock()
			item, ok := m.items[key]
			version := m.versions[key]
			isDeleted := m.deleted[key]
			copied := make(map[string]string, len(item))
			for k, v := range item {
				copied[k] = v
			}
			m.mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if isDeleted {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"data": nil,
						"metadata": map[string]any{
							"version":       version,
							"deletion_time": "2026-01-01T00:00:00Z",
							"destroyed":     false,
						},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data": copied,
					"metadata": map[string]any{
						"version":       version,
						"deletion_time": "",
						"destroyed":     false,
					},
				},
			})
		case http.MethodPost:
			var payload struct {
				Data    map[string]string `json:"data"`
				Options struct {
					CAS int `json:"cas"`
				} `json:"options"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				http.Error(w, "invalid payload", http.StatusBadRequest)
				return
			}
			m.mu.Lock()
			if payload.Options.CAS != m.versions[key] {
				m.mu.Unlock()
				http.Error(w, `{"errors":["check-and-set parameter did not match the current version"]}`, http.StatusBadRequest)
				return
			}
			copied := make(map[string]string, len(payload.Data))
			for k, v := range payload.Data {
				copied[k] = v
			}
			m.items[key] = copied
			m.deleted[key] = false
			m.versions[key]++
			version := m.versions[key]
			m.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"version": version}})
		case http.MethodDelete:
			m.mu.Lock()
			if _, ok := m.items[key]; ok {
				m.deleted[key] = true
			}
			m.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	default:
		http.NotFound(w, r)
	}
}

func (m *openBaoMock) containsValue(value string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, item := range m.items {
		if m.deleted[k] {
			continue
		}
		for _, stored := range item {
			if stored == value {
				return true
			}
		}
	}
	return false
}

func openBaoEnv(addr, token string) map[string]string {
	return map[string]string{
		"WITHHOLD_OPENBAO_ADDR":      addr,
		"WITHHOLD_OPENBAO_TOKEN":     token,
		"WITHHOLD_OPENBAO_NAMESPACE": "",
		"WITHHOLD_OPENBAO_MOUNT":     "",
		"WITHHOLD_OPENBAO_PREFIX":    "",
		"BAO_ADDR":                   "",
		"VAULT_ADDR":                 "",
		"BAO_TOKEN":                  "",
		"VAULT_TOKEN":                "",
		"BAO_NAMESPACE":              "",
		"VAULT_NAMESPACE":            "",
	}
}

func TestOpenBaoStore(t *testing.T) {
	t.Parallel()
	const baoToken = "openbao-demo-token-value"
	mock := newOpenBaoMock(baoToken)
	server := httptest.NewServer(mock)
	defer server.Close()
	env := openBaoEnv(server.URL, baoToken)

	t.Run("env set run remove", func(t *testing.T) {
		requireSh(t)
		dir := t.TempDir()
		state := t.TempDir()
		writeContract(t, dir, storeTestContract("openbao-demo", "openbao"))
		const secret = "openbao-demo-api-token-12345"

		stdout, stderr, code := runBinaryInDir(t, dir, env, secret+"\n", "set", "API_TOKEN", "--profile", "dev", "--store", "openbao", "--dir", state)
		if code != 0 || strings.TrimSpace(stdout) != "Stored API_TOKEN for openbao-demo/dev in openbao (new)" {
			t.Fatalf("env set: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, secret) || strings.Contains(stdout+stderr, baoToken) {
			t.Fatalf("env set leaked a secret: %q %q", stdout, stderr)
		}
		if !mock.containsValue(secret) {
			t.Fatal("openbao mock did not receive the stored secret")
		}

		_, stderr, code = runBinaryInDir(t, dir, env, "", "trust", "--dir", state)
		if code != 0 {
			t.Fatalf("trust approve: code=%d stderr=%q", code, stderr)
		}

		stdout, stderr, code = runBinaryInDir(t, dir, env, "", "run", "-p", "dev", "--store", "openbao", "--dir", state, "--", "/bin/sh", "-c", `printf "API=%s\n" "$API_TOKEN"`)
		if code != 0 || stdout != "API=[WITHHELD:API_TOKEN]\n" || strings.Contains(stdout+stderr, secret) {
			t.Fatalf("redacted run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		stdout, stderr, code = runBinaryInDir(t, dir, env, "", "run", "-p", "dev", "--store", "openbao", "--no-redact", "--dir", state, "--", "/bin/sh", "-c", `printf "%s" "$API_TOKEN"`)
		if code != 0 || stdout != secret || strings.Contains(stderr, secret) {
			t.Fatalf("direct run verification: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		stdout, stderr, code = runBinaryInDir(t, dir, env, "", "unset", "API_TOKEN", "--profile", "dev", "--store", "openbao", "--dir", state)
		if code != 0 || strings.TrimSpace(stdout) != "Removed API_TOKEN for openbao-demo/dev from openbao" {
			t.Fatalf("env remove: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("env remove leaked secret: %q %q", stdout, stderr)
		}
	})

	t.Run("migrate", func(t *testing.T) {
		repo := initGitRepo(t)
		state := t.TempDir()
		const secret = "openbao-demo-migrate-secret-67890"
		writeTestFile(t, filepath.Join(repo, ".env"), "API_TOKEN="+secret+"\n")
		stdout, stderr, code := runBinaryInDir(t, repo, env, "", "init", "--yes", "--dir", state, "--store", "openbao", "--json")
		if code != 0 {
			t.Fatalf("migrate: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, secret) || strings.Contains(stdout+stderr, baoToken) {
			t.Fatalf("migrate leaked a secret: %q %q", stdout, stderr)
		}
		var report struct {
			Store string `json:"store"`
		}
		if err := json.Unmarshal([]byte(stdout), &report); err != nil || report.Store != "openbao" || !mock.containsValue(secret) {
			t.Fatalf("migrate did not store API_TOKEN in openbao: %q (%v)", stdout, err)
		}
	})

	t.Run("invalid connection fails closed", func(t *testing.T) {
		const secret = "openbao-demo-secret-not-stored"
		for _, tc := range []struct {
			name      string
			env       map[string]string
			wantError string
		}{
			{"non-loopback http", openBaoEnv("http://vault.example.com:8200", baoToken), "loopback"},
			{"missing token", openBaoEnv(server.URL, ""), "WITHHOLD_OPENBAO_TOKEN"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				state := t.TempDir()
				isolatedHome := t.TempDir()
				tcEnv := make(map[string]string, len(tc.env)+2)
				for k, v := range tc.env {
					tcEnv[k] = v
				}
				tcEnv["HOME"] = isolatedHome
				tcEnv["USERPROFILE"] = isolatedHome
				writeContract(t, dir, storeTestContract("openbao-demo", "openbao"))
				stdout, stderr, code := runBinaryInDir(t, dir, tcEnv, secret+"\n", "set", "API_TOKEN", "--profile", "dev", "--store", "openbao", "--dir", state)
				if code != 2 || stdout != "" || !strings.Contains(stderr, tc.wantError) {
					t.Fatalf("invalid openbao connection: code=%d stdout=%q stderr=%q", code, stdout, stderr)
				}
				if strings.Contains(stdout+stderr, secret) || strings.Contains(stdout+stderr, baoToken) {
					t.Fatalf("rejection leaked a secret: %q %q", stdout, stderr)
				}
				if strings.Contains(stderr, "secret store unavailable: openbao:") {
					t.Fatalf("stderr leaked raw sentinel prefix: %q", stderr)
				}
			})
		}
	})

	t.Run("config.toml [stores.openbao] routing without addr env vars", func(t *testing.T) {
		dir := t.TempDir()
		state := t.TempDir()
		writeContract(t, dir, storeTestContract("openbao-cfg", "openbao"))
		writeTestFile(t, filepath.Join(state, "config.toml"), fmt.Sprintf(`schema = 1

[stores]
default = "openbao"

[stores.openbao]
addr = %q
mount = "secret"
prefix = "withhold"
`, server.URL))
		tokenOnlyEnv := map[string]string{"WITHHOLD_OPENBAO_TOKEN": baoToken}
		const secret = "openbao-config-routed-secret"
		stdout, stderr, code := runBinaryInDir(t, dir, tokenOnlyEnv, secret+"\n", "set", "API_TOKEN", "-p", "dev", "--dir", state)
		if code != 0 {
			t.Fatalf("set via config.toml: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !mock.containsValue(secret) {
			t.Fatal("secret not stored via [stores.openbao]")
		}
		// Bad token returns exit 2 with clean single-prefix message on both set and init.
		badTokenEnv := map[string]string{"WITHHOLD_OPENBAO_TOKEN": "wrong-token"}
		_, stderr, code = runBinaryInDir(t, dir, badTokenEnv, secret+"\n", "set", "API_TOKEN", "-p", "dev", "--dir", state)
		if code != 2 || strings.Contains(stderr, "secret store locked") {
			t.Fatalf("locked set: code=%d stderr=%q", code, stderr)
		}
		migRepo := t.TempDir()
		writeTestFile(t, filepath.Join(migRepo, ".env"), "STRIPE_SECRET_KEY=sk_test_000000000000000000000099\n")
		_, stderr, code = runBinaryInDir(t, migRepo, badTokenEnv, "", "init", "--yes", "--store", "openbao", "--no-hook", "--dir", state)
		if code != 2 || strings.Contains(stderr, "secret store locked") {
			t.Fatalf("locked migrate: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("vault-token file fallback and namespace store ref", func(t *testing.T) {
		dir := t.TempDir()
		state := t.TempDir()
		fakeHome := t.TempDir()
		writeContract(t, dir, storeTestContract("openbao-tokenfile", "openbao"))
		writeTestFile(t, filepath.Join(state, "config.toml"), fmt.Sprintf(`schema = 1

[stores]
default = "openbao"

[stores.openbao]
addr = %q
namespace = "team-eng"
`, server.URL))
		writeTestFile(t, filepath.Join(fakeHome, ".vault-token"), baoToken+"\n")
		fileEnv := openBaoEnv(server.URL, "")
		fileEnv["HOME"] = fakeHome
		fileEnv["USERPROFILE"] = fakeHome

		stdout, stderr, code := runBinaryInDir(t, dir, fileEnv, "", "doctor", "--dir", state)
		if code != 0 || !strings.Contains(stdout, "PASS store: openbao address and token configured") {
			t.Fatalf("doctor with ~/.vault-token: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		const secret = "openbao-tokenfile-secret-5555"
		stdout, stderr, code = runBinaryInDir(t, dir, fileEnv, secret+"\n", "set", "API_TOKEN", "-p", "dev", "--dir", state)
		if code != 0 || !strings.Contains(stdout, "Stored API_TOKEN for openbao-tokenfile/dev in openbao (new)") {
			t.Fatalf("set with ~/.vault-token: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		stdout, stderr, code = runBinaryInDir(t, dir, fileEnv, "", "status", "API_TOKEN", "-p", "dev", "--dir", state)
		if code != 0 || !strings.Contains(stdout, `secret/withhold/openbao-tokenfile/dev (namespace "team-eng", key "API_TOKEN")`) {
			t.Fatalf("status store ref with namespace: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, secret) || strings.Contains(stdout+stderr, baoToken) {
			t.Fatalf("token-file flow leaked secret or token: %q %q", stdout, stderr)
		}

		// Symlinked ~/.vault-token fails closed without leaking contents.
		if runtime.GOOS != "windows" {
			symHome := t.TempDir()
			target := filepath.Join(symHome, "real-token")
			writeTestFile(t, target, baoToken+"\n")
			if err := os.Symlink(target, filepath.Join(symHome, ".vault-token")); err != nil {
				t.Fatal(err)
			}
			symEnv := openBaoEnv(server.URL, "")
			symEnv["HOME"] = symHome
			stdout, stderr, code = runBinaryInDir(t, dir, symEnv, secret+"\n", "set", "API_TOKEN", "-p", "dev", "--dir", state)
			if code != 2 || !strings.Contains(stderr, "non-regular") {
				t.Fatalf("symlink ~/.vault-token: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			if strings.Contains(stdout+stderr, baoToken) {
				t.Fatalf("symlink error leaked token: %q %q", stdout, stderr)
			}
		}
	})
}

const opShimSource = `package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type state struct {
	NextID int
	Items  []map[string]any
}

func main() {
	if logPath := os.Getenv("FAKE_OP_LOG"); logPath != "" {
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600); err == nil {
			fmt.Fprintln(f, strings.Join(os.Args, " "))
			f.Close()
		}
	}
	statePath := os.Getenv("FAKE_OP_STATE")
	if statePath == "" {
		fmt.Fprintln(os.Stderr, "fake op: missing state path")
		os.Exit(1)
	}
	var st state
	if data, err := os.ReadFile(statePath); err == nil && len(data) > 0 {
		if err := json.Unmarshal(data, &st); err != nil {
			fmt.Fprintln(os.Stderr, "fake op: corrupt state")
			os.Exit(1)
		}
	}
	save := func() {
		data, err := json.Marshal(st)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fake op: encode failed")
			os.Exit(1)
		}
		if err := os.WriteFile(statePath, data, 0600); err != nil {
			fmt.Fprintln(os.Stderr, "fake op: save failed")
			os.Exit(1)
		}
	}
	if len(os.Args) < 3 || os.Args[1] != "item" {
		fmt.Fprintln(os.Stderr, "fake op: unsupported command")
		os.Exit(1)
	}
	command := os.Args[2]
	var positional []string
	for i := 3; i < len(os.Args); i++ {
		arg := os.Args[i]
		switch arg {
		case "--vault", "--account", "--format":
			i++
		case "-":
		default:
			if !strings.HasPrefix(arg, "-") {
				positional = append(positional, arg)
			}
		}
	}
	switch command {
	case "get":
		if len(positional) < 1 {
			fmt.Fprintln(os.Stderr, "fake op: missing title")
			os.Exit(1)
		}
		title := positional[0]
		for _, item := range st.Items {
			if item["title"] == title {
				data, _ := json.Marshal(item)
				fmt.Println(string(data))
				return
			}
		}
		fmt.Fprintln(os.Stderr, "item not found")
		os.Exit(1)
	case "create":
		var item map[string]any
		if err := json.NewDecoder(os.Stdin).Decode(&item); err != nil {
			fmt.Fprintln(os.Stderr, "fake op: invalid item JSON")
			os.Exit(1)
		}
		st.NextID++
		item["id"] = fmt.Sprintf("item-%d", st.NextID)
		st.Items = append(st.Items, item)
		save()
		encoded, _ := json.Marshal(item)
		fmt.Println(string(encoded))
	case "edit":
		if len(positional) < 1 {
			fmt.Fprintln(os.Stderr, "fake op: missing item id")
			os.Exit(1)
		}
		id := positional[0]
		var item map[string]any
		if err := json.NewDecoder(os.Stdin).Decode(&item); err != nil {
			fmt.Fprintln(os.Stderr, "fake op: invalid item JSON")
			os.Exit(1)
		}
		found := false
		for i := range st.Items {
			if st.Items[i]["id"] == id {
				st.Items[i] = item
				found = true
			}
		}
		if !found {
			fmt.Fprintln(os.Stderr, "item not found")
			os.Exit(1)
		}
		save()
		encoded, _ := json.Marshal(item)
		fmt.Println(string(encoded))
	case "delete":
		if len(positional) < 1 {
			fmt.Fprintln(os.Stderr, "fake op: missing item id")
			os.Exit(1)
		}
		id := positional[0]
		filtered := make([]map[string]any, 0, len(st.Items))
		found := false
		for _, item := range st.Items {
			if item["id"] == id {
				found = true
				continue
			}
			filtered = append(filtered, item)
		}
		if !found {
			fmt.Fprintln(os.Stderr, "item not found")
			os.Exit(1)
		}
		st.Items = filtered
		save()
	default:
		fmt.Fprintln(os.Stderr, "fake op: unsupported item command")
		os.Exit(1)
	}
}
`

func buildOpShim(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	writeTestFile(t, src, opShimSource)
	bin := filepath.Join(dir, "op")
	cmd := exec.Command("go", "build", "-o", bin, src)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake op: %v\n%s", err, output)
	}
	return bin
}

func setupFakeOp(t *testing.T) (string, map[string]string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake op shim targets a POSIX environment")
	}
	requireSh(t)
	shim := buildOpShim(t)
	work := t.TempDir()
	env := map[string]string{
		"WITHHOLD_1PASSWORD_BIN":   shim,
		"WITHHOLD_1PASSWORD_VAULT": "withhold",
		"FAKE_OP_STATE":            filepath.Join(work, "op-state.json"),
		"FAKE_OP_LOG":              filepath.Join(work, "op-argv.log"),
	}
	return shim, env
}

func TestOnePasswordStore(t *testing.T) {
	t.Parallel()
	shim, env := setupFakeOp(t)
	opLog := env["FAKE_OP_LOG"]
	dir := t.TempDir()
	state := t.TempDir()
	writeContract(t, dir, storeTestContract("onepass-demo", "1password"))
	const secret = "onepass-demo-secret-987654"

	stdout, stderr, code := runBinaryInDir(t, dir, env, secret+"\n", "set", "API_TOKEN", "--profile", "dev", "--store", "1password", "--dir", state)
	if code != 0 || strings.TrimSpace(stdout) != "Stored API_TOKEN for onepass-demo/dev in 1password (new)" {
		t.Fatalf("env set: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, secret) {
		t.Fatalf("env set leaked secret: %q %q", stdout, stderr)
	}

	_, stderr, code = runBinaryInDir(t, dir, env, "", "trust", "--dir", state)
	if code != 0 {
		t.Fatalf("trust approve: code=%d stderr=%q", code, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, dir, env, "", "run", "-p", "dev", "--store", "1password", "--dir", state, "--", "/bin/sh", "-c", `printf "API=%s\n" "$API_TOKEN"`)
	if code != 0 || stdout != "API=[WITHHELD:API_TOKEN]\n" || strings.Contains(stdout+stderr, secret) {
		t.Fatalf("redacted run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, dir, env, "", "run", "-p", "dev", "--store", "1password", "--no-redact", "--dir", state, "--", "/bin/sh", "-c", `printf "%s" "$API_TOKEN"`)
	if code != 0 || stdout != secret || strings.Contains(stderr, secret) {
		t.Fatalf("direct run verification: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, dir, env, "", "unset", "API_TOKEN", "--profile", "dev", "--store", "1password", "--dir", state)
	if code != 0 || strings.TrimSpace(stdout) != "Removed API_TOKEN for onepass-demo/dev from 1password" {
		t.Fatalf("env remove: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, secret) {
		t.Fatalf("env remove leaked secret: %q %q", stdout, stderr)
	}

	logData, err := os.ReadFile(opLog)
	if err != nil {
		t.Fatalf("read op argv log: %v", err)
	}
	logText := string(logData)
	if !strings.Contains(logText, "item") || !strings.Contains(logText, "create") {
		t.Fatalf("op argv log missing expected commands: %q", logText)
	}
	if strings.Contains(logText, secret) {
		t.Fatalf("secret value appeared in op argv log: %q", logText)
	}

	// Verify [stores.1password] in config.toml routes vault, account, and bin without env vars.
	t.Run("config.toml stores.1password routing", func(t *testing.T) {
		cfgDir := t.TempDir()
		cfgState := t.TempDir()
		cfgOpState := filepath.Join(t.TempDir(), "op-cfg-state.json")
		cfgOpLog := filepath.Join(t.TempDir(), "op-cfg-argv.log")
		writeContract(t, cfgDir, storeTestContract("onepass-cfg", "1password"))
		cfgTOML := fmt.Sprintf("schema = 1\n[stores]\ndefault = \"1password\"\n[stores.1password]\nvault = \"Employee\"\naccount = \"acme\"\nbin = %q\n", shim)
		writeTestFile(t, filepath.Join(cfgState, "config.toml"), cfgTOML)
		cfgEnv := map[string]string{
			"WITHHOLD_1PASSWORD_BIN":     "",
			"WITHHOLD_1PASSWORD_VAULT":   "",
			"WITHHOLD_1PASSWORD_ACCOUNT": "",
			"FAKE_OP_STATE":              cfgOpState,
			"FAKE_OP_LOG":                cfgOpLog,
		}
		stdout, stderr, code := runBinaryInDir(t, cfgDir, cfgEnv, secret+"\n", "set", "API_TOKEN", "-p", "dev", "--dir", cfgState)
		if code != 0 || !strings.Contains(stdout, "Stored API_TOKEN for onepass-cfg/dev in 1password (new)") {
			t.Fatalf("config.toml 1password set: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		inspectOut, stderr, code := runBinaryInDir(t, cfgDir, cfgEnv, "", "status", "API_TOKEN", "-p", "dev", "--dir", cfgState)
		if code != 0 || !strings.Contains(inspectOut, `vault "Employee", item "withhold/onepass-cfg/dev", field "API_TOKEN"`) {
			t.Fatalf("config.toml 1password env inspect: code=%d stdout=%q stderr=%q", code, inspectOut, stderr)
		}
		argvData, err := os.ReadFile(cfgOpLog)
		if err != nil {
			t.Fatalf("read argv log: %v", err)
		}
		if !strings.Contains(string(argvData), "--vault Employee") || !strings.Contains(string(argvData), "--account acme") {
			t.Fatalf("op argv missing config.toml vault/account: %s", argvData)
		}
	})
}
