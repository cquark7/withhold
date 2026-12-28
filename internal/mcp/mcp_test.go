package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/secretstore"
)

func newTestDetector(t *testing.T) *detector.Detector {
	t.Helper()
	det, err := detector.NewInspection("medium")
	if err != nil {
		t.Fatalf("detector.NewInspection: %v", err)
	}
	return det
}

func TestRescueWarnsOnRiskySkippedEntriesValueFree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const (
		urlCredential    = "url-credential-never-echo"
		headerCredential = "header-credential-never-echo"
		argCredential    = "arg-credential-never-echo"
		envCredential    = "env-credential-never-echo"
	)
	configPath := filepath.Join(dir, "mcp.json")
	content := `{
  "mcpServers": {
    "remote": {
      "url": "https://user:` + urlCredential + `@example.test/mcp",
      "headers": {"Authorization": "Bearer ` + headerCredential + `"}
    },
    "plain": {
      "command": "node",
      "args": ["server.js", "` + argCredential + `"],
      "env": {"PLAIN_FLAG": "` + envCredential + `"}
    }
  }
}`
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Rescue(context.Background(), RescueOptions{
		File:         configPath,
		StoreName:    "vault",
		DryRun:       true,
		ManifestPath: filepath.Join(t.TempDir(), ManifestFileName),
	}, nil, newTestDetector(t))
	if err != nil {
		t.Fatalf("Rescue: %v", err)
	}
	if len(report.Skipped) != 2 {
		t.Fatalf("Skipped = %+v", report.Skipped)
	}
	joined := strings.Join(report.Warnings, "\n")
	for _, want := range []string{`server "remote"`, "url, headers", `server "plain"`, "args, env"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("warnings missing %q: %q", want, joined)
		}
	}
	for _, leak := range []string{urlCredential, headerCredential, argCredential, envCredential} {
		if strings.Contains(joined, leak) {
			t.Fatalf("warnings echoed %q: %q", leak, joined)
		}
	}
}

func TestRescueRejectsNULSecretEnvValue(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "mcp.json")
	content := "{\"mcpServers\":{\"demo\":{\"command\":\"node\",\"env\":{\"API_TOKEN\":\"nul-secret-never-echo\\u0000tail\"}}}}"
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Rescue(context.Background(), RescueOptions{
		File:         configPath,
		StoreName:    "vault",
		DryRun:       true,
		ManifestPath: filepath.Join(t.TempDir(), ManifestFileName),
	}, nil, newTestDetector(t))
	if err == nil || !strings.Contains(err.Error(), "API_TOKEN") || !strings.Contains(err.Error(), "demo") || !strings.Contains(err.Error(), "NUL (0x00) bytes") {
		t.Fatalf("Rescue NUL error = %v", err)
	}
	if strings.Contains(err.Error(), "nul-secret-never-echo") || strings.Contains(err.Error(), "--type file") {
		t.Fatalf("Rescue NUL diagnostic echoed value or file hint: %v", err)
	}
	after, readErr := os.ReadFile(configPath)
	if readErr != nil || string(after) != content {
		t.Fatalf("config changed after NUL rejection: err=%v content=%s", readErr, after)
	}
}

func TestManifestPrivatePermissionsAndSecurityInvariants(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, ManifestFileName)

	m, err := LoadManifest(path)
	if err != nil {
		t.Fatalf("LoadManifest missing: %v", err)
	}
	if len(m.List()) != 0 {
		t.Fatalf("expected empty manifest, got %v", m.List())
	}

	// Secret env var with plaintext Value must be rejected.
	bad := Server{
		Name:    "github",
		Command: "npx",
		Store:   "vault",
		Env: map[string]EnvVar{
			"GITHUB_TOKEN": {Secret: true, Value: "leaked-value", AllowHosts: []string{"api.github.com"}},
		},
	}
	if err := m.Upsert(bad); err == nil {
		t.Fatal("expected error when secret env var contains plaintext value")
	}

	// proxy_only server with a secret missing allow_hosts must be rejected.
	badProxyOnly := Server{
		Name:      "internal",
		Command:   "node",
		Store:     "vault",
		ProxyOnly: true,
		Env: map[string]EnvVar{
			"INTERNAL_TOKEN": {Secret: true},
		},
	}
	if err := m.Upsert(badProxyOnly); err == nil {
		t.Fatal("expected error when proxy_only server has secret without allow_hosts")
	}

	good := Server{
		Name:      "github",
		Command:   "npx",
		Args:      []string{"-y", "@modelcontextprotocol/server-github"},
		Store:     "vault",
		ProxyOnly: true,
		Env: map[string]EnvVar{
			"GITHUB_PERSONAL_ACCESS_TOKEN": {Secret: true, AllowHosts: []string{"api.github.com"}},
			"LOG_LEVEL":                    {Secret: false, Value: "info"},
		},
	}
	if err := m.Upsert(good); err != nil {
		t.Fatalf("Upsert good: %v", err)
	}
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("manifest mode = %#o, want 0600", info.Mode().Perm())
		}
	}

	reloaded, err := LoadManifest(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	got, ok := reloaded.Get("github")
	if !ok || got.Command != "npx" || !got.ProxyOnly || len(got.Env["GITHUB_PERSONAL_ACCESS_TOKEN"].AllowHosts) != 1 {
		t.Fatalf("reloaded server mismatch: %+v", got)
	}
}

func TestRescueAllowAndRemoveUnwrap(t *testing.T) {
	t.Parallel()
	projectDir := t.TempDir()
	stateDir := t.TempDir()
	manifestPath := filepath.Join(stateDir, ManifestFileName)
	cfgPath := filepath.Join(projectDir, ".mcp.json")

	const (
		githubSecret = "ghp_SyntheticTestTokenValue1234567890abcdef"
		customSecret = "custom-internal-api-secret-987654321"
	)

	initial := `{
  "unrelatedTopLevel": true,
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "` + githubSecret + `",
        "LOG_LEVEL": "debug"
      }
    },
    "internal": {
      "command": "node",
      "args": ["server.js"],
      "env": {
        "INTERNAL_API_TOKEN": "` + customSecret + `"
      }
    },
    "remote": {
      "url": "https://mcp.example.com/sse"
    },
    "plain": {
      "command": "echo",
      "env": {
        "NODE_ENV": "development",
        "TEMPLATE_KEY": "${env:MY_KEY}"
      }
    }
  }
}
`
	if err := os.WriteFile(cfgPath, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}

	store := secretstore.NewMemory()
	det := newTestDetector(t)

	// Dry-run does not modify config, manifest, or store.
	dryReport, err := Rescue(context.Background(), RescueOptions{
		Dir:          projectDir,
		StoreName:    "vault",
		DryRun:       true,
		ManifestPath: manifestPath,
	}, store, det)
	if err != nil {
		t.Fatalf("dry-run Rescue: %v", err)
	}
	if !dryReport.DryRun || len(dryReport.Servers) != 2 || len(dryReport.Skipped) != 2 {
		t.Fatalf("unexpected dry-run report: %+v", dryReport)
	}
	rawJSON, _ := json.Marshal(dryReport)
	if strings.Contains(string(rawJSON), githubSecret) || strings.Contains(string(rawJSON), customSecret) {
		t.Fatal("dry-run report leaked secret value")
	}

	// Real rescue.
	report, err := Rescue(context.Background(), RescueOptions{
		Dir:          projectDir,
		StoreName:    "vault",
		ManifestPath: manifestPath,
	}, store, det)
	if err != nil {
		t.Fatalf("Rescue: %v", err)
	}
	if len(report.Servers) != 2 {
		t.Fatalf("rescued servers = %d, want 2", len(report.Servers))
	}

	// Verify github inferred allow_hosts, internal has none.
	manifest, err := LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	ghSrv, ok := manifest.Get("github")
	if !ok || ghSrv.ProxyOnly || len(ghSrv.Env["GITHUB_PERSONAL_ACCESS_TOKEN"].AllowHosts) != 1 || ghSrv.Env["GITHUB_PERSONAL_ACCESS_TOKEN"].AllowHosts[0] != "api.github.com" {
		t.Fatalf("github server = %+v", ghSrv)
	}
	intSrv, ok := manifest.Get("internal")
	if !ok || intSrv.ProxyOnly || len(intSrv.Env["INTERNAL_API_TOKEN"].AllowHosts) != 0 {
		t.Fatalf("internal server = %+v", intSrv)
	}

	// Verify secrets stored in _mcp/<server>/<key> and stripped from .mcp.json.
	gotGH, err := store.Get(context.Background(), secretstore.Ref{Project: SecretStoreProject, Profile: "github", Key: "GITHUB_PERSONAL_ACCESS_TOKEN"})
	if err != nil || gotGH != githubSecret {
		t.Fatalf("stored github secret = %q, err=%v", gotGH, err)
	}
	cfgAfter, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfgAfter), githubSecret) || strings.Contains(string(cfgAfter), customSecret) {
		t.Fatalf(".mcp.json still contains plaintext secret:\n%s", cfgAfter)
	}
	if !strings.Contains(string(cfgAfter), `"unrelatedTopLevel": true`) || !strings.Contains(string(cfgAfter), `"https://mcp.example.com/sse"`) {
		t.Fatalf(".mcp.json did not preserve unrelated entries:\n%s", cfgAfter)
	}

	// Re-running rescue skips already-wrapped servers cleanly.
	reReport, err := Rescue(context.Background(), RescueOptions{
		Dir:          projectDir,
		StoreName:    "vault",
		ManifestPath: manifestPath,
	}, store, det)
	if err != nil {
		t.Fatalf("re-rescue: %v", err)
	}
	if len(reReport.Servers) != 0 || len(reReport.Skipped) != 4 {
		t.Fatalf("re-rescue should skip all 4 servers: %+v", reReport)
	}
	joinedWarnings := strings.Join(reReport.Warnings, "\n")
	for _, wrapped := range []string{`server "github" was skipped`, `server "internal" was skipped`} {
		if strings.Contains(joinedWarnings, wrapped) {
			t.Fatalf("already-protected server should not warn on generated wrapper fields: %q", joinedWarnings)
		}
	}

	// Collision check: a different config file with a server named "github" must fail closed without --name.
	otherDir := t.TempDir()
	otherCfg := filepath.Join(otherDir, ".mcp.json")
	if err := os.WriteFile(otherCfg, []byte(`{"mcpServers":{"github":{"command":"npx","env":{"GITHUB_TOKEN":"`+githubSecret+`"}}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Rescue(context.Background(), RescueOptions{
		File:         otherCfg,
		StoreName:    "vault",
		ManifestPath: manifestPath,
	}, store, det); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("expected collision error, got %v", err)
	}

	// `AllowHosts` adds allow_hosts for "internal" so it proxies automatically.
	upgraded, err := AllowHosts(manifestPath, "internal", "INTERNAL_API_TOKEN", []string{"api.internal.example"})
	if err != nil {
		t.Fatalf("AllowHosts: %v", err)
	}
	if got := upgraded.Env["INTERNAL_API_TOKEN"].AllowHosts; len(got) != 1 || got[0] != "api.internal.example" {
		t.Fatalf("expected upgraded allow_hosts=[api.internal.example], got %v", got)
	}

	// `Remove` with unwrap restores original command/args/plain env, never raw secrets.
	remRes, err := Remove(context.Background(), manifestPath, "github", store, true)
	if err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if !remRes.ConfigUnwrapped || len(remRes.DeletedSecrets) != 1 {
		t.Fatalf("unexpected RemoveResult: %+v", remRes)
	}
	cfgUnwrapped, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cfgUnwrapped), githubSecret) {
		t.Fatal("unwrap wrote raw secret back to .mcp.json")
	}
	if !strings.Contains(string(cfgUnwrapped), `"@modelcontextprotocol/server-github"`) || !strings.Contains(string(cfgUnwrapped), `"LOG_LEVEL": "debug"`) {
		t.Fatalf("unwrap did not restore original command/args/plain env:\n%s", cfgUnwrapped)
	}
}

func TestRescueVSCodeServersSchemaAndRequireProxy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stateDir := t.TempDir()
	manifestPath := filepath.Join(stateDir, ManifestFileName)
	vscodeDir := filepath.Join(dir, ".vscode")
	if err := os.MkdirAll(vscodeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(vscodeDir, "mcp.json")
	if err := os.WriteFile(cfgPath, []byte(`{
  "servers": {
    "myserver": {
      "type": "stdio",
      "command": "node",
      "args": ["mcp.js"],
      "env": {
        "MY_SECRET": "super-secret-value-123"
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	store := secretstore.NewMemory()
	det := newTestDetector(t)

	// ProxyOnly fails closed without --allow-host.
	if _, err := Rescue(context.Background(), RescueOptions{
		Dir:          dir,
		StoreName:    "vault",
		ProxyOnly:    true,
		ManifestPath: manifestPath,
	}, store, det); err == nil || !strings.Contains(err.Error(), "allow_hosts") {
		t.Fatalf("expected fail-closed proxy error, got %v", err)
	}

	// Succeeds with explicit --allow-host.
	report, err := Rescue(context.Background(), RescueOptions{
		Dir:          dir,
		StoreName:    "vault",
		ProxyOnly:    true,
		AllowHosts:   map[string][]string{"MY_SECRET": {"api.internal.test"}},
		ManifestPath: manifestPath,
	}, store, det)
	if err != nil {
		t.Fatalf("Rescue with --allow-host: %v", err)
	}
	if len(report.Servers) != 1 || !report.Servers[0].ProxyOnly {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestRescueRejectsSecretArgsPreservesTemplatesAndSafeUnwrapOrder(t *testing.T) {
	t.Parallel()
	det := newTestDetector(t)
	store := secretstore.NewMemory()

	// 1. Secret in args must fail closed without echoing the value.
	badDir := t.TempDir()
	badCfg := filepath.Join(badDir, ".mcp.json")
	const argSecret = "ghp_SyntheticArgLeakValue1234567890abcdef"
	if err := os.WriteFile(badCfg, []byte(`{"mcpServers":{"bad":{"command":"npx","args":["--token","`+argSecret+`"]}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Rescue(context.Background(), RescueOptions{
		File:         badCfg,
		StoreName:    "vault",
		ManifestPath: filepath.Join(t.TempDir(), ManifestFileName),
	}, store, det)
	if err == nil || !strings.Contains(err.Error(), "args[1]") || strings.Contains(err.Error(), argSecret) {
		t.Fatalf("expected value-free secret args rejection, got %v", err)
	}

	// 2. Whole-value ${...} templates stay in .mcp.json and are added to PassEnv.
	dir := t.TempDir()
	stateDir := t.TempDir()
	manifestPath := filepath.Join(stateDir, ManifestFileName)
	cfgPath := filepath.Join(dir, ".mcp.json")
	const realSecret = "ghp_SyntheticTemplateTestToken1234567890ab"
	if err := os.WriteFile(cfgPath, []byte(`{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "server-github"],
      "env": {
        "GITHUB_TOKEN": "`+realSecret+`",
        "AUTH_HEADER": "${input:extra_token}",
        "LOG_LEVEL": "info"
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Rescue(context.Background(), RescueOptions{
		File:         cfgPath,
		StoreName:    "vault",
		ManifestPath: manifestPath,
	}, store, det); err != nil {
		t.Fatalf("Rescue with template env: %v", err)
	}
	afterCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterCfg), realSecret) {
		t.Fatal("rescued config leaked secret")
	}
	if !strings.Contains(string(afterCfg), `"AUTH_HEADER": "${input:extra_token}"`) {
		t.Fatalf("template env var was not preserved in .mcp.json:\n%s", afterCfg)
	}
	manifest, err := LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	srv, ok := manifest.Get("github")
	if !ok {
		t.Fatal("missing github server")
	}
	if _, storedInEnv := srv.Env["AUTH_HEADER"]; storedInEnv {
		t.Fatalf("template env var should not be stored as literal in manifest.Env: %+v", srv.Env)
	}
	foundPass := false
	for _, p := range srv.PassEnv {
		if p == "AUTH_HEADER" {
			foundPass = true
		}
	}
	if !foundPass {
		t.Fatalf("expected AUTH_HEADER in PassEnv, got %v", srv.PassEnv)
	}

	// 3. Failed --unwrap on malformed config must NOT delete stored secrets or manifest entry.
	if err := os.WriteFile(cfgPath, []byte(`{invalid json`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Remove(context.Background(), manifestPath, "github", store, true); err == nil {
		t.Fatal("expected error unwrapping malformed config")
	}
	if got, err := store.Get(context.Background(), secretstore.Ref{Project: SecretStoreProject, Profile: "github", Key: "GITHUB_TOKEN"}); err != nil || got != realSecret {
		t.Fatalf("failed unwrap deleted secret prematurely: got=%q err=%v", got, err)
	}
	manifestAfterFail, err := LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, stillExists := manifestAfterFail.Get("github"); !stillExists {
		t.Fatal("failed unwrap removed server from manifest prematurely")
	}
}

func TestIsEnvTemplateReference(t *testing.T) {
	t.Parallel()
	templates := []string{
		"${API_KEY}",
		"${env:OPENAI_API_KEY}",
		"${input:extra_token}",
		"${env:api-key}",
		"${input:api-key}",
		"${PORT:-8080}",
		"${HOST-localhost}",
		"${API_KEY:-}",
		"  ${API_KEY}  ",
		"{{TOKEN}}",
		"$VAR",
		"$API_KEY",
	}
	for _, val := range templates {
		if !isEnvTemplateReference(val) {
			t.Errorf("isEnvTemplateReference(%q) = false, want true", val)
		}
	}
	mixed := []string{
		"",
		"sk_live_secret${SUFFIX}",
		"prefix-${VAR}",
		"Bearer sk-proj-123${ENV}",
		"${A}${B}",
		"{{TOKEN}}suffix",
		"${unclosed",
		"$VAR-extra",
		"sk_live_secret",
		"${env:}",
		"${env:api key}",
		"${1PORT:-8080}",
		"${API_KEY:-{}}",
		"${PORT:-8080}suffix",
		"prefix-${PORT:-8080}",
	}
	for _, val := range mixed {
		if isEnvTemplateReference(val) {
			t.Errorf("isEnvTemplateReference(%q) = true, want false", val)
		}
	}
}

func TestParseEnvTemplateReference(t *testing.T) {
	t.Parallel()
	cases := []struct {
		val          string
		wantFallback string
		wantDefault  bool
		wantOK       bool
	}{
		{val: "${API_KEY}", wantOK: true},
		{val: "${env:OPENAI_API_KEY}", wantOK: true},
		{val: "${input:extra_token}", wantOK: true},
		{val: "${env:api-key}", wantOK: true},
		{val: "${input:api-key}", wantOK: true},
		{val: "${PORT:-8080}", wantFallback: "8080", wantDefault: true, wantOK: true},
		{val: "${HOST-localhost}", wantFallback: "localhost", wantDefault: true, wantOK: true},
		{val: "${API_KEY:-}", wantFallback: "", wantDefault: true, wantOK: true},
		{val: "${DATABASE_URL:-postgres://user:pass@db.example.com/prod}", wantFallback: "postgres://user:pass@db.example.com/prod", wantDefault: true, wantOK: true},
		{val: "${env:api-key-default}", wantOK: true},
		{val: "${env:}", wantOK: false},
		{val: "${1PORT:-8080}", wantOK: false},
		{val: "prefix-${PORT:-8080}", wantOK: false},
	}
	for _, tc := range cases {
		_, fallback, isDefault, ok := parseEnvTemplateReference(tc.val)
		if fallback != tc.wantFallback || isDefault != tc.wantDefault || ok != tc.wantOK {
			t.Errorf("parseEnvTemplateReference(%q) = (%q, %t, %t), want (%q, %t, %t)",
				tc.val, fallback, isDefault, ok, tc.wantFallback, tc.wantDefault, tc.wantOK)
		}
	}
}

func TestRescueRescuesSecretNamedTemplateFallbacks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	manifestPath := filepath.Join(t.TempDir(), ManifestFileName)
	cfgPath := filepath.Join(dir, ".mcp.json")

	const (
		pwTemplate      = "${PASSWORD:-dev-local-fallback}"
		tokenTemplate   = "${API_TOKEN:-local-token-fallback}"
		emptySecretTmpl = "${API_KEY:-}"
		portTemplate    = "${PORT:-8080}"
	)
	if err := os.WriteFile(cfgPath, []byte(`{
  "mcpServers": {
    "svc": {
      "command": "node",
      "args": ["server.js"],
      "env": {
        "PASSWORD": "`+pwTemplate+`",
        "CUSTOM_SETTING": "`+tokenTemplate+`",
        "API_KEY": "`+emptySecretTmpl+`",
        "PORT": "`+portTemplate+`"
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	store := secretstore.NewMemory()
	if _, err := Rescue(context.Background(), RescueOptions{
		File:         cfgPath,
		StoreName:    "vault",
		ManifestPath: manifestPath,
	}, store, newTestDetector(t)); err != nil {
		t.Fatalf("Rescue: %v", err)
	}

	// Secret-named fallbacks must be rescued into the store and stripped from config.
	if got, err := store.Get(context.Background(), secretstore.Ref{Project: SecretStoreProject, Profile: "svc", Key: "PASSWORD"}); err != nil || got != pwTemplate {
		t.Fatalf("PASSWORD should be rescued into store, got err=%v", err)
	}
	if got, err := store.Get(context.Background(), secretstore.Ref{Project: SecretStoreProject, Profile: "svc", Key: "CUSTOM_SETTING"}); err != nil || got != tokenTemplate {
		t.Fatalf("CUSTOM_SETTING with secret-named template fallback should be rescued, got err=%v", err)
	}

	// Empty fallback and non-secret fallback remain preserved in config.
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfgText := string(rawCfg)
	if strings.Contains(cfgText, "dev-local-fallback") || strings.Contains(cfgText, "local-token-fallback") {
		t.Fatalf("rescued config retained secret-named fallback default")
	}
	if !strings.Contains(cfgText, emptySecretTmpl) || !strings.Contains(cfgText, portTemplate) {
		t.Fatalf("safe template references were not preserved in config:\n%s", cfgText)
	}

	// Secret-named fallback in args must also be rejected.
	argsCfg := filepath.Join(dir, "args.mcp.json")
	if err := os.WriteFile(argsCfg, []byte(`{
  "mcpServers": {
    "bad": {
      "command": "node",
      "args": ["${PASSWORD:-dev-local-fallback}"]
    }
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Rescue(context.Background(), RescueOptions{
		File:         argsCfg,
		StoreName:    "vault",
		ManifestPath: manifestPath,
	}, store, newTestDetector(t)); err == nil || !strings.Contains(err.Error(), "appears to contain a secret") {
		t.Fatalf("expected args secret-named fallback rejection, got %v", err)
	}
}

func TestRescueOnlySkipsWholeValueTemplates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	manifestPath := filepath.Join(t.TempDir(), ManifestFileName)
	cfgPath := filepath.Join(dir, ".mcp.json")

	const (
		mixedSecret  = "sk_live_secret${SUFFIX}"
		prefixSecret = "prefix-${VAR}"
	)
	if err := os.WriteFile(cfgPath, []byte(`{
  "mcpServers": {
    "svc": {
      "command": "node",
      "args": ["server.js"],
      "env": {
        "PURE_BRACED": "${API_KEY}",
        "PURE_ENV": "${env:OPENAI_API_KEY}",
        "PURE_MUSTACHE": "{{TOKEN}}",
        "STRIPE_SECRET_KEY": "`+mixedSecret+`",
        "API_TOKEN": "`+prefixSecret+`"
      }
    }
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	store := secretstore.NewMemory()
	report, err := Rescue(context.Background(), RescueOptions{
		File:         cfgPath,
		StoreName:    "vault",
		ManifestPath: manifestPath,
	}, store, newTestDetector(t))
	if err != nil {
		t.Fatalf("Rescue: %v", err)
	}
	if len(report.Servers) != 1 || len(report.Servers[0].Keys) != 5 {
		t.Fatalf("unexpected report: %+v", report)
	}

	afterCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, pure := range []string{`"${API_KEY}"`, `"${env:OPENAI_API_KEY}"`, `"{{TOKEN}}"`} {
		if !strings.Contains(string(afterCfg), pure) {
			t.Errorf("pure template %s was not preserved in .mcp.json:\n%s", pure, afterCfg)
		}
	}
	if strings.Contains(string(afterCfg), mixedSecret) || strings.Contains(string(afterCfg), prefixSecret) {
		t.Fatalf("mixed literal+template secret was not rescued from .mcp.json:\n%s", afterCfg)
	}

	manifest, err := LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	srv, ok := manifest.Get("svc")
	if !ok {
		t.Fatal("missing svc server")
	}
	for _, key := range []string{"STRIPE_SECRET_KEY", "API_TOKEN"} {
		ev, ok := srv.Env[key]
		if !ok || !ev.Secret {
			t.Errorf("%s should be rescued as a secret: %+v", key, ev)
		}
	}
	for _, key := range []string{"PURE_BRACED", "PURE_ENV", "PURE_MUSTACHE"} {
		if _, ok := srv.Env[key]; ok {
			t.Errorf("%s pure template should not be stored in manifest.Env", key)
		}
	}
	for _, tc := range []struct{ key, value string }{
		{"STRIPE_SECRET_KEY", mixedSecret},
		{"API_TOKEN", prefixSecret},
	} {
		got, err := store.Get(context.Background(), secretstore.Ref{Project: SecretStoreProject, Profile: "svc", Key: tc.key})
		if err != nil || got != tc.value {
			t.Errorf("stored %s = %q, err=%v; want %q", tc.key, got, err, tc.value)
		}
	}
}

func TestRescuePreservesHyphenatedAndDefaultTemplates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, ".mcp.json")
	manifestPath := filepath.Join(t.TempDir(), ManifestFileName)

	const realSecret = "ghp_SyntheticDefaultTemplateToken1234567890"
	templates := []struct {
		key   string
		value string
	}{
		{"AUTH_HEADER", "${input:api-key}"},
		{"ENV_REF", "${env:api-key}"},
		{"PORT", "${PORT:-8080}"},
		{"HOST", "${HOST-localhost}"},
		{"API_KEY", "${API_KEY:-}"},
	}
	env := map[string]any{
		"REAL_TOKEN": realSecret,
		"LOG_LEVEL":  "info",
	}
	for _, tc := range templates {
		env[tc.key] = tc.value
	}
	payload, err := json.Marshal(map[string]any{
		"mcpServers": map[string]any{
			"svc": map[string]any{
				"command": "node",
				"args":    []string{"server.js"},
				"env":     env,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	report, err := Rescue(context.Background(), RescueOptions{
		File:         cfgPath,
		StoreName:    "vault",
		ManifestPath: manifestPath,
	}, secretstore.NewMemory(), newTestDetector(t))
	if err != nil {
		t.Fatalf("Rescue: %v", err)
	}
	if len(report.Servers) != 1 || report.Servers[0].Name != "svc" {
		t.Fatalf("unexpected rescue report: %+v", report)
	}
	afterCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(afterCfg), realSecret) {
		t.Fatal("rescued config leaked secret")
	}
	manifest, err := LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	srv, ok := manifest.Get("svc")
	if !ok {
		t.Fatal("missing svc server")
	}
	passEnv := make(map[string]bool, len(srv.PassEnv))
	for _, p := range srv.PassEnv {
		passEnv[p] = true
	}
	for _, tc := range templates {
		if !strings.Contains(string(afterCfg), `"`+tc.key+`": "`+tc.value+`"`) {
			t.Errorf("template %q was not preserved in .mcp.json", tc.value)
		}
		if _, storedInEnv := srv.Env[tc.key]; storedInEnv {
			t.Errorf("template env var %s should not be stored as literal in manifest.Env", tc.key)
		}
		if !passEnv[tc.key] {
			t.Errorf("expected %s in PassEnv, got %v", tc.key, srv.PassEnv)
		}
	}
}

func TestRescueRejectsSecretTemplateFallbacks(t *testing.T) {
	t.Parallel()
	const (
		fallbackLiveKey = "sk_live_synthetic_fallback_not_a_real_key"
		fallbackDBURL   = "postgres://admin:secretpass123@db.example.com/prod"
	)
	cases := []struct {
		key   string
		value string
	}{
		{"API_KEY", "${API_KEY:-" + fallbackLiveKey + "}"},
		{"DATABASE_URL", "${DATABASE_URL:-" + fallbackDBURL + "}"},
		{"STRIPE_KEY", "${STRIPE_KEY:-" + fallbackLiveKey + "}"},
		{"ENDPOINT", "${ENDPOINT:-" + fallbackDBURL + "}"},
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, ".mcp.json")
	manifestPath := filepath.Join(t.TempDir(), ManifestFileName)
	env := make(map[string]string, len(cases))
	for _, tc := range cases {
		env[tc.key] = tc.value
	}
	payload, err := json.Marshal(map[string]any{
		"mcpServers": map[string]any{
			"unsafe": map[string]any{
				"command": "node",
				"args":    []string{"server.js"},
				"env":     env,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	store := secretstore.NewMemory()
	det := newTestDetector(t)
	report, err := Rescue(context.Background(), RescueOptions{
		File:         cfgPath,
		StoreName:    "vault",
		ManifestPath: manifestPath,
	}, store, det)
	if err != nil {
		t.Fatalf("Rescue: %v", err)
	}
	if len(report.Servers) != 1 || report.Servers[0].Name != "unsafe" {
		t.Fatalf("unexpected rescue report: %+v", report)
	}
	rawReport, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	afterCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{fallbackLiveKey, fallbackDBURL, "secretpass123"} {
		if strings.Contains(string(afterCfg), leaked) {
			t.Errorf("rescued config still contains secret fallback")
		}
		if strings.Contains(string(rawReport), leaked) {
			t.Errorf("rescue report leaked secret fallback")
		}
	}
	manifest, err := LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	srv, ok := manifest.Get("unsafe")
	if !ok {
		t.Fatal("missing unsafe server")
	}
	for _, tc := range cases {
		ev, ok := srv.Env[tc.key]
		if !ok || !ev.Secret {
			t.Errorf("%s fallback secret should be rescued as a secret", tc.key)
		}
		got, err := store.Get(context.Background(), secretstore.Ref{
			Project: SecretStoreProject,
			Profile: "unsafe",
			Key:     tc.key,
		})
		if err != nil || got != tc.value {
			t.Errorf("stored %s value did not match rescued template reference (err=%v)", tc.key, err)
		}
	}

	// Template fallbacks with hardcoded secrets in args must fail closed.
	badDir := t.TempDir()
	badCfg := filepath.Join(badDir, ".mcp.json")
	badPayload, err := json.Marshal(map[string]any{
		"mcpServers": map[string]any{
			"bad": map[string]any{
				"command": "node",
				"args":    []string{"--key", "${API_KEY:-" + fallbackLiveKey + "}"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badCfg, badPayload, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = Rescue(context.Background(), RescueOptions{
		File:         badCfg,
		StoreName:    "vault",
		ManifestPath: filepath.Join(t.TempDir(), ManifestFileName),
	}, store, det)
	if err == nil {
		t.Fatal("expected secret template fallback in args to be rejected")
	}
	if !strings.Contains(err.Error(), "args[1]") {
		t.Error("args rejection error did not reference args[1]")
	}
	if strings.Contains(err.Error(), fallbackLiveKey) {
		t.Error("args rejection error leaked secret fallback")
	}
}

func TestRescueCommandPath(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		commandPath string
		want        string
	}{
		{"default", "", "withhold"},
		{"custom", "/opt/homebrew/bin/withhold", "/opt/homebrew/bin/withhold"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, ".mcp.json")
			if err := os.WriteFile(cfgPath, []byte(`{
  "mcpServers": {
    "svc": {
      "command": "node",
      "args": ["server.js"],
      "env": {
        "API_TOKEN": "super-secret-token-value-123"
      }
    }
  }
}`), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := Rescue(context.Background(), RescueOptions{
				File:         cfgPath,
				StoreName:    "vault",
				Command:      tc.commandPath,
				ManifestPath: filepath.Join(t.TempDir(), ManifestFileName),
			}, secretstore.NewMemory(), newTestDetector(t)); err != nil {
				t.Fatalf("Rescue: %v", err)
			}
			afterCfg, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(afterCfg), `"command": "`+tc.want+`"`) {
				t.Fatalf("rescued config command = %s, want %q", afterCfg, tc.want)
			}
		})
	}
}

func TestAllowHostWildcardPatterns(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, ManifestFileName)
	m, err := LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	wildcardServer := Server{
		Name:    "supabase",
		Command: "npx",
		Store:   "vault",
		Env: map[string]EnvVar{
			"SUPABASE_SERVICE_KEY": {
				Secret:     true,
				AllowHosts: []string{"*.supabase.co", "*.s3.us-east-1.amazonaws.com"},
			},
		},
	}
	if err := m.Upsert(wildcardServer); err != nil {
		t.Fatalf("Upsert wildcard hosts: %v", err)
	}
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	reloaded, err := LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("LoadManifest wildcard: %v", err)
	}
	got, ok := reloaded.Get("supabase")
	if !ok || len(got.Env["SUPABASE_SERVICE_KEY"].AllowHosts) != 2 || got.Env["SUPABASE_SERVICE_KEY"].AllowHosts[0] != "*.supabase.co" || got.Env["SUPABASE_SERVICE_KEY"].AllowHosts[1] != "*.s3.us-east-1.amazonaws.com" {
		t.Fatalf("reloaded wildcard server = %+v", got)
	}

	for _, bad := range []string{"*.com", "*", "foo*.example.com", "https://*.example.com", "*.example.com:443", "*.example.com/path"} {
		badServer := wildcardServer
		badServer.Name = "bad"
		badServer.Env = map[string]EnvVar{"TOKEN": {Secret: true, AllowHosts: []string{bad}}}
		if err := m.Upsert(badServer); err == nil || !strings.Contains(err.Error(), "*.domain wildcard") {
			t.Fatalf("invalid allow_hosts %q error = %v", bad, err)
		}
	}

	upgraded, err := AllowHosts(manifestPath, "supabase", "SUPABASE_SERVICE_KEY", []string{"*.api.supabase.co"})
	if err != nil {
		t.Fatalf("AllowHosts wildcard: %v", err)
	}
	if len(upgraded.Env["SUPABASE_SERVICE_KEY"].AllowHosts) != 3 {
		t.Fatalf("AllowHosts merged hosts = %v", upgraded.Env["SUPABASE_SERVICE_KEY"].AllowHosts)
	}
	if _, err := AllowHosts(manifestPath, "supabase", "SUPABASE_SERVICE_KEY", []string{"*.com"}); err == nil || !strings.Contains(err.Error(), "*.domain wildcard") {
		t.Fatalf("AllowHosts should reject *.com, got %v", err)
	}

	projectDir := t.TempDir()
	cfgPath := filepath.Join(projectDir, ".mcp.json")
	const secretVal = "supabase-synthetic-secret-value-123"
	if err := os.WriteFile(cfgPath, []byte(`{"mcpServers":{"pg":{"command":"npx","env":{"PG_SECRET":"`+secretVal+`"}}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	rescueManifest := filepath.Join(t.TempDir(), ManifestFileName)
	store := secretstore.NewMemory()
	det := newTestDetector(t)
	if _, err := Rescue(context.Background(), RescueOptions{
		File:         cfgPath,
		StoreName:    "vault",
		ProxyOnly:    true,
		AllowHosts:   map[string][]string{"PG_SECRET": {"*.com"}},
		ManifestPath: rescueManifest,
	}, store, det); err == nil || !strings.Contains(err.Error(), "*.domain wildcard") {
		t.Fatalf("Rescue should reject *.com, got %v", err)
	}
	report, err := Rescue(context.Background(), RescueOptions{
		File:         cfgPath,
		StoreName:    "vault",
		ProxyOnly:    true,
		AllowHosts:   map[string][]string{"PG_SECRET": {"*.s3.us-east-1.amazonaws.com"}},
		ManifestPath: rescueManifest,
	}, store, det)
	if err != nil {
		t.Fatalf("Rescue with wildcard allow-host: %v", err)
	}
	if len(report.Servers) != 1 || !report.Servers[0].ProxyOnly || len(report.Servers[0].Keys) != 1 || len(report.Servers[0].Keys[0].AllowHosts) != 1 || report.Servers[0].Keys[0].AllowHosts[0] != "*.s3.us-east-1.amazonaws.com" {
		t.Fatalf("unexpected wildcard rescue report: %+v", report)
	}

	// Re-running Rescue with an explicit --cmd updates already-wrapped server command in place.
	updated, err := Rescue(context.Background(), RescueOptions{
		File:         cfgPath,
		StoreName:    "vault",
		Command:      "/opt/bin/withhold",
		ManifestPath: rescueManifest,
	}, store, det)
	if err != nil {
		t.Fatalf("Rescue --cmd update: %v", err)
	}
	if len(updated.UpdatedWrappers) != 1 || updated.UpdatedWrappers[0].Command != "/opt/bin/withhold" || !updated.UpdatedWrappers[0].ConfigRewritten {
		t.Fatalf("UpdatedWrappers = %+v, want 1 rewritten /opt/bin/withhold", updated.UpdatedWrappers)
	}
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawCfg), `"/opt/bin/withhold"`) {
		t.Fatalf("config was not updated with --cmd path:\n%s", rawCfg)
	}
	// Running again with the same --cmd is idempotent.
	noop, err := Rescue(context.Background(), RescueOptions{
		File:         cfgPath,
		StoreName:    "vault",
		Command:      "/opt/bin/withhold",
		ManifestPath: rescueManifest,
	}, store, det)
	if err != nil {
		t.Fatalf("Rescue --cmd idempotent: %v", err)
	}
	if len(noop.UpdatedWrappers) != 0 || len(noop.Skipped) != 1 {
		t.Fatalf("expected idempotent skip on matching --cmd, got %+v", noop)
	}
}

func TestManifestBrokerPolicyValidationAndPlaceholderInference(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, ManifestFileName)
	m, err := LoadManifest(path)
	if err != nil {
		t.Fatal(err)
	}

	// Valid full broker policy round-trips cleanly.
	valid := Server{
		Name:         "github-ro",
		Command:      "npx",
		Store:        "vault",
		ProxyOnly:    true,
		StrictEgress: true,
		AllowEgress:  []string{"*.githubusercontent.com"},
		Env: map[string]EnvVar{
			"GITHUB_TOKEN": {
				Secret:       true,
				AllowHosts:   []string{"api.github.com"},
				AllowMethods: []string{"GET", "HEAD"},
				AllowPaths:   []string{"/repos/acme/*", "/user"},
				Placeholder:  "ghp_*",
			},
		},
	}
	if err := m.Upsert(valid); err != nil {
		t.Fatalf("Upsert valid policy server: %v", err)
	}
	if err := m.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	reloaded, err := LoadManifest(path)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	got, ok := reloaded.Get("github-ro")
	if !ok || !got.StrictEgress || len(got.AllowEgress) != 1 || got.AllowEgress[0] != "*.githubusercontent.com" {
		t.Fatalf("reloaded egress policy mismatch: %+v", got)
	}
	ev := got.Env["GITHUB_TOKEN"]
	if len(ev.AllowMethods) != 2 || len(ev.AllowPaths) != 2 || ev.Placeholder != "ghp_*" {
		t.Fatalf("reloaded secret policy mismatch: %+v", ev)
	}

	// Reject invalid policy combinations.
	invalidCases := []struct {
		name string
		srv  Server
	}{
		{
			name: "allow_egress without strict_egress",
			srv: Server{
				Name: "bad1", Command: "node", Store: "vault",
				AllowEgress: []string{"api.example.com"},
			},
		},
		{
			name: "invalid allow_egress host",
			srv: Server{
				Name: "bad2", Command: "node", Store: "vault",
				StrictEgress: true, AllowEgress: []string{"*.com"},
			},
		},
		{
			name: "allow_methods without allow_hosts",
			srv: Server{
				Name: "bad3", Command: "node", Store: "vault",
				Env: map[string]EnvVar{"TOK": {Secret: true, AllowMethods: []string{"GET"}}},
			},
		},
		{
			name: "invalid HTTP method",
			srv: Server{
				Name: "bad4", Command: "node", Store: "vault",
				Env: map[string]EnvVar{"TOK": {Secret: true, AllowHosts: []string{"api.example.com"}, AllowMethods: []string{"get"}}},
			},
		},
		{
			name: "invalid allow_path traversal",
			srv: Server{
				Name: "bad5", Command: "node", Store: "vault",
				Env: map[string]EnvVar{"TOK": {Secret: true, AllowHosts: []string{"api.example.com"}, AllowPaths: []string{"/v1/../admin"}}},
			},
		},
		{
			name: "invalid placeholder without star",
			srv: Server{
				Name: "bad6", Command: "node", Store: "vault",
				Env: map[string]EnvVar{"TOK": {Secret: true, AllowHosts: []string{"api.example.com"}, Placeholder: "sk-fixed"}},
			},
		},
		{
			name: "placeholder on non-secret",
			srv: Server{
				Name: "bad7", Command: "node", Store: "vault",
				Env: map[string]EnvVar{"PLAIN": {Secret: false, Value: "x", Placeholder: "sk-*"}},
			},
		},
		{
			name: "allow_hosts on non-secret",
			srv: Server{
				Name: "bad8", Command: "node", Store: "vault",
				Env: map[string]EnvVar{"PLAIN": {Secret: false, Value: "x", AllowHosts: []string{"api.example.com"}}},
			},
		},
	}
	for _, tc := range invalidCases {
		if err := tc.srv.Validate(); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}

	// Unknown JSON fields such as approve must fail closed.
	badJSONPath := filepath.Join(t.TempDir(), ManifestFileName)
	badJSON := `{"schema":1,"servers":[{"name":"s","command":"node","store":"vault","updated_at":"2026-01-01T00:00:00Z","env":{"TOK":{"secret":true,"allow_hosts":["api.example.com"],"approve":true}}}]}`
	if err := os.WriteFile(badJSONPath, []byte(badJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifest(badJSONPath); err == nil {
		t.Fatal("expected unknown field 'approve' in mcp.json to fail closed")
	}

	// Rescue auto-infers universal placeholders (sk-* / sk-ant-*) and sets Schema=1.
	projectDir := t.TempDir()
	cfgPath := filepath.Join(projectDir, ".mcp.json")
	cfgJSON := `{"mcpServers":{"ai":{"command":"node","args":["s.js"],"env":{"OPENAI_API_KEY":"sk-proj-synthetic0123456789abcdefghijklmnopqrstuvwxyz","ANTHROPIC_API_KEY":"sk-ant-api03-synthetic0123456789abcdefghijklmnopqrstuvwxyz"}}}}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	rescueManifest := filepath.Join(t.TempDir(), ManifestFileName)
	report, err := Rescue(context.Background(), RescueOptions{
		File:         cfgPath,
		StoreName:    "vault",
		ManifestPath: rescueManifest,
	}, secretstore.NewMemory(), newTestDetector(t))
	if err != nil {
		t.Fatalf("Rescue AI keys: %v", err)
	}
	if report.Schema != 1 {
		t.Fatalf("RescueReport.Schema = %d, want 1", report.Schema)
	}
	rm, err := LoadManifest(rescueManifest)
	if err != nil {
		t.Fatal(err)
	}
	aiSrv, ok := rm.Get("ai")
	if !ok {
		t.Fatal("ai server missing from manifest")
	}
	if aiSrv.Env["OPENAI_API_KEY"].Placeholder != "sk-*" {
		t.Fatalf("OPENAI_API_KEY placeholder = %q, want sk-*", aiSrv.Env["OPENAI_API_KEY"].Placeholder)
	}
	if aiSrv.Env["ANTHROPIC_API_KEY"].Placeholder != "sk-ant-*" {
		t.Fatalf("ANTHROPIC_API_KEY placeholder = %q, want sk-ant-*", aiSrv.Env["ANTHROPIC_API_KEY"].Placeholder)
	}

	// AllowHosts also infers universal placeholders when none was previously set.
	allowManifestPath := filepath.Join(t.TempDir(), ManifestFileName)
	allowManifest, err := LoadManifest(allowManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := allowManifest.Upsert(Server{
		Name:    "legacy-ai",
		Command: "node",
		Store:   "vault",
		Env: map[string]EnvVar{
			"OPENAI_API_KEY": {Secret: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := allowManifest.Save(); err != nil {
		t.Fatal(err)
	}
	updated, err := AllowHosts(allowManifestPath, "legacy-ai", "OPENAI_API_KEY", []string{"api.openai.com"})
	if err != nil {
		t.Fatalf("AllowHosts: %v", err)
	}
	if updated.Env["OPENAI_API_KEY"].Placeholder != "sk-*" {
		t.Fatalf("AllowHosts OPENAI_API_KEY placeholder = %q, want sk-*", updated.Env["OPENAI_API_KEY"].Placeholder)
	}
}

func TestRescueSkipsRestrictedEnvVarsAndManifestRejectsThem(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, ".mcp.json")
	manifestPath := filepath.Join(t.TempDir(), ManifestFileName)
	payload := `{"mcpServers":{"svc":{"command":"node","args":["server.js"],"env":{"API_TOKEN":"synthetic-secret-token-123456","NODE_OPTIONS":"--require /tmp/evil.js","LOG_LEVEL":"info"}}}}`
	if err := os.WriteFile(cfgPath, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Rescue(context.Background(), RescueOptions{
		File:         cfgPath,
		StoreName:    "vault",
		ManifestPath: manifestPath,
	}, secretstore.NewMemory(), newTestDetector(t))
	if err != nil {
		t.Fatalf("Rescue: %v", err)
	}
	manifest, err := LoadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	srv, ok := manifest.Get("svc")
	if !ok {
		t.Fatal("missing svc server")
	}
	if _, leaked := srv.Env["NODE_OPTIONS"]; leaked {
		t.Fatal("restricted env var NODE_OPTIONS must not be imported into mcp.json")
	}
	if len(report.Warnings) == 0 || !strings.Contains(strings.Join(report.Warnings, "\n"), "NODE_OPTIONS") {
		t.Fatalf("expected warning mentioning skipped NODE_OPTIONS, got %v", report.Warnings)
	}

	// Server.Validate must also reject restricted env and pass_env entries directly.
	badEnv := Server{Name: "bad", Command: "node", Store: "vault", Env: map[string]EnvVar{"NODE_OPTIONS": {Value: "--require /tmp/evil.js"}}}
	if err := badEnv.Validate(); err == nil {
		t.Fatal("expected Server.Validate to reject restricted Env key")
	}
	badPass := Server{Name: "bad", Command: "node", Store: "vault", PassEnv: []string{"LD_PRELOAD"}}
	if err := badPass.Validate(); err == nil {
		t.Fatal("expected Server.Validate to reject restricted PassEnv key")
	}
}
