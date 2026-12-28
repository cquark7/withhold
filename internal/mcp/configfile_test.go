package mcp

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestDiscoverConfigFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(rel string) {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range defaultConfigCandidates {
		write(rel)
	}
	// The stale Windsurf workspace path is not an auto-discovery candidate.
	write(filepath.Join(".windsurf", "mcp.json"))

	got, err := DiscoverConfigFiles(dir)
	if err != nil {
		t.Fatalf("DiscoverConfigFiles: %v", err)
	}
	want := append([]string(nil), defaultConfigCandidates...)
	sort.Strings(want)
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DiscoverConfigFiles() = %q, want %q", got, want)
	}

	gotSet := make(map[string]bool, len(got))
	for _, rel := range got {
		gotSet[rel] = true
	}
	for _, rel := range []string{
		filepath.Join(".gemini", "settings.json"),
		filepath.Join(".qwen", "settings.json"),
		filepath.Join(".devin", "mcp_config.local.json"),
		filepath.Join(".copilot", "mcp-config.json"),
		filepath.Join(".warp", ".mcp.json"),
		filepath.Join(".kimi-code", "mcp.json"),
	} {
		if !gotSet[rel] {
			t.Errorf("DiscoverConfigFiles() missing curated workspace candidate %q", rel)
		}
	}
}

func TestResolveConfigFilePathWrapsCandidates(t *testing.T) {
	t.Parallel()
	_, err := resolveConfigFilePath(t.TempDir(), "")
	if err == nil {
		t.Fatal("expected missing-config error")
	}
	msg := err.Error()
	if !strings.HasPrefix(msg, "mcp: no MCP config file found (") {
		t.Fatalf("missing error prefix: %q", msg)
	}
	if !strings.HasSuffix(msg, "); pass a config file path explicitly") {
		t.Fatalf("missing error suffix: %q", msg)
	}
	last := -1
	for _, candidate := range defaultConfigCandidates {
		idx := strings.Index(msg, candidate)
		if idx < 0 {
			t.Fatalf("wrapped error omitted candidate %q:\n%s", candidate, msg)
		}
		if idx <= last {
			t.Fatalf("candidate %q out of order:\n%s", candidate, msg)
		}
		last = idx
	}
	lines := strings.Split(msg, "\n")
	if len(lines) < 2 {
		t.Fatalf("expected wrapped candidates across lines: %q", msg)
	}
	for _, line := range lines[1:] {
		if !strings.HasPrefix(line, "  ") {
			t.Fatalf("continuation line is not indented: %q", line)
		}
	}
	for _, line := range lines {
		if len(line) > 80 {
			t.Fatalf("wrapped line exceeds 80 columns (%d): %q", len(line), line)
		}
	}
}

func TestConfigEntryEnvValues(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), ".mcp.json")
	content := `{
  "mcpServers": {
    "numeric": {
      "command": "node",
      "env": {
        "PORT": 8080,
        "BIG_ID": 10000000,
        "RATIO": 3.14,
        "EMPTY": null,
        "LABEL": "ok"
      }
    },
    "boolean": {
      "command": "node",
      "env": {"FLAG": true}
    },
    "array": {
      "command": "node",
      "env": {"ITEMS": []}
    },
    "object": {
      "command": "node",
      "env": {"NESTED": {}}
    }
  }
}
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	pc, err := loadConfigFile(path)
	if err != nil {
		t.Fatalf("loadConfigFile: %v", err)
	}
	entry, err := pc.entry("numeric")
	if err != nil {
		t.Fatalf("entry numeric: %v", err)
	}
	want := map[string]string{
		"PORT":   "8080",
		"BIG_ID": "10000000",
		"RATIO":  "3.14",
		"EMPTY":  "",
		"LABEL":  "ok",
	}
	if !reflect.DeepEqual(entry.Env, want) {
		t.Fatalf("numeric env = %#v, want %#v", entry.Env, want)
	}

	for _, tc := range []struct {
		server string
		key    string
	}{
		{"boolean", "FLAG"},
		{"array", "ITEMS"},
		{"object", "NESTED"},
	} {
		_, err := pc.entry(tc.server)
		if err == nil {
			t.Errorf("entry(%q) succeeded, want error", tc.server)
			continue
		}
		wantErr := fmt.Sprintf("mcp: server %q env %q must be a string or number", tc.server, tc.key)
		if err.Error() != wantErr {
			t.Errorf("entry(%q) error = %q, want %q", tc.server, err, wantErr)
		}
	}

	badPath := filepath.Join(t.TempDir(), ".mcp.json")
	if err := os.WriteFile(badPath, []byte(`{"mcpServers":{"bad":{"command":"node","env":["not","an","object"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	badPC, err := loadConfigFile(badPath)
	if err != nil {
		t.Fatalf("loadConfigFile bad env: %v", err)
	}
	if _, err := badPC.entry("bad"); err == nil || !strings.Contains(err.Error(), `invalid "env" object`) {
		t.Errorf("entry with non-object env error = %v", err)
	}
}

func TestLoadConfigFileJSONCHint(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		content  string
		wantHint string
	}{
		{
			name:     "line comment",
			content:  "{\n  // secret comment sk_live_should_not_leak\n  \"mcpServers\": {}\n}",
			wantHint: "JSON comments (//, /* */) and trailing commas are not supported in standard JSON",
		},
		{
			name:     "block comment",
			content:  "{ /* comment */ \"mcpServers\": {} }",
			wantHint: "JSON comments (//, /* */) and trailing commas are not supported in standard JSON",
		},
		{
			name:     "trailing comma",
			content:  "{\"mcpServers\": {\"a\": {\"command\": \"node\",},},}",
			wantHint: "JSON comments (//, /* */) and trailing commas are not supported in standard JSON",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ".mcp.json")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := loadConfigFile(path)
			if err == nil {
				t.Fatal("expected error for JSONC config")
			}
			if !strings.Contains(err.Error(), tc.wantHint) {
				t.Fatalf("error = %v, want hint %q", err, tc.wantHint)
			}
			if strings.Contains(err.Error(), "sk_live_should_not_leak") {
				t.Fatalf("error leaked config contents: %v", err)
			}
		})
	}

	plain := filepath.Join(t.TempDir(), ".mcp.json")
	if err := os.WriteFile(plain, []byte(`{"mcpServers":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfigFile(plain); err == nil || strings.Contains(err.Error(), "not supported in standard JSON") {
		t.Fatalf("plain malformed JSON error = %v", err)
	}
}
