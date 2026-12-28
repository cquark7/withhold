package inspect

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"testing"
)

func TestDiscoverHomeLeakTargets(t *testing.T) {
	t.Parallel()
	home := t.TempDir()

	writeHomeFile := func(rel string) {
		full := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("placeholder\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	wantRel := []struct {
		rel  string
		kind HomeSinkKind
	}{
		{".bash_history", HomeSinkHistory},
		{".bashrc", HomeSinkShellProfile},
		{".claude.json", HomeSinkToolConfig},
		{".claude.json.backup.1700000000", HomeSinkToolConfig},
		{filepath.Join(".claude", "backups", ".claude.json.backup.1700000001"), HomeSinkToolConfig},
		{filepath.Join(".claude", "backups", ".claude.json.corrupted.1700000002"), HomeSinkToolConfig},
		{filepath.Join(".claude", "settings.json"), HomeSinkToolConfig},
		{filepath.Join(".codex", "config.toml"), HomeSinkToolConfig},
		{filepath.Join(".config", "Claude", "claude_desktop_config.json"), HomeSinkMCPConfig},
		{filepath.Join(".config", "Code", "User", "mcp.json"), HomeSinkMCPConfig},
		{filepath.Join(".config", "amp", "settings.json"), HomeSinkToolConfig},
		{filepath.Join(".config", "amp", "settings.jsonc"), HomeSinkToolConfig},
		{filepath.Join(".config", "devin", "config.json"), HomeSinkToolConfig},
		{filepath.Join(".config", "devin", "mcp_config.json"), HomeSinkMCPConfig},
		{filepath.Join(".config", "fish", "config.fish"), HomeSinkShellProfile},
		{filepath.Join(".config", "kilo", "kilo.json"), HomeSinkToolConfig},
		{filepath.Join(".config", "kilo", "kilo.jsonc"), HomeSinkToolConfig},
		{filepath.Join(".config", "opencode", "opencode.json"), HomeSinkToolConfig},
		{filepath.Join(".config", "opencode", "opencode.jsonc"), HomeSinkToolConfig},
		{filepath.Join(".config", "zed", "settings.json"), HomeSinkToolConfig},
		{filepath.Join(".continue", "config.json"), HomeSinkToolConfig},
		{filepath.Join(".continue", "config.yaml"), HomeSinkToolConfig},
		{filepath.Join(".copilot", "config.json"), HomeSinkToolConfig},
		{filepath.Join(".copilot", "mcp-config.json"), HomeSinkMCPConfig},
		{filepath.Join(".copilot", "providers.json"), HomeSinkToolConfig},
		{filepath.Join(".copilot", "settings.json"), HomeSinkToolConfig},
		{filepath.Join(".cursor", "mcp.json"), HomeSinkMCPConfig},
		{filepath.Join(".cline", "data", "settings", "cline_mcp_settings.json"), HomeSinkMCPConfig},
		{filepath.Join(".factory", "mcp.json"), HomeSinkMCPConfig},
		{filepath.Join(".gemini", "config", "mcp_config.json"), HomeSinkMCPConfig},
		{filepath.Join(".gemini", "settings.json"), HomeSinkToolConfig},
		{".git-credentials", HomeSinkToolConfig},
		{filepath.Join(".grok", "config.toml"), HomeSinkToolConfig},
		{filepath.Join(".jetbrains", "mcp", "mcp.json"), HomeSinkMCPConfig},
		{filepath.Join(".junie", "mcp.json"), HomeSinkMCPConfig},
		{filepath.Join(".junie", "mcp", "mcp.json"), HomeSinkMCPConfig},
		{filepath.Join(".kiro", "settings", "mcp.json"), HomeSinkMCPConfig},
		{filepath.Join(".local", "share", "fish", "fish_history"), HomeSinkHistory},
		{".netrc", HomeSinkToolConfig},
		{".npmrc", HomeSinkToolConfig},
		{filepath.Join(".openhands", "mcp.json"), HomeSinkMCPConfig},
		{filepath.Join(".pi", "agent", "mcp.json"), HomeSinkMCPConfig},
		{".pypirc", HomeSinkToolConfig},
		{filepath.Join(".qwen", "settings.json"), HomeSinkToolConfig},
		{".zsh_history", HomeSinkHistory},
		{".zshrc", HomeSinkShellProfile},
		{".aider.conf.yml", HomeSinkToolConfig},
		{".mcp.json", HomeSinkMCPConfig},
		{filepath.Join(".codeium", "windsurf", "mcp_config.json"), HomeSinkMCPConfig},
		{filepath.Join(".codeium", "windsurf-next", "mcp_config.json"), HomeSinkMCPConfig},
		{filepath.Join(".codeium", "windsurf-insiders", "mcp_config.json"), HomeSinkMCPConfig},
		{filepath.Join(".codex", "auth.json"), HomeSinkToolConfig},
		{filepath.Join(".cline", "data", "secrets.json"), HomeSinkToolConfig},
		{filepath.Join(".cline", "data", "settings", "providers.json"), HomeSinkToolConfig},
		{filepath.Join(".kiro", "secrets.json"), HomeSinkToolConfig},
		{filepath.Join(".factory", "config.json"), HomeSinkToolConfig},
		{filepath.Join(".factory", "settings.json"), HomeSinkToolConfig},
		{filepath.Join(".warp", ".mcp.json"), HomeSinkMCPConfig},
		{filepath.Join(".config", "goose", "config.yaml"), HomeSinkToolConfig},
		{filepath.Join("AppData", "Roaming", "Block", "goose", "config", "config.yaml"), HomeSinkToolConfig},
		{filepath.Join(".kimi-code", "mcp.json"), HomeSinkMCPConfig},
		{filepath.Join(".vibe", "config.toml"), HomeSinkToolConfig},
		{filepath.Join("AppData", "Roaming", "Claude", "claude_desktop_config.json"), HomeSinkMCPConfig},
		{filepath.Join("AppData", "Roaming", "Code", "User", "mcp.json"), HomeSinkMCPConfig},
		{filepath.Join("AppData", "Roaming", "Zed", "settings.json"), HomeSinkToolConfig},
		{filepath.Join("AppData", "Roaming", "devin", "config.json"), HomeSinkToolConfig},
		{filepath.Join("AppData", "Roaming", "devin", "mcp_config.json"), HomeSinkMCPConfig},
		{filepath.Join("Library", "Application Support", "Claude", "claude_desktop_config.json"), HomeSinkMCPConfig},
		{filepath.Join("Library", "Application Support", "Code", "User", "mcp.json"), HomeSinkMCPConfig},
	}
	for _, entry := range wantRel {
		writeHomeFile(entry.rel)
	}

	// Stale or wrong-location paths must not be discovered as user-level configs.
	staleRel := []string{
		filepath.Join(".claude", "settings.local.json"),
		filepath.Join(".opencode", "opencode.json"),
		filepath.Join(".opencode", "opencode.jsonc"),
		filepath.Join(".windsurf", "mcp.json"),
	}
	for _, rel := range staleRel {
		writeHomeFile(rel)
	}

	// Sensitive credential directories must never be included.
	for _, rel := range []string{
		filepath.Join(".ssh", "id_rsa"),
		filepath.Join(".aws", "credentials"),
		filepath.Join(".kube", "config"),
		filepath.Join(".gnupg", "secring.gpg"),
		filepath.Join(".config", "gcloud", "credentials.db"),
	} {
		full := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("sensitive\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Directories and symlinks matching candidate names must be skipped.
	if err := os.Mkdir(filepath.Join(home, ".zprofile"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, ".claude.json.backup.dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "outside.txt")
	if err := os.WriteFile(target, []byte("symlink-target\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(home, ".profile")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(home, ".claude.json.backup.symlink")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	got, err := DiscoverHomeLeakTargets(home)
	if err != nil {
		t.Fatalf("DiscoverHomeLeakTargets: %v", err)
	}
	expected := make([]HomeLeakTarget, 0, len(wantRel))
	for _, entry := range wantRel {
		expected = append(expected, HomeLeakTarget{Path: filepath.Join(home, entry.rel), Kind: entry.kind})
	}
	sort.Slice(expected, func(i, j int) bool { return expected[i].Path < expected[j].Path })
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("DiscoverHomeLeakTargets() =\n  %#v\nwant:\n  %#v", got, expected)
	}

	// Empty dir returns empty list without error.
	empty := t.TempDir()
	gotEmpty, err := DiscoverHomeLeakTargets(empty)
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("empty home: got=%v err=%v", gotEmpty, err)
	}

	// Empty homeDir argument fails closed.
	if _, err := DiscoverHomeLeakTargets(""); err == nil {
		t.Fatal("expected error for empty homeDir")
	}
}

func TestHomeLeakTargetsNoDuplicates(t *testing.T) {
	t.Parallel()
	seen := make(map[string]HomeSinkKind, len(homeLeakTargets))
	for _, spec := range homeLeakTargets {
		if prev, ok := seen[spec.rel]; ok {
			t.Fatalf("duplicate homeLeakTargets entry %q (kinds %q and %q)", spec.rel, prev, spec.kind)
		}
		seen[spec.rel] = spec.kind
	}
}

func TestDiscoverHomeLeakTargetsClaudeBackupsEdgeCases(t *testing.T) {
	t.Parallel()
	// Symlinked .claude/backups directory must be skipped without following.
	symHome := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, ".claude.json.backup.1"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(symHome, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(symHome, ".claude", "backups")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	got, err := DiscoverHomeLeakTargets(symHome)
	if err != nil {
		t.Fatalf("symlinked backups returned unexpected error: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("symlinked backups should be skipped, got %#v", got)
	}

	// Unreadable .claude/backups directory must return an error, not a clean scan.
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return
	}
	permHome := t.TempDir()
	backups := filepath.Join(permHome, ".claude", "backups")
	if err := os.MkdirAll(backups, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(backups, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(backups, 0o700) })
	if _, err := os.ReadDir(backups); err == nil {
		t.Skip("filesystem ignored chmod 000")
	}
	if _, err := DiscoverHomeLeakTargets(permHome); err == nil {
		t.Fatal("expected error for unreadable .claude/backups")
	}
}

func TestDiscoverHomeLeakTargetsSkipsSymlinkedIntermediateDirs(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, "zed"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "zed", "settings.json"), []byte(`{"key":"val"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".config")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	got, err := DiscoverHomeLeakTargets(home)
	if err != nil {
		t.Fatalf("DiscoverHomeLeakTargets: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("symlinked intermediate .config should be skipped, got %#v", got)
	}
}
