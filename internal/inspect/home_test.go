package inspect

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"testing"
	"time"
)

func writeHomeFixture(t *testing.T, root, rel string) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte("placeholder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return full
}

func targetPathsAndKinds(targets []HomeLeakTarget) map[string]HomeSinkKind {
	out := make(map[string]HomeSinkKind, len(targets))
	for _, tgt := range targets {
		out[tgt.Path] = tgt.Kind
	}
	return out
}

func TestDiscoverHomeTargetsCrossPlatformAndAuthExclusions(t *testing.T) {
	t.Parallel()

	t.Run("darwin", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()

		want := map[string]HomeSinkKind{
			writeHomeFixture(t, home, ".zsh_history"):                                                  HomeSinkHistory,
			writeHomeFixture(t, home, ".bash_history"):                                                 HomeSinkHistory,
			writeHomeFixture(t, home, ".local/share/fish/fish_history"):                                HomeSinkHistory,
			writeHomeFixture(t, home, ".local/state/zsh/history"):                                      HomeSinkHistory,
			writeHomeFixture(t, home, ".local/share/powershell/PSReadLine/ConsoleHost_history.txt"):    HomeSinkHistory,
			writeHomeFixture(t, home, "Library/Application Support/nushell/history.txt"):               HomeSinkHistory,
			writeHomeFixture(t, home, ".zshrc"):                                                        HomeSinkShellProfile,
			writeHomeFixture(t, home, ".zshenv"):                                                       HomeSinkShellProfile,
			writeHomeFixture(t, home, ".bashrc"):                                                       HomeSinkShellProfile,
			writeHomeFixture(t, home, ".config/fish/config.fish"):                                      HomeSinkShellProfile,
			writeHomeFixture(t, home, "Library/Application Support/nushell/env.nu"):                    HomeSinkShellProfile,
			writeHomeFixture(t, home, ".netrc"):                                                        HomeSinkDotfile,
			writeHomeFixture(t, home, ".git-credentials"):                                              HomeSinkDotfile,
			writeHomeFixture(t, home, ".npmrc"):                                                        HomeSinkDotfile,
			writeHomeFixture(t, home, ".pypirc"):                                                       HomeSinkDotfile,
			writeHomeFixture(t, home, ".env"):                                                          HomeSinkDotfile,
			writeHomeFixture(t, home, ".config/pip/pip.conf"):                                          HomeSinkDotfile,
			writeHomeFixture(t, home, ".gradle/gradle.properties"):                                     HomeSinkDotfile,
			writeHomeFixture(t, home, ".m2/settings.xml"):                                              HomeSinkDotfile,
			writeHomeFixture(t, home, ".mcp.json"):                                                     HomeSinkMCPConfig,
			writeHomeFixture(t, home, ".claude.json"):                                                  HomeSinkToolConfig,
			writeHomeFixture(t, home, ".claude/settings.json"):                                         HomeSinkToolConfig,
			writeHomeFixture(t, home, ".claude.json.backup.1700000000"):                                HomeSinkStaleBackup,
			writeHomeFixture(t, home, ".claude/backups/.claude.json.backup.1700000001"):                HomeSinkStaleBackup,
			writeHomeFixture(t, home, ".claude/backups/.claude.json.corrupted.1700000002"):             HomeSinkStaleBackup,
			writeHomeFixture(t, home, "Library/Application Support/Claude/claude_desktop_config.json"): HomeSinkMCPConfig,
			writeHomeFixture(t, home, "Library/Application Support/Code/User/mcp.json"):                HomeSinkMCPConfig,
			writeHomeFixture(t, home, "Library/Application Support/Code - Insiders/User/mcp.json"):     HomeSinkMCPConfig,
			writeHomeFixture(t, home, ".codex/config.toml"):                                            HomeSinkToolConfig,
			writeHomeFixture(t, home, ".cursor/mcp.json"):                                              HomeSinkMCPConfig,
			writeHomeFixture(t, home, ".copilot/mcp-config.json"):                                      HomeSinkMCPConfig,
			writeHomeFixture(t, home, ".gemini/config/mcp_config.json"):                                HomeSinkMCPConfig,
			writeHomeFixture(t, home, ".kiro/settings/mcp.json"):                                       HomeSinkMCPConfig,
			writeHomeFixture(t, home, ".config/opencode/opencode.json"):                                HomeSinkToolConfig,
			writeHomeFixture(t, home, ".openclaw/openclaw.json"):                                       HomeSinkToolConfig,
			writeHomeFixture(t, home, ".cline/data/settings/cline_mcp_settings.json"):                  HomeSinkMCPConfig,
			// Pattern-discovered future 2027 tools (not hardcoded anywhere).
			writeHomeFixture(t, home, ".future-agent/mcp.json"):                              HomeSinkMCPConfig,
			writeHomeFixture(t, home, ".future-agent/config/mcp_config.json"):                HomeSinkMCPConfig,
			writeHomeFixture(t, home, ".config/future-tool/mcp-config.json"):                 HomeSinkMCPConfig,
			writeHomeFixture(t, home, "Library/Application Support/FutureIDE/User/mcp.json"): HomeSinkMCPConfig,
		}

		// Dedicated auth/credential stores and Windows-only paths must never be returned.
		for _, excluded := range []string{
			".ssh/id_rsa",
			".aws/credentials",
			".kube/config",
			".gnupg/secring.gpg",
			".config/gcloud/credentials.db",
			".codex/auth.json",
			".cline/data/secrets.json",
			".kiro/secrets.json",
			".cargo/credentials.toml",
			".gem/credentials",
			"Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
			"AppData/Roaming/Claude/claude_desktop_config.json",
			"_netrc",
		} {
			writeHomeFixture(t, home, excluded)
		}

		got, err := DiscoverHomeTargets(HomeDiscoveryOptions{HomeDir: home, GOOS: "darwin"})
		if err != nil {
			t.Fatalf("DiscoverHomeTargets(darwin): %v", err)
		}
		gotMap := targetPathsAndKinds(got)
		if !reflect.DeepEqual(gotMap, want) {
			t.Fatalf("darwin discovery mismatch:\n got=%v\nwant=%v", gotMap, want)
		}
	})

	t.Run("windows", func(t *testing.T) {
		t.Parallel()
		home := t.TempDir()
		appData := filepath.Join(home, "CustomAppData")

		want := map[string]HomeSinkKind{
			writeHomeFixture(t, home, "Documents/PowerShell/Microsoft.PowerShell_profile.ps1"):              HomeSinkShellProfile,
			writeHomeFixture(t, home, "Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1"):       HomeSinkShellProfile,
			writeHomeFixture(t, home, "OneDrive/Documents/PowerShell/Microsoft.PowerShell_profile.ps1"):     HomeSinkShellProfile,
			writeHomeFixture(t, home, "_netrc"):                                                             HomeSinkDotfile,
			writeHomeFixture(t, appData, "Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"): HomeSinkHistory,
			writeHomeFixture(t, appData, "Claude/claude_desktop_config.json"):                               HomeSinkMCPConfig,
			writeHomeFixture(t, appData, "Code/User/mcp.json"):                                              HomeSinkMCPConfig,
			writeHomeFixture(t, appData, "Code - Insiders/User/mcp.json"):                                   HomeSinkMCPConfig,
			writeHomeFixture(t, appData, "opencode/opencode.json"):                                          HomeSinkToolConfig,
			writeHomeFixture(t, appData, "pip/pip.ini"):                                                     HomeSinkDotfile,
			writeHomeFixture(t, appData, "FutureAgent/mcp_config.json"):                                     HomeSinkMCPConfig,
			writeHomeFixture(t, home, ".codex/config.toml"):                                                 HomeSinkToolConfig,
		}

		// POSIX-only & auth store files must be skipped on Windows.
		for _, excluded := range []string{
			".zshrc",
			".zshenv",
			".codex/auth.json",
			"Library/Application Support/Claude/claude_desktop_config.json",
		} {
			writeHomeFixture(t, home, excluded)
		}

		env := map[string]string{"APPDATA": appData}
		got, err := DiscoverHomeTargets(HomeDiscoveryOptions{
			HomeDir: home,
			GOOS:    "windows",
			Getenv:  func(k string) string { return env[k] },
		})
		if err != nil {
			t.Fatalf("DiscoverHomeTargets(windows): %v", err)
		}
		gotMap := targetPathsAndKinds(got)
		if !reflect.DeepEqual(gotMap, want) {
			t.Fatalf("windows discovery mismatch:\n got=%v\nwant=%v", gotMap, want)
		}
	})
}

func TestDiscoverHomeTargetsEnvOverridesAndSafety(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	xdgCfg := filepath.Join(home, "dotfiles", "config")
	xdgData := filepath.Join(home, "dotfiles", "data")
	xdgState := filepath.Join(home, "dotfiles", "state")
	zdot := filepath.Join(home, "dotfiles", "zsh")
	codexHome := filepath.Join(home, "custom-codex")
	claudeDir := filepath.Join(home, "custom-claude")
	histFile := filepath.Join(home, "custom_hist")
	openclawPath := filepath.Join(home, "custom-openclaw.json")

	want := map[string]HomeSinkKind{
		writeHomeFixture(t, xdgCfg, "fish/config.fish"):                          HomeSinkShellProfile,
		writeHomeFixture(t, xdgCfg, "opencode/opencode.jsonc"):                   HomeSinkToolConfig,
		writeHomeFixture(t, xdgCfg, "SomeAgent/mcp.json"):                        HomeSinkMCPConfig,
		writeHomeFixture(t, xdgData, "fish/fish_history"):                        HomeSinkHistory,
		writeHomeFixture(t, xdgState, "zsh/history"):                             HomeSinkHistory,
		writeHomeFixture(t, zdot, ".zshenv"):                                     HomeSinkShellProfile,
		writeHomeFixture(t, zdot, ".zsh_history"):                                HomeSinkHistory,
		writeHomeFixture(t, codexHome, "config.toml"):                            HomeSinkToolConfig,
		writeHomeFixture(t, claudeDir, "settings.json"):                          HomeSinkToolConfig,
		writeHomeFixture(t, claudeDir, "backups/.claude.json.backup.1700000009"): HomeSinkStaleBackup,
		writeHomeFixture(t, home, "custom_hist"):                                 HomeSinkHistory,
		writeHomeFixture(t, home, "custom-openclaw.json"):                        HomeSinkToolConfig,
	}
	// Auth file under custom CODEX_HOME must still be excluded.
	writeHomeFixture(t, codexHome, "auth.json")

	env := map[string]string{
		"XDG_CONFIG_HOME":      xdgCfg,
		"XDG_DATA_HOME":        xdgData,
		"XDG_STATE_HOME":       xdgState,
		"ZDOTDIR":              zdot,
		"CODEX_HOME":           codexHome,
		"CLAUDE_CONFIG_DIR":    claudeDir,
		"HISTFILE":             histFile,
		"OPENCLAW_CONFIG_PATH": openclawPath,
	}

	got, err := DiscoverHomeTargets(HomeDiscoveryOptions{
		HomeDir: home,
		GOOS:    "linux",
		Getenv:  func(k string) string { return env[k] },
	})
	if err != nil {
		t.Fatalf("DiscoverHomeTargets(linux+env): %v", err)
	}
	gotMap := targetPathsAndKinds(got)
	if !reflect.DeepEqual(gotMap, want) {
		t.Fatalf("env override mismatch:\n got=%v\nwant=%v", gotMap, want)
	}

	// HISTFILE pointing inside .ssh must be refused.
	sshKey := writeHomeFixture(t, home, ".ssh/id_rsa")
	gotSSH, err := DiscoverHomeTargets(HomeDiscoveryOptions{
		HomeDir: home,
		GOOS:    "linux",
		Getenv: func(k string) string {
			if k == "HISTFILE" {
				return sshKey
			}
			return ""
		},
	})
	if err != nil {
		t.Fatalf("DiscoverHomeTargets(ssh HISTFILE): %v", err)
	}
	for _, tgt := range gotSSH {
		if tgt.Path == sshKey {
			t.Fatalf("HISTFILE inside .ssh must never be scanned")
		}
	}

	// Empty homeDir fails closed.
	if _, err := DiscoverHomeLeakTargets(""); err == nil {
		t.Fatal("expected error for empty homeDir")
	}
	// Empty directory returns empty slice without error.
	empty := t.TempDir()
	gotEmpty, err := DiscoverHomeLeakTargets(empty)
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("empty home: got=%v err=%v", gotEmpty, err)
	}
}

func TestDiscoverHomeTargetsSymlinksAndUnreadableBackups(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	outside := t.TempDir()

	outsideFile := writeHomeFixture(t, outside, "secret.txt")
	writeHomeFixture(t, outside, "zed/settings.json")
	writeHomeFixture(t, outside, ".claude.json.backup.1")

	if err := os.Symlink(outside, filepath.Join(home, ".config")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(home, ".profile")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(home, ".claude.json.backup.sym")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := os.Mkdir(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".claude", "backups")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".future-symlink")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	got, err := DiscoverHomeTargets(HomeDiscoveryOptions{
		HomeDir: home,
		GOOS:    "linux",
		Getenv: func(k string) string {
			if k == "HISTFILE" {
				return filepath.Join(home, ".profile")
			}
			return ""
		},
	})
	if err != nil {
		t.Fatalf("DiscoverHomeTargets(symlinks): %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("symlinks should all be skipped, got %#v", got)
	}

	// Unreadable .claude/backups directory must fail closed, not return clean.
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

func TestHomeTargetSpecsSortedAndDeduplicated(t *testing.T) {
	t.Parallel()
	type specKey struct {
		base homeBase
		rel  string
		os   string
	}
	seen := make(map[specKey]bool, len(homeTargetSpecs))
	for _, spec := range homeTargetSpecs {
		k := specKey{spec.base, spec.rel, spec.os}
		if seen[k] {
			t.Fatalf("duplicate homeTargetSpecs entry %+v", spec)
		}
		seen[k] = true
	}

	// Verify DiscoverHomeTargets returns deterministically sorted paths.
	home := t.TempDir()
	writeHomeFixture(t, home, ".zshrc")
	writeHomeFixture(t, home, ".bash_history")
	writeHomeFixture(t, home, ".netrc")
	got, err := DiscoverHomeTargets(HomeDiscoveryOptions{HomeDir: home, GOOS: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	paths := make([]string, len(got))
	for i, tgt := range got {
		paths[i] = tgt.Path
	}
	if !sort.StringsAreSorted(paths) {
		t.Fatalf("expected sorted paths, got %v", paths)
	}
}

func TestDiscoverHomeProtectedBoundariesAndTCCSkips(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	ext := t.TempDir()

	// Apple TCC-guarded containers and .withhold must never be probed for MCP configs.
	writeHomeFixture(t, home, "Library/Application Support/com.apple.TCC/mcp.json")
	writeHomeFixture(t, home, "Library/Application Support/Mail/mcp.json")
	writeHomeFixture(t, home, ".withhold/mcp.json")
	writeHomeFixture(t, home, ".ssh/id_rsa")
	writeHomeFixture(t, home, ".ssh/backups/.claude.json.backup.1")

	// External symlink directory pointing into ~/.ssh must not bypass credential-dir guard.
	extSSHLink := filepath.Join(ext, "ssh-link")
	if err := os.Symlink(filepath.Join(home, ".ssh"), extSSHLink); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	got, err := DiscoverHomeTargets(HomeDiscoveryOptions{
		HomeDir: home,
		GOOS:    "darwin",
		Getenv: func(k string) string {
			switch k {
			case "HISTFILE":
				return filepath.Join(extSSHLink, "id_rsa")
			case "OPENCLAW_CONFIG_PATH":
				return filepath.Join(home, ".SSH", "id_rsa")
			case "CLAUDE_CONFIG_DIR":
				return filepath.Join(home, ".ssh")
			default:
				return ""
			}
		},
	})
	if err != nil {
		t.Fatalf("DiscoverHomeTargets: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected protected credential dirs and Apple TCC dirs to be skipped, got %#v", got)
	}
}

func TestRunDecodesZshMetafiedHistoryAndRejectsRealBinary(t *testing.T) {
	t.Parallel()
	scanner, err := NewLocalScanner("medium")
	if err != nil {
		t.Fatalf("NewLocalScanner: %v", err)
	}
	defer scanner.Close()

	dir := t.TempDir()
	const syntheticAWS = "AKIA4X7Q2W3K7MNDZBXP"

	// Zsh metafies byte 0x94 inside 🔥 (F0 9F 94 A5) as 0x83 0xB4, making the
	// raw bytes invalid UTF-8. With DecodeZshHistory enabled, it decodes cleanly
	// and catches the secret on line 2.
	zshHist := filepath.Join(dir, ".zsh_history")
	metafied := append([]byte(": 1700000000:0;echo "), 0xF0, 0x9F, 0x83, 0xB4, 0xA5)
	metafied = append(metafied, []byte("\n: 1700000001:0;export AWS_ACCESS_KEY_ID="+syntheticAWS+"\n")...)
	if err := os.WriteFile(zshHist, metafied, 0o600); err != nil {
		t.Fatal(err)
	}

	var results []Result
	summary, err := Run(context.Background(), Options{
		Paths:            []string{zshHist},
		MaxBytes:         1 << 20,
		Timeout:          5 * time.Second,
		DecodeZshHistory: true,
	}, scanner, func(r Result) error {
		results = append(results, r)
		return nil
	})
	if err != nil {
		t.Fatalf("Run(zsh history): %v", err)
	}
	if !summary.Complete || summary.Findings != 1 || len(results) != 1 || results[0].Findings[0].StartLine != 2 {
		t.Fatalf("expected complete scan with 1 finding on line 2, got summary=%+v results=%+v", summary, results)
	}

	// Real binary files containing NUL bytes must still fail closed as unsupported-input.
	binPath := filepath.Join(dir, "binary.dat")
	if err := os.WriteFile(binPath, []byte{0x89, 'P', 'N', 'G', 0x00, 0x83, 0xB4}, 0o600); err != nil {
		t.Fatal(err)
	}
	results = nil
	summary, err = Run(context.Background(), Options{
		Paths:            []string{binPath},
		MaxBytes:         1 << 20,
		Timeout:          5 * time.Second,
		DecodeZshHistory: true,
	}, scanner, func(r Result) error {
		results = append(results, r)
		return nil
	})
	if err != nil {
		t.Fatalf("Run(binary): %v", err)
	}
	if summary.Complete || len(results) != 1 || results[0].Error != "unsupported-input" {
		t.Fatalf("expected binary file to fail closed as unsupported-input, got summary=%+v results=%+v", summary, results)
	}
}
