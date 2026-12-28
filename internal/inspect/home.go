package inspect

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// HomeSinkKind classifies a discovered home-directory plaintext leak sink so
// remediation hints match the actual file type.
type HomeSinkKind string

const (
	HomeSinkHistory      HomeSinkKind = "history"
	HomeSinkShellProfile HomeSinkKind = "shell_profile"
	HomeSinkMCPConfig    HomeSinkKind = "mcp_config"
	HomeSinkToolConfig   HomeSinkKind = "tool_config"
)

// HomeLeakTarget is an existing regular file discovered under a user's home
// directory together with its sink category.
type HomeLeakTarget struct {
	Path string
	Kind HomeSinkKind
}

type homeLeakSpec struct {
	rel  string
	kind HomeSinkKind
}

var homeLeakTargets = []homeLeakSpec{
	// Shell histories
	{".zsh_history", HomeSinkHistory},
	{".bash_history", HomeSinkHistory},
	{".local/share/fish/fish_history", HomeSinkHistory},
	{"AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", HomeSinkHistory},
	// Shell startup profiles
	{".zshrc", HomeSinkShellProfile},
	{".bashrc", HomeSinkShellProfile},
	{".zprofile", HomeSinkShellProfile},
	{".bash_profile", HomeSinkShellProfile},
	{".profile", HomeSinkShellProfile},
	{".config/fish/config.fish", HomeSinkShellProfile},
	// Plaintext developer credential dotfiles
	{".netrc", HomeSinkToolConfig},
	{".git-credentials", HomeSinkToolConfig},
	{".npmrc", HomeSinkToolConfig},
	{".pypirc", HomeSinkToolConfig},
	// User-level AI & MCP configuration files (strictly regular files, read-only)
	// Claude Code (CLI, IDE extensions, and desktop app share these)
	{".claude.json", HomeSinkToolConfig},
	{".claude/settings.json", HomeSinkToolConfig},
	// Claude Desktop chat app
	{"Library/Application Support/Claude/claude_desktop_config.json", HomeSinkMCPConfig},
	{".config/Claude/claude_desktop_config.json", HomeSinkMCPConfig},
	{"AppData/Roaming/Claude/claude_desktop_config.json", HomeSinkMCPConfig},
	// OpenAI Codex (CLI, IDE extension, and desktop app share config.toml)
	{".codex/config.toml", HomeSinkToolConfig},
	{".codex/auth.json", HomeSinkToolConfig},
	// GitHub Copilot (Copilot CLI and VS Code Copilot share native config)
	{".copilot/mcp-config.json", HomeSinkMCPConfig},
	{".copilot/settings.json", HomeSinkToolConfig},
	{".copilot/providers.json", HomeSinkToolConfig},
	{".copilot/config.json", HomeSinkToolConfig},
	// VS Code profile mcp.json (deprecated Local harness; Copilot harness uses ~/.copilot)
	{"Library/Application Support/Code/User/mcp.json", HomeSinkMCPConfig},
	{".config/Code/User/mcp.json", HomeSinkMCPConfig},
	{"AppData/Roaming/Code/User/mcp.json", HomeSinkMCPConfig},
	// Grok Build (formerly Cursor): Agents Window/IDE plus CLI compatibility config
	{".cursor/mcp.json", HomeSinkMCPConfig},
	{".grok/config.toml", HomeSinkToolConfig},
	// Google Antigravity (App, IDE, CLI) and legacy Gemini CLI
	{".gemini/config/mcp_config.json", HomeSinkMCPConfig},
	{".gemini/settings.json", HomeSinkToolConfig},
	// Devin Desktop/CLI (formerly Windsurf) and legacy Windsurf channels
	{".config/devin/mcp_config.json", HomeSinkMCPConfig},
	{".config/devin/config.json", HomeSinkToolConfig},
	{"AppData/Roaming/devin/mcp_config.json", HomeSinkMCPConfig},
	{"AppData/Roaming/devin/config.json", HomeSinkToolConfig},
	{".codeium/windsurf/mcp_config.json", HomeSinkMCPConfig},
	{".codeium/windsurf-next/mcp_config.json", HomeSinkMCPConfig},
	{".codeium/windsurf-insiders/mcp_config.json", HomeSinkMCPConfig},
	// OpenCode
	{".config/opencode/opencode.json", HomeSinkToolConfig},
	{".config/opencode/opencode.jsonc", HomeSinkToolConfig},
	// JetBrains Junie and Air
	{".junie/mcp/mcp.json", HomeSinkMCPConfig},
	{".junie/mcp.json", HomeSinkMCPConfig},
	{".jetbrains/mcp/mcp.json", HomeSinkMCPConfig},
	// Pi
	{".pi/agent/mcp.json", HomeSinkMCPConfig},
	// Cline 4.x unified CLI, IDE, and JetBrains settings
	{".cline/data/settings/cline_mcp_settings.json", HomeSinkMCPConfig},
	{".cline/data/settings/providers.json", HomeSinkToolConfig},
	{".cline/data/secrets.json", HomeSinkToolConfig},
	// Kilo Code (global config; project files are scanned as workspace text)
	{".config/kilo/kilo.jsonc", HomeSinkToolConfig},
	{".config/kilo/kilo.json", HomeSinkToolConfig},
	// Kiro
	{".kiro/settings/mcp.json", HomeSinkMCPConfig},
	{".kiro/secrets.json", HomeSinkToolConfig},
	// OpenHands
	{".openhands/mcp.json", HomeSinkMCPConfig},
	// Amp
	{".config/amp/settings.json", HomeSinkToolConfig},
	{".config/amp/settings.jsonc", HomeSinkToolConfig},
	// Factory Droid
	{".factory/mcp.json", HomeSinkMCPConfig},
	{".factory/config.json", HomeSinkToolConfig},
	{".factory/settings.json", HomeSinkToolConfig},
	// Warp
	{".warp/.mcp.json", HomeSinkMCPConfig},
	// Goose
	{".config/goose/config.yaml", HomeSinkToolConfig},
	{"AppData/Roaming/Block/goose/config/config.yaml", HomeSinkToolConfig},
	// Kimi Code
	{".kimi-code/mcp.json", HomeSinkMCPConfig},
	// Mistral Vibe
	{".vibe/config.toml", HomeSinkToolConfig},
	// Qwen Code
	{".qwen/settings.json", HomeSinkToolConfig},
	// Zed
	{".config/zed/settings.json", HomeSinkToolConfig},
	{"AppData/Roaming/Zed/settings.json", HomeSinkToolConfig},
	// Continue (config.json is deprecated but still found on disk)
	{".continue/config.yaml", HomeSinkToolConfig},
	{".continue/config.json", HomeSinkToolConfig},
	// Aider (stagnant upstream; config kept for existing installs)
	{".aider.conf.yml", HomeSinkToolConfig},
	// Generic project MCP config when home is used as a workspace
	{".mcp.json", HomeSinkMCPConfig},
}

// DiscoverHomeLeakTargets returns sorted existing regular plain-text leak
// sinks under homeDir together with their sink categories. Intentional
// credential directories (.ssh, .aws, .kube, .gnupg), directories, and
// symlinks are never returned.
func DiscoverHomeLeakTargets(homeDir string) ([]HomeLeakTarget, error) {
	if homeDir == "" {
		return nil, errors.New("cannot resolve user home directory")
	}
	info, err := os.Stat(homeDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, errors.New("cannot inspect home directory")
	}
	if !info.IsDir() {
		return nil, errors.New("home path is not a directory")
	}
	found := make([]HomeLeakTarget, 0, len(homeLeakTargets))
	seen := make(map[string]bool, len(homeLeakTargets))
	for _, spec := range homeLeakTargets {
		rel := filepath.FromSlash(spec.rel)
		ok, dirErr := realDirUnder(homeDir, filepath.Dir(rel))
		if dirErr != nil || !ok {
			continue
		}
		full := filepath.Clean(filepath.Join(homeDir, rel))
		entry, err := os.Lstat(full)
		if err != nil {
			continue
		}
		if !entry.Mode().IsRegular() {
			continue
		}
		seen[full] = true
		found = append(found, HomeLeakTarget{Path: full, Kind: spec.kind})
	}
	backupDirs := []struct {
		dir      string
		prefixes []string
	}{
		// Legacy Claude Code location (home root).
		{homeDir, []string{".claude.json.backup"}},
		// Claude Code v2.1.47+ backup directory.
		{filepath.Join(homeDir, ".claude", "backups"), []string{".claude.json.backup", ".claude.json.corrupted"}},
	}
	for _, spec := range backupDirs {
		if spec.dir != homeDir {
			// Skip missing or symlinked intermediate/target directories without
			// hiding permission or I/O errors on real directories.
			rel, relErr := filepath.Rel(homeDir, spec.dir)
			if relErr != nil {
				continue
			}
			ok, statErr := realDirUnder(homeDir, rel)
			if statErr != nil {
				return nil, errors.New("cannot inspect Claude backups directory")
			}
			if !ok {
				continue
			}
		}
		entries, err := os.ReadDir(spec.dir)
		if err != nil {
			if spec.dir == homeDir {
				return nil, errors.New("cannot read home directory")
			}
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, errors.New("cannot read Claude backups directory")
		}
		for _, de := range entries {
			name := de.Name()
			matched := false
			for _, prefix := range spec.prefixes {
				if strings.HasPrefix(name, prefix) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			full := filepath.Clean(filepath.Join(spec.dir, name))
			if seen[full] {
				continue
			}
			entry, err := os.Lstat(full)
			if err != nil || !entry.Mode().IsRegular() {
				continue
			}
			seen[full] = true
			found = append(found, HomeLeakTarget{Path: full, Kind: HomeSinkToolConfig})
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Path < found[j].Path })
	return found, nil
}

// realDirUnder reports whether every path component in relDir under root exists
// as a real directory (never following symlinks).
func realDirUnder(root, relDir string) (bool, error) {
	if relDir == "" || relDir == "." {
		return true, nil
	}
	cur := root
	for _, part := range strings.Split(relDir, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return false, err
		}
		if !fi.IsDir() {
			return false, nil
		}
	}
	return true, nil
}
