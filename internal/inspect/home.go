package inspect

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// HomeSinkKind classifies a discovered home-directory plaintext leak sink so
// reporting and remediation hints match the actual file type.
type HomeSinkKind string

const (
	HomeSinkHistory      HomeSinkKind = "history"
	HomeSinkShellProfile HomeSinkKind = "shell_profile"
	HomeSinkMCPConfig    HomeSinkKind = "mcp_config"
	HomeSinkToolConfig   HomeSinkKind = "tool_config"
	HomeSinkStaleBackup  HomeSinkKind = "stale_backup"
	HomeSinkDotfile      HomeSinkKind = "dotfile"
)

// HomeLeakTarget is an existing regular file discovered under a user's home
// directory together with its sink category and observed file mode.
type HomeLeakTarget struct {
	Path string
	Kind HomeSinkKind
	Mode os.FileMode
}

// HomeDiscoveryOptions configures OS- and environment-aware home sink discovery.
type HomeDiscoveryOptions struct {
	HomeDir string
	GOOS    string
	Getenv  func(string) string
}

type homeBase int

const (
	baseHome homeBase = iota
	baseXDGConfig
	baseXDGData
	baseXDGState
	baseZDotDir
	baseAppData
	baseCodexHome
	baseClaudeConfig
)

type homeTargetSpec struct {
	base homeBase
	rel  string
	kind HomeSinkKind
	os   string // "", "posix", "darwin", "linux", "windows"
}

// Curated targets cover stable shell histories/profiles, classic plaintext
// dotfiles, and major user-level AI configs whose filenames do not match the
// universal MCP config patterns. Dedicated credential/auth stores (.ssh, .aws,
// .kube, .gnupg, .codex/auth.json, .cline/data/secrets.json, .kiro/secrets.json,
// etc.) are intentionally excluded.
var homeTargetSpecs = []homeTargetSpec{
	// Shell histories
	{baseHome, ".zsh_history", HomeSinkHistory, ""},
	{baseZDotDir, ".zsh_history", HomeSinkHistory, "posix"},
	{baseHome, ".bash_history", HomeSinkHistory, ""},
	{baseXDGData, "fish/fish_history", HomeSinkHistory, "posix"},
	{baseXDGState, "zsh/history", HomeSinkHistory, "posix"},
	{baseXDGState, "bash/history", HomeSinkHistory, "posix"},
	{baseXDGData, "powershell/PSReadLine/ConsoleHost_history.txt", HomeSinkHistory, "posix"},
	{baseAppData, "Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", HomeSinkHistory, "windows"},
	{baseXDGConfig, "nushell/history.txt", HomeSinkHistory, "posix"},
	{baseHome, "Library/Application Support/nushell/history.txt", HomeSinkHistory, "darwin"},
	{baseAppData, "nushell/history.txt", HomeSinkHistory, "windows"},

	// Shell startup profiles
	{baseHome, ".zshrc", HomeSinkShellProfile, "posix"},
	{baseHome, ".zshenv", HomeSinkShellProfile, "posix"},
	{baseHome, ".zprofile", HomeSinkShellProfile, "posix"},
	{baseZDotDir, ".zshrc", HomeSinkShellProfile, "posix"},
	{baseZDotDir, ".zshenv", HomeSinkShellProfile, "posix"},
	{baseZDotDir, ".zprofile", HomeSinkShellProfile, "posix"},
	{baseHome, ".bashrc", HomeSinkShellProfile, ""},
	{baseHome, ".bash_profile", HomeSinkShellProfile, ""},
	{baseHome, ".profile", HomeSinkShellProfile, ""},
	{baseXDGConfig, "fish/config.fish", HomeSinkShellProfile, "posix"},
	{baseXDGConfig, "nushell/config.nu", HomeSinkShellProfile, "posix"},
	{baseXDGConfig, "nushell/env.nu", HomeSinkShellProfile, "posix"},
	{baseHome, "Library/Application Support/nushell/config.nu", HomeSinkShellProfile, "darwin"},
	{baseHome, "Library/Application Support/nushell/env.nu", HomeSinkShellProfile, "darwin"},
	{baseAppData, "nushell/config.nu", HomeSinkShellProfile, "windows"},
	{baseAppData, "nushell/env.nu", HomeSinkShellProfile, "windows"},
	{baseHome, "Documents/PowerShell/Microsoft.PowerShell_profile.ps1", HomeSinkShellProfile, "windows"},
	{baseHome, "Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1", HomeSinkShellProfile, "windows"},
	{baseHome, "OneDrive/Documents/PowerShell/Microsoft.PowerShell_profile.ps1", HomeSinkShellProfile, "windows"},
	{baseHome, "OneDrive/Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1", HomeSinkShellProfile, "windows"},

	// Plaintext developer & package dotfiles
	{baseHome, ".netrc", HomeSinkDotfile, ""},
	{baseHome, "_netrc", HomeSinkDotfile, "windows"},
	{baseHome, ".git-credentials", HomeSinkDotfile, ""},
	{baseHome, ".npmrc", HomeSinkDotfile, ""},
	{baseHome, ".pypirc", HomeSinkDotfile, ""},
	{baseHome, ".env", HomeSinkDotfile, ""},
	{baseXDGConfig, "pip/pip.conf", HomeSinkDotfile, "posix"},
	{baseHome, ".pip/pip.conf", HomeSinkDotfile, "posix"},
	{baseHome, "Library/Application Support/pip/pip.conf", HomeSinkDotfile, "darwin"},
	{baseAppData, "pip/pip.ini", HomeSinkDotfile, "windows"},
	{baseHome, "pip/pip.ini", HomeSinkDotfile, "windows"},
	{baseHome, ".gradle/gradle.properties", HomeSinkDotfile, ""},
	{baseHome, ".m2/settings.xml", HomeSinkDotfile, ""},

	// Generic home-root MCP config
	{baseHome, ".mcp.json", HomeSinkMCPConfig, ""},

	// Claude Code & Claude Desktop
	{baseHome, ".claude.json", HomeSinkToolConfig, ""},
	{baseClaudeConfig, ".claude.json", HomeSinkToolConfig, ""},
	{baseHome, ".claude/settings.json", HomeSinkToolConfig, ""},
	{baseClaudeConfig, "settings.json", HomeSinkToolConfig, ""},
	{baseHome, "Library/Application Support/Claude/claude_desktop_config.json", HomeSinkMCPConfig, "darwin"},
	{baseXDGConfig, "Claude/claude_desktop_config.json", HomeSinkMCPConfig, "posix"},
	{baseAppData, "Claude/claude_desktop_config.json", HomeSinkMCPConfig, "windows"},

	// OpenAI Codex (config.toml only; auth.json is a dedicated login store)
	{baseHome, ".codex/config.toml", HomeSinkToolConfig, ""},
	{baseCodexHome, "config.toml", HomeSinkToolConfig, ""},

	// GitHub Copilot
	{baseHome, ".copilot/settings.json", HomeSinkToolConfig, ""},
	{baseHome, ".copilot/providers.json", HomeSinkToolConfig, ""},
	{baseHome, ".copilot/config.json", HomeSinkToolConfig, ""},

	// Grok Build / Gemini / Devin / Legacy Windsurf
	{baseHome, ".grok/config.toml", HomeSinkToolConfig, ""},
	{baseHome, ".gemini/settings.json", HomeSinkToolConfig, ""},
	{baseXDGConfig, "devin/config.json", HomeSinkToolConfig, "posix"},
	{baseAppData, "devin/config.json", HomeSinkToolConfig, "windows"},
	{baseHome, ".codeium/windsurf/mcp_config.json", HomeSinkMCPConfig, ""},
	{baseHome, ".codeium/windsurf-next/mcp_config.json", HomeSinkMCPConfig, ""},
	{baseHome, ".codeium/windsurf-insiders/mcp_config.json", HomeSinkMCPConfig, ""},

	// OpenCode & OpenClaw
	{baseXDGConfig, "opencode/opencode.json", HomeSinkToolConfig, "posix"},
	{baseXDGConfig, "opencode/opencode.jsonc", HomeSinkToolConfig, "posix"},
	{baseAppData, "opencode/opencode.json", HomeSinkToolConfig, "windows"},
	{baseAppData, "opencode/opencode.jsonc", HomeSinkToolConfig, "windows"},
	{baseHome, ".openclaw/openclaw.json", HomeSinkToolConfig, ""},

	// Cline (settings/providers only; secrets.json is a dedicated secret store)
	{baseHome, ".cline/data/settings/cline_mcp_settings.json", HomeSinkMCPConfig, ""},
	{baseHome, ".cline/data/settings/providers.json", HomeSinkToolConfig, ""},

	// Other AI coding tools (non-MCP-named configs)
	{baseXDGConfig, "kilo/kilo.json", HomeSinkToolConfig, "posix"},
	{baseXDGConfig, "kilo/kilo.jsonc", HomeSinkToolConfig, "posix"},
	{baseXDGConfig, "amp/settings.json", HomeSinkToolConfig, "posix"},
	{baseXDGConfig, "amp/settings.jsonc", HomeSinkToolConfig, "posix"},
	{baseHome, ".factory/config.json", HomeSinkToolConfig, ""},
	{baseHome, ".factory/settings.json", HomeSinkToolConfig, ""},
	{baseXDGConfig, "goose/config.yaml", HomeSinkToolConfig, "posix"},
	{baseAppData, "Block/goose/config/config.yaml", HomeSinkToolConfig, "windows"},
	{baseHome, ".vibe/config.toml", HomeSinkToolConfig, ""},
	{baseHome, ".qwen/settings.json", HomeSinkToolConfig, ""},
	{baseXDGConfig, "zed/settings.json", HomeSinkToolConfig, "posix"},
	{baseAppData, "Zed/settings.json", HomeSinkToolConfig, "windows"},
	{baseHome, ".continue/config.yaml", HomeSinkToolConfig, ""},
	{baseHome, ".continue/config.json", HomeSinkToolConfig, ""},
	{baseHome, ".aider.conf.yml", HomeSinkToolConfig, ""},
}

// Universal MCP filenames checked inside bounded depth-1/2 user config dirs so
// new AI harnesses are discovered automatically without maintaining a static
// per-vendor list.
var universalMCPFilenames = []string{
	"mcp.json",
	".mcp.json",
	"mcp_config.json",
	"mcp-config.json",
}

var dotDirMCPSubdirs = []string{
	"config",
	"settings",
	"mcp",
	"agent",
}

var skippedHomeDotDirs = map[string]bool{
	".ssh":           true,
	".aws":           true,
	".kube":          true,
	".gnupg":         true,
	".git":           true,
	".cache":         true,
	".local":         true,
	".config":        true,
	".trash":         true,
	".withhold":      true,
	".npm":           true,
	".cargo":         true,
	".gem":           true,
	".rustup":        true,
	".gradle":        true,
	".m2":            true,
	".docker":        true,
	".nvm":           true,
	".pyenv":         true,
	".rbenv":         true,
	".go":            true,
	".conda":         true,
	".ollama":        true,
	".lmstudio":      true,
	".huggingface":   true,
	".asdf":          true,
	".mise":          true,
	".volta":         true,
	".bun":           true,
	".deno":          true,
	".pnpm-store":    true,
	".yarn":          true,
	".vscode-server": true,
}

var skippedConfigAppDirs = map[string]bool{
	"gcloud":        true,
	"gh":            true,
	"gnupg":         true,
	"aws":           true,
	"kube":          true,
	"ssh":           true,
	"1password":     true,
	"bitwarden":     true,
	"keepassxc":     true,
	"withhold":      true,
	"apple":         true,
	"crashreporter": true,
	"caches":        true,
	"addressbook":   true,
	"mobilesync":    true,
	"callhistorydb": true,
	"clouddocs":     true,
	"fileprovider":  true,
	"knowledge":     true,
	"facetime":      true,
	"dock":          true,
	"mail":          true,
	"messages":      true,
	"safari":        true,
	"mozilla":       true,
	"firefox":       true,
	"slack":         true,
	"discord":       true,
	"spotify":       true,
	"zoom":          true,
}

func isSkippedConfigAppDir(name string) bool {
	lower := strings.ToLower(name)
	return skippedConfigAppDirs[lower] || strings.HasPrefix(lower, "com.apple.")
}

// DiscoverHomeLeakTargets returns sorted existing regular plain-text leak
// sinks under homeDir using the current OS defaults without reading host
// environment overrides.
func DiscoverHomeLeakTargets(homeDir string) ([]HomeLeakTarget, error) {
	return DiscoverHomeTargets(HomeDiscoveryOptions{
		HomeDir: homeDir,
		GOOS:    runtime.GOOS,
	})
}

// DiscoverHomeTargets returns sorted existing regular plain-text leak sinks
// under opts.HomeDir (plus safe env-overridden shell/config paths) together
// with their sink categories and file modes. Dedicated credential stores
// (.ssh, .aws, .kube, .gnupg, tool auth/secrets stores), directories, and
// symlinks are never returned.
func DiscoverHomeTargets(opts HomeDiscoveryOptions) ([]HomeLeakTarget, error) {
	homeDir := strings.TrimSpace(opts.HomeDir)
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

	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	getenv := opts.Getenv
	if getenv == nil {
		getenv = func(string) string { return "" }
	}

	bases := resolveHomeBases(homeDir, goos, getenv)
	found := make([]HomeLeakTarget, 0, len(homeTargetSpecs))
	seen := make(map[string]bool, len(homeTargetSpecs))

	addFile := func(root, rel string, kind HomeSinkKind) {
		if root == "" {
			return
		}
		rel = filepath.FromSlash(rel)
		ok, dirErr := realDirUnder(root, filepath.Dir(rel))
		if dirErr != nil || !ok {
			return
		}
		full := filepath.Clean(filepath.Join(root, rel))
		if seen[full] || isInsideProtectedCredDir(homeDir, full) {
			return
		}
		entry, err := os.Lstat(full)
		if err != nil || !entry.Mode().IsRegular() {
			return
		}
		seen[full] = true
		found = append(found, HomeLeakTarget{Path: full, Kind: kind, Mode: entry.Mode().Perm()})
	}

	resolvedHome := filepath.Clean(homeDir)
	if r, err := filepath.EvalSymlinks(resolvedHome); err == nil {
		resolvedHome = filepath.Clean(r)
	}

	addDirectEnvFile := func(raw string, kind HomeSinkKind) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		path := raw
		if !filepath.IsAbs(path) {
			path = filepath.Join(homeDir, path)
		}
		path = filepath.Clean(path)
		if seen[path] || isInsideProtectedCredDir(homeDir, path) {
			return
		}
		if rel, err := filepath.Rel(homeDir, path); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			ok, dirErr := realDirUnder(homeDir, filepath.Dir(rel))
			if dirErr != nil || !ok {
				return
			}
		} else {
			// Guard against external symlinks whose resolved parent lands inside
			// a protected credential directory under homeDir (e.g. ~/.ssh).
			resolvedParent, err := filepath.EvalSymlinks(filepath.Dir(path))
			if err != nil {
				return
			}
			resolvedTarget := filepath.Join(resolvedParent, filepath.Base(path))
			if isInsideProtectedCredDir(resolvedHome, resolvedTarget) || isInsideProtectedCredDir(homeDir, resolvedTarget) {
				return
			}
		}
		entry, err := os.Lstat(path)
		if err != nil || !entry.Mode().IsRegular() {
			return
		}
		seen[path] = true
		found = append(found, HomeLeakTarget{Path: path, Kind: kind, Mode: entry.Mode().Perm()})
	}

	// 1. Curated targets matched to OS and resolved base directories.
	for _, spec := range homeTargetSpecs {
		if !matchesOS(spec.os, goos) {
			continue
		}
		root := bases[spec.base]
		if root == "" {
			continue
		}
		// Reject symlinked base dirs that live inside homeDir.
		if !validBaseDir(homeDir, root) {
			continue
		}
		addFile(root, spec.rel, spec.kind)
	}

	// 2. Direct single-file environment overrides.
	addDirectEnvFile(getenv("HISTFILE"), HomeSinkHistory)
	addDirectEnvFile(getenv("OPENCLAW_CONFIG_PATH"), HomeSinkToolConfig)
	addDirectEnvFile(getenv("OPENCODE_CONFIG"), HomeSinkToolConfig)

	// 3. Home directory read: discover Claude root backups AND bounded
	// depth-1/2 MCP configs inside user dot-directories (~/.*).
	homeEntries, err := os.ReadDir(homeDir)
	if err != nil {
		return nil, errors.New("cannot read home directory")
	}
	for _, de := range homeEntries {
		name := de.Name()
		if strings.HasPrefix(name, ".claude.json.backup") {
			addFile(homeDir, name, HomeSinkStaleBackup)
			continue
		}
		if !strings.HasPrefix(name, ".") || skippedHomeDotDirs[strings.ToLower(name)] {
			continue
		}
		if de.Type()&os.ModeSymlink != 0 || !de.IsDir() {
			continue
		}
		for _, fname := range universalMCPFilenames {
			addFile(homeDir, name+"/"+fname, HomeSinkMCPConfig)
		}
		for _, sub := range dotDirMCPSubdirs {
			for _, fname := range universalMCPFilenames {
				addFile(homeDir, name+"/"+sub+"/"+fname, HomeSinkMCPConfig)
			}
		}
	}

	// 4. Bounded depth-1/2 MCP discovery in standard OS user config roots
	// (~/.config / XDG_CONFIG_HOME, ~/Library/Application Support, %APPDATA%).
	for _, cfgRoot := range mcpConfigRoots(homeDir, goos, bases) {
		if cfgRoot == "" || !validBaseDir(homeDir, cfgRoot) {
			continue
		}
		entries, readErr := os.ReadDir(cfgRoot)
		if readErr != nil {
			continue
		}
		for _, de := range entries {
			app := de.Name()
			if isSkippedConfigAppDir(app) || de.Type()&os.ModeSymlink != 0 || !de.IsDir() {
				continue
			}
			for _, fname := range universalMCPFilenames {
				addFile(cfgRoot, app+"/"+fname, HomeSinkMCPConfig)
			}
			// VS Code, VS Code Insiders, VSCodium, Cursor, Windsurf, and forks.
			addFile(cfgRoot, app+"/User/mcp.json", HomeSinkMCPConfig)
		}
	}

	// 5. Claude Code v2.1.47+ backup directories (fail closed on unreadable real
	// backups dir so permission errors are never hidden as a clean scan).
	claudeBackupRoots := []struct {
		base string
		rel  string
	}{
		{homeDir, filepath.Join(".claude", "backups")},
	}
	if claudeDir := bases[baseClaudeConfig]; claudeDir != "" && claudeDir != filepath.Join(homeDir, ".claude") {
		claudeBackupRoots = append(claudeBackupRoots, struct {
			base string
			rel  string
		}{claudeDir, "backups"})
	}
	for _, spec := range claudeBackupRoots {
		if !validBaseDir(homeDir, spec.base) || isInsideProtectedCredDir(homeDir, spec.base) {
			continue
		}
		ok, statErr := realDirUnder(spec.base, spec.rel)
		if statErr != nil {
			return nil, errors.New("cannot inspect Claude backups directory")
		}
		if !ok {
			continue
		}
		dir := filepath.Join(spec.base, spec.rel)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, errors.New("cannot read Claude backups directory")
		}
		for _, de := range entries {
			name := de.Name()
			if !strings.HasPrefix(name, ".claude.json.backup") && !strings.HasPrefix(name, ".claude.json.corrupted") {
				continue
			}
			addFile(spec.base, filepath.ToSlash(filepath.Join(spec.rel, name)), HomeSinkStaleBackup)
		}
	}

	sort.Slice(found, func(i, j int) bool { return found[i].Path < found[j].Path })
	return found, nil
}

func resolveHomeBases(homeDir, goos string, getenv func(string) string) map[homeBase]string {
	bases := map[homeBase]string{
		baseHome: homeDir,
	}

	xdgPath := func(envName, fallbackRel string) string {
		if v := strings.TrimSpace(getenv(envName)); v != "" && filepath.IsAbs(v) {
			return filepath.Clean(v)
		}
		return filepath.Join(homeDir, filepath.FromSlash(fallbackRel))
	}
	bases[baseXDGConfig] = xdgPath("XDG_CONFIG_HOME", ".config")
	bases[baseXDGData] = xdgPath("XDG_DATA_HOME", ".local/share")
	bases[baseXDGState] = xdgPath("XDG_STATE_HOME", ".local/state")

	if zdot := strings.TrimSpace(getenv("ZDOTDIR")); zdot != "" && filepath.IsAbs(zdot) {
		zdot = filepath.Clean(zdot)
		if zdot != filepath.Clean(homeDir) {
			bases[baseZDotDir] = zdot
		}
	}

	if goos == "windows" {
		if appData := strings.TrimSpace(getenv("APPDATA")); appData != "" && filepath.IsAbs(appData) {
			bases[baseAppData] = filepath.Clean(appData)
		} else {
			bases[baseAppData] = filepath.Join(homeDir, "AppData", "Roaming")
		}
	}

	if codex := strings.TrimSpace(getenv("CODEX_HOME")); codex != "" {
		if !filepath.IsAbs(codex) {
			codex = filepath.Join(homeDir, codex)
		}
		codex = filepath.Clean(codex)
		if codex != filepath.Join(homeDir, ".codex") {
			bases[baseCodexHome] = codex
		}
	}

	if claude := strings.TrimSpace(getenv("CLAUDE_CONFIG_DIR")); claude != "" {
		if !filepath.IsAbs(claude) {
			claude = filepath.Join(homeDir, claude)
		}
		claude = filepath.Clean(claude)
		if claude != filepath.Join(homeDir, ".claude") {
			bases[baseClaudeConfig] = claude
		}
	}

	return bases
}

func mcpConfigRoots(homeDir, goos string, bases map[homeBase]string) []string {
	var roots []string
	switch goos {
	case "windows":
		if appData := bases[baseAppData]; appData != "" {
			roots = append(roots, appData)
		}
	case "darwin":
		roots = append(roots,
			bases[baseXDGConfig],
			filepath.Join(homeDir, "Library", "Application Support"),
		)
	default:
		roots = append(roots, bases[baseXDGConfig])
	}
	return roots
}

func matchesOS(specOS, goos string) bool {
	switch specOS {
	case "":
		return true
	case "posix":
		return goos != "windows"
	default:
		return specOS == goos
	}
}

// validBaseDir ensures baseDir exists as a real directory and, when located
// under homeDir, has no symlinked components between homeDir and baseDir.
func validBaseDir(homeDir, baseDir string) bool {
	cleanHome := filepath.Clean(homeDir)
	cleanBase := filepath.Clean(baseDir)
	if cleanBase == cleanHome {
		return true
	}
	if rel, err := filepath.Rel(cleanHome, cleanBase); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		ok, err := realDirUnder(cleanHome, rel)
		return err == nil && ok
	}
	fi, err := os.Lstat(cleanBase)
	return err == nil && fi.IsDir()
}

// isInsideProtectedCredDir reports whether path lives inside an intentional
// system credential directory (.ssh, .aws, .kube, .gnupg) under homeDir.
func isInsideProtectedCredDir(homeDir, path string) bool {
	rel, err := filepath.Rel(filepath.Clean(homeDir), filepath.Clean(path))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	switch strings.ToLower(first) {
	case ".ssh", ".aws", ".kube", ".gnupg":
		return true
	default:
		return false
	}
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
