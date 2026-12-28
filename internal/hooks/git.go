// Package hooks manages reversible Git hooks that enforce withhold checks.
package hooks

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	preCommitHookName  = "pre-commit"
	hookStartMarker    = "# >>> withhold pre-commit hook >>>"
	hookEndMarker      = "# <<< withhold pre-commit hook <<<"
	defaultHookCommand = "withhold"
)

type GitHookStatus struct {
	Schema          int    `json:"schema"`
	Installed       bool   `json:"installed"`
	HookPath        string `json:"hook_path"`
	HasOtherCode    bool   `json:"has_other_code"`
	HadManagedBlock bool   `json:"-"`
}

// GitHooksDir resolves the repository hooks directory through Git so worktrees
// and custom git directories are honored.
func GitHooksDir(ctx context.Context, repoDir string) (string, error) {
	if repoDir == "" {
		repoDir = "."
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, "git", "-C", repoDir, "rev-parse", "--git-path", "hooks")
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if errors.Is(err, exec.ErrNotFound) {
			return "", errors.New("git executable not found")
		}
		return "", errors.New("not a git repository")
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" {
		return "", errors.New("cannot resolve git hooks directory")
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(repoDir, dir)
	}
	return filepath.Clean(dir), nil
}

func InstallGitPreCommit(ctx context.Context, repoDir, withholdCmd string) (GitHookStatus, error) {
	if withholdCmd == "" {
		withholdCmd = defaultHookCommand
	}
	if err := validateHookCommand(withholdCmd); err != nil {
		return GitHookStatus{}, err
	}
	if err := ctx.Err(); err != nil {
		return GitHookStatus{}, err
	}
	hookPath, err := gitPreCommitPath(ctx, repoDir)
	if err != nil {
		return GitHookStatus{}, err
	}
	content, exists, err := readHookFile(hookPath)
	if err != nil {
		return GitHookStatus{}, err
	}
	blockText := hookScriptBlock(withholdCmd)
	var updated string
	hadManagedBlock := false
	if exists {
		block, err := findManagedBlock(content)
		if err != nil {
			return GitHookStatus{}, err
		}
		if block.found {
			hadManagedBlock = true
			updated = content[:block.start] + blockText + content[block.end:]
		} else {
			updated, err = insertManagedBlock(content, blockText)
			if err != nil {
				return GitHookStatus{}, err
			}
		}
	} else {
		updated = "#!/bin/sh\n" + blockText
	}
	if err := ctx.Err(); err != nil {
		return GitHookStatus{}, err
	}
	if err := writeHookAtomic(hookPath, []byte(updated)); err != nil {
		return GitHookStatus{}, err
	}
	block, err := findManagedBlock(updated)
	if err != nil {
		return GitHookStatus{}, err
	}
	residual := stripManagedBlock(updated, block)
	return GitHookStatus{Schema: 1, Installed: true, HookPath: hookPath, HasOtherCode: hasResidualCode(residual), HadManagedBlock: hadManagedBlock}, nil
}

func RemoveGitPreCommit(ctx context.Context, repoDir string) (GitHookStatus, error) {
	if err := ctx.Err(); err != nil {
		return GitHookStatus{}, err
	}
	hookPath, err := gitPreCommitPath(ctx, repoDir)
	if err != nil {
		return GitHookStatus{}, err
	}
	content, exists, err := readHookFile(hookPath)
	if err != nil {
		return GitHookStatus{}, err
	}
	if !exists {
		return GitHookStatus{Schema: 1, Installed: false, HookPath: hookPath}, nil
	}
	block, err := findManagedBlock(content)
	if err != nil {
		return GitHookStatus{}, err
	}
	if !block.found {
		return GitHookStatus{Schema: 1, Installed: false, HookPath: hookPath, HasOtherCode: hasResidualCode(content)}, nil
	}
	residual := stripManagedBlock(content, block)
	if err := ctx.Err(); err != nil {
		return GitHookStatus{}, err
	}
	if !hasResidualCode(residual) {
		if err := os.Remove(hookPath); err != nil && !os.IsNotExist(err) {
			return GitHookStatus{}, errors.New("cannot remove pre-commit hook")
		}
		return GitHookStatus{Schema: 1, Installed: false, HookPath: hookPath, HadManagedBlock: true}, nil
	}
	if err := writeHookAtomic(hookPath, []byte(residual)); err != nil {
		return GitHookStatus{}, err
	}
	return GitHookStatus{Schema: 1, Installed: false, HookPath: hookPath, HasOtherCode: true, HadManagedBlock: true}, nil
}

func StatusGitPreCommit(ctx context.Context, repoDir string) (GitHookStatus, error) {
	if err := ctx.Err(); err != nil {
		return GitHookStatus{}, err
	}
	hookPath, err := gitPreCommitPath(ctx, repoDir)
	if err != nil {
		return GitHookStatus{}, err
	}
	content, exists, err := readHookFile(hookPath)
	if err != nil {
		return GitHookStatus{}, err
	}
	if !exists {
		return GitHookStatus{Schema: 1, Installed: false, HookPath: hookPath}, nil
	}
	block, err := findManagedBlock(content)
	if err != nil {
		return GitHookStatus{}, err
	}
	if !block.found {
		return GitHookStatus{Schema: 1, Installed: false, HookPath: hookPath, HasOtherCode: hasResidualCode(content)}, nil
	}
	residual := stripManagedBlock(content, block)
	return GitHookStatus{Schema: 1, Installed: true, HookPath: hookPath, HasOtherCode: hasResidualCode(residual), HadManagedBlock: true}, nil
}

func gitPreCommitPath(ctx context.Context, repoDir string) (string, error) {
	dir, err := GitHooksDir(ctx, repoDir)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, preCommitHookName), nil
}

func validateHookCommand(command string) error {
	if strings.TrimSpace(command) == "" {
		return errors.New("withhold command must not be blank")
	}
	for _, r := range command {
		switch r {
		case '\n', '\r', '\x00', ';', '&', '|', '$', '`', '\'', '"':
			return errors.New("withhold command contains unsupported shell characters")
		}
	}
	return nil
}

func hookScriptBlock(command string) string {
	quoted := shellHookToken(command)
	lines := []string{
		hookStartMarker,
		"if ! command -v " + quoted + " >/dev/null 2>&1; then",
		`  echo "withhold: command not found; refusing to commit without a staged scan" >&2`,
		"  exit 1",
		"fi",
		"withhold_status=0",
		quoted + " scan --staged || withhold_status=$?",
		`if [ "$withhold_status" -ne 0 ]; then`,
		`  exit "$withhold_status"`,
		"fi",
		hookEndMarker,
	}
	return strings.Join(lines, "\n") + "\n"
}

func shellHookToken(command string) string {
	for _, r := range command {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' || r == '/' {
			continue
		}
		return "'" + command + "'"
	}
	return command
}

type managedBlock struct {
	start int
	end   int
	found bool
}

func findManagedBlock(content string) (managedBlock, error) {
	start := findMarkerLine(content, hookStartMarker, 0)
	if start < 0 {
		if findMarkerLine(content, hookEndMarker, 0) >= 0 {
			return managedBlock{}, errors.New("pre-commit hook has an unmatched withhold end marker")
		}
		return managedBlock{}, nil
	}
	endMarkerStart := findMarkerLine(content, hookEndMarker, start+len(hookStartMarker))
	if endMarkerStart < 0 {
		return managedBlock{}, errors.New("pre-commit hook has an unmatched withhold start marker")
	}
	end := endMarkerStart + len(hookEndMarker)
	if end < len(content) {
		if content[end] == '\r' && end+1 < len(content) && content[end+1] == '\n' {
			end += 2
		} else if content[end] == '\n' {
			end++
		}
	}
	return managedBlock{start: start, end: end, found: true}, nil
}

func findMarkerLine(content, marker string, from int) int {
	for offset := from; offset < len(content); {
		index := strings.Index(content[offset:], marker)
		if index < 0 {
			return -1
		}
		index += offset
		lineStart := index == 0 || content[index-1] == '\n'
		after := index + len(marker)
		lineEnd := after == len(content) || content[after] == '\n' || (content[after] == '\r' && (after+1 == len(content) || content[after+1] == '\n'))
		if lineStart && lineEnd {
			return index
		}
		offset = index + 1
	}
	return -1
}

func insertManagedBlock(content, blockText string) (string, error) {
	if content == "" {
		return "#!/bin/sh\n" + blockText, nil
	}
	if strings.HasPrefix(content, "#!") {
		nl := strings.IndexByte(content, '\n')
		shebangLine := content
		rest := ""
		if nl >= 0 {
			shebangLine = content[:nl+1]
			rest = content[nl+1:]
		} else {
			shebangLine = content + "\n"
		}
		if !isPOSIXShellShebang(shebangLine) {
			return "", errors.New("existing pre-commit hook uses a non-shell interpreter; run 'withhold scan --staged' manually from it instead")
		}
		return shebangLine + blockText + rest, nil
	}
	return blockText + content, nil
}

func isPOSIXShellShebang(line string) bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(line, "#!"))
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return false
	}
	interp := filepath.Base(fields[0])
	if interp == "env" {
		for _, arg := range fields[1:] {
			if strings.HasPrefix(arg, "-") {
				continue
			}
			interp = filepath.Base(arg)
			break
		}
	}
	switch interp {
	case "sh", "bash", "dash", "ash", "ksh", "zsh":
		return true
	default:
		return false
	}
}

func stripManagedBlock(content string, block managedBlock) string {
	return content[:block.start] + content[block.end:]
}

func hasResidualCode(content string) bool {
	if content == "" {
		return false
	}
	for index, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if index == 0 && trimmed == "#!/bin/sh" {
			continue
		}
		return true
	}
	return false
}

func readHookFile(path string) (string, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, errors.New("cannot read pre-commit hook")
	}
	if !info.Mode().IsRegular() {
		return "", false, errors.New("pre-commit hook is not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false, errors.New("cannot read pre-commit hook")
	}
	return string(data), true, nil
}

func writeHookAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return errors.New("cannot create git hooks directory")
	}
	file, err := os.CreateTemp(dir, ".withhold-pre-commit-*")
	if err != nil {
		return errors.New("cannot write pre-commit hook")
	}
	temp := file.Name()
	defer os.Remove(temp)
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return errors.New("cannot write pre-commit hook")
	}
	if err := file.Chmod(0o755); err != nil {
		_ = file.Close()
		return errors.New("cannot set pre-commit hook mode")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return errors.New("cannot write pre-commit hook")
	}
	if err := file.Close(); err != nil {
		return errors.New("cannot write pre-commit hook")
	}
	if err := os.Rename(temp, path); err != nil {
		return errors.New("cannot install pre-commit hook")
	}
	return nil
}
