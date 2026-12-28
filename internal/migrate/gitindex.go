package migrate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cquark7/withhold/internal/localstate"
)

// ZeroAndRemove zero-overwrites a regular file and deletes it from disk.
func ZeroAndRemove(path string) error {
	return localstate.ZeroAndRemove(path)
}

// findGitRoot walks from dir to the nearest enclosing Git repository root,
// accepting either a .git directory or a .git file (worktree/submodule).
func findGitRoot(dir string) (string, bool) {
	cur := filepath.Clean(dir)
	for {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			return cur, true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false
		}
		cur = parent
	}
}

func repoRelativeGitPath(path string) (root, rel string, ok bool) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", false
	}
	root, ok = findGitRoot(filepath.Dir(abs))
	if !ok {
		return "", "", false
	}
	rel, err = filepath.Rel(root, abs)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", false
	}
	return root, filepath.ToSlash(rel), true
}

// GitIndexedFileWarning returns a value-free warning when a removed file is
// still recorded in the Git index, so wiping it from disk did not unstage it.
func GitIndexedFileWarning(ctx context.Context, path string) string {
	root, rel, ok := repoRelativeGitPath(path)
	if !ok {
		return ""
	}
	if err := exec.CommandContext(ctx, "git", "-C", root, "ls-files", "--error-unmatch", "--", rel).Run(); err != nil {
		return ""
	}
	display := formatCommandToken(rel)
	return fmt.Sprintf("removed file %s is still in the Git index; run 'git rm --cached -- %s' to unstage it (rotate the secret if it was ever committed)", display, display)
}

// gitSourceExposureWarning returns a value-free warning when an imported source
// file kept on disk is tracked by Git or not ignored by Git's ignore rules.
func gitSourceExposureWarning(ctx context.Context, path string) string {
	root, rel, ok := repoRelativeGitPath(path)
	if !ok {
		return ""
	}
	display := formatCommandToken(rel)
	if err := exec.CommandContext(ctx, "git", "-C", root, "ls-files", "--error-unmatch", "--", rel).Run(); err == nil {
		return fmt.Sprintf("source file %s is tracked by Git; run 'git rm --cached -- %s' to untrack it (rotate any secrets if it was ever committed)", display, display)
	}
	err := exec.CommandContext(ctx, "git", "-C", root, "check-ignore", "-q", "--", rel).Run()
	if err == nil {
		return ""
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return fmt.Sprintf("source file %s is not ignored by Git; remove it or add it to .gitignore before committing", display)
	}
	return ""
}
