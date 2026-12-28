package runner

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/policy"
)

// EphemeralDirPrefix identifies private run directories created for file-backed
// secret variables.
const EphemeralDirPrefix = "withhold-run-"

// FileVar describes one file-backed secret to materialize as an ephemeral 0600
// file inside the per-run private directory.
type FileVar struct {
	Filename string // optional basename (defaults to the env var name)
	Content  []byte
}

func validateFileVarName(name string) error {
	if err := validateEnvName("file environment variable", name); err != nil {
		return err
	}
	if strings.ContainsAny(name, `/\:`) {
		return fmt.Errorf("runner: file environment variable name %q contains a path separator", name)
	}
	if strings.Contains(name, "..") || name == "." {
		return fmt.Errorf("runner: file environment variable name %q contains '..'", name)
	}
	return nil
}

func validateCredentialFilename(filename string) error {
	if !policy.ValidCredentialFilename(filename) {
		return fmt.Errorf("runner: credential filename %q must be a plain basename (1-128 bytes) without path separators, '..', whitespace, or control characters", filename)
	}
	return nil
}

// materializeFileVars creates a private per-run directory containing one
// per-variable 0700 subdirectory and one 0600 (or current-user DACL) file per
// FileVars entry, returning the run directory plus a copy of baseVars with each
// var mapped to its file path.
func materializeFileVars(fileVars map[string]FileVar, baseVars map[string]string, tempRoot string) (string, map[string]string, error) {
	names := make([]string, 0, len(fileVars))
	for name, fv := range fileVars {
		if err := validateFileVarName(name); err != nil {
			return "", nil, err
		}
		if fv.Filename != "" {
			if err := validateCredentialFilename(fv.Filename); err != nil {
				return "", nil, err
			}
		}
		names = append(names, name)
	}
	sort.Strings(names)

	if tempRoot == "" {
		tempRoot = os.TempDir()
	}
	runDir, err := os.MkdirTemp(tempRoot, EphemeralDirPrefix)
	if err != nil {
		return "", nil, fmt.Errorf("runner: create ephemeral run directory: %w", err)
	}
	if absDir, absErr := filepath.Abs(runDir); absErr == nil {
		runDir = absDir
	}
	if err := os.Chmod(runDir, 0700); err != nil {
		_ = os.RemoveAll(runDir)
		return "", nil, fmt.Errorf("runner: restrict ephemeral run directory: %w", err)
	}

	vars := make(map[string]string, len(baseVars)+len(fileVars))
	for key, value := range baseVars {
		vars[key] = value
	}
	for _, name := range names {
		fv := fileVars[name]
		filename := fv.Filename
		if filename == "" {
			filename = name
		}
		varDir := filepath.Join(runDir, name)
		if err := os.Mkdir(varDir, 0700); err != nil {
			wipeEphemeralDir(runDir)
			return "", nil, fmt.Errorf("runner: create ephemeral credential directory for %s: %w", name, err)
		}
		if err := os.Chmod(varDir, 0700); err != nil {
			wipeEphemeralDir(runDir)
			return "", nil, fmt.Errorf("runner: restrict ephemeral credential directory for %s: %w", name, err)
		}
		path := filepath.Join(varDir, filename)
		if err := localstate.Write(path, fv.Content, true); err != nil {
			wipeEphemeralDir(runDir)
			return "", nil, fmt.Errorf("runner: write ephemeral credential file for %s: %w", name, err)
		}
		vars[name] = path
	}
	return runDir, vars, nil
}

// wipeEphemeralDir zero-overwrites every regular file in dir, removes the files,
// and finally removes dir itself. Cleanup is best-effort and never panics.
func wipeEphemeralDir(dir string) {
	if dir == "" {
		return
	}
	_ = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr == nil && info.Mode().IsRegular() {
			_ = localstate.ZeroFile(path)
		}
		_ = os.Remove(path)
		return nil
	})
	_ = os.RemoveAll(dir)
}

// FindOrphanedRunDirs returns sorted paths of ephemeral run directories under
// tempRoot whose modification time is older than olderThan. An empty tempRoot
// defaults to os.TempDir().
func FindOrphanedRunDirs(tempRoot string, olderThan time.Duration) ([]string, error) {
	return FindOrphanedTempDirs(tempRoot, olderThan, EphemeralDirPrefix)
}

// FindOrphanedTempDirs returns sorted stale directories under tempRoot whose
// names start with any of prefixes.
func FindOrphanedTempDirs(tempRoot string, olderThan time.Duration, prefixes ...string) ([]string, error) {
	if tempRoot == "" {
		tempRoot = os.TempDir()
	}
	entries, err := os.ReadDir(tempRoot)
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().Add(-olderThan)
	var dirs []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		matched := false
		for _, prefix := range prefixes {
			if prefix != "" && strings.HasPrefix(entry.Name(), prefix) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			dirs = append(dirs, filepath.Join(tempRoot, entry.Name()))
		}
	}
	sort.Strings(dirs)
	return dirs, nil
}
