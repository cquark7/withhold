// Package runner executes commands in a controlled, clean-room environment.
//
// Security invariants:
//   - Child environments start empty and include only an OS-specific safe base
//     allowlist, explicit PassEnv names, and resolved contract/shared variables.
//   - Commands execute directly via os/exec without invoking a shell.
//   - File-backed secrets materialize inside 0700 per-run directories with 0600
//     (or current-user DACL) files and are zero-overwritten before removal on
//     exit or signal.
//   - Live secret values are stream-scrubbed from child stdout/stderr across
//     literal and encoded variants unless explicitly disabled.
package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Options describes the clean-room environment and process invocation settings.
type Options struct {
	Profile          string            // e.g. "test"
	Mode             string            // e.g. "fake" or "live"
	WorkDir          string            // optional working directory
	Vars             map[string]string // resolved contract vars to inject
	PassEnv          []string          // optional explicit parent env var names to pass through
	BaseEnv          []string          // optional override for parent os.Environ() (defaults to os.Environ())
	Stdin            io.Reader
	Stdout           io.Writer
	Stderr           io.Writer
	FileVars         map[string]FileVar // varName -> ephemeral 0600 file materialized inside runDir/<varName>/<filename>
	TempRoot         string             // optional parent dir for ephemeral run dirs (defaults to os.TempDir())
	ScrubSecrets     []ScrubSecret      // optional secret values to redact in child stdout/stderr (best-effort)
	DisableRedaction bool               // opt-out: pass stdout/stderr directly without scrubbing
}

// Result reports the child process exit status.
type Result struct {
	ExitCode int
}

var unixBaseVars = []string{
	"PATH",
	"HOME",
	"USER",
	"LOGNAME",
	"SHELL",
	"TERM",
	"TERM_PROGRAM",
	"TERM_PROGRAM_VERSION",
	"COLORTERM",
	"NO_COLOR",
	"FORCE_COLOR",
	"CLICOLOR",
	"CLICOLOR_FORCE",
	"TMPDIR",
	"LANG",
	"LC_ALL",
	"LC_CTYPE",
	"TZ",
	"XDG_CACHE_HOME",
	"XDG_CONFIG_HOME",
	"XDG_DATA_HOME",
	"XDG_STATE_HOME",
	"GOPATH",
	"GOMODCACHE",
	"GOCACHE",
	"GOROOT",
	"GOTOOLCHAIN",
	"CARGO_HOME",
	"RUSTUP_HOME",
	"VIRTUAL_ENV",
	"PYENV_ROOT",
	"CONDA_PREFIX",
	"UV_CACHE_DIR",
	"NVM_DIR",
	"FNM_DIR",
	"VOLTA_HOME",
	"PNPM_HOME",
	"BUN_INSTALL",
	"JAVA_HOME",
	"RBENV_ROOT",
	"ASDF_DATA_DIR",
	"MISE_DATA_DIR",
	"HOMEBREW_PREFIX",
	"NIX_PROFILES",
	"DOCKER_HOST",
	"CI",
	"GOBIN",
	"MISE_CONFIG_DIR",
	"MISE_CACHE_DIR",
	"MISE_STATE_DIR",
	"MISE_INSTALLS_DIR",
	"PNPM_CONFIG_HOME",
	"COREPACK_HOME",
	"FNM_MULTISHELL_PATH",
	"BUN_INSTALL_CACHE_DIR",
	"DENO_DIR",
	"HOMEBREW_CELLAR",
	"HOMEBREW_REPOSITORY",
	"HOMEBREW_CACHE",
	"DOCKER_CONFIG",
	"AWS_REQUEST_CHECKSUM_CALCULATION",
	"TMP",
	"TEMP",
}

var unixBasePrefixes = []string{
	"LC_",
	"XDG_",
}

var windowsBaseVars = []string{
	"PATH",
	"SYSTEMROOT",
	"COMSPEC",
	"TEMP",
	"TMP",
	"USERPROFILE",
	"HOMEDRIVE",
	"HOMEPATH",
	"PATHEXT",
	"WINDIR",
	"APPDATA",
	"LOCALAPPDATA",
	"PROGRAMFILES",
	"PROGRAMFILES(X86)",
	"FORCE_COLOR",
	"NO_COLOR",
	"TERM_PROGRAM",
	"TERM_PROGRAM_VERSION",
	"WT_SESSION",
	"GOPATH",
	"GOMODCACHE",
	"GOCACHE",
	"GOTOOLCHAIN",
	"VIRTUAL_ENV",
	"VOLTA_HOME",
	"PNPM_HOME",
	"BUN_INSTALL",
	"JAVA_HOME",
	"DOCKER_HOST",
	"CI",
	"USERNAME",
	"PSModulePath",
	"MSYSTEM",
	"SystemDrive",
	"ProgramData",
	"CommonProgramFiles",
	"CommonProgramFiles(x86)",
	"PROCESSOR_ARCHITECTURE",
	"OS",
	"GOROOT",
	"CARGO_HOME",
	"RUSTUP_HOME",
	"FNM_DIR",
	"MISE_DATA_DIR",
	"UV_CACHE_DIR",
	"GOBIN",
	"DENO_DIR",
	"DOCKER_CONFIG",
	"AWS_REQUEST_CHECKSUM_CALCULATION",
}

// AllowlistedBaseVars returns the OS-specific parent environment variables that
// may pass into a clean-room child process. Windows names match
// case-insensitively.
func AllowlistedBaseVars(goos string) []string {
	if strings.EqualFold(goos, "windows") {
		return append([]string(nil), windowsBaseVars...)
	}
	return append([]string(nil), unixBaseVars...)
}

// CleanEnv constructs a deterministic, sorted KEY=VALUE environment slice.
// It keeps only the OS-appropriate safe base allowlist plus explicit PassEnv
// names from the parent environment, then overlays WITHHOLD_PROFILE and
// WITHHOLD_MODE (when non-empty) and opts.Vars.
func CleanEnv(opts Options) ([]string, error) {
	return cleanEnv(opts, runtime.GOOS)
}

type envEntry struct {
	key   string
	value string
}

func cleanEnv(opts Options, goos string) ([]string, error) {
	windows := strings.EqualFold(goos, "windows")
	normalize := func(name string) string {
		if windows {
			return strings.ToUpper(name)
		}
		return name
	}

	base := opts.BaseEnv
	if base == nil {
		base = os.Environ()
	}
	parent := make(map[string]envEntry, len(base))
	for _, raw := range base {
		index := strings.IndexByte(raw, '=')
		// Skip malformed entries and Windows hidden "=C:=..." drive entries.
		if index <= 0 {
			continue
		}
		key, value := raw[:index], raw[index+1:]
		if strings.IndexByte(key, 0) >= 0 || strings.IndexByte(value, 0) >= 0 {
			continue
		}
		parent[normalize(key)] = envEntry{key: key, value: value}
	}

	result := make(map[string]envEntry)
	for _, name := range AllowlistedBaseVars(goos) {
		if entry, ok := parent[normalize(name)]; ok {
			result[normalize(name)] = envEntry{key: name, value: entry.value}
		}
	}
	if !windows {
		for norm, entry := range parent {
			for _, prefix := range unixBasePrefixes {
				if strings.HasPrefix(entry.key, prefix) && len(entry.key) > len(prefix) {
					result[norm] = entry
					break
				}
			}
		}
	}

	for _, name := range opts.PassEnv {
		if err := validateEnvName("pass-through environment variable", name); err != nil {
			return nil, err
		}
		if entry, ok := parent[normalize(name)]; ok {
			result[normalize(name)] = envEntry{key: name, value: entry.value}
		}
	}

	varKeys := make([]string, 0, len(opts.Vars))
	for key := range opts.Vars {
		varKeys = append(varKeys, key)
	}
	sort.Strings(varKeys)
	for _, key := range varKeys {
		if err := validateEnvName("environment variable", key); err != nil {
			return nil, err
		}
		value := opts.Vars[key]
		if strings.IndexByte(value, 0) >= 0 {
			return nil, fmt.Errorf("runner: environment variable %q value contains a NUL (0x00) byte", key)
		}
		result[normalize(key)] = envEntry{key: key, value: value}
	}

	metadata := []struct {
		key   string
		value string
	}{
		{key: "WITHHOLD_PROFILE", value: opts.Profile},
		{key: "WITHHOLD_MODE", value: opts.Mode},
	}
	for _, entry := range metadata {
		if entry.value == "" {
			continue
		}
		result[normalize(entry.key)] = envEntry{key: entry.key, value: entry.value}
	}

	entries := make([]string, 0, len(result))
	for _, entry := range result {
		entries = append(entries, entry.key+"="+entry.value)
	}
	sort.Strings(entries)
	return entries, nil
}

func validateEnvName(kind, name string) error {
	if name == "" {
		return fmt.Errorf("runner: %s name must not be empty", kind)
	}
	if strings.IndexByte(name, '=') >= 0 {
		return fmt.Errorf("runner: %s name %q contains '='", kind, name)
	}
	if strings.IndexByte(name, 0) >= 0 {
		return fmt.Errorf("runner: %s name %q contains NUL", kind, name)
	}
	return nil
}

// Run executes args[0] with args[1:] directly (never via a shell) using
// CleanEnv(opts). It forwards interrupt and termination signals to the child
// and returns the child's exact exit code. A command that fails to start
// returns exit code 127 and an error.
func Run(ctx context.Context, args []string, opts Options) (Result, error) {
	if len(args) == 0 || args[0] == "" {
		return Result{ExitCode: 2}, errors.New("runner: command must not be empty")
	}
	if len(opts.FileVars) > 0 {
		runDir, vars, err := materializeFileVars(opts.FileVars, opts.Vars, opts.TempRoot)
		if err != nil {
			return Result{ExitCode: 2}, err
		}
		defer wipeEphemeralDir(runDir)
		opts.Vars = vars
	}
	env, err := CleanEnv(opts)
	if err != nil {
		return Result{ExitCode: 2}, err
	}

	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	var scrubber *outputScrubber
	if !opts.DisableRedaction {
		scrubber = newOutputScrubber(opts.ScrubSecrets)
	}

	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = env
	cmd.Dir = opts.WorkDir
	cmd.Stdin = stdin
	cmd.WaitDelay = 500 * time.Millisecond

	var pipes sync.WaitGroup
	var outW, errW *io.PipeWriter
	var outReader, errReader *io.PipeReader
	if scrubber != nil {
		outReader, outW = io.Pipe()
		errReader, errW = io.Pipe()
		cmd.Stdout = outW
		cmd.Stderr = errW
		stopOut := context.AfterFunc(ctx, func() { _ = outReader.Close() })
		stopErr := context.AfterFunc(ctx, func() { _ = errReader.Close() })
		defer stopOut()
		defer stopErr()
	} else {
		cmd.Stdout = stdout
		cmd.Stderr = stderr
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, forwardedSignals()...)
	if err := cmd.Start(); err != nil {
		signal.Stop(signals)
		if scrubber != nil {
			_ = outReader.Close()
			_ = outW.Close()
			_ = errReader.Close()
			_ = errW.Close()
		}
		return Result{ExitCode: 127}, fmt.Errorf("runner: start %q: %w", args[0], err)
	}

	if scrubber != nil {
		pipes.Add(2)
		go func() {
			defer pipes.Done()
			defer outReader.Close()
			scrubber.scrub(ctx, outReader, stdout)
		}()
		go func() {
			defer pipes.Done()
			defer errReader.Close()
			scrubber.scrub(ctx, errReader, stderr)
		}()
	}

	waitDone := make(chan struct{})
	forwardDone := make(chan struct{})
	go func() {
		defer close(forwardDone)
		for {
			select {
			case sig := <-signals:
				if cmd.Process != nil {
					_ = cmd.Process.Signal(sig)
				}
			case <-waitDone:
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	signal.Stop(signals)
	close(waitDone)
	<-forwardDone
	if scrubber != nil {
		_ = outW.Close()
		_ = errW.Close()
		pipes.Wait()
	}

	if waitErr == nil || errors.Is(waitErr, exec.ErrWaitDelay) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Result{ExitCode: 1}, fmt.Errorf("runner: %q: %w", args[0], ctxErr)
		}
		return Result{ExitCode: 0}, nil
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		code := processExitCode(exitErr)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Result{ExitCode: code}, fmt.Errorf("runner: %q: %w", args[0], ctxErr)
		}
		return Result{ExitCode: code}, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return Result{ExitCode: 1}, fmt.Errorf("runner: %q: %w", args[0], ctxErr)
	}
	return Result{ExitCode: 1}, fmt.Errorf("runner: wait for %q: %w", args[0], waitErr)
}
