package runner

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func parseEnv(t *testing.T, env []string) map[string]string {
	t.Helper()
	if !sort.StringsAreSorted(env) {
		t.Fatalf("environment is not sorted: %v", env)
	}
	values := make(map[string]string, len(env))
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			t.Fatalf("malformed environment entry %q", entry)
		}
		if _, exists := values[key]; exists {
			t.Fatalf("duplicate environment key %q", key)
		}
		values[key] = value
	}
	return values
}

func parseEnvOutput(t *testing.T, output string) map[string]string {
	t.Helper()
	var lines []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		t.Fatal("helper process produced no environment")
	}
	return parseEnv(t, lines)
}

func assertAbsent(t *testing.T, values map[string]string, keys ...string) {
	t.Helper()
	for _, key := range keys {
		if value, ok := values[key]; ok {
			t.Fatalf("unexpected environment variable %q=%q", key, value)
		}
	}
}

func testHelperBinary() string {
	exe, err := os.Executable()
	if err != nil {
		return os.Args[0]
	}
	return exe
}

func helperArgs() []string {
	return []string{testHelperBinary(), "-test.run=^TestHelperProcess$"}
}

func helperVars(mode string, extra map[string]string) map[string]string {
	vars := map[string]string{
		"GO_WANT_HELPER_PROCESS": "1",
		"HELPER_MODE":            mode,
		"HELPER_EXIT_CODE":       "0",
	}
	for key, value := range extra {
		vars[key] = value
	}
	return vars
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	switch os.Getenv("HELPER_MODE") {
	case "dump-env":
		env := os.Environ()
		sort.Strings(env)
		for _, entry := range env {
			fmt.Fprintln(os.Stdout, entry)
		}
		exitHelper()
	case "exit":
		exitHelper()
	case "sleep":
		fmt.Fprintln(os.Stdout, "ready")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "workdir":
		wd, err := os.Getwd()
		if err != nil {
			os.Exit(125)
		}
		fmt.Fprintln(os.Stdout, wd)
		os.Exit(0)
	case "stdout-is-regular":
		fi, err := os.Stdout.Stat()
		if err != nil {
			os.Exit(125)
		}
		fmt.Fprintf(os.Stdout, "regular=%v\n", fi.Mode().IsRegular())
		os.Exit(0)
	case "forward":
		result, err := Run(context.Background(), helperArgs(), Options{
			Vars:   helperVars("sleep", nil),
			Stdout: os.Stdout,
			Stderr: os.Stderr,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(125)
		}
		os.Exit(result.ExitCode)
	default:
		fmt.Fprintln(os.Stderr, "unknown helper mode")
		os.Exit(125)
	}
}

func exitHelper() {
	code, err := strconv.Atoi(os.Getenv("HELPER_EXIT_CODE"))
	if err != nil {
		code = 125
	}
	os.Exit(code)
}

func TestCleanEnvStripsAmbientSecrets(t *testing.T) {
	t.Parallel()
	base := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/home/tester",
		"TMPDIR=/tmp/private",
		"TERM=xterm-256color",
		"LANG=en_US.UTF-8",
		"CUSTOM_FLAG=enabled",
		"UNRELATED=drop-me",
		"OPENAI_API_KEY=sk-secret-parent",
		"AWS_SECRET_ACCESS_KEY=aws-secret-parent",
		"STRIPE_API_KEY=sk_live_secret_parent",
		"GITHUB_TOKEN=ghp_secret_parent",
		"DATABASE_URL=postgres://user:password@host/db",
	}
	opts := Options{
		Profile: "test",
		Mode:    "fake",
		BaseEnv: base,
		PassEnv: []string{"CUSTOM_FLAG", "MISSING_FLAG"},
		Vars: map[string]string{
			"APP_STAGE":      "test",
			"STRIPE_API_KEY": "sk_test_withhold_synthetic_123",
		},
	}
	env, err := cleanEnv(opts, "linux")
	if err != nil {
		t.Fatalf("CleanEnv() error = %v", err)
	}
	values := parseEnv(t, env)
	assertAbsent(t, values,
		"OPENAI_API_KEY",
		"AWS_SECRET_ACCESS_KEY",
		"GITHUB_TOKEN",
		"DATABASE_URL",
		"UNRELATED",
		"MISSING_FLAG",
	)
	// The synthetic STRIPE_API_KEY overlay above replaces the ambient value.
	if got := values["STRIPE_API_KEY"]; got != "sk_test_withhold_synthetic_123" {
		t.Fatalf("STRIPE_API_KEY = %q, want synthetic value", got)
	}
	want := map[string]string{
		"PATH":             "/usr/bin:/bin",
		"HOME":             "/home/tester",
		"TMPDIR":           "/tmp/private",
		"TERM":             "xterm-256color",
		"LANG":             "en_US.UTF-8",
		"CUSTOM_FLAG":      "enabled",
		"APP_STAGE":        "test",
		"WITHHOLD_PROFILE": "test",
		"WITHHOLD_MODE":    "fake",
	}
	for key, value := range want {
		if got := values[key]; got != value {
			t.Fatalf("%s = %q, want %q", key, got, value)
		}
	}
	for _, value := range values {
		for _, secret := range []string{"sk-secret-parent", "aws-secret-parent", "sk_live_secret_parent", "ghp_secret_parent", "password@host"} {
			if strings.Contains(value, secret) {
				t.Fatalf("secret value %q leaked into environment", secret)
			}
		}
	}

	again, err := cleanEnv(opts, "linux")
	if err != nil {
		t.Fatalf("CleanEnv() second call error = %v", err)
	}
	if strings.Join(again, "\n") != strings.Join(env, "\n") {
		t.Fatalf("CleanEnv() is not deterministic:\nfirst: %v\nsecond: %v", env, again)
	}
}

func TestCleanEnvDefaultsToProcessEnvironment(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-secret-parent")
	t.Setenv("WITHHOLD_TEST_PASSTHROUGH", "visible")
	t.Setenv("WITHHOLD_TEST_DROPPED", "hidden")

	env, err := CleanEnv(Options{PassEnv: []string{"WITHHOLD_TEST_PASSTHROUGH"}})
	if err != nil {
		t.Fatalf("CleanEnv() error = %v", err)
	}
	values := parseEnv(t, env)
	assertAbsent(t, values, "OPENAI_API_KEY", "WITHHOLD_TEST_DROPPED")
	if got := values["WITHHOLD_TEST_PASSTHROUGH"]; got != "visible" {
		t.Fatalf("WITHHOLD_TEST_PASSTHROUGH = %q, want visible", got)
	}
}

func TestCleanEnvValidation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts Options
	}{
		{name: "empty var key", opts: Options{BaseEnv: []string{}, Vars: map[string]string{"": "value"}}},
		{name: "var key with equals", opts: Options{BaseEnv: []string{}, Vars: map[string]string{"A=B": "value"}}},
		{name: "var key with NUL", opts: Options{BaseEnv: []string{}, Vars: map[string]string{"A\x00B": "value"}}},
		{name: "var value with NUL", opts: Options{BaseEnv: []string{}, Vars: map[string]string{"SECRET_TOKEN": "synthetic\x00value"}}},
		{name: "empty pass env", opts: Options{BaseEnv: []string{}, PassEnv: []string{""}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			env, err := CleanEnv(test.opts)
			if err == nil {
				t.Fatalf("CleanEnv() = %v, want error", env)
			}
			if env != nil {
				t.Fatalf("CleanEnv() returned %v alongside error", env)
			}
			if test.name == "var value with NUL" {
				if !strings.Contains(err.Error(), `"SECRET_TOKEN"`) {
					t.Fatalf("error does not name offending variable: %v", err)
				}
				if strings.Contains(err.Error(), "synthetic") {
					t.Fatalf("error echoed value: %v", err)
				}
			}
		})
	}
}

func TestCleanEnvOmitsEmptyMetadata(t *testing.T) {
	t.Parallel()
	env, err := CleanEnv(Options{BaseEnv: []string{}})
	if err != nil {
		t.Fatalf("CleanEnv() error = %v", err)
	}
	if len(env) != 0 {
		t.Fatalf("CleanEnv() = %v, want empty environment", env)
	}
}

func TestAllowlistedBaseVars(t *testing.T) {
	t.Parallel()
	unix := AllowlistedBaseVars("darwin")
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "XDG_CONFIG_HOME", "GOPATH", "GOTOOLCHAIN", "CARGO_HOME", "CI"} {
		if !slices.Contains(unix, key) {
			t.Fatalf("unix allowlist missing %q: %v", key, unix)
		}
	}
	unixNew := []string{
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
	for _, key := range unixNew {
		if !slices.Contains(unix, key) {
			t.Fatalf("unix allowlist missing %q: %v", key, unix)
		}
	}
	for _, goos := range []string{"darwin", "linux"} {
		for _, key := range unixNew {
			if !slices.Contains(AllowlistedBaseVars(goos), key) {
				t.Fatalf("%s allowlist missing %q", goos, key)
			}
		}
	}
	for _, key := range []string{"OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "GOENV", "GOPROXY", "GOSUMDB"} {
		if slices.Contains(unix, key) {
			t.Fatalf("unix allowlist includes unsafe or credential variable %q: %v", key, unix)
		}
	}
	if len(unix) != len(slices.Compact(slices.Clone(unix))) {
		t.Fatalf("unix allowlist has duplicates: %v", unix)
	}

	windows := AllowlistedBaseVars("windows")
	for _, key := range []string{"PATH", "SYSTEMROOT", "TEMP", "USERPROFILE", "PROGRAMFILES(X86)", "GOTOOLCHAIN", "CI"} {
		if !slices.Contains(windows, key) {
			t.Fatalf("windows allowlist missing %q: %v", key, windows)
		}
	}
	windowsNew := []string{
		"USERNAME",
		"PSModulePath",
		"MSYSTEM",
		"TERM_PROGRAM",
		"TERM_PROGRAM_VERSION",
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
	for _, key := range windowsNew {
		if !slices.Contains(windows, key) {
			t.Fatalf("windows allowlist missing %q: %v", key, windows)
		}
	}
	for _, key := range []string{"HOME", "OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "GOENV", "GOPROXY", "GOSUMDB"} {
		if slices.Contains(windows, key) {
			t.Fatalf("windows allowlist includes non-Windows, unsafe, or credential variable %q: %v", key, windows)
		}
	}
	if len(windows) != len(slices.Compact(slices.Clone(windows))) {
		t.Fatalf("windows allowlist has duplicates: %v", windows)
	}
}

func TestCleanEnvToolchainAndPrefixAllowlist(t *testing.T) {
	t.Parallel()
	base := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/home/dev",
		"LC_TIME=en_GB.UTF-8",
		"XDG_RUNTIME_DIR=/run/user/1000",
		"VIRTUAL_ENV=/home/dev/proj/.venv",
		"GOTOOLCHAIN=local",
		"DOCKER_HOST=unix:///var/run/docker.sock",
		"FORCE_COLOR=1",
		"SSH_AUTH_SOCK=/tmp/ssh-agent.sock",
		"KUBECONFIG=/home/dev/.kube/config",
		"GOOGLE_APPLICATION_CREDENTIALS=/home/dev/gcp.json",
		"AWS_PROFILE=prod",
	}
	env, err := cleanEnv(Options{BaseEnv: base}, "linux")
	if err != nil {
		t.Fatalf("CleanEnv: %v", err)
	}
	values := parseEnv(t, env)
	for _, want := range []string{"LC_TIME", "XDG_RUNTIME_DIR", "VIRTUAL_ENV", "GOTOOLCHAIN", "DOCKER_HOST", "FORCE_COLOR"} {
		if _, ok := values[want]; !ok {
			t.Fatalf("expected safe toolchain/prefix var %q in clean env: %v", want, values)
		}
	}
	assertAbsent(t, values, "SSH_AUTH_SOCK", "KUBECONFIG", "GOOGLE_APPLICATION_CREDENTIALS", "AWS_PROFILE")
}

func TestCleanEnvUnixExpandedAllowlist(t *testing.T) {
	t.Parallel()
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			base := []string{
				"PATH=/usr/bin:/bin",
				"GOBIN=/home/dev/go/bin",
				"MISE_CONFIG_DIR=/home/dev/.config/mise",
				"MISE_CACHE_DIR=/home/dev/.cache/mise",
				"MISE_STATE_DIR=/home/dev/.local/state/mise",
				"MISE_INSTALLS_DIR=/home/dev/.local/share/mise/installs",
				"PNPM_CONFIG_HOME=/home/dev/.config/pnpm",
				"COREPACK_HOME=/home/dev/.cache/node/corepack",
				"FNM_MULTISHELL_PATH=/tmp/fnm_multishells/123",
				"BUN_INSTALL_CACHE_DIR=/home/dev/.bun/install/cache",
				"DENO_DIR=/home/dev/.cache/deno",
				"HOMEBREW_CELLAR=/opt/homebrew/Cellar",
				"HOMEBREW_REPOSITORY=/opt/homebrew",
				"HOMEBREW_CACHE=/home/dev/Library/Caches/Homebrew",
				"DOCKER_CONFIG=/home/dev/.docker",
				"TMP=/tmp",
				"TEMP=/tmp",
				"GOENV=/home/dev/.config/go/env",
				"GOPROXY=https://proxy.golang.org",
				"GOSUMDB=sum.golang.org",
				"OPENAI_API_KEY=sk-secret-parent",
				"AWS_SECRET_ACCESS_KEY=aws-secret-parent",
			}
			env, err := cleanEnv(Options{BaseEnv: base}, goos)
			if err != nil {
				t.Fatalf("cleanEnv() error = %v", err)
			}
			values := parseEnv(t, env)
			want := map[string]string{
				"GOBIN":                 "/home/dev/go/bin",
				"MISE_CONFIG_DIR":       "/home/dev/.config/mise",
				"MISE_CACHE_DIR":        "/home/dev/.cache/mise",
				"MISE_STATE_DIR":        "/home/dev/.local/state/mise",
				"MISE_INSTALLS_DIR":     "/home/dev/.local/share/mise/installs",
				"PNPM_CONFIG_HOME":      "/home/dev/.config/pnpm",
				"COREPACK_HOME":         "/home/dev/.cache/node/corepack",
				"FNM_MULTISHELL_PATH":   "/tmp/fnm_multishells/123",
				"BUN_INSTALL_CACHE_DIR": "/home/dev/.bun/install/cache",
				"DENO_DIR":              "/home/dev/.cache/deno",
				"HOMEBREW_CELLAR":       "/opt/homebrew/Cellar",
				"HOMEBREW_REPOSITORY":   "/opt/homebrew",
				"HOMEBREW_CACHE":        "/home/dev/Library/Caches/Homebrew",
				"DOCKER_CONFIG":         "/home/dev/.docker",
				"TMP":                   "/tmp",
				"TEMP":                  "/tmp",
			}
			for key, value := range want {
				if got := values[key]; got != value {
					t.Fatalf("%s = %q, want %q (env=%v)", key, got, value, env)
				}
			}
			assertAbsent(t, values, "OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "GOENV", "GOPROXY", "GOSUMDB")
		})
	}
}

func TestCleanEnvWindowsAllowlistIsCaseInsensitive(t *testing.T) {
	t.Parallel()
	base := []string{
		"Path=C:\\Windows\\System32",
		"SystemRoot=C:\\Windows",
		"USERPROFILE=C:\\Users\\tester",
		"Temp=C:\\Temp",
		"username=tester",
		"psmodulepath=C:\\Program Files\\PowerShell\\Modules",
		"msystem=MINGW64",
		"systemdrive=C:",
		"programdata=C:\\ProgramData",
		"commonprogramfiles=C:\\Program Files\\Common Files",
		"commonprogramfiles(x86)=C:\\Program Files (x86)\\Common Files",
		"processor_architecture=AMD64",
		"os=Windows_NT",
		"GOROOT=C:\\Go",
		"cargo_home=C:\\Users\\tester\\.cargo",
		"rustup_home=C:\\Users\\tester\\.rustup",
		"fnm_dir=C:\\Users\\tester\\.fnm",
		"mise_data_dir=C:\\Users\\tester\\AppData\\Local\\mise",
		"uv_cache_dir=C:\\Users\\tester\\AppData\\Local\\uv\\cache",
		"gobin=C:\\Users\\tester\\go\\bin",
		"deno_dir=C:\\Users\\tester\\AppData\\Local\\deno",
		"docker_config=C:\\Users\\tester\\.docker",
		"GOENV=C:\\Users\\tester\\AppData\\Roaming\\go\\env",
		"GOPROXY=https://proxy.golang.org",
		"GOSUMDB=sum.golang.org",
		"openai_api_key=sk-secret-parent",
		"AWS_SECRET_ACCESS_KEY=aws-secret-parent",
		"custom_token=allowed-by-pass",
		"Stray=drop-me",
	}
	env, err := cleanEnv(Options{
		Profile: "test",
		BaseEnv: base,
		PassEnv: []string{"CUSTOM_TOKEN"},
		Vars:    map[string]string{"app_stage": "test"},
	}, "windows")
	if err != nil {
		t.Fatalf("cleanEnv() error = %v", err)
	}
	values := parseEnv(t, env)
	want := map[string]string{
		"PATH":                    "C:\\Windows\\System32",
		"SYSTEMROOT":              "C:\\Windows",
		"USERPROFILE":             "C:\\Users\\tester",
		"TEMP":                    "C:\\Temp",
		"USERNAME":                "tester",
		"PSModulePath":            "C:\\Program Files\\PowerShell\\Modules",
		"MSYSTEM":                 "MINGW64",
		"SystemDrive":             "C:",
		"ProgramData":             "C:\\ProgramData",
		"CommonProgramFiles":      "C:\\Program Files\\Common Files",
		"CommonProgramFiles(x86)": "C:\\Program Files (x86)\\Common Files",
		"PROCESSOR_ARCHITECTURE":  "AMD64",
		"OS":                      "Windows_NT",
		"GOROOT":                  "C:\\Go",
		"CARGO_HOME":              "C:\\Users\\tester\\.cargo",
		"RUSTUP_HOME":             "C:\\Users\\tester\\.rustup",
		"FNM_DIR":                 "C:\\Users\\tester\\.fnm",
		"MISE_DATA_DIR":           "C:\\Users\\tester\\AppData\\Local\\mise",
		"UV_CACHE_DIR":            "C:\\Users\\tester\\AppData\\Local\\uv\\cache",
		"GOBIN":                   "C:\\Users\\tester\\go\\bin",
		"DENO_DIR":                "C:\\Users\\tester\\AppData\\Local\\deno",
		"DOCKER_CONFIG":           "C:\\Users\\tester\\.docker",
		"CUSTOM_TOKEN":            "allowed-by-pass",
		"app_stage":               "test",
		"WITHHOLD_PROFILE":        "test",
	}
	for key, value := range want {
		if got := values[key]; got != value {
			t.Fatalf("%s = %q, want %q (env=%v)", key, got, value, env)
		}
	}
	assertAbsent(t, values,
		"openai_api_key", "OPENAI_API_KEY",
		"AWS_SECRET_ACCESS_KEY", "aws_secret_access_key",
		"GOENV", "goenv",
		"GOPROXY", "goproxy",
		"GOSUMDB", "gosumdb",
		"Stray", "STRAY",
	)
}

func TestRunStripsAmbientSecretsAndInjectsVars(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-secret-parent")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-parent")
	t.Setenv("GITHUB_TOKEN", "ghp-secret-parent")
	t.Setenv("WITHHOLD_TEST_AMBIENT", "drop-me")

	var stdout, stderr bytes.Buffer
	result, err := Run(context.Background(), helperArgs(), Options{
		Profile: "test",
		Mode:    "fake",
		Vars: helperVars("dump-env", map[string]string{
			"APP_STAGE":      "test",
			"STRIPE_API_KEY": "sk_test_withhold_synthetic_123",
		}),
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("Run() = %+v, %v; stderr=%q", result, err, stderr.String())
	}
	child := parseEnvOutput(t, stdout.String())
	assertAbsent(t, child,
		"OPENAI_API_KEY",
		"AWS_SECRET_ACCESS_KEY",
		"GITHUB_TOKEN",
		"WITHHOLD_TEST_AMBIENT",
	)
	want := map[string]string{
		"GO_WANT_HELPER_PROCESS": "1",
		"APP_STAGE":              "test",
		"STRIPE_API_KEY":         "sk_test_withhold_synthetic_123",
		"WITHHOLD_PROFILE":       "test",
		"WITHHOLD_MODE":          "fake",
	}
	for key, value := range want {
		if got := child[key]; got != value {
			t.Fatalf("child %s = %q, want %q", key, got, value)
		}
	}
	for key, value := range child {
		for _, secret := range []string{"sk-secret-parent", "aws-secret-parent", "ghp-secret-parent", "drop-me"} {
			if strings.Contains(value, secret) {
				t.Fatalf("ambient secret leaked into child %s=%q", key, value)
			}
		}
	}
}

func TestRunPreservesExitCodes(t *testing.T) {
	t.Parallel()
	for _, code := range []int{1, 42} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			result, err := Run(context.Background(), helperArgs(), Options{
				Vars: helperVars("exit", map[string]string{
					"HELPER_EXIT_CODE": strconv.Itoa(code),
				}),
				Stdout: io.Discard,
				Stderr: io.Discard,
			})
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}
			if result.ExitCode != code {
				t.Fatalf("ExitCode = %d, want %d", result.ExitCode, code)
			}
		})
	}
}

func TestRunSetsWorkDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var stdout bytes.Buffer
	result, err := Run(context.Background(), helperArgs(), Options{
		WorkDir: dir,
		Vars:    helperVars("workdir", nil),
		Stdout:  &stdout,
		Stderr:  io.Discard,
	})
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("Run() = %+v, %v", result, err)
	}
	got := strings.TrimSpace(stdout.String())
	want := dir
	if resolved, err := filepath.EvalSymlinks(want); err == nil {
		want = resolved
	}
	if resolved, err := filepath.EvalSymlinks(got); err == nil {
		got = resolved
	}
	if got != want {
		t.Fatalf("working directory = %q, want %q", got, want)
	}
}

func TestRunMissingExecutable(t *testing.T) {
	t.Parallel()
	result, err := Run(context.Background(), []string{filepath.Join(t.TempDir(), "withhold-missing-executable")}, Options{
		Stdout: io.Discard,
		Stderr: io.Discard,
	})
	if err == nil {
		t.Fatal("Run() error = nil, want start error")
	}
	if result.ExitCode != 127 {
		t.Fatalf("ExitCode = %d, want 127", result.ExitCode)
	}
}

func TestRunRejectsEmptyCommand(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{nil, {""}} {
		result, err := Run(context.Background(), args, Options{})
		if err == nil {
			t.Fatalf("Run(%v) error = nil, want error", args)
		}
		if result.ExitCode == 0 {
			t.Fatalf("Run(%v) ExitCode = 0, want non-zero", args)
		}
	}
}

func TestRunHonorsContextCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := newLockedBuffer()
	type outcome struct {
		result Result
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := Run(ctx, helperArgs(), Options{
			Vars:   helperVars("sleep", nil),
			Stdout: stdout,
			Stderr: io.Discard,
		})
		done <- outcome{result: result, err: err}
	}()

	select {
	case <-stdout.ready:
	case <-time.After(15 * time.Second):
		t.Fatal("helper process did not start")
	}
	cancel()

	select {
	case out := <-done:
		if out.err == nil {
			t.Fatalf("Run() error = nil after cancellation, result=%+v", out.result)
		}
		if out.result.ExitCode == 0 {
			t.Fatalf("Run() ExitCode = 0 after cancellation")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not return after context cancellation")
	}
}

func TestCleanEnvPassesInteractiveTerminalMetadata(t *testing.T) {
	t.Parallel()
	unixEnv, err := cleanEnv(Options{
		BaseEnv: []string{
			"PATH=/usr/bin",
			"TERM=xterm-256color",
			"TERM_PROGRAM=ghostty",
			"TERM_PROGRAM_VERSION=1.1.0",
			"UNRELATED_SECRET=nope",
		},
	}, "darwin")
	if err != nil {
		t.Fatalf("cleanEnv unix: %v", err)
	}
	u := parseEnv(t, unixEnv)
	if u["TERM_PROGRAM"] != "ghostty" || u["TERM_PROGRAM_VERSION"] != "1.1.0" {
		t.Fatalf("missing TERM_PROGRAM metadata: %+v", u)
	}
	assertAbsent(t, u, "UNRELATED_SECRET")

	winEnv, err := cleanEnv(Options{
		BaseEnv: []string{
			"PATH=C:\\Windows\\System32",
			"TERM_PROGRAM=ghostty",
			"TERM_PROGRAM_VERSION=1.1.0",
			"WT_SESSION=abc-123",
			"UNRELATED_SECRET=nope",
		},
	}, "windows")
	if err != nil {
		t.Fatalf("cleanEnv windows: %v", err)
	}
	w := parseEnv(t, winEnv)
	if w["WT_SESSION"] != "abc-123" || w["TERM_PROGRAM"] != "ghostty" || w["TERM_PROGRAM_VERSION"] != "1.1.0" {
		t.Fatalf("missing Windows terminal metadata: %+v", w)
	}
	assertAbsent(t, w, "UNRELATED_SECRET")
}

func TestRunDirectStdoutPassThroughWhenNoScrubSecrets(t *testing.T) {
	t.Parallel()
	// With zero ScrubSecrets (e.g. proxy-only runs), runner must pass Stdout
	// directly without an io.Pipe wrapper so TUI harnesses keep their TTY fd.
	f, err := os.CreateTemp(t.TempDir(), "stdout-*")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), helperArgs(), Options{
		Vars:   helperVars("stdout-is-regular", nil),
		Stdout: f,
		Stderr: io.Discard,
	})
	_ = f.Close()
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Run() direct pass-through: res=%+v err=%v", res, err)
	}
	data, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != "regular=true" {
		t.Fatalf("expected direct stdout fd (regular=true), got %q", strings.TrimSpace(string(data)))
	}

	// With non-empty ScrubSecrets (direct secret injection), runner must still
	// interpose its streaming pipe scrubber.
	f2, err := os.CreateTemp(t.TempDir(), "stdout-scrub-*")
	if err != nil {
		t.Fatal(err)
	}
	res, err = Run(context.Background(), helperArgs(), Options{
		Vars:         helperVars("stdout-is-regular", nil),
		ScrubSecrets: []ScrubSecret{{Name: "DB_PASS", Value: "synthetic_direct_secret_12345"}},
		Stdout:       f2,
		Stderr:       io.Discard,
	})
	_ = f2.Close()
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Run() scrubbed: res=%+v err=%v", res, err)
	}
	data2, err := os.ReadFile(f2.Name())
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data2)) != "regular=false" {
		t.Fatalf("expected piped stdout fd when scrubbing (regular=false), got %q", strings.TrimSpace(string(data2)))
	}
}
