package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/config"
)

var binaryPath string

func TestMain(m *testing.M) {
	if isHelperProcess() {
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "withhold-cli-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binaryName := "withhold"
	if runtime.GOOS == "windows" {
		binaryName += ".exe"
	}
	binaryPath = filepath.Join(dir, binaryName)
	build := exec.Command("go", "build", "-o", binaryPath, ".")
	if output, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %v\n%s", err, output)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func mapGetenv(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestDisplayVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, releaseVersion string
		info                 *debug.BuildInfo
		want                 string
	}{
		{"module version", "dev", &debug.BuildInfo{Main: debug.Module{Version: "v1.2.3"}}, "v1.2.3"},
		{"pseudo-version", "dev", &debug.BuildInfo{Main: debug.Module{Version: "v0.0.0-20260101000000-123456789abc"}}, "v0.0.0-20260101000000-123456789abc"},
		{"release takes precedence", "v2.0.0", &debug.BuildInfo{Main: debug.Module{Version: "v1.2.3"}}, "v2.0.0"},
		{"local build", "dev", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, "dev"},
		{"empty metadata", "dev", &debug.BuildInfo{}, "dev"},
		{"missing metadata", "dev", nil, "dev"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := displayVersion(tc.releaseVersion, tc.info); got != tc.want {
				t.Errorf("displayVersion() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseArgs(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name       string
		args       []string
		paths      []string
		confidence string
		noDefaults bool
		exclude    stringList
		help       bool
		bad        bool
		badText    string
	}{
		{name: "interspersed", args: []string{"src", "--confidence", "low", "config"}, paths: []string{"src", "config"}, confidence: "low"},
		{name: "bool flag", args: []string{"src", "--no-default-excludes", "config"}, paths: []string{"src", "config"}, noDefaults: true},
		{name: "bool inline false", args: []string{"src", "--no-default-excludes=false"}, paths: []string{"src"}},
		{name: "confidence value", args: []string{"src", "--confidence", "medium", "config"}, paths: []string{"src", "config"}, confidence: "medium"},
		{name: "confidence inline", args: []string{"src", "--confidence=high"}, paths: []string{"src"}, confidence: "high"},
		{name: "help is a value", args: []string{"--exclude", "--help", "--confidence=high"}, exclude: stringList{"--help"}, confidence: "high"},
		{name: "separator", args: []string{"--", "--help", "-"}, paths: []string{"--help", "-"}},
		{name: "help", args: []string{"src", "--help"}, help: true},
		{name: "missing confidence value", args: []string{"--confidence"}, bad: true},
		{name: "invalid bool value", args: []string{"--staged=invalid-private-value"}, bad: true, badText: "invalid-private-value"},
		{name: "unknown flag", args: []string{"--bogus"}, bad: true},
		{name: "repeated excludes", args: []string{"src", "--exclude", "a", "--exclude", "b"}, paths: []string{"src"}, exclude: stringList{"a", "b"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var o scanOptions
			f := newScanFlagSet(&o)
			paths, showHelp, err := parseArgs(f, test.args)
			if test.bad {
				if err == nil {
					t.Fatal("expected an error")
				}
				if test.badText != "" && strings.Contains(err.Error(), test.badText) {
					t.Fatalf("error leaked option value: %v", err)
				}
				return
			}
			if err != nil || showHelp != test.help {
				t.Fatalf("help=%v error=%v", showHelp, err)
			}
			if test.help {
				return
			}
			if !reflect.DeepEqual(paths, test.paths) || o.confidence != test.confidence || o.noDefaultExcludes != test.noDefaults || !reflect.DeepEqual(o.exclude, test.exclude) {
				t.Fatalf("paths=%q options=%+v", paths, o)
			}
		})
	}
}

func TestCompletionCandidates(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		args []string
		want []string
	}{
		{[]string{"sc"}, []string{"scan"}},
		{[]string{"--"}, []string{"--help", "--version"}},
		{[]string{"scan", "--con"}, []string{"--confidence", "--config"}},
		{[]string{"scan", "--confidence=m"}, []string{"--confidence=medium"}},
		{[]string{"scan", "--staged="}, []string{"--staged=true", "--staged=false"}},
		{[]string{"scan", "--st"}, []string{"--staged"}},
		{[]string{"scan", "--ho"}, []string{"--home"}},
		{[]string{"scan", "--dir", "--h"}, nil},
		{[]string{"scan", "--trust"}, nil},
		{[]string{"scan", "--ig"}, []string{"--ignore-file"}},
		{[]string{"scan", "--in"}, nil},
		{[]string{"config", "--po"}, nil},
		{[]string{"doctor", "--max"}, nil},
		{[]string{"completion", "z"}, []string{"zsh"}},
		{[]string{"help", "do"}, []string{"doctor"}},
		{[]string{"init", "--tem"}, []string{"--template"}},
		{[]string{"init", "--prof"}, []string{"--profile", "--profiles"}},
		{[]string{"init", "--tr"}, []string{"--trust"}},
		{[]string{"status", "--j"}, []string{"--json"}},
		{[]string{"status", "--"}, []string{"--help", "--config", "--dir", "--json", "--profile", "--shared", "--store"}},
		{[]string{"check", "--"}, []string{"--help", "--json", "--strict"}},
		{[]string{"set", "--a"}, []string{"--add", "--allow-host"}},
		{[]string{"unset", "--"}, []string{"--help", "--config", "--dir", "--profile", "--shared", "--store"}},
		{[]string{"mcp", ""}, []string{"rescue", "run", "set", "status", "allow", "remove", "--help"}},
		{[]string{"mcp", "rescue", "--pr"}, []string{"--proxy-only"}},
		{[]string{"mcp", "run", "--"}, []string{"--help", "--audit-log", "--dir", "--no-proxy", "--proxy-only", "--proxy-trace"}},
		{[]string{"mcp", "status", "--"}, []string{"--help", "--dir", "--json"}},
		{[]string{"mcp", "allow", "--"}, []string{"--help", "--dir"}},
		{[]string{"scan", "--format="}, []string{"--format=text", "--format=json", "--format=sarif"}},
		{[]string{"hook", ""}, []string{"install", "remove", "status", "--help"}},
		{[]string{"hook", "in"}, []string{"install"}},
		{[]string{"hook", "install", ""}, []string{"--help", "--cmd", "--json"}},
		{[]string{"hook", "install", "--j"}, []string{"--json"}},
		{[]string{"hook", "status", "--"}, []string{"--help", "--json"}},
		{[]string{"run", "--pr"}, []string{"--profile", "--proxy-only", "--proxy-trace"}},
		{[]string{"run", "--proxy-only="}, []string{"--proxy-only=true", "--proxy-only=false"}},
		{[]string{"run", "--fake="}, []string{"--fake=true", "--fake=false"}},
		{[]string{"run", "--no-proxy="}, []string{"--no-proxy=true", "--no-proxy=false"}},
		{[]string{"run", "--proxy-tr"}, []string{"--proxy-trace"}},
		{[]string{"run", "--proxy-trace="}, []string{"--proxy-trace=true", "--proxy-trace=false"}},
		{[]string{"run", "--shared"}, []string{"--shared"}},
		{[]string{"run", "--var", ""}, nil},
		{[]string{"run", "--str"}, []string{"--strict"}},
		{[]string{"run", "-p", "test", "--str"}, []string{"--strict"}},
		{[]string{"run", "-p", "test", "--pass-env", ""}, nil},
		{[]string{"run", "-p", "test", "--", "--h"}, nil},
	} {
		if got := candidates(test.args); !reflect.DeepEqual(got, test.want) {
			t.Errorf("candidates(%q)=%q, want %q", test.args, got, test.want)
		}
	}
	for _, shell := range shells {
		var out, diagnostics bytes.Buffer
		if completion(&out, &diagnostics, []string{shell}) != 0 || !strings.Contains(out.String(), "withhold _complete") {
			t.Errorf("invalid script for %s: %s", shell, out.String())
		}
	}
}

func TestCompletionArgumentErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"completion"}, "withhold completion: choose a shell: bash, zsh, fish, or powershell"},
		{[]string{"completion", "nope"}, "withhold completion: unsupported shell; choose bash, zsh, fish, or powershell"},
		{[]string{"completion", "bash", "extra"}, `withhold completion: unexpected argument "extra"; pass one shell: bash, zsh, fish, or powershell`},
		{[]string{"completion", "--bogus"}, `withhold completion: unknown option "--bogus"`},
	} {
		var out, diag bytes.Buffer
		code := dispatch(tc.args, &out, &diag, os.Stdin, mapGetenv(map[string]string{"NO_COLOR": "1"}))
		if code != 2 || out.Len() != 0 {
			t.Fatalf("%v exit=%d stdout=%q stderr=%q", tc.args, code, out.String(), diag.String())
		}
		want := tc.want + "\nRun 'withhold completion --help' for usage.\n"
		if diag.String() != want {
			t.Errorf("%v stderr = %q, want %q", tc.args, diag.String(), want)
		}
	}
}

func TestHelpIsAligned(t *testing.T) {
	t.Parallel()
	wantOrder := []string{"init", "run", "set", "unset", "setup", "status", "check", "scan", "trust", "mcp", "hook", "doctor", "config", "completion", "version"}
	if !reflect.DeepEqual(commandOrder, wantOrder) {
		t.Fatalf("commandOrder = %q, want %q", commandOrder, wantOrder)
	}
	for _, command := range commandOrder {
		var out, diagnostics bytes.Buffer
		if code := dispatch([]string{"help", command}, &out, &diagnostics, os.Stdin, mapGetenv(nil)); code != 0 {
			t.Fatalf("%s help exit code = %d", command, code)
		}
		text := out.String()
		if !strings.Contains(text, "Usage:") || !strings.Contains(text, "Exit codes:") || !strings.Contains(text, "Examples:") {
			t.Errorf("%s help is incomplete: %s", command, text)
		}
	}
	var out, diagnostics bytes.Buffer
	if code := dispatch([]string{"help", "scan"}, &out, &diagnostics, os.Stdin, mapGetenv(nil)); code != 0 {
		t.Fatal("scan help failed")
	}
	for _, flagName := range []string{"--json", "--format", "--confidence", "--max-bytes", "--scan-timeout", "--exclude", "--ignore-file", "--no-default-excludes", "--dir", "--config", "--staged", "--home", "public-prefix-secret"} {
		if !strings.Contains(out.String(), flagName) {
			t.Errorf("scan help omitted %s", flagName)
		}
	}
	for command, flags := range map[string][]string{
		"init":   {"--project", "--template", "--profiles", "--add", "--force", "--profile", "--all-profiles", "--store", "--dry-run", "--yes", "--no-import", "--wipe", "--no-hook", "--trust", "--json", "--dir", "--config"},
		"trust":  {"--dir", "--config", "--json"},
		"set":    {"--profile", "--shared", "--store", "--from-file", "--add", "--allow-host", "--type", "--trust", "--dir", "--config"},
		"unset":  {"--profile", "--shared", "--store", "--dir", "--config"},
		"setup":  {"--profile", "--all", "--all-profiles", "--from", "--from-store", "--shared", "--wipe", "--trust", "--store", "--dir", "--config"},
		"status": {"--profile", "--shared", "--store", "--json", "--dir", "--config"},
		"check":  {"--strict", "--json"},
		"run":    {"--profile", "--pass-env", "--var", "--shared", "--strict", "--fake", "--proxy-only", "--no-proxy", "--proxy-trace", "--audit-log", "--dir", "--config", "--store", "--no-redact"},
		"hook":   {"--cmd", "--json"},
	} {
		out.Reset()
		diagnostics.Reset()
		if code := dispatch([]string{"help", command}, &out, &diagnostics, os.Stdin, mapGetenv(nil)); code != 0 {
			t.Fatalf("%s help failed", command)
		}
		for _, flagName := range flags {
			if !strings.Contains(out.String(), flagName) {
				t.Errorf("%s help omitted %s", command, flagName)
			}
		}
	}
	for _, parent := range []string{"mcp"} {
		out.Reset()
		diagnostics.Reset()
		if code := dispatch([]string{"help", parent}, &out, &diagnostics, os.Stdin, mapGetenv(nil)); code != 0 {
			t.Fatalf("%s help failed", parent)
		}
		text := out.String()
		if !strings.Contains(text, "Subcommands:") || !strings.Contains(text, "withhold "+parent+" <subcommand> --help") {
			t.Errorf("%s parent help missing subcommand guidance:\n%s", parent, text)
		}
	}
	type subHelpCheck struct {
		cmd, sub    string
		wantFlags   []string
		forbidFlags []string
	}
	for _, check := range []subHelpCheck{
		{cmd: "mcp", sub: "rescue", wantFlags: []string{"--server", "--name", "--cmd", "--store", "--proxy-only", "--allow-host", "--pass-env", "--dry-run", "--json", "--dir", "--config"}, forbidFlags: []string{"--no-unwrap", "--from-file", "--audit-log"}},
		{cmd: "mcp", sub: "run", wantFlags: []string{"--proxy-only", "--no-proxy", "--proxy-trace", "--audit-log", "--dir"}, forbidFlags: []string{"--server", "--no-unwrap", "--from-file"}},
		{cmd: "mcp", sub: "set", wantFlags: []string{"--from-file", "--store", "--json", "--dir"}, forbidFlags: []string{"--server", "--no-unwrap", "--proxy-only"}},
		{cmd: "mcp", sub: "status", wantFlags: []string{"--json", "--dir"}, forbidFlags: []string{"--server", "--no-unwrap", "--allow-host"}},
		{cmd: "mcp", sub: "allow", wantFlags: []string{"--dir"}, forbidFlags: []string{"--server", "--no-unwrap", "--json"}},
		{cmd: "mcp", sub: "remove", wantFlags: []string{"--no-unwrap", "--store", "--json", "--dir", "--config"}, forbidFlags: []string{"--server", "--from-file", "--proxy-only"}},
	} {
		for _, argv := range [][]string{
			{check.cmd, check.sub, "--help"},
			{"help", check.cmd, check.sub},
		} {
			out.Reset()
			diagnostics.Reset()
			if code := dispatch(argv, &out, &diagnostics, os.Stdin, mapGetenv(nil)); code != 0 {
				t.Fatalf("%v failed: code=%d stderr=%q", argv, code, diagnostics.String())
			}
			text := out.String()
			if !strings.Contains(text, "Usage: withhold "+check.cmd+" "+check.sub) {
				t.Errorf("%v missing subcommand usage:\n%s", argv, text)
			}
			for _, flagName := range check.wantFlags {
				if !helpContainsFlag(text, flagName) {
					t.Errorf("%v omitted %s:\n%s", argv, flagName, text)
				}
			}
			for _, badFlag := range check.forbidFlags {
				if helpContainsFlag(text, badFlag) {
					t.Errorf("%v unexpectedly included sibling flag %s:\n%s", argv, badFlag, text)
				}
			}
		}
	}
}

func helpContainsFlag(text, flagName string) bool {
	for start := 0; start < len(text); {
		idx := strings.Index(text[start:], flagName)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(flagName)
		beforeOK := pos == 0 || text[pos-1] == ' ' || text[pos-1] == '\t' || text[pos-1] == '\n'
		afterOK := end == len(text) || text[end] == ' ' || text[end] == '\t' || text[end] == '\n' || text[end] == ',' || text[end] == '='
		if beforeOK && afterOK {
			return true
		}
		start = pos + 1
	}
	return false
}

func TestDispatchExitCodes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	malformed := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(malformed, []byte("schema = 1\nunknown = \"PRIVATE\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		args []string
		env  map[string]string
		want int
	}{
		{name: "overview", want: 0},
		{name: "help", args: []string{"--help"}, want: 0},
		{name: "help command", args: []string{"help"}, want: 0},
		{name: "help scan", args: []string{"help", "scan"}, want: 0},
		{name: "help unknown", args: []string{"help", "missing"}, want: 2},
		{name: "help extra", args: []string{"help", "scan", "extra"}, want: 2},
		{name: "unknown", args: []string{"nope"}, want: 2},
		{name: "version", args: []string{"version"}, want: 0},
		{name: "version flag", args: []string{"--version"}, want: 0},
		{name: "version help", args: []string{"version", "--help"}, want: 0},
		{name: "version extra", args: []string{"version", "extra"}, want: 2},
		{name: "completion missing shell", args: []string{"completion"}, want: 2},
		{name: "completion invalid shell", args: []string{"completion", "nope"}, want: 2},
		{name: "completion help", args: []string{"completion", "--help"}, want: 0},
		{name: "complete command", args: []string{"_complete", "sc"}, want: 0},
		{name: "config mutually exclusive init example", args: []string{"config", "--init", "--example"}, want: 2},
		{name: "config mutually exclusive init json", args: []string{"config", "--init", "--json"}, want: 2},
		{name: "config mutually exclusive example json", args: []string{"config", "--example", "--json"}, want: 2},
		{name: "config empty explicit path", args: []string{"config", "--config", ""}, want: 2},
		{name: "config positional", args: []string{"config", "extra"}, want: 2},
		{name: "config unknown flag", args: []string{"config", "--bogus"}, want: 2},
		{name: "config example ignores config errors", args: []string{"config", "--example"}, env: map[string]string{"WITHHOLD_CONFIG": malformed}, want: 0},
		{name: "doctor positional", args: []string{"doctor", "extra"}, want: 2},
		{name: "doctor empty explicit path", args: []string{"doctor", "--config", ""}, want: 2},
		{name: "doctor unknown flag", args: []string{"doctor", "--bogus"}, want: 2},
		{name: "scan multiple stdin", args: []string{"scan", "-", "-"}, want: 2},
		{name: "scan empty exclude", args: []string{"scan", "--exclude", "", dir}, want: 2},
		{name: "scan unknown flag", args: []string{"scan", "--bogus"}, want: 2},
		{name: "scan invalid bool", args: []string{"scan", "--staged=nope"}, want: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			code := dispatch(test.args, &out, &diagnostics, os.Stdin, mapGetenv(test.env))
			if code != test.want {
				t.Fatalf("exit code = %d, want %d; stdout=%q stderr=%q", code, test.want, out.String(), diagnostics.String())
			}
			if test.name == "config example ignores config errors" && out.String() != string(config.Example()) {
				t.Fatal("example output did not match config.Example()")
			}
			if strings.Contains(out.String()+diagnostics.String(), "PRIVATE") {
				t.Fatal("output leaked a configuration value")
			}
		})
	}
}

func TestRunShortFlagMissingValue(t *testing.T) {
	t.Parallel()
	var out, diagnostics bytes.Buffer
	code := dispatch([]string{"run", "-p"}, &out, &diagnostics, os.Stdin, mapGetenv(nil))
	if code != 2 || !strings.Contains(diagnostics.String(), "withhold run: -p requires a value") || strings.Contains(diagnostics.String(), "--p requires") {
		t.Fatalf("run -p missing value: code=%d out=%q diag=%q", code, out.String(), diagnostics.String())
	}
}

func TestBinaryVersion(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"version"}, {"--version"}} {
		stdout, stderr, code := runBinaryInDir(t, "", nil, "", args...)
		if code != 0 || !strings.Contains(stdout, "withhold ") || !strings.Contains(stdout, "betterleaks ") {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
	}
}

func TestBinaryConfigWorkflow(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	malformed := "schema = 1\nunknown = \"TOPSECRET-CONFIG-VALUE\"\n"
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(malformed), 0600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runBinaryInDir(t, "", nil, "", "config", "--dir", dir)
	if code != 2 || strings.Contains(stderr, "TOPSECRET") {
		t.Fatalf("malformed config: code=%d stderr=%q", code, stderr)
	}
	_, stderr, code = runBinaryInDir(t, "", nil, "", "config", "--json", "--dir", dir)
	if code != 2 || strings.Contains(stderr, "TOPSECRET") {
		t.Fatalf("malformed config json: code=%d stderr=%q", code, stderr)
	}

	initDir := t.TempDir()
	stdout, stderr, code := runBinaryInDir(t, "", nil, "", "config", "--init", "--dir", initDir)
	if code != 0 || !strings.Contains(stdout, "Created configuration") {
		t.Fatalf("config --init: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	created, err := os.ReadFile(filepath.Join(initDir, "config.toml"))
	if err != nil || !bytes.Equal(created, config.Example()) {
		t.Fatalf("created config mismatch: %v", err)
	}
	stdout, stderr, code = runBinaryInDir(t, "", nil, "", "config", "--init", "--dir", initDir)
	if code != 1 || !strings.Contains(stderr, "already exists") {
		t.Fatalf("second config --init: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	unchanged, err := os.ReadFile(filepath.Join(initDir, "config.toml"))
	if err != nil || !bytes.Equal(unchanged, config.Example()) {
		t.Fatalf("existing config changed: %v", err)
	}

	stdout, stderr, code = runBinaryInDir(t, "", nil, "", "config", "--json", "--dir", initDir)
	if code != 0 {
		t.Fatalf("config --json: code=%d stderr=%q", code, stderr)
	}
	var effective struct {
		Schema int `json:"schema"`
		Scan   struct {
			Confidence string `json:"confidence"`
			MaxBytes   string `json:"max_bytes"`
			Timeout    string `json:"timeout"`
		} `json:"scan"`
		Stores struct {
			Default string `json:"default"`
		} `json:"stores"`
	}
	if err := json.Unmarshal([]byte(stdout), &effective); err != nil || effective.Schema != 1 || effective.Scan.Confidence != "medium" || effective.Scan.MaxBytes != "32m" || effective.Scan.Timeout != "10s" || effective.Stores.Default != "keychain" {
		t.Fatalf("config --json payload: %s (error=%v)", stdout, err)
	}

	stdout, stderr, code = runBinaryInDir(t, "", nil, "", "config", "--dir", initDir)
	if code != 0 || !strings.Contains(stdout, "# Configuration file:") || !strings.Contains(stdout, "schema = 1") {
		t.Fatalf("config view: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	explicitDir := t.TempDir()
	explicitPath := filepath.Join(explicitDir, "nested", "custom.toml")
	if _, stderr, code = runBinaryInDir(t, "", nil, "", "config", "--init", "--config", explicitPath); code != 0 {
		t.Fatalf("config --init --config: code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat(explicitPath); err != nil {
		t.Fatalf("explicit config was not created: %v", err)
	}
}

func TestStatusSurfacesStrayDotEnvFromContractSubdirectory(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	subdir := filepath.Join(repo, "apps", "api")
	writeContract(t, repo, `project = "mono-status"

[profiles.dev]
store = "vault"

[secrets]
API_KEY = {}
`)
	writeTestFile(t, filepath.Join(subdir, ".env"), "API_KEY=synthetic-status-value\n")

	stdout, stderr, code := runBinaryInDir(t, subdir, nil, "", "status", "--json")
	if code != 0 {
		t.Fatalf("status --json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var report envStatusReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, stdout)
	}
	found := false
	for _, name := range report.StrayDotEnv {
		if name == "apps/api/.env" {
			found = true
		}
	}
	if !found {
		t.Fatalf("stray_dotenv = %v, want apps/api/.env", report.StrayDotEnv)
	}

	stdout, stderr, code = runBinaryInDir(t, subdir, nil, "", "status")
	if code != 0 {
		t.Fatalf("status: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "apps/api/.env") || !strings.Contains(stdout, "stray dotenv files may contain plaintext secrets") {
		t.Fatalf("status text missing stray warning: %q", stdout)
	}
}

func TestBinaryScan(t *testing.T) {
	t.Parallel()
	state := t.TempDir()
	root := t.TempDir()
	const secret = "AKIA4X7Q2W3K7MNDZBXP"
	cleanPath := filepath.Join(root, "clean.txt")
	if err := os.WriteFile(cleanPath, []byte("hello world\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("token = \""+secret+"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := runBinaryInDir(t, "", nil, "", "scan", "--dir", state, cleanPath)
	if code != 0 || !strings.Contains(stdout, "Clean —") || strings.Contains(stdout+stderr, secret) {
		t.Fatalf("clean scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, "", nil, "", "scan", "--dir", state, secretPath)
	if code != 1 || !strings.Contains(stdout, "aws-access-token") || strings.Contains(stdout+stderr, secret) {
		t.Fatalf("secret scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, "", nil, "", "scan", "--dir", state, "--json", secretPath)
	if code != 1 || strings.Contains(stdout+stderr, secret) {
		t.Fatalf("json scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var payload struct {
		Schema   int `json:"schema"`
		Findings []struct {
			RuleID string `json:"rule_id"`
			Source string `json:"source"`
		} `json:"findings"`
		Summary struct {
			Complete      bool `json:"complete"`
			Findings      int  `json:"findings"`
			InputsScanned int  `json:"inputs_scanned"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil || payload.Schema != 1 || len(payload.Findings) == 0 || payload.Findings[0].RuleID != "aws-access-token" || !payload.Summary.Complete || payload.Summary.Findings != len(payload.Findings) || payload.Summary.InputsScanned != 1 {
		t.Fatalf("json scan payload: %s (error=%v)", stdout, err)
	}

	stdout, stderr, code = runBinaryInDir(t, "", nil, "token = \""+secret+"\"\n", "scan", "--dir", state, "-")
	if code != 1 || !strings.Contains(stdout, "aws-access-token") || strings.Contains(stdout+stderr, secret) {
		t.Fatalf("stdin scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	stdout, stderr, code = runBinaryInDir(t, "", nil, "hello world\n", "scan", "--dir", state)
	if code != 0 || !strings.Contains(stdout, "Clean —") {
		t.Fatalf("implicit stdin scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	excludedRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(excludedRoot, "clean.txt"), []byte("hello\n"), 0600); err != nil {
		t.Fatal(err)
	}
	excluded := filepath.Join(excludedRoot, "sub")
	if err := os.MkdirAll(excluded, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(excluded, "secret.txt"), []byte("token = \""+secret+"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runBinaryInDir(t, "", nil, "", "scan", "--dir", state, "--exclude", excluded, excludedRoot)
	if code != 0 || !strings.Contains(stdout, "Clean —") || !strings.Contains(stdout, "excluded") || strings.Contains(stdout+stderr, secret) {
		t.Fatalf("exclude scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Repository ignore files must never be auto-loaded.
	if err := os.WriteFile(filepath.Join(excludedRoot, ".withholdignore"), []byte("sub\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runBinaryInDir(t, "", nil, "", "scan", "--dir", state, excludedRoot)
	if code != 1 || !strings.Contains(stdout, "aws-access-token") || strings.Contains(stdout+stderr, secret) {
		t.Fatalf("repo ignore file was auto-loaded: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Explicit --ignore-file loads literal path exclusions (ignoring comments/blanks).
	ignoreFile := filepath.Join(t.TempDir(), "ignore.txt")
	if err := os.WriteFile(ignoreFile, []byte("# comment\n\n  "+excluded+"  \n"), 0600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runBinaryInDir(t, "", nil, "", "scan", "--dir", state, "--ignore-file", ignoreFile, excludedRoot)
	if code != 0 || !strings.Contains(stdout, "Clean —") || !strings.Contains(stdout, "excluded") || strings.Contains(stdout+stderr, secret) {
		t.Fatalf("ignore-file scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Reject symlinked or missing ignore files and invalid mode combinations.
	ignoreLink := filepath.Join(t.TempDir(), "link.txt")
	if os.Symlink(ignoreFile, ignoreLink) == nil {
		_, _, code = runBinaryInDir(t, "", nil, "", "scan", "--dir", state, "--ignore-file", ignoreLink, excludedRoot)
		if code != 2 {
			t.Fatalf("symlink ignore-file accepted: code=%d", code)
		}
	}
	missingIgnore := filepath.Join(t.TempDir(), "missing.txt")
	for _, bad := range [][]string{
		{"scan", "--dir", state, "--ignore-file", missingIgnore, excludedRoot},
		{"scan", "--dir", state, "--ignore-file", ignoreFile, "--staged"},
		{"scan", "--dir", state, "--ignore-file", ignoreFile, "--git"},
		{"scan", "--dir", state, "--ignore-file", ignoreFile, "--home"},
	} {
		_, badErr, badCode := runBinaryInDir(t, "", nil, "", bad...)
		if badCode != 2 {
			t.Fatalf("invalid ignore-file invocation %v returned code=%d, want 2", bad, badCode)
		}
		if bad[3] == missingIgnore && (!strings.Contains(badErr, missingIgnore) || !strings.Contains(badErr, "ignore file")) {
			t.Fatalf("missing ignore-file diagnostic omitted path: %q", badErr)
		}
	}

	// User-config [scan].exclude applies opt-in exclusions without repo files.
	cfgDir := t.TempDir()
	cfgTOML := "schema = 1\n[scan]\nexclude = [" + fmt.Sprintf("%q", excluded) + "]\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runBinaryInDir(t, "", nil, "", "scan", "--dir", cfgDir, excludedRoot)
	if code != 0 || !strings.Contains(stdout, "Clean —") || !strings.Contains(stdout, "excluded") || strings.Contains(stdout+stderr, secret) {
		t.Fatalf("config scan.exclude: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestFlagHelpAndCompletionParity(t *testing.T) {
	t.Parallel()
	checkFlagSet := func(name string, f *flag.FlagSet, helpArgs []string) {
		t.Helper()
		if f == nil {
			return
		}
		var out, diag bytes.Buffer
		if code := dispatch(helpArgs, &out, &diag, os.Stdin, mapGetenv(nil)); code != 0 {
			t.Fatalf("help %v failed with code %d: %s", helpArgs, code, diag.String())
		}
		helpText := out.String()
		f.VisitAll(func(opt *flag.Flag) {
			if len(opt.Name) == 1 {
				return
			}
			if !strings.Contains(helpText, "--"+opt.Name) {
				t.Errorf("%s help text is missing registered flag --%s", name, opt.Name)
			}
			if boolFlag(opt) {
				got := valueCandidates(opt.Name, "")
				if !reflect.DeepEqual(got, []string{"true", "false"}) {
					t.Errorf("%s bool flag --%s is missing from completion valueCandidates (got %v)", name, opt.Name, got)
				}
			} else if got := flagValueName(name, opt.Name); got == "VALUE" {
				t.Errorf("%s value flag --%s fell back to generic VALUE in help.go flagValueName", name, opt.Name)
			}
		})
	}

	for _, cmd := range commandOrder {
		if subs, ok := subcommands[cmd]; ok {
			for sub, spec := range subs {
				checkFlagSet(cmd+" "+sub, spec.flags(), []string{"help", cmd, sub})
			}
			continue
		}
		checkFlagSet(cmd, commandFlags(cmd), []string{"help", cmd})
	}
}
