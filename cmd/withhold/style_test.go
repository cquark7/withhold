package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

var ansiSGRPattern = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripANSI(s string) string {
	return ansiSGRPattern.ReplaceAllString(s, "")
}

func TestStyleForPrecedence(t *testing.T) {
	// Non-TTY writer (bytes.Buffer) never gets color unless forced.
	var buf bytes.Buffer
	if s := styleFor(&buf, mapGetenv(map[string]string{"TERM": "xterm-256color"})); s.color {
		t.Fatal("expected color=false for non-TTY buffer")
	}
	if s := styleFor(&buf, mapGetenv(map[string]string{"FORCE_COLOR": "1"})); !s.color {
		t.Fatal("expected color=true when FORCE_COLOR=1")
	}
	if s := styleFor(&buf, mapGetenv(map[string]string{"CLICOLOR_FORCE": "1"})); !s.color {
		t.Fatal("expected color=true when CLICOLOR_FORCE=1")
	}
	if s := styleFor(&buf, mapGetenv(map[string]string{"FORCE_COLOR": "0"})); s.color {
		t.Fatal("expected color=false when FORCE_COLOR=0 on non-TTY")
	}
	if s := styleFor(&buf, mapGetenv(map[string]string{"NO_COLOR": "1", "FORCE_COLOR": "1"})); s.color {
		t.Fatal("expected NO_COLOR to override FORCE_COLOR")
	}

	// Simulated TTY *os.File checks.
	origIsTerm := styleIsTerminal
	styleIsTerminal = func(*os.File) bool { return true }
	t.Cleanup(func() { styleIsTerminal = origIsTerm })

	f, err := os.CreateTemp(t.TempDir(), "tty-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })

	if s := styleFor(f, mapGetenv(map[string]string{"NO_COLOR": "1", "TERM": "xterm-256color"})); s.color {
		t.Fatal("expected NO_COLOR=1 to disable color on TTY")
	}
	if s := styleFor(f, mapGetenv(map[string]string{"CLICOLOR": "0", "TERM": "xterm-256color"})); s.color {
		t.Fatal("expected CLICOLOR=0 to disable color on TTY")
	}
	if s := styleFor(f, mapGetenv(map[string]string{"TERM": "dumb"})); s.color {
		t.Fatal("expected TERM=dumb to disable color on TTY")
	}
	if runtime.GOOS != "windows" {
		if s := styleFor(f, mapGetenv(map[string]string{})); s.color {
			t.Fatal("expected empty TERM to disable color on Unix TTY")
		}
		if s := styleFor(f, mapGetenv(map[string]string{"TERM": "xterm-256color"})); !s.color {
			t.Fatal("expected color=true on Unix TTY with TERM=xterm-256color")
		}
	}
}

func TestStyleStoredCellPrefixedStates(t *testing.T) {
	t.Parallel()
	s := styler{color: true}
	cases := map[string]string{
		"set":             "1;32",
		"default=set":     "1;32",
		"stored=from dev": "1;32",
		"missing":         "1;33",
		"default=missing": "1;33",
		"invalid":         "1;31",
		"default=invalid": "1;31",
		"stored=invalid":  "1;31",
		"unknown":         "2",
		"default=unknown": "2",
		"stored=fake":     "2",
		"stored=omitted":  "2",
	}
	for text, code := range cases {
		if got, want := styleStoredCell(s, text), s.wrap(code, text); got != want {
			t.Errorf("styleStoredCell(%q) = %q, want %q", text, got, want)
		}
	}
	if got := styleStoredCell(s, "other"); got != "other" {
		t.Fatalf("styleStoredCell(other) = %q, want plain", got)
	}
}

func TestHelpColorMatchesPlainWhenStripped(t *testing.T) {
	t.Parallel()
	cases := [][]string{
		{"--help"},
		{"help"},
	}
	for _, cmd := range commandOrder {
		cases = append(cases, []string{"help", cmd})
		if subs, ok := subcommands[cmd]; ok {
			for sub := range subs {
				cases = append(cases, []string{"help", cmd, sub})
			}
		}
	}

	plainEnv := mapGetenv(map[string]string{"NO_COLOR": "1"})
	colorEnv := mapGetenv(map[string]string{"FORCE_COLOR": "1"})

	for _, args := range cases {
		var plainOut, plainDiag bytes.Buffer
		if code := dispatch(args, &plainOut, &plainDiag, os.Stdin, plainEnv); code != 0 {
			t.Fatalf("%v plain exit code = %d, stderr=%q", args, code, plainDiag.String())
		}
		if strings.Contains(plainOut.String(), "\x1b[") {
			t.Fatalf("%v plain output unexpectedly contained ANSI escapes:\n%q", args, plainOut.String())
		}

		var colorOut, colorDiag bytes.Buffer
		if code := dispatch(args, &colorOut, &colorDiag, os.Stdin, colorEnv); code != 0 {
			t.Fatalf("%v color exit code = %d, stderr=%q", args, code, colorDiag.String())
		}
		if !strings.Contains(colorOut.String(), "\x1b[") {
			t.Fatalf("%v color output missing ANSI escapes:\n%s", args, colorOut.String())
		}
		if got, want := stripANSI(colorOut.String()), plainOut.String(); got != want {
			t.Fatalf("%v stripped colored output differs from plain output:\n--- got ---\n%s\n--- want ---\n%s", args, got, want)
		}
	}
}

func TestHelpFlagGutterAlignment(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	if code := dispatch([]string{"run", "--help"}, &out, &diag, os.Stdin, mapGetenv(nil)); code != 0 {
		t.Fatalf("run --help exit code = %d", code)
	}
	// Every long flag across all groups should start at column 6 ("  -p, --..." or "      --...").
	checked := 0
	for _, line := range strings.Split(out.String(), "\n") {
		idx := strings.Index(line, "--")
		if idx < 0 || !strings.HasPrefix(line, "  ") {
			continue
		}
		// Only inspect option rows (not examples or prose).
		if strings.HasPrefix(line, "  -h, --help") || strings.HasPrefix(line, "  -p, --profile") ||
			strings.HasPrefix(line, "      --fake") || strings.HasPrefix(line, "      --audit-log") ||
			strings.HasPrefix(line, "      --strict") || strings.HasPrefix(line, "      --dir") {
			if idx != 6 {
				t.Errorf("flag line not aligned at column 6 (got %d): %q", idx, line)
			}
			checked++
		}
	}
	if checked != 6 {
		t.Fatalf("expected to check 6 aligned flag rows, checked %d:\n%s", checked, out.String())
	}
}

func TestSubprocessColorEnvIsolation(t *testing.T) {
	dir := t.TempDir()

	// Even if the parent process sets FORCE_COLOR=1, testEnv strips ambient
	// color variables so piped subprocess output stays plain by default.
	t.Setenv("FORCE_COLOR", "1")
	plainOut, stderr, code := runBinaryInDir(t, dir, nil, "", "--help")
	if code != 0 {
		t.Fatalf("plain --help exit=%d stderr=%q", code, stderr)
	}
	if strings.Contains(plainOut, "\x1b[") {
		t.Fatalf("expected plain subprocess output by default, got ANSI:\n%q", plainOut)
	}

	// Explicitly passing FORCE_COLOR=1 in extraEnv enables ANSI output, and
	// stripping ANSI yields byte-identical plain output.
	colorOut, stderr, code := runBinaryInDir(t, dir, map[string]string{"FORCE_COLOR": "1"}, "", "--help")
	if code != 0 {
		t.Fatalf("forced-color --help exit=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(colorOut, "\x1b[") {
		t.Fatalf("expected ANSI output when FORCE_COLOR=1 is explicitly set")
	}
	if got := stripANSI(colorOut); got != plainOut {
		t.Fatalf("stripped subprocess colored output differs from plain:\n--- got ---\n%s\n--- want ---\n%s", got, plainOut)
	}
}

func TestWriteAlignedRowsPlainWidthParity(t *testing.T) {
	t.Parallel()
	plainStyler := styler{color: false}
	colorStyler := styler{color: true}

	build := func(s styler) string {
		var b strings.Builder
		rows := [][]styledCell{
			{cell("API_KEY", s.cmd("API_KEY")), cell("secret", s.bold("secret")), cell("proxy(api.example.com)", s.arg("proxy(api.example.com)"))},
			{cell("LOG_LEVEL", s.cmd("LOG_LEVEL")), cell("plain", s.dim("plain")), cell("-", s.dim("-")), plainCell("App log level")},
		}
		writeAlignedRows(&b, "  ", 2, rows)
		return b.String()
	}

	plain := build(plainStyler)
	colored := build(colorStyler)
	if strings.Contains(plain, "\x1b[") {
		t.Fatalf("plain table contained ANSI: %q", plain)
	}
	if !strings.Contains(colored, "\x1b[") {
		t.Fatalf("colored table missing ANSI: %q", colored)
	}
	if got := stripANSI(colored); got != plain {
		t.Fatalf("stripped aligned table differs from plain:\n--- got ---\n%q\n--- want ---\n%q", got, plain)
	}
	// Verify every row has no trailing spaces and columns align on visible width.
	lines := strings.Split(strings.TrimSuffix(plain, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(lines))
	}
	if strings.HasSuffix(lines[0], " ") || strings.HasSuffix(lines[1], " ") {
		t.Fatalf("unexpected trailing spaces: %q", lines)
	}
	if strings.Index(lines[0], "secret") != strings.Index(lines[1], "plain") {
		t.Fatalf("column 2 not aligned:\n%s\n%s", lines[0], lines[1])
	}
	if strings.Index(lines[0], "proxy(") != strings.Index(lines[1], "-") {
		t.Fatalf("column 3 not aligned:\n%s\n%s", lines[0], lines[1])
	}
}

func TestPhase2CommandColorParity(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	stateDir := t.TempDir()
	t.Chdir(dir)

	contractV1 := `schema = 1
project = "demo"

[profiles.dev]
store = "vault"

[vars.LOG_LEVEL]
default = "info"
description = "Verbosity"

[secrets.API_KEY]
allow_hosts = ["api.example.com"]
fake = "fake-api-key"

[secrets.DB_PASS]
fake = "fake-db-pass"
`
	writeContract(t, dir, contractV1)
	writeTestFile(t, filepath.Join(dir, "clean.txt"), "ordinary file without credentials\n")
	// Synthetic AWS-shaped access key fixture matching existing CLI tests.
	syntheticLeak := "aws_access_key_id = " + "AKIA4X7Q2W3K7MNDZBXP\n"
	writeTestFile(t, filepath.Join(dir, "leak.txt"), syntheticLeak)

	plainEnv := mapGetenv(map[string]string{
		"NO_COLOR":                  "1",
		"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase,
	})
	colorEnv := mapGetenv(map[string]string{
		"FORCE_COLOR":               "1",
		"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase,
	})

	assertParity := func(name string, args []string, wantCode int) {
		t.Helper()
		var plainOut, plainDiag bytes.Buffer
		pCode := dispatch(args, &plainOut, &plainDiag, os.Stdin, plainEnv)
		if pCode != wantCode {
			t.Fatalf("%s plain exit=%d want=%d stderr=%q", name, pCode, wantCode, plainDiag.String())
		}
		if strings.Contains(plainOut.String(), "\x1b[") {
			t.Fatalf("%s plain output unexpectedly contained ANSI:\n%q", name, plainOut.String())
		}

		var colorOut, colorDiag bytes.Buffer
		cCode := dispatch(args, &colorOut, &colorDiag, os.Stdin, colorEnv)
		if cCode != wantCode {
			t.Fatalf("%s color exit=%d want=%d stderr=%q", name, cCode, wantCode, colorDiag.String())
		}
		if !strings.Contains(colorOut.String(), "\x1b[") {
			t.Fatalf("%s color output missing ANSI:\n%s", name, colorOut.String())
		}
		if got, want := stripANSI(colorOut.String()), plainOut.String(); got != want {
			t.Fatalf("%s stripped color output != plain output:\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
		}
	}

	assertDiagParity := func(name string, args []string, wantCode int) {
		t.Helper()
		var plainOut, plainDiag bytes.Buffer
		pCode := dispatch(args, &plainOut, &plainDiag, os.Stdin, plainEnv)
		if pCode != wantCode {
			t.Fatalf("%s plain exit=%d want=%d stderr=%q", name, pCode, wantCode, plainDiag.String())
		}
		if strings.Contains(plainDiag.String(), "\x1b[") {
			t.Fatalf("%s plain diagnostics unexpectedly contained ANSI:\n%q", name, plainDiag.String())
		}

		var colorOut, colorDiag bytes.Buffer
		cCode := dispatch(args, &colorOut, &colorDiag, os.Stdin, colorEnv)
		if cCode != wantCode {
			t.Fatalf("%s color exit=%d want=%d stderr=%q", name, cCode, wantCode, colorDiag.String())
		}
		if !strings.Contains(colorDiag.String(), "\x1b[") {
			t.Fatalf("%s color diagnostics missing ANSI:\n%s", name, colorDiag.String())
		}
		if got, want := stripANSI(colorDiag.String()), plainDiag.String(); got != want {
			t.Fatalf("%s stripped color diagnostics != plain diagnostics:\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
		}
	}

	assertMachineOutputPlain := func(name string, args []string, wantCode int) {
		t.Helper()
		var out, diag bytes.Buffer
		code := dispatch(args, &out, &diag, os.Stdin, colorEnv)
		if code != wantCode {
			t.Fatalf("%s exit=%d want=%d stderr=%q", name, code, wantCode, diag.String())
		}
		if strings.Contains(out.String(), "\x1b[") {
			t.Fatalf("%s machine output unexpectedly contained ANSI under FORCE_COLOR=1", name)
		}
	}

	// doctor
	assertParity("doctor", []string{"doctor", "--dir", stateDir}, 0)
	assertMachineOutputPlain("doctor-json", []string{"doctor", "--dir", stateDir, "--json"}, 0)

	// check (clean, then with stray .env warning)
	assertParity("check-clean", []string{"check"}, 0)
	writeTestFile(t, filepath.Join(dir, ".env"), "DEBUG=1\n")
	assertParity("check-warn", []string{"check"}, 0)
	assertParity("check-strict-fail", []string{"check", "--strict"}, 1)
	assertMachineOutputPlain("check-json", []string{"check", "--json"}, 0)

	// trust approve + status (trusted) + list
	assertParity("trust-approve", []string{"trust", "--dir", stateDir}, 0)
	assertParity("trust-status-trusted", []string{"trust", "status", "--dir", stateDir}, 0)
	assertParity("trust-list", []string{"trust", "list", "--dir", stateDir}, 0)
	assertMachineOutputPlain("trust-status-json", []string{"trust", "status", "--dir", stateDir, "--json"}, 0)

	// status (project, profile, single var, shared)
	assertParity("status", []string{"status", "--dir", stateDir}, 0)
	assertParity("status-profile", []string{"status", "-p", "dev", "--dir", stateDir}, 0)
	assertParity("status-var", []string{"status", "API_KEY", "-p", "dev", "--dir", stateDir}, 0)
	assertParity("status-shared", []string{"status", "--shared", "--dir", stateDir}, 0)
	assertMachineOutputPlain("status-json", []string{"status", "--dir", stateDir, "--json"}, 0)

	// run --dry-run
	assertParity("run-dry-run-fake", []string{"run", "--dry-run", "--fake", "--", "echo", "hi"}, 0)
	assertParity("run-dry-run-live", []string{"run", "--dry-run", "-p", "dev", "--dir", stateDir, "--", "echo", "hi"}, 0)
	assertMachineOutputPlain("run-dry-run-json", []string{"run", "--dry-run", "--fake", "--json", "--", "echo", "hi"}, 0)

	// Edit withhold.toml to trigger trust security diff (+, -, ~)
	contractV2 := `schema = 1
project = "demo"

[profiles.dev]
store = "vault"

[vars.LOG_LEVEL]
default = "info"

[secrets.API_KEY]
allow_hosts = ["api.example.com", "alt.example.com"]
fake = "fake-api-key"
`
	writeContract(t, dir, contractV2)
	assertParity("trust-status-changed", []string{"trust", "status", "--dir", stateDir}, 1)
	assertParity("status-changed", []string{"status", "--dir", stateDir}, 0)
	assertDiagParity("setup-trust-refused-changed", []string{"setup", "--trust", "--dir", stateDir}, 2)

	// scan (clean, finding, json, sarif)
	assertParity("scan-clean", []string{"scan", filepath.Join(dir, "clean.txt")}, 0)
	assertParity("scan-finding", []string{"scan", filepath.Join(dir, "leak.txt")}, 1)
	assertMachineOutputPlain("scan-json", []string{"scan", "--json", filepath.Join(dir, "leak.txt")}, 1)
	assertMachineOutputPlain("scan-sarif", []string{"scan", "--format", "sarif", filepath.Join(dir, "leak.txt")}, 1)
}
