package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestErrorPrefixEndToEnd(t *testing.T) {
	env := mapGetenv(map[string]string{"NO_COLOR": "1", "WITHHOLD_DIR": t.TempDir()})
	run := func(args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		if code := dispatch(args, &out, &diag, os.Stdin, env); code != 2 {
			t.Fatalf("%v exit=%d, want 2", args, code)
		}
		return diag.String()
	}

	t.Run("contract file", func(t *testing.T) {
		dir := t.TempDir()
		writeTestFile(t, filepath.Join(dir, "withhold.toml"), "schema = 1\nproject = \"demo\"\n\n[run]\nrequire_tty_for_injected = \"bad\"\n")
		t.Chdir(dir)
		if got := run("status", "--dir", t.TempDir()); !strings.HasPrefix(got, "withhold.toml: unknown field at line 4, column 2\n") {
			t.Fatalf("stderr = %q", got)
		}
	})

	t.Run("init source", func(t *testing.T) {
		dir := t.TempDir()
		writeTestFile(t, filepath.Join(dir, "secrets.yaml"), "token: synthetic\n")
		t.Chdir(dir)
		if got := run("init", "--dry-run", "--store", "vault", "--dir", t.TempDir(), "secrets.yaml"); !strings.HasPrefix(got, `withhold init: unsupported source file "secrets.yaml"`) {
			t.Fatalf("stderr = %q", got)
		}
	})

	t.Run("setup usage", func(t *testing.T) {
		dir := t.TempDir()
		writeContract(t, dir, "schema = 1\nproject = \"multi\"\n\n[profiles.dev]\nfake = true\n\n[profiles.qa]\nstore = \"vault\"\n\n[profiles.staging]\nstore = \"vault\"\n\n[secrets.API_TOKEN]\n")
		t.Chdir(dir)
		got := run("setup", "--from-store", "keychain", "--dir", t.TempDir())
		want := "withhold setup: choose --profile NAME (available live profiles: qa, staging)\nRun 'withhold setup --help' for usage.\n"
		if got != want {
			t.Fatalf("stderr = %q, want %q", got, want)
		}
	})

	t.Run("mcp internal error", func(t *testing.T) {
		got := run("mcp", "allow", "--dir", t.TempDir(), "x", "SECRET", "api.example.test")
		if got != "withhold: server \"x\" is not registered\n" {
			t.Fatalf("stderr = %q", got)
		}
	})

	t.Run("mcp rescue name without server", func(t *testing.T) {
		got := run("mcp", "rescue", "--name", "alias", "--dir", t.TempDir())
		want := "withhold mcp rescue: --name requires --server to select a single server\nRun 'withhold mcp rescue --help' for usage.\n"
		if got != want {
			t.Fatalf("stderr = %q, want %q", got, want)
		}
	})

	t.Run("setup missing handoff", func(t *testing.T) {
		dir := t.TempDir()
		writeContract(t, dir, "schema = 1\nproject = \"demo\"\n\n[profiles.dev]\nstore = \"keychain\"\n")
		t.Chdir(dir)
		got := run("setup", "--from", "missing.env", "--dir", t.TempDir())
		if !strings.Contains(got, "withhold: cannot read input file \"missing.env\": ") ||
			(!strings.Contains(got, "no such file") && !strings.Contains(got, "cannot find the file")) {
			t.Fatalf("stderr = %q", got)
		}
	})
}

func TestFormatErrorLine(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"withhold.toml: unknown field":        "withhold.toml: unknown field",
		"init: unsupported source file":       "withhold init: unsupported source file",
		"trust: invalid trust store":          "withhold trust: invalid trust store",
		"mcp: server \"x\" is not registered": "withhold: server \"x\" is not registered",
		"contract: cannot read template":      "withhold: cannot read template",
		"cannot read file: permission denied": "withhold: cannot read file: permission denied",
	}
	for input, want := range cases {
		if got := formatErrorLine(input); got != want {
			t.Errorf("formatErrorLine(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestDoctorConfigFailureMarksDefaultStore(t *testing.T) {
	t.Parallel()
	badDir := t.TempDir()
	writeTestFile(t, filepath.Join(badDir, "config.toml"), "schema = 1\nunknown = \"value\"\n")
	env := mapGetenv(map[string]string{"NO_COLOR": "1", "WITHHOLD_DIR": t.TempDir()})
	var out, diag bytes.Buffer
	code := dispatch([]string{"doctor", "--dir", badDir}, &out, &diag, os.Stdin, env)
	if code != 1 {
		t.Fatalf("doctor bad config exit=%d, want 1; stdout=%q stderr=%q", code, out.String(), diag.String())
	}
	var storeLine string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, " store: ") {
			storeLine = line
		}
	}
	if !strings.Contains(storeLine, "using default store settings because config failed validation; ") {
		t.Fatalf("store check missing default-settings note: %q\n%s", storeLine, out.String())
	}
}
