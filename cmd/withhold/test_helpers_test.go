package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/secretstore/localvault"
)

const vaultTestPassphrase = "test-vault-passphrase"

func executableName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

func init() {
	// Keep in-process test vault ops fast under -race; production binaries
	// never compile *_test.go and always use localvault.DefaultKDFParams.
	vaultKDF = localvault.KDFParams{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
}

func isHelperProcess() bool {
	for _, arg := range os.Args[1:] {
		switch arg {
		case "-test.run=^TestHelperProcessEnv$", "-test.run=^TestHelperProcessArgs$", "-test.run=^TestHelperProcessExit7$":
			return true
		}
	}
	return false
}

func helperProcessActive(name string) bool {
	marker := "-test.run=^" + name + "$"
	for _, arg := range os.Args[1:] {
		if arg == marker {
			return true
		}
	}
	return false
}

func TestHelperProcessEnv(t *testing.T) {
	if !helperProcessActive("TestHelperProcessEnv") {
		t.Skip("helper process")
	}
	for _, entry := range os.Environ() {
		fmt.Fprintln(os.Stdout, entry)
	}
	os.Exit(0)
}

func TestHelperProcessArgs(t *testing.T) {
	if !helperProcessActive("TestHelperProcessArgs") {
		t.Skip("helper process")
	}
	args := os.Args[1:]
	for i, arg := range os.Args {
		if arg == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	fmt.Fprintln(os.Stdout, strings.Join(args, "|"))
	os.Exit(0)
}

func TestHelperProcessExit7(t *testing.T) {
	if !helperProcessActive("TestHelperProcessExit7") {
		t.Skip("helper process")
	}
	os.Exit(7)
}

func currentTestBinary(t *testing.T) string {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func testEnv(extra map[string]string) []string {
	var env []string
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "WITHHOLD_") {
			continue
		}
		switch key {
		case "NO_COLOR", "FORCE_COLOR", "CLICOLOR_FORCE", "CLICOLOR":
			continue
		}
		if _, overridden := extra[key]; overridden {
			continue
		}
		env = append(env, entry)
	}
	for key, value := range extra {
		env = append(env, key+"="+value)
	}
	return env
}

func runCmd(t *testing.T, dir string, env []string, stdin, name string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run %s %v in %s: %v", name, args, dir, err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func runBinaryInDir(t *testing.T, dir string, extraEnv map[string]string, stdin string, args ...string) (string, string, int) {
	t.Helper()
	return runCmd(t, dir, testEnv(extraEnv), stdin, binaryPath, args...)
}

func requireSh(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("sh is not available")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh is not available")
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func writeContract(t *testing.T, dir, content string) string {
	t.Helper()
	path := filepath.Join(dir, "withhold.toml")
	writeTestFile(t, path, content)
	return path
}

func requireTTYForInjected(t *testing.T, stateDir string) {
	t.Helper()
	writeTestFile(t, filepath.Join(stateDir, "config.toml"), "schema = 1\n\n[run]\nrequire_tty_for_injected = true\n")
}

func setTestSecret(t *testing.T, dir, state, profile, key, value string) {
	t.Helper()
	_, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), value+"\n", "set", key, "--profile", profile, "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("set %s for %s: code=%d stderr=%q", key, profile, code, stderr)
	}
}

func parseEnvLines(t *testing.T, output string) map[string]string {
	t.Helper()
	values := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		values[key] = value
	}
	return values
}

func vaultTestEnv(extra map[string]string) map[string]string {
	env := map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase}
	for key, value := range extra {
		env[key] = value
	}
	return env
}

func runGitEnv(t *testing.T, dir string, extra map[string]string, args ...string) (string, string, int) {
	t.Helper()
	env := map[string]string{
		"GIT_CONFIG_NOSYSTEM": "1",
		"GIT_CONFIG_GLOBAL":   os.DevNull,
		"GIT_TERMINAL_PROMPT": "0",
	}
	for key, value := range extra {
		env[key] = value
	}
	return runCmd(t, dir, testEnv(env), "", "git", args...)
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	stdout, stderr, code := runGitEnv(t, dir, nil, args...)
	if code != 0 {
		t.Fatalf("git %s: code=%d stdout=%q stderr=%q", strings.Join(args, " "), code, stdout, stderr)
	}
	return stdout
}

func initGitRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
	dir := t.TempDir()
	runGit(t, dir, "init", "-q")
	runGit(t, dir, "config", "user.email", "test@example.com")
	runGit(t, dir, "config", "user.name", "Withhold Test")
	runGit(t, dir, "config", "commit.gpgsign", "false")
	return dir
}
