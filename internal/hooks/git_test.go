package hooks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func hookTestEnv() []string {
	return append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_TERMINAL_PROMPT=0")
}

func hookTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = hookTestEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func hookTestInitRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
	root := t.TempDir()
	hookTestGit(t, root, "init", "-q")
	hookTestGit(t, root, "config", "user.email", "test@example.com")
	hookTestGit(t, root, "config", "user.name", "Withhold Test")
	hookTestGit(t, root, "config", "commit.gpgsign", "false")
	return root
}

func hookTestWriteHook(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0755); err != nil {
		t.Fatal(err)
	}
}

func hookTestWriteFile(t *testing.T, root, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestGitPreCommitInstallStatusReinstallAndRemove(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := hookTestInitRepo(t)
	hooksDir, err := GitHooksDir(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	hookPath := filepath.Join(hooksDir, "pre-commit")
	if hooksDir != filepath.Join(root, ".git", "hooks") {
		t.Fatalf("hooksDir=%q", hooksDir)
	}
	status, err := StatusGitPreCommit(ctx, root)
	if err != nil || status.Installed || status.HookPath != hookPath || status.HasOtherCode {
		t.Fatalf("initial status=%+v error=%v", status, err)
	}
	status, err = InstallGitPreCommit(ctx, root, "")
	if err != nil || !status.Installed || status.HookPath != hookPath || status.HasOtherCode {
		t.Fatalf("install status=%+v error=%v", status, err)
	}
	info, err := os.Stat(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0755 {
		t.Fatalf("hook mode=%o", info.Mode().Perm())
	}
	first, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(first)
	if strings.Count(content, hookStartMarker) != 1 || strings.Count(content, hookEndMarker) != 1 || !strings.Contains(content, "withhold scan --staged") || !strings.Contains(content, "command -v") || !strings.Contains(content, "exit 1") {
		t.Fatalf("hook content:\n%s", content)
	}
	status, err = InstallGitPreCommit(ctx, root, "")
	if err != nil || !status.Installed || status.HasOtherCode {
		t.Fatalf("reinstall status=%+v error=%v", status, err)
	}
	second, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(second) != content {
		t.Fatalf("reinstall changed hook:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
	status, err = RemoveGitPreCommit(ctx, root)
	if err != nil || status.Installed || status.HookPath != hookPath || status.HasOtherCode {
		t.Fatalf("remove status=%+v error=%v", status, err)
	}
	if _, err := os.Stat(hookPath); !os.IsNotExist(err) {
		t.Fatalf("hook still exists after remove: %v", err)
	}
	status, err = RemoveGitPreCommit(ctx, root)
	if err != nil || status.Installed {
		t.Fatalf("second remove status=%+v error=%v", status, err)
	}
}

func TestGitPreCommitPreservesCustomHook(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := hookTestInitRepo(t)
	hooksDir, err := GitHooksDir(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	hookPath := filepath.Join(hooksDir, "pre-commit")
	custom := "#!/bin/sh\necho custom-hook >/dev/null\n"
	hookTestWriteHook(t, hookPath, custom)

	status, err := StatusGitPreCommit(ctx, root)
	if err != nil || status.Installed || !status.HasOtherCode {
		t.Fatalf("custom status=%+v error=%v", status, err)
	}
	status, err = InstallGitPreCommit(ctx, root, "withhold")
	if err != nil || !status.Installed || !status.HasOtherCode {
		t.Fatalf("install status=%+v error=%v", status, err)
	}
	installed, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	installedText := string(installed)
	if !strings.HasPrefix(installedText, "#!/bin/sh\n") || strings.Count(installedText, hookStartMarker) != 1 {
		t.Fatalf("custom hook was not preserved:\n%s", installedText)
	}
	blockIdx := strings.Index(installedText, hookStartMarker)
	customIdx := strings.Index(installedText, "echo custom-hook >/dev/null")
	if blockIdx < 0 || customIdx < 0 || blockIdx >= customIdx {
		t.Fatalf("withhold block should run before custom hook body:\n%s", installedText)
	}
	if _, err := InstallGitPreCommit(ctx, root, "withhold"); err != nil {
		t.Fatal(err)
	}
	reinstalled, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(reinstalled) != string(installed) {
		t.Fatal("reinstall was not idempotent with custom hook")
	}
	status, err = RemoveGitPreCommit(ctx, root)
	if err != nil || status.Installed || !status.HasOtherCode {
		t.Fatalf("remove status=%+v error=%v", status, err)
	}
	remaining, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(remaining) != custom {
		t.Fatalf("custom hook changed after remove:\nwant:\n%s\ngot:\n%s", custom, remaining)
	}
}

func TestGitPreCommitRejectsUnsafeCommand(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := hookTestInitRepo(t)
	hooksDir, err := GitHooksDir(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	hookPath := filepath.Join(hooksDir, "pre-commit")
	for _, command := range []string{
		"withhold; rm -rf x",
		"withhold && true",
		"withhold | cat",
		"$(withhold)",
		"`withhold`",
		"withhold 'x'",
		`withhold "x"`,
		"withhold\nrm",
		"withhold\r",
		"   ",
	} {
		if _, err := InstallGitPreCommit(ctx, root, command); err == nil {
			t.Fatalf("unsafe command %q was accepted", command)
		}
		if _, err := os.Stat(hookPath); !os.IsNotExist(err) {
			t.Fatalf("unsafe command %q created a hook: %v", command, err)
		}
	}
}

func TestGitPreCommitBlocksCommitAndFailsClosedWhenCommandMissing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := hookTestInitRepo(t)
	stubDir := t.TempDir()
	hookLog := filepath.Join(stubDir, "hook.log")
	stubPath := filepath.Join(stubDir, "withhold-stub")
	stub := "#!/bin/sh\nif [ -n \"$WITHHOLD_TEST_HOOK_LOG\" ]; then\n  printf '%s\\n' \"$*\" >> \"$WITHHOLD_TEST_HOOK_LOG\"\nfi\nexit 1\n"
	if err := os.WriteFile(stubPath, []byte(stub), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallGitPreCommit(ctx, root, stubPath); err != nil {
		t.Fatal(err)
	}
	hookTestWriteFile(t, root, "secret.txt", "token = AKIA4X7Q2W3K7MNDZBXP\n")
	hookTestGit(t, root, "add", "secret.txt")
	cmd := exec.Command("git", "commit", "-m", "should fail")
	cmd.Dir = root
	cmd.Env = append(hookTestEnv(), "WITHHOLD_TEST_HOOK_LOG="+hookLog)
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("commit succeeded despite blocking hook: %s", out)
	}
	logged, err := os.ReadFile(hookLog)
	if err != nil || strings.TrimSpace(string(logged)) != "scan --staged" {
		t.Fatalf("hook invocation log=%q error=%v", logged, err)
	}
	if err := exec.Command("git", "-C", root, "rev-parse", "--verify", "HEAD").Run(); err == nil {
		t.Fatal("commit was recorded despite hook failure")
	}

	missingRoot := hookTestInitRepo(t)
	if _, err := InstallGitPreCommit(ctx, missingRoot, filepath.Join(stubDir, "missing-withhold")); err != nil {
		t.Fatal(err)
	}
	hookTestWriteFile(t, missingRoot, "clean.txt", "ordinary text\n")
	hookTestGit(t, missingRoot, "add", "clean.txt")
	cmd = exec.Command("git", "commit", "-m", "should fail without command")
	cmd.Dir = missingRoot
	cmd.Env = hookTestEnv()
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("commit succeeded without withhold command: %s", out)
	}
	if !strings.Contains(string(out), "command not found") {
		t.Fatalf("missing-command hook did not explain failure: %s", out)
	}
	if err := exec.Command("git", "-C", missingRoot, "rev-parse", "--verify", "HEAD").Run(); err == nil {
		t.Fatal("commit was recorded despite missing withhold command")
	}
}

func TestGitPreCommitBlocksBeforeEarlyExitCustomHook(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell hook execution test")
	}
	ctx := context.Background()
	root := hookTestInitRepo(t)
	hooksDir, err := GitHooksDir(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	hookPath := filepath.Join(hooksDir, "pre-commit")
	custom := "#!/bin/sh\necho custom-hook-ran\nexit 0\n"
	hookTestWriteHook(t, hookPath, custom)

	stubDir := t.TempDir()
	stubPath := filepath.Join(stubDir, "withhold-stub")
	stub := "#!/bin/sh\necho withhold-ran\nif [ \"$WITHHOLD_TEST_BLOCK\" = \"1\" ]; then exit 1; fi\nexit 0\n"
	if err := os.WriteFile(stubPath, []byte(stub), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallGitPreCommit(ctx, root, stubPath); err != nil {
		t.Fatal(err)
	}

	hookTestWriteFile(t, root, "a.txt", "content\n")
	hookTestGit(t, root, "add", "a.txt")

	// When withhold blocks, commit must fail even though custom hook ends in exit 0.
	cmd := exec.Command("git", "commit", "-m", "blocked")
	cmd.Dir = root
	cmd.Env = append(hookTestEnv(), "WITHHOLD_TEST_BLOCK=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("commit succeeded despite withhold block: %s", out)
	}
	if !strings.Contains(string(out), "withhold-ran") {
		t.Fatalf("expected withhold hook to run: %s", out)
	}

	// When withhold passes, both withhold and custom hook execute and commit succeeds.
	cmd = exec.Command("git", "commit", "-m", "clean")
	cmd.Dir = root
	cmd.Env = append(hookTestEnv(), "WITHHOLD_TEST_BLOCK=0")
	out, err = cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("clean commit failed: %v: %s", err, out)
	}
	if !strings.Contains(string(out), "withhold-ran") || !strings.Contains(string(out), "custom-hook-ran") {
		t.Fatalf("expected both hooks to run: %s", out)
	}

	// Non-shell hooks are rejected cleanly instead of corrupting them.
	pyRoot := hookTestInitRepo(t)
	pyHooksDir, err := GitHooksDir(ctx, pyRoot)
	if err != nil {
		t.Fatal(err)
	}
	hookTestWriteHook(t, filepath.Join(pyHooksDir, "pre-commit"), "#!/usr/bin/env python3\nprint('hi')\n")
	if _, err := InstallGitPreCommit(ctx, pyRoot, stubPath); err == nil {
		t.Fatal("expected error for non-shell pre-commit hook")
	}
}

func TestGitHooksDirRejectsNonRepository(t *testing.T) {
	t.Parallel()
	if _, err := GitHooksDir(context.Background(), t.TempDir()); err == nil {
		t.Fatal("non-repository directory was accepted")
	}
}
