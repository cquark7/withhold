package inspect

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/detector"
)

const stagedTestAWSKey = "AKIA4X7Q2W3K7MNDZBXP"

func stagedTestEnv() []string {
	return append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_TERMINAL_PROMPT=0")
}

func stagedTestRunGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = stagedTestEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
	}
}

func stagedTestInitRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
	root := t.TempDir()
	stagedTestRunGit(t, root, "init", "-q")
	stagedTestRunGit(t, root, "config", "user.email", "test@example.com")
	stagedTestRunGit(t, root, "config", "user.name", "Withhold Test")
	stagedTestRunGit(t, root, "config", "commit.gpgsign", "false")
	return root
}

func stagedTestWriteFile(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func stagedTestScanner(t *testing.T) *LocalScanner {
	t.Helper()
	scanner, err := NewLocalScanner("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = scanner.Close() })
	return scanner
}

func TestRunStagedRemapsSecretToExactStagedLineAndIgnoresUnstaged(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	stagedTestWriteFile(t, root, "config/app.txt", "line one\nline two\nline three\n")
	stagedTestWriteFile(t, root, "tracked.txt", "clean\n")
	stagedTestRunGit(t, root, "add", ".")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "initial")

	stagedTestWriteFile(t, root, "config/app.txt", "line one\nline two\nline three\n\naws_access_key_id = "+stagedTestAWSKey+"\n")
	stagedTestRunGit(t, root, "add", "config/app.txt")
	// Unstaged tracked and untracked secrets must not enter the staged scan.
	stagedTestWriteFile(t, root, "tracked.txt", "clean\nunstaged = "+stagedTestAWSKey+"\n")
	stagedTestWriteFile(t, root, "untracked.txt", "untracked = "+stagedTestAWSKey+"\n")

	var results []Result
	summary, err := RunStaged(context.Background(), StagedOptions{RepoDir: root}, stagedTestScanner(t), func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Complete || summary.Findings != 1 || summary.InputsScanned != 1 || summary.FilesScanned != 1 || summary.InputsWithFindings != 1 {
		t.Fatalf("summary=%+v", summary)
	}
	if len(results) != 1 {
		t.Fatalf("unexpected results: %+v", results)
	}
	result := results[0]
	if result.Path == nil || *result.Path != "config/app.txt" || !result.Scanned || result.Skipped != "" || result.Error != "" {
		t.Fatalf("result=%+v", result)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings=%+v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.RuleID != "aws-access-token" || finding.Kind != "secret" || finding.StartLine != 5 || finding.EndLine != 5 {
		t.Fatalf("finding=%+v", finding)
	}
	if strings.Contains(strings.Join([]string{result.Error, result.Skipped}, " "), stagedTestAWSKey) {
		t.Fatal("secret value exposed in result metadata")
	}
}

func TestRunStagedEmptyAndCleanIndex(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	scanner := stagedTestScanner(t)

	var results []Result
	summary, err := RunStaged(context.Background(), StagedOptions{RepoDir: root}, scanner, func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil || !summary.Complete || summary.Findings != 0 || summary.InputsScanned != 0 || len(results) != 0 {
		t.Fatalf("empty index: summary=%+v results=%+v error=%v", summary, results, err)
	}

	stagedTestWriteFile(t, root, "clean.txt", "ordinary text\n")
	stagedTestRunGit(t, root, "add", "clean.txt")
	results = nil
	summary, err = RunStaged(context.Background(), StagedOptions{RepoDir: root}, scanner, func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil || !summary.Complete || summary.Findings != 0 || summary.FilesScanned != 1 || summary.InputsScanned != 1 || len(results) != 1 {
		t.Fatalf("clean index: summary=%+v results=%+v error=%v", summary, results, err)
	}
	if results[0].Path == nil || *results[0].Path != "clean.txt" || !results[0].Scanned || results[0].Bytes == 0 {
		t.Fatalf("clean result=%+v", results[0])
	}
}

func TestRunStagedHandlesRenamedAndBinaryFiles(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	original := strings.Repeat("line\n", 10)
	stagedTestWriteFile(t, root, "old.txt", original)
	stagedTestRunGit(t, root, "add", "old.txt")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "initial")

	stagedTestRunGit(t, root, "mv", "old.txt", "new.txt")
	stagedTestWriteFile(t, root, "new.txt", original+"token = "+stagedTestAWSKey+"\n")
	stagedTestRunGit(t, root, "add", "new.txt")

	binaryPath := filepath.Join(root, "blob.bin")
	if err := os.WriteFile(binaryPath, append([]byte{0x00, 0x01, 0x02}, []byte("token = "+stagedTestAWSKey+"\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	stagedTestRunGit(t, root, "add", "blob.bin")

	byPath := make(map[string]Result)
	summary, err := RunStaged(context.Background(), StagedOptions{RepoDir: root}, stagedTestScanner(t), func(result Result) error {
		if result.Path == nil {
			t.Fatalf("missing result path: %+v", result)
		}
		byPath[*result.Path] = result
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Complete || summary.Findings != 1 || summary.FilesScanned != 1 || summary.Skipped["binary"] != 1 {
		t.Fatalf("summary=%+v", summary)
	}
	renamed, ok := byPath["new.txt"]
	if !ok || !renamed.Scanned || len(renamed.Findings) != 1 || renamed.Findings[0].StartLine != 11 || renamed.Findings[0].RuleID != "aws-access-token" {
		t.Fatalf("renamed result=%+v", renamed)
	}
	binary, ok := byPath["blob.bin"]
	if !ok || binary.Scanned || binary.Skipped != "binary" || len(binary.Findings) != 0 {
		t.Fatalf("binary result=%+v", binary)
	}
}

func TestRunStagedRejectsNonGitDirectory(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	summary, err := RunStaged(context.Background(), StagedOptions{RepoDir: root}, stagedTestScanner(t), func(Result) error {
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "git") {
		t.Fatalf("summary=%+v error=%v", summary, err)
	}
}

func TestRunStagedEnforcesPerFileByteCap(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	stagedTestWriteFile(t, root, "large.txt", strings.Repeat("x", 64)+"\n")
	stagedTestRunGit(t, root, "add", "large.txt")
	var results []Result
	summary, err := RunStaged(context.Background(), StagedOptions{RepoDir: root, MaxBytes: 8}, stagedTestScanner(t), func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Complete || summary.Errors != 1 || summary.Findings != 0 || len(results) != 1 || results[0].Error != "over-cap" {
		t.Fatalf("summary=%+v results=%+v", summary, results)
	}
}

func TestRunStagedAndGitIgnoreMinusDiffAttributes(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	stagedTestWriteFile(t, root, ".gitattributes", "secret.txt -diff\nblob.bin binary\n")
	stagedTestWriteFile(t, root, "secret.txt", "token = "+stagedTestAWSKey+"\n")
	binary := filepath.Join(root, "blob.bin")
	if err := os.WriteFile(binary, append([]byte{0x00, 0x01}, []byte("token = "+stagedTestAWSKey+"\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	stagedTestRunGit(t, root, "add", ".")

	check := func(name string, run func(func(Result) error) (Summary, error)) {
		t.Helper()
		var results []Result
		summary, err := run(func(result Result) error {
			results = append(results, result)
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !summary.Complete || summary.Findings != 1 || summary.Skipped["binary"] != 1 {
			t.Fatalf("%s: summary=%+v results=%+v", name, summary, results)
		}
		sawSecret, sawBinary := false, false
		for _, result := range results {
			if result.Path == nil {
				continue
			}
			if strings.HasSuffix(*result.Path, ":secret.txt") || *result.Path == "secret.txt" {
				if !result.Scanned || len(result.Findings) != 1 || result.Findings[0].RuleID != "aws-access-token" {
					t.Fatalf("%s: secret result=%+v", name, result)
				}
				sawSecret = true
			}
			if strings.HasSuffix(*result.Path, ":blob.bin") || *result.Path == "blob.bin" {
				if result.Scanned || result.Skipped != "binary" || len(result.Findings) != 0 {
					t.Fatalf("%s: binary result=%+v", name, result)
				}
				sawBinary = true
			}
		}
		if !sawSecret || !sawBinary {
			t.Fatalf("%s: sawSecret=%v sawBinary=%v results=%+v", name, sawSecret, sawBinary, results)
		}
	}

	check("staged", func(yield func(Result) error) (Summary, error) {
		return RunStaged(context.Background(), StagedOptions{RepoDir: root}, stagedTestScanner(t), yield)
	})
	stagedTestRunGit(t, root, "commit", "-q", "-m", "add files")
	check("git", func(yield func(Result) error) (Summary, error) {
		return RunGit(context.Background(), GitOptions{RepoDir: root}, stagedTestScanner(t), yield)
	})
}

func TestRunStagedBoundedLinesHandleHugeTextAndBinary(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	hugeLine := strings.Repeat("x", minBoundedLineLimit+1024)
	stagedTestWriteFile(t, root, "huge.txt", hugeLine+"\n")
	stagedTestWriteFile(t, root, "blob.bin", strings.Repeat("A", minBoundedLineLimit+1024)+"\x00end\n")
	stagedTestRunGit(t, root, "add", "huge.txt", "blob.bin")

	byPath := make(map[string]Result)
	summary, err := RunStaged(context.Background(), StagedOptions{RepoDir: root, MaxBytes: 16}, stagedTestScanner(t), func(result Result) error {
		if result.Path == nil {
			t.Fatalf("missing path: %+v", result)
		}
		byPath[*result.Path] = result
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Complete || summary.Errors != 1 || summary.Findings != 0 || summary.Skipped["binary"] != 1 {
		t.Fatalf("summary=%+v results=%+v", summary, byPath)
	}
	if huge := byPath["huge.txt"]; huge.Error != "over-cap" || huge.Scanned || huge.Skipped != "" {
		t.Fatalf("huge result=%+v", huge)
	}
	if blob := byPath["blob.bin"]; blob.Skipped != "binary" || blob.Error != "" || blob.Scanned {
		t.Fatalf("binary result=%+v", blob)
	}
}

func TestRunStagedStopsAtCumulativeFindingLimit(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	stagedTestWriteFile(t, root, "findings.txt", "text\n")
	stagedTestRunGit(t, root, "add", "findings.txt")
	findings := make([]detector.TextFinding, detector.MaxTextFindings)
	fake := scannerFunc(func(context.Context, []byte) ([]detector.TextFinding, error) {
		return findings, nil
	})
	var results []Result
	summary, err := RunStaged(context.Background(), StagedOptions{RepoDir: root}, fake, func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Complete || summary.Errors != 1 || summary.Findings != detector.MaxTextFindings {
		t.Fatalf("summary=%+v results=%+v", summary, results)
	}
	if len(results) != 2 || results[1].Source != "scan" || results[1].Error != "finding-limit" {
		t.Fatalf("results=%+v", results)
	}
}

func TestRunStagedHonorsSkipPath(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	stagedTestWriteFile(t, root, "package-lock.json", "token=fake\n")
	stagedTestWriteFile(t, root, "app.go", "package main\n")
	stagedTestRunGit(t, root, "add", "package-lock.json", "app.go")

	byPath := make(map[string]Result)
	summary, err := RunStaged(context.Background(), StagedOptions{
		RepoDir:  root,
		SkipPath: func(p string) bool { return p == "package-lock.json" },
	}, stagedTestScanner(t), func(result Result) error {
		if result.Path != nil {
			byPath[*result.Path] = result
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Skipped["default-excluded"] != 1 || byPath["package-lock.json"].Skipped != "default-excluded" {
		t.Fatalf("summary=%+v lock=%+v", summary, byPath["package-lock.json"])
	}
	if !byPath["app.go"].Scanned {
		t.Fatalf("app.go was not scanned: %+v", byPath["app.go"])
	}
}

func TestRunStagedDoesNotJoinSeparateHunks(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	var base strings.Builder
	for i := 1; i <= 25; i++ {
		base.WriteString("unchanged line\n")
	}
	stagedTestWriteFile(t, root, "notes.txt", base.String())
	stagedTestRunGit(t, root, "add", "notes.txt")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "base")

	// Add lines in two separate hunks that would only match a private key if joined.
	var updated strings.Builder
	updated.WriteString("-----BEGIN RSA PRIVATE KEY-----\n")
	for i := 1; i <= 20; i++ {
		updated.WriteString("unchanged line\n")
	}
	updated.WriteString("MIIEowIBAAKCAQEA0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\n")
	updated.WriteString("-----END RSA PRIVATE KEY-----\n")
	for i := 21; i <= 25; i++ {
		updated.WriteString("unchanged line\n")
	}
	stagedTestWriteFile(t, root, "notes.txt", updated.String())
	stagedTestRunGit(t, root, "add", "notes.txt")

	summary, err := RunStaged(context.Background(), StagedOptions{RepoDir: root}, stagedTestScanner(t), func(result Result) error {
		if len(result.Findings) > 0 {
			t.Fatalf("unexpected synthetic finding across separate hunks: %+v", result.Findings)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Complete || summary.Findings != 0 {
		t.Fatalf("summary = %+v, want complete with 0 findings", summary)
	}
}
