package inspect

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitTestOutput(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = stagedTestEnv()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %s: %v", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out))
}

func gitTestHistoryRepo(t *testing.T) (root, first, second, third string) {
	t.Helper()
	root = stagedTestInitRepo(t)

	stagedTestWriteFile(t, root, "secrets.txt", "line one\nline two\naws_access_key_id = "+stagedTestAWSKey+"\n")
	stagedTestRunGit(t, root, "add", "secrets.txt")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "add secret")
	first = gitTestOutput(t, root, "rev-parse", "HEAD")

	stagedTestWriteFile(t, root, "secrets.txt", "line one\nline two\nclean\n")
	stagedTestRunGit(t, root, "add", "secrets.txt")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "remove secret")
	second = gitTestOutput(t, root, "rev-parse", "HEAD")

	stagedTestWriteFile(t, root, "clean.go", "package main\n\nfunc main() {}\n")
	binaryPath := filepath.Join(root, "blob.bin")
	if err := os.WriteFile(binaryPath, []byte{0x00, 0x01, 0x02, 'x'}, 0600); err != nil {
		t.Fatal(err)
	}
	stagedTestRunGit(t, root, "add", "clean.go", "blob.bin")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "add clean code and binary")
	third = gitTestOutput(t, root, "rev-parse", "HEAD")
	return root, first, second, third
}

func TestRunGitFindsHistoricalSecretAndSkipsBinary(t *testing.T) {
	t.Parallel()
	root, first, _, third := gitTestHistoryRepo(t)
	var results []Result
	summary, err := RunGit(context.Background(), GitOptions{RepoDir: root}, stagedTestScanner(t), func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Complete || summary.Findings != 1 || summary.InputsScanned != 3 || summary.InputsWithFindings != 1 || summary.Skipped["binary"] != 1 {
		t.Fatalf("summary=%+v", summary)
	}
	secretPath := first[:12] + ":secrets.txt"
	binaryPath := third[:12] + ":blob.bin"
	var foundSecret, foundBinary bool
	for _, result := range results {
		if result.Path == nil {
			t.Fatalf("missing result path: %+v", result)
		}
		switch *result.Path {
		case secretPath:
			foundSecret = true
			if !result.Scanned || len(result.Findings) != 1 || result.Error != "" || result.Skipped != "" {
				t.Fatalf("secret result=%+v", result)
			}
			finding := result.Findings[0]
			if finding.RuleID != "aws-access-token" || finding.Kind != "secret" || finding.StartLine != 3 || finding.EndLine != 3 || finding.StartColumn < 1 {
				t.Fatalf("finding=%+v", finding)
			}
		case binaryPath:
			foundBinary = true
			if result.Scanned || result.Skipped != "binary" || len(result.Findings) != 0 || result.Error != "" {
				t.Fatalf("binary result=%+v", result)
			}
		}
	}
	if !foundSecret || !foundBinary {
		t.Fatalf("foundSecret=%v foundBinary=%v results=%+v", foundSecret, foundBinary, results)
	}
	for _, result := range results {
		if strings.Contains(fmt.Sprintf("%+v", result), stagedTestAWSKey) {
			t.Fatalf("secret value exposed in result: %+v", result)
		}
	}
}

func TestRunGitRespectsRevRange(t *testing.T) {
	t.Parallel()
	root, first, _, _ := gitTestHistoryRepo(t)
	scanner := stagedTestScanner(t)
	cases := []struct {
		name string
		rev  string
		want int
	}{
		{"recent", "HEAD~1..HEAD", 0},
		{"single-commit", first, 1},
		{"head-history", "HEAD", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var results []Result
			summary, err := RunGit(context.Background(), GitOptions{RepoDir: root, RevRange: tc.rev}, scanner, func(result Result) error {
				results = append(results, result)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if !summary.Complete || summary.Findings != tc.want {
				t.Fatalf("summary=%+v results=%+v", summary, results)
			}
			if tc.want == 1 {
				secretPath := first[:12] + ":secrets.txt"
				found := false
				for _, result := range results {
					if result.Path != nil && *result.Path == secretPath && len(result.Findings) == 1 {
						found = true
					}
				}
				if !found {
					t.Fatalf("missing historical result %q in %+v", secretPath, results)
				}
			}
		})
	}
}

func TestRunGitRespectsMaxCommits(t *testing.T) {
	t.Parallel()
	root, first, second, third := gitTestHistoryRepo(t)
	var results []Result
	summary, err := RunGit(context.Background(), GitOptions{RepoDir: root, MaxCommits: 1}, stagedTestScanner(t), func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Complete || summary.Findings != 0 {
		t.Fatalf("summary=%+v results=%+v", summary, results)
	}
	sawClean := false
	for _, result := range results {
		if result.Path == nil {
			t.Fatalf("missing result path: %+v", result)
		}
		path := *result.Path
		if !strings.HasPrefix(path, third[:12]+":") {
			t.Fatalf("MaxCommits=1 inspected non-HEAD commit: %q", path)
		}
		if path == third[:12]+":clean.go" && result.Scanned {
			sawClean = true
		}
	}
	if !sawClean {
		t.Fatalf("HEAD clean file not scanned: %+v", results)
	}
	for _, prefix := range []string{first[:12] + ":", second[:12] + ":"} {
		for _, result := range results {
			if result.Path != nil && strings.HasPrefix(*result.Path, prefix) {
				t.Fatalf("unexpected historical result: %+v", result)
			}
		}
	}
}

func TestRunGitHandlesEmptyRepository(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	var results []Result
	summary, err := RunGit(context.Background(), GitOptions{RepoDir: root}, stagedTestScanner(t), func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Complete || summary.Findings != 0 || summary.InputsScanned != 0 || summary.Errors != 0 || summary.Skipped == nil || len(summary.Skipped) != 0 || len(results) != 0 {
		t.Fatalf("summary=%+v results=%+v", summary, results)
	}
}

func TestRunGitRejectsNonGitDirectory(t *testing.T) {
	t.Parallel()
	summary, err := RunGit(context.Background(), GitOptions{RepoDir: t.TempDir()}, stagedTestScanner(t), func(Result) error {
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "git") {
		t.Fatalf("summary=%+v error=%v", summary, err)
	}
	if summary.Complete {
		t.Fatalf("non-git failure reported complete: %+v", summary)
	}
}

func TestRunGitRejectsRevisionFlagInjection(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	for _, rev := range []string{"--exec=id", "-p"} {
		var results []Result
		summary, err := RunGit(context.Background(), GitOptions{RepoDir: root, RevRange: rev}, stagedTestScanner(t), func(result Result) error {
			results = append(results, result)
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "revision") {
			t.Fatalf("rev=%q summary=%+v error=%v", rev, summary, err)
		}
		if len(results) != 0 || summary.Complete {
			t.Fatalf("rev=%q summary=%+v results=%+v", rev, summary, results)
		}
	}
}

func TestRunGitSkipPathFiltersFiles(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	stagedTestWriteFile(t, root, "secrets.txt", "aws = "+stagedTestAWSKey+"\n")
	stagedTestWriteFile(t, root, "keep.txt", "ordinary text\n")
	stagedTestRunGit(t, root, "add", ".")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "initial")
	sha := gitTestOutput(t, root, "rev-parse", "HEAD")

	var results []Result
	summary, err := RunGit(context.Background(), GitOptions{
		RepoDir:  root,
		SkipPath: func(path string) bool { return path == "secrets.txt" },
	}, stagedTestScanner(t), func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Complete || summary.Findings != 0 || summary.InputsScanned != 1 || summary.Skipped["default-excluded"] != 1 {
		t.Fatalf("summary=%+v results=%+v", summary, results)
	}
	skippedPath := sha[:12] + ":secrets.txt"
	sawSkipped, sawKeep := false, false
	for _, result := range results {
		if result.Path == nil {
			t.Fatalf("missing result path: %+v", result)
		}
		switch *result.Path {
		case skippedPath:
			sawSkipped = true
			if result.Scanned || result.Skipped != "default-excluded" || len(result.Findings) != 0 {
				t.Fatalf("skipped result=%+v", result)
			}
		case sha[:12] + ":keep.txt":
			sawKeep = true
			if !result.Scanned || len(result.Findings) != 0 {
				t.Fatalf("keep result=%+v", result)
			}
		}
	}
	if !sawSkipped || !sawKeep {
		t.Fatalf("sawSkipped=%v sawKeep=%v results=%+v", sawSkipped, sawKeep, results)
	}
}

func TestRunGitEnforcesPerFileByteCap(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	stagedTestWriteFile(t, root, "large.txt", "padding "+strings.Repeat("x", 64)+" "+stagedTestAWSKey+"\n")
	stagedTestRunGit(t, root, "add", "large.txt")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "large")
	sha := gitTestOutput(t, root, "rev-parse", "HEAD")

	var results []Result
	summary, err := RunGit(context.Background(), GitOptions{RepoDir: root, MaxBytes: 16}, stagedTestScanner(t), func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Complete || summary.Errors != 1 || summary.Findings != 0 || len(results) != 1 || results[0].Error != "over-cap" {
		t.Fatalf("summary=%+v results=%+v", summary, results)
	}
	if results[0].Path == nil || *results[0].Path != sha[:12]+":large.txt" {
		t.Fatalf("result=%+v", results[0])
	}
	if strings.Contains(fmt.Sprintf("%+v", results[0]), stagedTestAWSKey) {
		t.Fatalf("secret value exposed in over-cap result: %+v", results[0])
	}
}

func TestRunGitHandlesContextCancellation(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var results []Result
	summary, err := RunGit(ctx, GitOptions{RepoDir: root}, stagedTestScanner(t), func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Complete || summary.Errors != 1 || len(results) != 1 || results[0].Error != "cancelled" || results[0].Source != "scan" {
		t.Fatalf("summary=%+v results=%+v", summary, results)
	}
}

func TestRunGitRejectsInvalidOptions(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	scanner := stagedTestScanner(t)
	yield := func(Result) error { return nil }
	cases := []struct {
		name string
		opts GitOptions
		scan Scanner
		emit func(Result) error
	}{
		{"negative-commits", GitOptions{RepoDir: root, MaxCommits: -1}, scanner, yield},
		{"oversized-cap", GitOptions{RepoDir: root, MaxBytes: maxGitMaxBytes + 1}, scanner, yield},
		{"negative-timeout", GitOptions{RepoDir: root, Timeout: -1}, scanner, yield},
		{"nil-scanner", GitOptions{RepoDir: root}, nil, yield},
		{"nil-yield", GitOptions{RepoDir: root}, scanner, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			summary, err := RunGit(context.Background(), tc.opts, tc.scan, tc.emit)
			if err == nil || summary.Complete {
				t.Fatalf("summary=%+v error=%v", summary, err)
			}
		})
	}
}

func TestRunGitScansCombinedMergeResolution(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	stagedTestWriteFile(t, root, "merge.txt", "a\nb\nc\n")
	stagedTestRunGit(t, root, "add", "merge.txt")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "base")
	baseBranch := gitTestOutput(t, root, "rev-parse", "--abbrev-ref", "HEAD")

	stagedTestRunGit(t, root, "checkout", "-q", "-b", "side")
	stagedTestWriteFile(t, root, "merge.txt", "a\nb\nc\nside\n")
	stagedTestRunGit(t, root, "add", "merge.txt")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "side")
	stagedTestRunGit(t, root, "checkout", "-q", baseBranch)
	stagedTestWriteFile(t, root, "merge.txt", "a\nb\nc\nmain\n")
	stagedTestRunGit(t, root, "add", "merge.txt")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "main")

	merge := exec.Command("git", "merge", "--no-commit", "side")
	merge.Dir = root
	merge.Env = stagedTestEnv()
	_ = merge.Run()
	stagedTestWriteFile(t, root, "merge.txt", "a\nb\nc\nmain\nside\nsecret = "+stagedTestAWSKey+"\n")
	stagedTestRunGit(t, root, "add", "merge.txt")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "merge")
	mergeSHA := gitTestOutput(t, root, "rev-parse", "HEAD")

	var results []Result
	summary, err := RunGit(context.Background(), GitOptions{RepoDir: root}, stagedTestScanner(t), func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	mergePath := mergeSHA[:12] + ":merge.txt"
	var finding Result
	for _, result := range results {
		if result.Path != nil && *result.Path == mergePath {
			finding = result
		}
	}
	if !summary.Complete || summary.Findings != 1 || len(finding.Findings) != 1 {
		t.Fatalf("summary=%+v merge=%+v results=%+v", summary, finding, results)
	}
	got := finding.Findings[0]
	if got.RuleID != "aws-access-token" || got.StartLine != 6 || got.EndLine != 6 {
		t.Fatalf("finding=%+v", got)
	}
}

func TestRunGitMergeDoesNotDuplicateParentFindings(t *testing.T) {
	t.Parallel()
	root := stagedTestInitRepo(t)
	stagedTestWriteFile(t, root, "merge.txt", "1\n2\n3\n4\n5\n6\n7\n8\n9\n")
	stagedTestRunGit(t, root, "add", "merge.txt")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "base")
	baseBranch := gitTestOutput(t, root, "rev-parse", "--abbrev-ref", "HEAD")

	stagedTestRunGit(t, root, "checkout", "-q", "-b", "feature")
	stagedTestWriteFile(t, root, "merge.txt", "1\n2\n3\nsecret = "+stagedTestAWSKey+"\n5\n6\n7\n8\n9\n")
	stagedTestRunGit(t, root, "add", "merge.txt")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "feature")
	featureSHA := gitTestOutput(t, root, "rev-parse", "HEAD")

	stagedTestRunGit(t, root, "checkout", "-q", baseBranch)
	stagedTestWriteFile(t, root, "merge.txt", "1\n2\n3\n4\n5\n6\n7\nmain-change\n9\n")
	stagedTestRunGit(t, root, "add", "merge.txt")
	stagedTestRunGit(t, root, "commit", "-q", "-m", "main")
	stagedTestRunGit(t, root, "merge", "--no-edit", "feature")
	mergeSHA := gitTestOutput(t, root, "rev-parse", "HEAD")

	var results []Result
	summary, err := RunGit(context.Background(), GitOptions{RepoDir: root}, stagedTestScanner(t), func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Complete || summary.Findings != 1 {
		t.Fatalf("summary=%+v results=%+v", summary, results)
	}
	featurePath := featureSHA[:12] + ":merge.txt"
	mergePath := mergeSHA[:12] + ":merge.txt"
	foundFeature := false
	for _, result := range results {
		if result.Path == nil {
			continue
		}
		if *result.Path == mergePath && len(result.Findings) != 0 {
			t.Fatalf("merge commit duplicated parent finding: %+v", result)
		}
		if *result.Path == featurePath && len(result.Findings) == 1 {
			foundFeature = true
		}
	}
	if !foundFeature {
		t.Fatalf("missing feature commit finding in %+v", results)
	}
}
