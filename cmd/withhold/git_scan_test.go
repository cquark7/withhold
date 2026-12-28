package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanGitHistory(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not available")
	}
	repo := initGitRepo(t)
	state := t.TempDir()
	const secret = "AKIA4X7Q2W3K7MNDZBXP"
	writeTestFile(t, filepath.Join(repo, "secrets.txt"), "aws_access_key_id = \""+secret+"\"\n")
	runGit(t, repo, "add", "secrets.txt")
	runGit(t, repo, "commit", "-q", "-m", "add secret")
	sha := strings.TrimSpace(runGit(t, repo, "rev-parse", "HEAD"))
	short := sha
	if len(short) > 12 {
		short = short[:12]
	}
	label := short + ":secrets.txt"
	if err := os.Remove(filepath.Join(repo, "secrets.txt")); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-q", "-m", "remove secret")

	t.Run("human finds short sha label", func(t *testing.T) {
		stdout, stderr, code := runBinaryInDir(t, repo, nil, "", "scan", "--git", "--dir", state)
		if code != 1 || !strings.Contains(stdout, label) || !strings.Contains(stdout, "aws-access-token") {
			t.Fatalf("git scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("git scan leaked secret: %q %q", stdout, stderr)
		}
	})

	t.Run("json schema and source", func(t *testing.T) {
		stdout, stderr, code := runBinaryInDir(t, repo, nil, "", "scan", "--git", "--json", "--dir", state)
		if code != 1 {
			t.Fatalf("git json scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("git json scan leaked secret: %q %q", stdout, stderr)
		}
		var payload struct {
			Schema   int `json:"schema"`
			Findings []struct {
				RuleID string `json:"rule_id"`
				Source string `json:"source"`
				Path   string `json:"path"`
			} `json:"findings"`
			Summary struct {
				Complete bool `json:"complete"`
				Findings int  `json:"findings"`
			} `json:"summary"`
		}
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("git json payload: %s (%v)", stdout, err)
		}
		found := false
		for _, finding := range payload.Findings {
			if finding.RuleID == "aws-access-token" && finding.Source == "git" && finding.Path == label {
				found = true
			}
		}
		if payload.Schema != 1 || !payload.Summary.Complete || !found {
			t.Fatalf("unexpected git json payload: %+v", payload)
		}
	})

	t.Run("explicit repo directory from another cwd", func(t *testing.T) {
		outside := t.TempDir()
		stdout, stderr, code := runBinaryInDir(t, outside, nil, "", "scan", "--git", "--dir", state, repo)
		if code != 1 || !strings.Contains(stdout, ":secrets.txt:") || !strings.Contains(stdout, "aws-access-token") || strings.Contains(stdout+stderr, secret) {
			t.Fatalf("git explicit repo dir: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("limits ranges and validation", func(t *testing.T) {
		stdout, stderr, code := runBinaryInDir(t, repo, nil, "", "scan", "--git", "--max-commits", "1", "--dir", state)
		if code != 0 || strings.Contains(stdout+stderr, secret) {
			t.Fatalf("max commits: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "scan", "--git", "--git-range", "HEAD~1..HEAD", "--dir", state)
		if code != 0 || strings.Contains(stdout+stderr, secret) {
			t.Fatalf("git range: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "scan", "--git", "--git-range", "--bad", "--dir", state)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "withhold:") || !strings.Contains(stderr, `invalid git revision range "--bad"`) || strings.Contains(stdout+stderr, secret) {
			t.Fatalf("invalid range: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		for _, args := range [][]string{
			{"scan", "--git", "--staged", "--dir", state},
			{"scan", "--git", "--bogus", "--dir", state},
			{"scan", "--git", "--exclude", "x", "--dir", state},
			{"scan", "--git", "--dir", state, "file.txt"},
			{"scan", "--git", "--dir", state, "-"},
			{"scan", "--git", "--dir", state, repo, t.TempDir()},
			{"scan", "--git-range", "HEAD", "--dir", state},
			{"scan", "--max-commits", "1", "--dir", state},
			{"scan", "--git", "--max-commits", "-1", "--dir", state},
		} {
			_, _, code := runBinaryInDir(t, repo, nil, "", args...)
			if code != 2 {
				t.Fatalf("%v: code=%d, want 2", args, code)
			}
		}
	})
}
