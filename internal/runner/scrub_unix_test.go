//go:build !windows

package runner

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestRunScrubbingDoesNotHangOnBackgroundDescendant(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh is not available")
	}
	secret := "sk_live_background_descendant_secret_123456"
	var stdout, stderr bytes.Buffer
	started := time.Now()
	result, err := Run(context.Background(), []string{"sh", "-c", "sleep 5 & echo " + secret + "; exit 0"}, Options{
		ScrubSecrets: []ScrubSecret{{Name: "BG_SECRET", Value: secret}},
		Stdout:       &stdout,
		Stderr:       &stderr,
	})
	elapsed := time.Since(started)
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("Run() = %+v, %v; elapsed=%v stdout=%q stderr=%q", result, err, elapsed, stdout.String(), stderr.String())
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("Run took %v, want well under 2s", elapsed)
	}
	if strings.Contains(stdout.String(), secret) || !strings.Contains(stdout.String(), "[WITHHELD:BG_SECRET]") {
		t.Fatalf("stdout = %q, want redacted secret", stdout.String())
	}
	if strings.Contains(stderr.String(), secret) {
		t.Fatalf("stderr leaked secret: %q", stderr.String())
	}
}
