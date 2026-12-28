//go:build !windows

package runner

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRunForwardsSignalsToChild(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		signal syscall.Signal
		want   int
	}{
		{name: "SIGINT", signal: syscall.SIGINT, want: 130},
		{name: "SIGTERM", signal: syscall.SIGTERM, want: 143},
		{name: "SIGHUP", signal: syscall.SIGHUP, want: 129},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cmd := exec.Command(testHelperBinary(), "-test.run=^TestHelperProcess$")
			cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1", "HELPER_MODE=forward")
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}

			line, readErr := bufio.NewReader(stdout).ReadString('\n')
			if readErr != nil || strings.TrimSpace(line) != "ready" {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("helper output = %q, %v; stderr=%q", line, readErr, stderr.String())
			}
			if err := cmd.Process.Signal(test.signal); err != nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatal(err)
			}

			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case waitErr := <-done:
				var exitErr *exec.ExitError
				if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() != test.want {
					t.Fatalf("wait error = %v (stderr=%q), want exit code %d", waitErr, stderr.String(), test.want)
				}
			case <-time.After(15 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatal("wrapped process did not exit after forwarded signal")
			}
		})
	}
}
