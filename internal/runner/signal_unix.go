//go:build !windows

package runner

import (
	"os"
	"os/exec"
	"syscall"
)

func forwardedSignals() []os.Signal {
	return []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}
}

func processExitCode(err *exec.ExitError) int {
	if err.ProcessState != nil {
		if status, ok := err.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal())
		}
	}
	code := err.ExitCode()
	if code < 0 {
		return 1
	}
	return code
}
