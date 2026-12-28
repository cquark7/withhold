//go:build windows

package runner

import (
	"os"
	"os/exec"
)

func forwardedSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}

func processExitCode(err *exec.ExitError) int {
	code := err.ExitCode()
	if code < 0 {
		return 1
	}
	return code
}
