package secretstore

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
)

// ExecResult captures the stdout, stderr, and exit code of a CLI adapter
// command. Callers must never include secret values in errors.
type ExecResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// ExecFunc runs an external command for a secret store adapter.
type ExecFunc func(ctx context.Context, argv []string, stdin []byte) (ExecResult, error)

// RealExec runs argv without a shell, returning captured output and a nonzero
// exit code rather than an error for *exec.ExitError.
func RealExec(ctx context.Context, argv []string, stdin []byte) (ExecResult, error) {
	if len(argv) == 0 {
		return ExecResult{}, errors.New("secretstore: empty command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := ExecResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if err == nil {
		return res, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return res, ctxErr
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
		return res, nil
	}
	return res, err
}
