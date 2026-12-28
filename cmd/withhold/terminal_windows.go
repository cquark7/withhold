//go:build windows

package main

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// openControllingTTY opens the Windows console input and output streams for
// interactive prompts that must stay separate from child stdout. Fails closed
// when all standard streams are redirected (such as inside a headless script
// or coding harness).
func openControllingTTY() (*ttyIO, error) {
	if !ttyHasInteractiveStdio() {
		return nil, errors.New("no interactive terminal")
	}
	in, err := os.OpenFile("CONIN$", os.O_RDONLY, 0)
	if err != nil {
		return nil, errors.New("no interactive terminal")
	}
	out, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0)
	if err != nil {
		_ = in.Close()
		return nil, errors.New("no interactive terminal")
	}
	return &ttyIO{in: in, out: out}, nil
}

// readPasswordFromTerminal reads one hidden line from a console through the
// shared editor. The returned bytes do not include the line terminator.
func readPasswordFromTerminal(f *os.File) ([]byte, error) {
	if f == nil {
		return nil, errors.New("no terminal")
	}
	handle := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return nil, err
	}
	old := mode
	mode &^= windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	mode |= windows.ENABLE_PROCESSED_OUTPUT
	if err := windows.SetConsoleMode(handle, mode); err != nil {
		return nil, err
	}
	defer func() { _ = windows.SetConsoleMode(handle, old) }()

	process, _ := windows.GetCurrentProcess()
	var duplicate windows.Handle
	if err := windows.DuplicateHandle(process, handle, process, &duplicate, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	console := os.NewFile(uintptr(duplicate), "stdin")
	defer console.Close()

	next := func() (byte, error) {
		var b [1]byte
		n, readErr := console.Read(b[:])
		if n > 0 {
			return b[0], nil
		}
		if readErr != nil {
			return 0, readErr
		}
		return 0, io.EOF
	}
	return readEditedLine(next, maxSecretInputBytes, true)
}
