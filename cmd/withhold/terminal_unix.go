//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || zos

package main

import (
	"errors"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// openControllingTTY opens the process's controlling terminal for interactive
// prompts that must stay separate from child stdout. Fails closed when all
// standard streams are redirected (for example, inside a headless script or
// coding harness) or when this process is not in the terminal's foreground
// process group (avoiding SIGTTIN stalls on background jobs).
func openControllingTTY() (*ttyIO, error) {
	if !ttyHasInteractiveStdio() {
		return nil, errors.New("no interactive terminal")
	}
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("no interactive terminal")
	}
	if fg, fgErr := unix.IoctlGetInt(int(f.Fd()), unix.TIOCGPGRP); fgErr == nil && fg > 0 {
		if pgrp, pgrpErr := unix.Getpgid(0); pgrpErr == nil && pgrp > 0 && fg != pgrp {
			_ = f.Close()
			return nil, errors.New("no foreground interactive terminal")
		}
	}
	return &ttyIO{in: f, out: f}, nil
}

// readPasswordFromTerminal reads one hidden line from a terminal using a raw
// no-echo, no-signal mode so Ctrl-C arrives as a byte and the shared editor can
// discard partial input. The returned bytes do not include the line terminator.
func readPasswordFromTerminal(f *os.File) ([]byte, error) {
	if f == nil {
		return nil, errors.New("no terminal")
	}
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		return nil, err
	}
	state := *old
	state.Lflag &^= unix.ECHO | unix.ICANON | unix.ISIG
	state.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &state); err != nil {
		return nil, err
	}
	var restoreOnce sync.Once
	restore := func() {
		restoreOnce.Do(func() { _ = unix.IoctlSetTermios(fd, ioctlWriteTermios, old) })
	}
	defer restore()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case sig := <-sigCh:
			restore()
			signal.Stop(sigCh)
			signal.Reset(sig)
			if self, err := os.FindProcess(os.Getpid()); err == nil {
				_ = self.Signal(sig)
			}
		case <-done:
		}
	}()

	next := func() (byte, error) {
		var b [1]byte
		for {
			n, readErr := unix.Read(fd, b[:])
			if n > 0 {
				return b[0], nil
			}
			if readErr != nil {
				if errors.Is(readErr, unix.EINTR) {
					continue
				}
				return 0, readErr
			}
			return 0, io.EOF
		}
	}
	return readEditedLine(next, maxSecretInputBytes, true)
}
