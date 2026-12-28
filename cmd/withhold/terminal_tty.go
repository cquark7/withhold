package main

import (
	"errors"
	"os"
	"sync"

	"github.com/cquark7/withhold/internal/inspect"
)

var ttyHasInteractiveStdio = defaultHasInteractiveStdio

func defaultHasInteractiveStdio() bool {
	return inspect.IsTerminal(os.Stdin) || inspect.IsTerminal(os.Stdout) || inspect.IsTerminal(os.Stderr)
}

// ttyIO holds the controlling terminal streams used for out-of-band prompts
// that must never mix with a child process's stdout.
type ttyIO struct {
	in   *os.File
	out  *os.File
	once sync.Once
	err  error
}

// Close closes the terminal streams at most once.
func (t *ttyIO) Close() error {
	if t == nil {
		return nil
	}
	t.once.Do(func() {
		if t.in != nil {
			if err := t.in.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
				t.err = err
			}
		}
		if t.out != nil && t.out != t.in {
			if err := t.out.Close(); err != nil && !errors.Is(err, os.ErrClosed) && t.err == nil {
				t.err = err
			}
		}
	})
	return t.err
}
