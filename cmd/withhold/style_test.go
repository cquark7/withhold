package main

import (
	"bytes"
	"os"
	"runtime"
	"testing"
)

func TestStyleForPrecedence(t *testing.T) {
	// Non-TTY writer (bytes.Buffer) never gets color unless forced.
	var buf bytes.Buffer
	if s := styleFor(&buf, mapGetenv(map[string]string{"TERM": "xterm-256color"})); s.color {
		t.Fatal("expected color=false for non-TTY buffer")
	}
	if s := styleFor(&buf, mapGetenv(map[string]string{"FORCE_COLOR": "1"})); !s.color {
		t.Fatal("expected color=true when FORCE_COLOR=1")
	}
	if s := styleFor(&buf, mapGetenv(map[string]string{"CLICOLOR_FORCE": "1"})); !s.color {
		t.Fatal("expected color=true when CLICOLOR_FORCE=1")
	}
	if s := styleFor(&buf, mapGetenv(map[string]string{"FORCE_COLOR": "0"})); s.color {
		t.Fatal("expected color=false when FORCE_COLOR=0 on non-TTY")
	}
	if s := styleFor(&buf, mapGetenv(map[string]string{"NO_COLOR": "1", "FORCE_COLOR": "1"})); s.color {
		t.Fatal("expected NO_COLOR to override FORCE_COLOR")
	}

	// Simulated TTY *os.File checks.
	origIsTerm := styleIsTerminal
	styleIsTerminal = func(*os.File) bool { return true }
	t.Cleanup(func() { styleIsTerminal = origIsTerm })

	f, err := os.CreateTemp(t.TempDir(), "tty-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })

	if s := styleFor(f, mapGetenv(map[string]string{"NO_COLOR": "1", "TERM": "xterm-256color"})); s.color {
		t.Fatal("expected NO_COLOR=1 to disable color on TTY")
	}
	if s := styleFor(f, mapGetenv(map[string]string{"CLICOLOR": "0", "TERM": "xterm-256color"})); s.color {
		t.Fatal("expected CLICOLOR=0 to disable color on TTY")
	}
	if s := styleFor(f, mapGetenv(map[string]string{"TERM": "dumb"})); s.color {
		t.Fatal("expected TERM=dumb to disable color on TTY")
	}
	if runtime.GOOS != "windows" {
		if s := styleFor(f, mapGetenv(map[string]string{})); s.color {
			t.Fatal("expected empty TERM to disable color on Unix TTY")
		}
		if s := styleFor(f, mapGetenv(map[string]string{"TERM": "xterm-256color"})); !s.color {
			t.Fatal("expected color=true on Unix TTY with TERM=xterm-256color")
		}
	}
}
