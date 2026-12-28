package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func byteSourceSequence(items ...any) func() (byte, error) {
	index := 0
	return func() (byte, error) {
		if index >= len(items) {
			return 0, io.EOF
		}
		item := items[index]
		index++
		switch value := item.(type) {
		case byte:
			return value, nil
		case error:
			return 0, value
		default:
			return 0, io.EOF
		}
	}
}

func TestReadEditedLineNeverAcceptsPartialOnEOFOrInterrupt(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		raw  bool
		src  func() (byte, error)
		want []byte
		err  error
	}{
		{"partial raw EOF", true, byteSourceSequence(byte('s'), byte('e'), io.EOF), nil, io.EOF},
		{"partial raw Ctrl-C", true, byteSourceSequence(byte('s'), byte(0x03)), nil, errTerminalInterrupted},
		{"partial raw Ctrl-D", true, byteSourceSequence(byte('s'), byte(0x04)), nil, io.EOF},
		{"partial plain EOF", false, byteSourceSequence(byte('y'), io.EOF), nil, io.EOF},
		{"raw backspace and CR", true, byteSourceSequence(byte('a'), byte('b'), byte(0x7f), byte('\r')), []byte("a"), nil},
		{"raw LF", true, byteSourceSequence(byte('a'), byte('b'), byte('\n')), []byte("ab"), nil},
		{"read error", false, byteSourceSequence(byte('y'), errors.New("read failed")), nil, errors.New("read failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readEditedLine(tc.src, 64, tc.raw)
			if tc.err == nil {
				if err != nil || string(got) != string(tc.want) {
					t.Fatalf("readEditedLine = %q, %v; want %q, nil", got, err, tc.want)
				}
				return
			}
			if err == nil || (tc.name != "read error" && !errors.Is(err, tc.err)) {
				t.Fatalf("readEditedLine error = %v, want %v", err, tc.err)
			}
			if len(got) != 0 {
				t.Fatalf("readEditedLine returned partial bytes %q alongside error", got)
			}
		})
	}

	path := filepath.Join(t.TempDir(), "partial")
	if err := os.WriteFile(path, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	line, err := readLineUnbuffered(f)
	if !errors.Is(err, io.EOF) || line != "" {
		t.Fatalf("partial line = %q, %v; want empty + EOF", line, err)
	}
	if code := exitCodeForError(errTerminalInterrupted, 1); code != 130 {
		t.Fatalf("interrupt exit code = %d, want 130", code)
	}
}
