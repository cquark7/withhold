package main

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
)

const maxPromptLineBytes = 4096

var (
	errTerminalInterrupted = errors.New("interrupted")
	errTerminalLineTooLong = errors.New("input line too long")
)

// readEditedLine reads one line through a byte source shared by generic
// line prompts and raw hidden-value prompts. EOF, read errors, and interrupts
// always discard any partial input.
func readEditedLine(next func() (byte, error), maxBytes int, raw bool) ([]byte, error) {
	line := make([]byte, 0, 64)
	for {
		b, err := next()
		if err != nil {
			zeroBytes(line)
			if errors.Is(err, io.EOF) {
				return nil, io.EOF
			}
			return nil, err
		}
		if raw && b == 0x03 {
			zeroBytes(line)
			return nil, errTerminalInterrupted
		}
		if raw && b == 0x04 {
			zeroBytes(line)
			return nil, io.EOF
		}
		switch b {
		case '\b', 0x7f:
			if len(line) > 0 {
				line = line[:len(line)-1]
			}
		case '\r':
			if raw {
				return line, nil
			}
			if len(line) >= maxBytes {
				zeroBytes(line)
				return nil, errTerminalLineTooLong
			}
			line = append(line, b)
		case '\n':
			return line, nil
		default:
			if len(line) >= maxBytes {
				zeroBytes(line)
				return nil, errTerminalLineTooLong
			}
			line = append(line, b)
		}
	}
}

func readFileByte(f *os.File) (byte, error) {
	var b [1]byte
	n, err := f.Read(b[:])
	if n > 0 {
		return b[0], nil
	}
	if err != nil {
		return 0, err
	}
	return 0, io.EOF
}

func readLineFromFile(f *os.File) (string, error) {
	if f == nil {
		return "", errors.New("no input")
	}
	line, err := readEditedLine(func() (byte, error) { return readFileByte(f) }, maxPromptLineBytes, false)
	if err != nil {
		return "", err
	}
	value := strings.TrimSuffix(string(line), "\r")
	zeroBytes(line)
	return value, nil
}

func exitCodeForError(err error, fallback int) int {
	if errors.Is(err, errTerminalInterrupted) || errors.Is(err, context.Canceled) {
		return 130
	}
	return fallback
}
