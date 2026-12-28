//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

func supportsANSI(f *os.File) bool {
	if f == nil {
		return false
	}
	handle := windows.Handle(f.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return false
	}
	const required = windows.ENABLE_PROCESSED_OUTPUT | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	if mode&required == required {
		return true
	}
	return windows.SetConsoleMode(handle, mode|required) == nil
}
