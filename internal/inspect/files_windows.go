package inspect

import (
	"os"

	"golang.org/x/sys/windows"
)

const openReadNoFollow = false

func openRead(root *os.Root, name string) (*os.File, error) {
	// Root confines resolution; openRegular also verifies the opened identity.
	return root.Open(name)
}

func captureFileIdentity(info os.FileInfo) {
	if info == nil {
		return
	}
	// Windows os.Lstat resolves file IDs lazily from the path on the first
	// os.SameFile call. Force that lookup now so a later replacement cannot
	// make the expected identity match the replacement file.
	_ = os.SameFile(info, info)
}

func IsTerminal(f *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

func TerminalWidth(f *os.File) int {
	if f == nil {
		return 0
	}
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(windows.Handle(f.Fd()), &info); err != nil {
		return 0
	}
	width := int(info.Window.Right-info.Window.Left) + 1
	if width <= 0 {
		return 0
	}
	return width
}
