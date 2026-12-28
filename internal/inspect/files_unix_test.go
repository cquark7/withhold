//go:build !windows

package inspect

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenRegularRejectsSymlinkFIFOAndRegularReplacements(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"symlink", "fifo", "regular"} {
		t.Run(kind, func(t *testing.T) {
			directory := t.TempDir()
			name := filepath.Join(directory, "input")
			if err := os.WriteFile(name, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			expected, _ := os.Stat(name)
			root, err := os.OpenRoot(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			switch kind {
			case "fifo":
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
				err = unix.Mkfifo(name, 0600)
			case "symlink":
				if err := os.Rename(name, filepath.Join(directory, "original")); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink("original", name)
			case "regular":
				replacement := filepath.Join(directory, "replacement")
				if err := os.WriteFile(replacement, []byte("replaced"), 0600); err != nil {
					t.Fatal(err)
				}
				err = os.Rename(replacement, name)
			}
			if err != nil {
				t.Fatal(err)
			}
			if f, _, err := openRegular(root, "input", expected); err == nil {
				_ = f.Close()
				t.Fatalf("opened a replacement %s input", kind)
			}
		})
	}
}

func TestDiagnosePathErrorDoesNotBlockOnFIFO(t *testing.T) {
	t.Parallel()
	fifo := filepath.Join(t.TempDir(), "pipe.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if detail := diagnosePathError(fifo); detail != "" {
		t.Fatalf("diagnosePathError(fifo) = %q, want empty", detail)
	}
}
