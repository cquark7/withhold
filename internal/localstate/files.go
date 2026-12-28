// Package localstate publishes complete local files without following symlinks.
//
// Security invariants:
//   - Symlink rejection: Regular, Write, CheckPrivate, and lock-file setup
//     inspect paths with os.Lstat and reject anything that is not a regular
//     file, so local-state reads and writes cannot be redirected through links.
//   - Atomic private writes: Write stages bytes in a temporary file protected
//     with 0600 permissions on POSIX (or a current-user DACL on Windows),
//     fsyncs it, and publishes it with rename or exclusive hard-link, so
//     readers never observe partial data or looser permissions.
//   - Sidecar locking: WithLock locks a dedicated sidecar path because atomic
//     rename replaces the data file's inode; locking the data file itself
//     would let concurrent writers lock stale inodes and lose mutual exclusion.
package localstate

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
)

func Regular(path string) error {
	s, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !s.Mode().IsRegular() {
		return errors.New("refusing a non-regular local file")
	}
	return nil
}

func Write(path string, data []byte, exclusive bool) error {
	if err := Regular(path); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".withhold-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = Protect(f.Name()); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if exclusive {
		return os.Link(f.Name(), path)
	}
	return os.Rename(f.Name(), path)
}

func openLockFile(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if err := Regular(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := Protect(path); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func releaseFile(f *os.File) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = f.Close()
		})
	}
}

// WithLock runs fn while holding an exclusive blocking lock on lockPath. The
// lock file must be a dedicated sidecar file, never the data file itself.
func WithLock(lockPath string, fn func() error) error {
	release, err := LockWait(lockPath)
	if err != nil {
		return err
	}
	defer release()
	return fn()
}

// ZeroFile zero-overwrites a regular file in place and fsyncs it without
// following symlinks. If the file is read-only, ZeroFile attempts to make it
// owner-writable (0600) before overwriting.
func ZeroFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("refusing a non-regular local file")
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		if chmodErr := os.Chmod(path, 0600); chmodErr != nil {
			return err
		}
		f, err = os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
	}
	if remaining := info.Size(); remaining > 0 {
		zeros := make([]byte, 32<<10)
		for remaining > 0 {
			chunk := int64(len(zeros))
			if chunk > remaining {
				chunk = remaining
			}
			n, writeErr := f.Write(zeros[:chunk])
			remaining -= int64(n)
			if writeErr != nil {
				_ = f.Close()
				return writeErr
			}
			if n == 0 {
				_ = f.Close()
				return errors.New("short write while zeroing file")
			}
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
	}
	return f.Close()
}

// ZeroAndRemove zero-overwrites a regular file and removes it from disk.
func ZeroAndRemove(path string) error {
	if err := ZeroFile(path); err != nil {
		return err
	}
	return os.Remove(path)
}
