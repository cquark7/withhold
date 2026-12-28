//go:build !windows

package localstate

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func Protect(path string) error { return os.Chmod(path, 0600) }
func CheckPrivate(path string) error {
	s, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := s.Sys().(*syscall.Stat_t)
	if !s.Mode().IsRegular() || s.Mode().Perm() != 0600 || !ok || st.Uid != uint32(os.Geteuid()) {
		return errors.New("local state must be an owned private file (0600)")
	}
	return nil
}
func lockFile(path string, nonblocking bool) (func(), error) {
	f, err := openLockFile(path)
	if err != nil {
		return nil, err
	}
	flags := unix.LOCK_EX
	if nonblocking {
		flags |= unix.LOCK_NB
	}
	for {
		err = unix.Flock(int(f.Fd()), flags)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		if nonblocking {
			return nil, errors.New("local state is locked by another withhold process")
		}
		return nil, fmt.Errorf("local state lock failed: %w", err)
	}
	return releaseFile(f), nil
}

func Lock(path string) (func(), error) {
	return lockFile(path, true)
}

func LockWait(path string) (func(), error) {
	return lockFile(path, false)
}
