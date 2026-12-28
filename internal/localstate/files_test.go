package localstate

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLockWaitBlocksUntilRelease(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	lockPath := filepath.Join(dir, "trust.json.lock")
	release, err := LockWait(lockPath)
	if err != nil {
		t.Fatalf("LockWait: %v", err)
	}
	defer release()

	if runtime.GOOS != "windows" {
		info, err := os.Stat(lockPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Fatalf("lock file permissions = %o, want 0600", perm)
		}
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0700 {
			t.Fatalf("lock directory permissions = %o, want 0700", perm)
		}
	}

	type lockResult struct {
		release func()
		err     error
	}
	acquired := make(chan lockResult, 1)
	go func() {
		r, err := LockWait(lockPath)
		acquired <- lockResult{release: r, err: err}
	}()
	select {
	case res := <-acquired:
		if res.release != nil {
			res.release()
		}
		if res.err == nil {
			t.Fatal("second lock acquired while first was held")
		}
		t.Fatalf("second LockWait failed while blocked: %v", res.err)
	case <-time.After(50 * time.Millisecond):
	}

	release()
	select {
	case res := <-acquired:
		if res.err != nil {
			t.Fatalf("blocked LockWait: %v", res.err)
		}
		res.release()
	case <-time.After(5 * time.Second):
		t.Fatal("blocked LockWait did not acquire after release")
	}
}

func TestLockNonBlockingContention(t *testing.T) {
	t.Parallel()
	lockPath := filepath.Join(t.TempDir(), "state.lock")
	release, err := Lock(lockPath)
	if err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if _, err := Lock(lockPath); err == nil {
		t.Fatal("contended Lock succeeded")
	} else if !strings.Contains(err.Error(), "local state is locked by another withhold process") {
		t.Fatalf("contended Lock error = %v", err)
	}
	release()
	release()

	again, err := Lock(lockPath)
	if err != nil {
		t.Fatalf("Lock after release: %v", err)
	}
	again()
}

func TestWithLockPropagatesErrorAndReleases(t *testing.T) {
	t.Parallel()
	lockPath := filepath.Join(t.TempDir(), "state.lock")
	want := errors.New("boom")
	if err := WithLock(lockPath, func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("WithLock error = %v, want %v", err, want)
	}
	release, err := Lock(lockPath)
	if err != nil {
		t.Fatalf("lock was not released after WithLock error: %v", err)
	}
	release()
}

func TestZeroFileAndZeroAndRemove(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.env")
	if err := os.WriteFile(path, []byte("TOKEN=synthetic_secret_value\n"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := ZeroFile(path); err != nil {
		t.Fatalf("ZeroFile: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range data {
		if b != 0 {
			t.Fatalf("byte %d = %d, want 0", i, b)
		}
	}
	if err := ZeroAndRemove(path); err != nil {
		t.Fatalf("ZeroAndRemove: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("expected file removed, got err=%v", err)
	}
	if runtime.GOOS != "windows" {
		target := filepath.Join(dir, "real.txt")
		link := filepath.Join(dir, "link.txt")
		if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := ZeroAndRemove(link); err == nil {
			t.Fatal("ZeroAndRemove accepted symlink")
		}
		got, err := os.ReadFile(target)
		if err != nil || string(got) != "keep" {
			t.Fatalf("symlink target was modified: %q err=%v", string(got), err)
		}
	}
}
