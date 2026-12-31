package keychain

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/cquark7/withhold/internal/localstate"
)

func writePrivateIndexFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := localstate.Write(path, []byte(contents), false); err != nil {
		t.Fatal(err)
	}
}

func TestCheckIndex(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")
	if err := CheckIndex(""); err != nil {
		t.Fatalf("CheckIndex empty = %v", err)
	}
	if err := CheckIndex(missing); err != nil {
		t.Fatalf("CheckIndex missing = %v", err)
	}

	valid := filepath.Join(dir, "valid.json")
	writePrivateIndexFile(t, valid, `{"version":1,"keys":{}}`)
	if err := CheckIndex(valid); err != nil {
		t.Fatalf("CheckIndex valid = %v", err)
	}

	corrupt := filepath.Join(dir, "corrupt.json")
	writePrivateIndexFile(t, corrupt, `not-json`)
	if err := CheckIndex(corrupt); err == nil || errors.Is(err, ErrIndexPermissions) {
		t.Fatalf("CheckIndex corrupt JSON = %v, want invalid index error", err)
	}

	badVer := filepath.Join(dir, "badver.json")
	writePrivateIndexFile(t, badVer, `{"version":2,"keys":{}}`)
	if err := CheckIndex(badVer); err == nil || errors.Is(err, ErrIndexPermissions) {
		t.Fatalf("CheckIndex unsupported version = %v, want version error", err)
	}

	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(valid, link); err == nil {
		if err := CheckIndex(link); err == nil {
			t.Fatal("CheckIndex accepted symlink")
		}
	}

	if runtime.GOOS != "windows" {
		worldReadable := filepath.Join(dir, "world.json")
		if err := os.WriteFile(worldReadable, []byte(`{"version":1,"keys":{}}`), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(worldReadable, 0644); err != nil {
			t.Fatal(err)
		}
		if err := CheckIndex(worldReadable); !errors.Is(err, ErrIndexPermissions) {
			t.Fatalf("CheckIndex 0644 = %v, want ErrIndexPermissions", err)
		}
	}
}
