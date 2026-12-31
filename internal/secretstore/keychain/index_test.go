package keychain

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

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
	if err := os.WriteFile(valid, []byte(`{"version":1,"keys":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckIndex(valid); err != nil {
		t.Fatalf("CheckIndex valid = %v", err)
	}

	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte(`not-json`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckIndex(corrupt); err == nil {
		t.Fatal("CheckIndex accepted corrupt JSON")
	}

	badVer := filepath.Join(dir, "badver.json")
	if err := os.WriteFile(badVer, []byte(`{"version":2,"keys":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckIndex(badVer); err == nil {
		t.Fatal("CheckIndex accepted unsupported version")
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
