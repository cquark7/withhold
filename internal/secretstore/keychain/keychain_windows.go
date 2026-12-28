//go:build windows

package keychain

import (
	"context"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/cquark7/withhold/internal/secretstore"
)

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2
	errorNotFound           = syscall.Errno(1168)
	errorBadLength          = syscall.Errno(24)
	maxWindowsCredBlobBytes = 2560
)

type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

var (
	advapi32        = windows.NewLazySystemDLL("advapi32.dll")
	procCredReadW   = advapi32.NewProc("CredReadW")
	procCredWriteW  = advapi32.NewProc("CredWriteW")
	procCredDeleteW = advapi32.NewProc("CredDeleteW")
	procCredFree    = advapi32.NewProc("CredFree")
)

func targetName(ref secretstore.Ref) string {
	return "withhold/" + ref.Project + "/" + ref.Profile + "/" + ref.Key
}

func unavailable() error {
	return fmt.Errorf("keychain: %w", secretstore.ErrUnavailable)
}

func (k *Keychain) lookup(ctx context.Context, ref secretstore.Ref) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	target, err := windows.UTF16PtrFromString(targetName(ref))
	if err != nil {
		return "", unavailable()
	}
	var cred *credential
	ret, _, callErr := procCredReadW.Call(
		uintptr(unsafe.Pointer(target)),
		credTypeGeneric,
		0,
		uintptr(unsafe.Pointer(&cred)),
	)
	if ret == 0 {
		if callErr == errorNotFound {
			return "", secretstore.ErrNotFound
		}
		return "", unavailable()
	}
	if cred == nil {
		return "", secretstore.ErrNotFound
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))
	if cred.CredentialBlobSize == 0 || cred.CredentialBlob == nil {
		return "", nil
	}
	blob := unsafe.Slice(cred.CredentialBlob, int(cred.CredentialBlobSize))
	value := string(blob)
	clear(blob)
	return value, nil
}

func (k *Keychain) store(ctx context.Context, ref secretstore.Ref, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(value) > maxWindowsCredBlobBytes {
		return fmt.Errorf("keychain: secret exceeds Windows Credential Manager's %d-byte limit; use --store vault (or 1password/openbao) for large or file-backed secrets", maxWindowsCredBlobBytes)
	}
	target, err := windows.UTF16PtrFromString(targetName(ref))
	if err != nil {
		return unavailable()
	}
	user, err := windows.UTF16PtrFromString("withhold")
	if err != nil {
		return unavailable()
	}
	var blob []byte
	var blobPtr *byte
	if len(value) > 0 {
		blob = []byte(value)
		blobPtr = &blob[0]
		defer clear(blob)
	}
	c := credential{
		Type:               credTypeGeneric,
		TargetName:         target,
		CredentialBlobSize: uint32(len(value)),
		CredentialBlob:     blobPtr,
		Persist:            credPersistLocalMachine,
		UserName:           user,
	}
	ret, _, callErr := procCredWriteW.Call(uintptr(unsafe.Pointer(&c)), 0)
	runtime.KeepAlive(blob)
	runtime.KeepAlive(target)
	runtime.KeepAlive(user)
	if ret == 0 {
		if callErr == errorBadLength {
			return fmt.Errorf("keychain: secret exceeds Windows Credential Manager's %d-byte limit; use --store vault (or 1password/openbao) for large or file-backed secrets", maxWindowsCredBlobBytes)
		}
		return unavailable()
	}
	return nil
}

func (k *Keychain) remove(ctx context.Context, ref secretstore.Ref) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(targetName(ref))
	if err != nil {
		return unavailable()
	}
	ret, _, callErr := procCredDeleteW.Call(
		uintptr(unsafe.Pointer(target)),
		credTypeGeneric,
		0,
	)
	if ret == 0 {
		if callErr == errorNotFound {
			return secretstore.ErrNotFound
		}
		return unavailable()
	}
	return nil
}
