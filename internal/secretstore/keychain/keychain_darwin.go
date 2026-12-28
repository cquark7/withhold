//go:build darwin

package keychain

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/cquark7/withhold/internal/secretstore"
)

const (
	b64Prefix = "withhold-b64:"
	// /usr/bin/security -i reads commands into a fixed 4096-byte line buffer
	// (including the trailing NUL byte). Reject longer lines before invoking it.
	maxSecurityLineBytes = 4095
)

func isSafeValue(s string) bool {
	if strings.HasPrefix(s, b64Prefix) {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x21 || b > 0x7e {
			return false
		}
		switch b {
		case '"', '\\', '\'', ';':
			return false
		}
	}
	return true
}

func encodeValue(value string) string {
	if isSafeValue(value) {
		return value
	}
	return b64Prefix + base64.StdEncoding.EncodeToString([]byte(value))
}

func decodeValue(stored string) (string, error) {
	if !strings.HasPrefix(stored, b64Prefix) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, b64Prefix))
	if err != nil {
		return "", errors.New("keychain: corrupted stored value encoding")
	}
	return string(raw), nil
}

func quoteForSecurity(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '"':
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
	return b.String()
}

func (k *Keychain) lookup(ctx context.Context, ref secretstore.Ref) (string, error) {
	res, err := k.run(ctx, []string{
		"/usr/bin/security", "find-generic-password",
		"-s", ref.Service(), "-a", ref.Account(), "-w",
	}, nil)
	if err != nil {
		return "", fmt.Errorf("keychain: %w", secretstore.ErrUnavailable)
	}
	if res.ExitCode == 44 {
		return "", secretstore.ErrNotFound
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("keychain: %w", secretstore.ErrUnavailable)
	}
	value := strings.TrimSuffix(string(res.Stdout), "\n")
	return decodeValue(value)
}

func (k *Keychain) store(ctx context.Context, ref secretstore.Ref, value string) error {
	line := "add-generic-password -U -s " + quoteForSecurity(ref.Service()) +
		" -a " + quoteForSecurity(ref.Account()) +
		" -w " + quoteForSecurity(encodeValue(value)) + "\n"
	if len(line) > maxSecurityLineBytes {
		return fmt.Errorf("keychain: value exceeds macOS security CLI line limit (%d bytes); use --store vault (or 1password/openbao) for large or file-backed secrets", maxSecurityLineBytes)
	}
	res, err := k.run(ctx, []string{"/usr/bin/security", "-i"}, []byte(line))
	if err != nil {
		return fmt.Errorf("keychain: %w", secretstore.ErrUnavailable)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("keychain: %w", secretstore.ErrUnavailable)
	}
	return nil
}

func (k *Keychain) remove(ctx context.Context, ref secretstore.Ref) error {
	res, err := k.run(ctx, []string{
		"/usr/bin/security", "delete-generic-password",
		"-s", ref.Service(), "-a", ref.Account(),
	}, nil)
	if err != nil {
		return fmt.Errorf("keychain: %w", secretstore.ErrUnavailable)
	}
	if res.ExitCode == 44 {
		return secretstore.ErrNotFound
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("keychain: %w", secretstore.ErrUnavailable)
	}
	return nil
}
