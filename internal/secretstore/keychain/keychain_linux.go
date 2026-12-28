//go:build linux

package keychain

import (
	"context"
	"fmt"
	"strings"

	"github.com/cquark7/withhold/internal/secretstore"
)

// secret-tool store reads stdin into a fixed 8192-byte buffer, truncates larger
// values, and still exits 0. Reject oversized values before invoking it.
const maxSecretToolValueBytes = 8192

func unavailable() error {
	return fmt.Errorf("keychain: %w", secretstore.ErrUnavailable)
}

func dbusFailure(stderr []byte) bool {
	msg := strings.ToLower(string(stderr))
	for _, marker := range []string{
		"dbus", "autolaunch", "org.freedesktop.secrets", "serviceunknown", "secret service",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

func (k *Keychain) lookup(ctx context.Context, ref secretstore.Ref) (string, error) {
	res, err := k.run(ctx, []string{
		"secret-tool", "lookup", "service", ref.Service(), "account", ref.Account(),
	}, nil)
	if err != nil {
		return "", unavailable()
	}
	if res.ExitCode != 0 {
		if dbusFailure(res.Stderr) {
			return "", unavailable()
		}
		return "", secretstore.ErrNotFound
	}
	if len(res.Stdout) == 0 {
		return "", secretstore.ErrNotFound
	}
	return string(res.Stdout), nil
}

func (k *Keychain) store(ctx context.Context, ref secretstore.Ref, value string) error {
	if len(value) > maxSecretToolValueBytes {
		return fmt.Errorf("keychain: value exceeds Linux secret-tool limit (%d bytes); use --store vault (or 1password/openbao) for large or file-backed secrets", maxSecretToolValueBytes)
	}
	label := "--label=withhold:" + ref.Project + "/" + ref.Profile + "/" + ref.Key
	res, err := k.run(ctx, []string{
		"secret-tool", "store", label,
		"service", ref.Service(), "account", ref.Account(),
	}, []byte(value))
	if err != nil {
		return unavailable()
	}
	if res.ExitCode != 0 {
		return unavailable()
	}
	return nil
}

func (k *Keychain) remove(ctx context.Context, ref secretstore.Ref) error {
	res, err := k.run(ctx, []string{
		"secret-tool", "clear", "service", ref.Service(), "account", ref.Account(),
	}, nil)
	if err != nil {
		return unavailable()
	}
	if res.ExitCode != 0 {
		if dbusFailure(res.Stderr) {
			return unavailable()
		}
		return secretstore.ErrNotFound
	}
	return nil
}
