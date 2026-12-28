//go:build !darwin && !linux && !windows

package keychain

import (
	"context"
	"fmt"

	"github.com/cquark7/withhold/internal/secretstore"
)

func unavailable() error {
	return fmt.Errorf("keychain: %w", secretstore.ErrUnavailable)
}

func (k *Keychain) lookup(ctx context.Context, ref secretstore.Ref) (string, error) {
	return "", unavailable()
}

func (k *Keychain) store(ctx context.Context, ref secretstore.Ref, value string) error {
	return unavailable()
}

func (k *Keychain) remove(ctx context.Context, ref secretstore.Ref) error {
	return unavailable()
}
