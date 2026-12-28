//go:build linux

package keychain

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/secretstore"
)

func TestStoreRejectsOversizedSecretToolValue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	called := false
	k := &Keychain{
		indexPath: filepath.Join(t.TempDir(), "keychain-index.json"),
		run: func(context.Context, []string, []byte) (secretstore.ExecResult, error) {
			called = true
			return secretstore.ExecResult{}, nil
		},
	}
	ref := secretstore.Ref{Project: "demo", Profile: "dev", Key: "BIG_SECRET"}
	oversized := strings.Repeat("x", maxSecretToolValueBytes+1)
	err := k.Set(ctx, ref, oversized)
	if err == nil || errors.Is(err, secretstore.ErrUnavailable) || !strings.Contains(err.Error(), "8192") {
		t.Fatalf("oversized Set err = %v, want non-ErrUnavailable limit error", err)
	}
	if strings.Contains(err.Error(), oversized[:16]) {
		t.Fatalf("error leaked secret value: %v", err)
	}
	if called {
		t.Fatal("expected secret-tool not to be invoked for oversized value")
	}
}
