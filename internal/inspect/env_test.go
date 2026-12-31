package inspect

import (
	"context"
	"testing"
)

func TestScanAmbientEnv(t *testing.T) {
	t.Parallel()
	scanner, err := NewLocalScanner("medium")
	if err != nil {
		t.Fatalf("NewLocalScanner: %v", err)
	}
	defer scanner.Close()

	const syntheticAWS = "AKIA4X7Q2W3K7MNDZBXP"

	env := []string{
		"PATH=/usr/bin:/bin",
		"MY_AWS_KEY=" + syntheticAWS,
		"WITHHOLD_VAULT_PASSPHRASE=" + syntheticAWS,
		"PROXIED_KEY=sk-wh_tok_0123456789abcdef0123456789abcdef",
		"PROXIED_AWS=AKIAWH0123456789ABCD",
	}
	got, err := ScanAmbientEnv(context.Background(), env, scanner)
	if err != nil {
		t.Fatalf("ScanAmbientEnv: %v", err)
	}
	if len(got) != 1 || got[0].VarName != "MY_AWS_KEY" || got[0].RuleID != "aws-access-token" {
		t.Fatalf("ScanAmbientEnv = %#v, want single MY_AWS_KEY/aws-access-token", got)
	}

	// Inside a withhold-restricted or live withhold session, ambient env scanning is skipped.
	for _, marker := range []string{
		"WITHHOLD_RESTRICT=proxy",
		"withhold_restrict=proxy",
		"WITHHOLD_MODE=live",
		"withhold_mode=live",
	} {
		sessionEnv := append([]string{marker, "HTTP_PROXY=http://withhold:deadbeef@127.0.0.1:41234"}, env...)
		gotSession, err := ScanAmbientEnv(context.Background(), sessionEnv, scanner)
		if err != nil {
			t.Fatalf("ScanAmbientEnv(%s): %v", marker, err)
		}
		if len(gotSession) != 0 {
			t.Fatalf("expected no findings when %s is set, got %#v", marker, gotSession)
		}
	}

	// Lowercase WITHHOLD_* keys are also skipped (Windows case-insensitive env).
	gotLower, err := ScanAmbientEnv(context.Background(), []string{"withhold_vault_passphrase=" + syntheticAWS}, scanner)
	if err != nil {
		t.Fatalf("ScanAmbientEnv(lowercase WITHHOLD_): %v", err)
	}
	if len(gotLower) != 0 {
		t.Fatalf("expected lowercase withhold_* to be skipped, got %#v", gotLower)
	}
}
