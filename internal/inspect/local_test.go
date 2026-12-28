package inspect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalScannerConcurrentRunFindsSecrets(t *testing.T) {
	const files = 12
	const token = "AKIA4X7Q2W3K7MNDZBXP"
	root := t.TempDir()
	t.Chdir(root)
	for i := range files {
		body := fmt.Sprintf("file %d\ntoken = %q\n", i, token)
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("input-%02d.txt", i)), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	scanner, err := NewLocalScanner("")
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()

	results := 0
	summary, err := Run(context.Background(), Options{
		Paths:    []string{"."},
		MaxBytes: 1 << 20,
		Timeout:  30 * time.Second,
	}, scanner, func(r Result) error {
		if !r.Scanned {
			return fmt.Errorf("input %s was not scanned: skipped=%q error=%q", r.Label(), r.Skipped, r.Error)
		}
		results++
		if len(r.Findings) != 1 || r.Findings[0].Kind != "secret" || r.Findings[0].RuleID != "aws-access-token" {
			return fmt.Errorf("input %s findings=%v", r.Label(), r.Findings)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Complete || summary.FilesScanned != files || summary.InputsWithFindings != files || summary.Findings != files || results != files {
		t.Fatalf("summary=%+v results=%d", summary, results)
	}
}

func TestLocalScannerRejectsInvalidConfidenceFast(t *testing.T) {
	t.Parallel()
	scanner, err := NewLocalScanner("certain")
	if err == nil {
		_ = scanner.Close()
		t.Fatal("invalid confidence was accepted")
	}
}

func TestLocalScannerRespectsContextCancellation(t *testing.T) {
	t.Parallel()
	scanner, err := NewLocalScanner("")
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if findings, err := scanner.Inspect(ctx, []byte("tok = AKIA4X7Q2W3K7MNDZBXP")); !errors.Is(err, context.Canceled) || findings != nil {
		t.Fatalf("cancelled findings=%v error=%v", findings, err)
	}
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if findings, err := scanner.Inspect(expired, []byte("tok = AKIA4X7Q2W3K7MNDZBXP")); !errors.Is(err, context.DeadlineExceeded) || findings != nil {
		t.Fatalf("expired findings=%v error=%v", findings, err)
	}
	findings, err := scanner.Inspect(context.Background(), []byte("tok = AKIA4X7Q2W3K7MNDZBXP"))
	if err != nil || len(findings) != 1 {
		t.Fatalf("reuse findings=%v error=%v", findings, err)
	}
	if err := scanner.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := scanner.Inspect(context.Background(), []byte("text")); err == nil {
		t.Fatal("closed scanner accepted a scan")
	}
}
