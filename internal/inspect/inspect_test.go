package inspect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cquark7/withhold/internal/detector"
)

type scannerFunc func(context.Context, []byte) ([]detector.TextFinding, error)

func (f scannerFunc) Inspect(ctx context.Context, data []byte) ([]detector.TextFinding, error) {
	return f(ctx, data)
}

func TestTraversalIncludesIgnoredTextAndDeduplicatesOverlappingTargets(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	for name, data := range map[string]string{
		".env": "sensitive fixture", ".gitignore": ".env\n", "clean.txt": "ordinary text",
		"binary.dat": "\x00\x01", ".git/config": "metadata", "excluded/file": "excluded",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fake := scannerFunc(func(context.Context, []byte) ([]detector.TextFinding, error) { return nil, nil })
	var paths []string
	summary, err := Run(context.Background(), Options{Paths: []string{".env", ".", "."}, Exclude: []string{"excluded"}, MaxBytes: 1024, Timeout: time.Second}, fake, func(r Result) error {
		if r.Scanned {
			paths = append(paths, *r.Path)
		}
		return nil
	})
	if err != nil || !summary.Complete || summary.FilesScanned != 3 || !reflect.DeepEqual(paths, []string{".env", ".gitignore", "clean.txt"}) || !reflect.DeepEqual(summary.Skipped, map[string]int{"binary": 1, "git-metadata": 1, "excluded": 1}) {
		t.Fatalf("paths=%v summary=%+v error=%v", paths, summary, err)
	}
	// A recursive root must not hide errors for explicitly requested children.
	summary, err = Run(context.Background(), Options{Paths: []string{".", "binary.dat", "missing"}, Exclude: []string{"excluded"}, MaxBytes: 1024, Timeout: time.Second}, fake, func(Result) error { return nil })
	if err != nil || summary.Complete || summary.Errors != 2 || summary.FilesScanned != 3 {
		t.Fatalf("explicit child errors lost: %+v, %v", summary, err)
	}
}

func TestExplicitTargetsInsideGitMetadataAreAlwaysSkipped(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	if err := os.MkdirAll(".git", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(".git/config", []byte("synthetic metadata"), 0600); err != nil {
		t.Fatal(err)
	}
	fake := scannerFunc(func(context.Context, []byte) ([]detector.TextFinding, error) {
		return nil, errors.New("Git metadata was scanned")
	})
	for _, path := range []string{".git/config", ".git"} {
		summary, err := Run(context.Background(), Options{Paths: []string{path}, MaxBytes: 1024, Timeout: time.Second}, fake, func(Result) error { return nil })
		if err != nil || !summary.Complete || summary.FilesScanned != 0 || !reflect.DeepEqual(summary.Skipped, map[string]int{"git-metadata": 1}) {
			t.Fatalf("path=%q summary=%+v error=%v", path, summary, err)
		}
	}
}

func TestPathPrefilterPrunesBeforeReadingAndCanBeDisabled(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	for name, data := range map[string]string{
		".env": "application text", "node_modules/pkg/index.js": "dependency text", "package-lock.json": "generated text",
		".next/static/chunk.js": "framework build", "tsconfig.tsbuildinfo": "ts cache", "out/index.html": "user output",
		"scene.gltf": `{"asset":{"version":"2.0"}}`, "report.pdf": "%PDF-1.7\n% synthetic document",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	filter, err := detector.DefaultPathFilter()
	if err != nil {
		t.Fatal(err)
	}
	fake := scannerFunc(func(context.Context, []byte) ([]detector.TextFinding, error) { return nil, nil })
	options := Options{Paths: []string{".", "node_modules/pkg/index.js", ".next/static/chunk.js"}, MaxBytes: 1024, Timeout: time.Second}
	options.SkipPath = func(path string) bool {
		if strings.Contains(filepath.ToSlash(path), "/node_modules/") || strings.Contains(filepath.ToSlash(path), "/.next/") {
			t.Fatal("discovery entered a prefiltered directory")
		}
		if filepath.Base(path) == "package-lock.json" {
			// A prefiltered file must not be statted/opened by the reader.
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
		return filter(path)
	}
	summary, err := Run(context.Background(), options, fake, func(Result) error { return nil })
	if err != nil || !summary.Complete || summary.FilesScanned != 3 || !reflect.DeepEqual(summary.Skipped, map[string]int{"default-excluded": 4, "binary": 1}) {
		t.Fatalf("prefilter summary=%+v error=%v", summary, err)
	}
	options.SkipPath = nil
	summary, err = Run(context.Background(), options, fake, func(Result) error { return nil })
	if err != nil || !summary.Complete || summary.FilesScanned != 6 || !reflect.DeepEqual(summary.Skipped, map[string]int{"binary": 1}) {
		t.Fatalf("unfiltered summary=%+v error=%v", summary, err)
	}
}

func TestFailedInputsNeverProduceACompleteReportOrExposeRawErrors(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, text, code string
		fail             bool
	}{
		{"binary", "\x00\x01", "unsupported-input", false},
		{"oversized", strings.Repeat("x", 17), "over-cap", false},
		{"scanner failure", "text", "scanner-error", true},
		{"deadline", "text", "timeout", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := scannerFunc(func(ctx context.Context, _ []byte) ([]detector.TextFinding, error) {
				if test.fail {
					return nil, errors.New("private raw detector diagnostic")
				}
				<-ctx.Done()
				return nil, ctx.Err()
			})
			var out, diagnostics bytes.Buffer
			output, _ := NewOutputWithFormat(&out, &diagnostics, FormatJSON, "", Selection{})
			summary, err := Run(context.Background(), Options{Text: &test.text, MaxBytes: 16, Timeout: 10 * time.Millisecond}, fake, output.Write)
			if err != nil || summary.Complete || summary.Errors != 1 || summary.InputsScanned != 0 || output.Finish(summary) != nil {
				t.Fatalf("summary=%+v error=%v", summary, err)
			}
			var report struct {
				Schema int
				Errors []ScanError
			}
			if json.Unmarshal(out.Bytes(), &report) != nil || report.Schema != 1 || len(report.Errors) != 1 || report.Errors[0].Code != test.code || strings.Contains(out.String()+diagnostics.String(), "private raw") {
				t.Fatalf("invalid or unsafe report: %s", &out)
			}
		})
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestOutputEscapesPathsAndPropagatesWriteFailures(t *testing.T) {
	t.Parallel()
	if got := displayPath("file\x9b31m.txt"); strings.Contains(got, "\x9b") || !strings.Contains(got, `\x9b`) {
		t.Fatalf("invalid UTF-8 path was not escaped: %q", got)
	}
	path := "file\n\x1b[31m.txt"
	r := Result{Input: Input{Source: "file", Path: &path}, Findings: []detector.TextFinding{{RuleID: "aws-access-token", Kind: "secret", StartLine: 2, StartColumn: 3}}}
	var out bytes.Buffer
	o, _ := NewOutputWithFormat(&out, &out, FormatText, "", Selection{})
	if o.Write(r) != nil || strings.Contains(out.String(), "\x1b") || !strings.Contains(out.String(), `file\n\x1b[31m.txt`) {
		t.Fatalf("unsafe path output: %q", out.String())
	}
	o, _ = NewOutputWithFormat(failedWriter{}, &out, FormatJSON, "", Selection{})
	if o.Write(r) == nil {
		t.Fatal("output failure was ignored")
	}
}

func TestOutputTextPathErrorUsesOSDetailOnce(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "missing.txt")
	var out, diagnostics bytes.Buffer
	o, err := NewOutputWithFormat(&out, &diagnostics, FormatText, "", Selection{})
	if err != nil {
		t.Fatal(err)
	}
	summary := Summary{Complete: false, Errors: 1}
	if err := o.Write(Result{Input: Input{Source: "file", Path: &missing}, Error: "read-error"}); err != nil {
		t.Fatal(err)
	}
	if err := o.Finish(summary); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(diagnostics.String(), "\n"), "\n")
	prefix := "withhold: " + missing + ": "
	if len(lines) != 1 || !strings.HasPrefix(lines[0], prefix) || len(lines[0]) == len(prefix) || strings.Contains(diagnostics.String(), "read-error") {
		t.Fatalf("diagnostics = %q, want one OS detail line", diagnostics.String())
	}
	if !strings.Contains(out.String(), "Scan incomplete") {
		t.Fatalf("stdout = %q", out.String())
	}

	// Non-path labels fall back to the error code.
	var fallbackOut, fallbackDiagnostics bytes.Buffer
	o, err = NewOutputWithFormat(&fallbackOut, &fallbackDiagnostics, FormatText, "", Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Write(Result{Input: Input{Source: "stdin"}, Error: "read-error"}); err != nil {
		t.Fatal(err)
	}
	if got := fallbackDiagnostics.String(); got != "withhold: <stdin>: read-error\n" {
		t.Fatalf("fallback diagnostics = %q", got)
	}
}

func TestRunStopsAtCumulativeFindingLimit(t *testing.T) {
	t.Parallel()
	text := "synthetic input text"
	findings := make([]detector.TextFinding, detector.MaxTextFindings)
	fake := scannerFunc(func(context.Context, []byte) ([]detector.TextFinding, error) {
		return findings, nil
	})
	var results []Result
	summary, err := Run(context.Background(), Options{Text: &text, MaxBytes: 1024, Timeout: time.Second}, fake, func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Complete || summary.Errors != 1 || summary.Findings != detector.MaxTextFindings {
		t.Fatalf("summary=%+v results=%+v", summary, results)
	}
	if len(results) != 2 || results[0].Source != "text" || len(results[0].Findings) != detector.MaxTextFindings || results[1].Source != "scan" || results[1].Error != "finding-limit" {
		t.Fatalf("results=%+v", results)
	}
}

func TestRunStopsOnInputFindingLimitWithoutDoubleError(t *testing.T) {
	t.Parallel()
	text := "synthetic input text"
	fake := scannerFunc(func(context.Context, []byte) ([]detector.TextFinding, error) {
		return nil, detector.ErrFindingLimit
	})
	var results []Result
	summary, err := Run(context.Background(), Options{Text: &text, MaxBytes: 1024, Timeout: time.Second}, fake, func(result Result) error {
		results = append(results, result)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Complete || summary.Errors != 1 || summary.Findings != 0 {
		t.Fatalf("summary=%+v results=%+v", summary, results)
	}
	if len(results) != 1 || results[0].Source != "text" || results[0].Error != "finding-limit" {
		t.Fatalf("results=%+v", results)
	}
}

func TestRunRejectsRegularFileReplacedAfterDiscovery(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	if err := os.WriteFile("a.txt", []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("b.txt", []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	var swapped bool
	fake := scannerFunc(func(_ context.Context, data []byte) ([]detector.TextFinding, error) {
		if string(data) == "first" && !swapped {
			swapped = true
			if err := os.WriteFile("b.tmp", []byte("swapped"), 0600); err != nil {
				return nil, err
			}
			if err := os.Rename("b.tmp", "b.txt"); err != nil {
				return nil, err
			}
		}
		return nil, nil
	})
	var got []Result
	// Explicit targets are statted up front; b.txt is replaced before it is opened.
	summary, err := Run(context.Background(), Options{Paths: []string{"a.txt", "b.txt"}, MaxBytes: 1024, Timeout: time.Second}, fake, func(r Result) error {
		got = append(got, r)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Complete || summary.Errors != 1 || summary.FilesScanned != 1 {
		t.Fatalf("replaced file was not rejected: summary=%+v results=%+v", summary, got)
	}
	if len(got) != 2 || got[1].Error != "read-error" {
		t.Fatalf("expected read-error on replaced file, got %+v", got)
	}
}

func TestScanReaderEnforcesByteBudgetWhenFileGrows(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "growing.txt")
	initial := strings.Repeat("a", 600)
	if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}

	t.Run("growth-with-headroom", func(t *testing.T) {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		// Append after open/stat so actual data exceeds sizeHint (600 bytes).
		grownContent := initial + strings.Repeat("b", 1800)
		if err := os.WriteFile(path, []byte(grownContent), 0600); err != nil {
			t.Fatal(err)
		}
		budget := newByteBudget(8192)
		reserved, err := budget.acquire(context.Background(), 601)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { budget.release(reserved) }()

		var seen []byte
		fake := scannerFunc(func(_ context.Context, data []byte) ([]detector.TextFinding, error) {
			seen = append([]byte(nil), data...)
			return nil, nil
		})
		res := scanReader(context.Background(), Input{Source: "file"}, f, false, 4096, 600, budget, &reserved, fake)
		if !res.Scanned || res.Error != "" || res.Bytes != int64(len(grownContent)) || string(seen) != grownContent {
			t.Fatalf("grown scan failed: res=%+v len(seen)=%d", res, len(seen))
		}
		if budget.peak() > budget.limit || reserved < int64(len(grownContent)) {
			t.Fatalf("budget accounting mismatch: peak=%d reserved=%d limit=%d", budget.peak(), reserved, budget.limit)
		}
	})

	t.Run("growth-under-contention-stays-within-budget", func(t *testing.T) {
		if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		grownContent := initial + strings.Repeat("c", 1400) // 2000 bytes > sizeHint 600
		if err := os.WriteFile(path, []byte(grownContent), 0600); err != nil {
			t.Fatal(err)
		}
		const (
			limit    int64 = 4096
			maxBytes int64 = 3072
		)
		budget := newByteBudget(limit)
		// Another worker holds 3000 bytes; remaining headroom (1096) fits sizeHint+1 (601)
		// but cannot fit the grown file (~2000 -> cap 4096 / maxBytes+1 = 3073).
		otherHeld, err := budget.acquire(context.Background(), 3000)
		if err != nil {
			t.Fatal(err)
		}
		reserved, err := budget.acquire(context.Background(), 601)
		if err != nil {
			t.Fatal(err)
		}

		// Release the other worker shortly after so the contending grower can reacquire.
		go func() {
			time.Sleep(20 * time.Millisecond)
			budget.release(otherHeld)
		}()

		var seen []byte
		fake := scannerFunc(func(_ context.Context, data []byte) ([]detector.TextFinding, error) {
			seen = append([]byte(nil), data...)
			return nil, nil
		})
		res := scanReader(context.Background(), Input{Source: "file"}, f, false, maxBytes, 600, budget, &reserved, fake)
		budget.release(reserved)
		if !res.Scanned || res.Error != "" || res.Bytes != int64(len(grownContent)) || string(seen) != grownContent {
			t.Fatalf("contended grown scan failed: res=%+v len(seen)=%d", res, len(seen))
		}
		if budget.peak() > limit {
			t.Fatalf("byteBudget exceeded limit under file growth: peak=%d limit=%d", budget.peak(), limit)
		}
	})

	t.Run("growth-over-max-bytes-reports-over-cap", func(t *testing.T) {
		if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := os.WriteFile(path, []byte(strings.Repeat("d", 2000)), 0600); err != nil {
			t.Fatal(err)
		}
		budget := newByteBudget(4096)
		reserved, err := budget.acquire(context.Background(), 601)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { budget.release(reserved) }()

		fake := scannerFunc(func(context.Context, []byte) ([]detector.TextFinding, error) {
			t.Fatal("scanner must not run on over-cap file")
			return nil, nil
		})
		res := scanReader(context.Background(), Input{Source: "file"}, f, false, 1024, 600, budget, &reserved, fake)
		if res.Scanned || res.Error != "over-cap" {
			t.Fatalf("expected over-cap, got %+v", res)
		}
		if budget.peak() > budget.limit {
			t.Fatalf("byteBudget exceeded limit on over-cap growth: peak=%d limit=%d", budget.peak(), budget.limit)
		}
	})
}

func TestOutputTextColorMatchesPlainAndNeverStylesJSONOrSARIF(t *testing.T) {
	t.Parallel()
	sgr := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	path := "app/config.env"
	findingsResult := Result{
		Input: Input{Source: "file", Path: &path},
		Findings: []detector.TextFinding{
			{RuleID: "generic-api-key", Kind: "secret", StartLine: 4, StartColumn: 12},
			{RuleID: "custom-policy", Kind: "policy", StartLine: 9, StartColumn: 1, Encoded: true},
		},
	}

	summaries := []struct {
		name    string
		results []Result
		summary Summary
	}{
		{
			name:    "findings",
			results: []Result{findingsResult},
			summary: Summary{Complete: true, InputsScanned: 2, FilesScanned: 2, InputsWithFindings: 1, Findings: 2, Skipped: map[string]int{}},
		},
		{
			name:    "clean",
			summary: Summary{Complete: true, InputsScanned: 3, FilesScanned: 3, Skipped: map[string]int{}},
		},
		{
			name:    "clean-empty",
			summary: Summary{Complete: true, Skipped: map[string]int{}},
		},
		{
			name:    "incomplete",
			results: []Result{findingsResult},
			summary: Summary{Complete: false, InputsScanned: 2, FilesScanned: 2, InputsWithFindings: 1, Findings: 2, Errors: 1, Skipped: map[string]int{"binary": 1}},
		},
	}

	for _, tc := range summaries {
		t.Run(tc.name, func(t *testing.T) {
			var plainBuf, plainDiag, colorBuf, colorDiag bytes.Buffer
			plainOut, err := NewOutputWithFormat(&plainBuf, &plainDiag, FormatText, "1.0.0", Selection{})
			if err != nil {
				t.Fatal(err)
			}
			colorOut, err := NewOutputWithFormat(&colorBuf, &colorDiag, FormatText, "1.0.0", Selection{})
			if err != nil {
				t.Fatal(err)
			}
			colorOut.SetColor(true)

			for _, r := range tc.results {
				if err := plainOut.Write(r); err != nil {
					t.Fatal(err)
				}
				if err := colorOut.Write(r); err != nil {
					t.Fatal(err)
				}
			}
			if err := plainOut.Finish(tc.summary); err != nil {
				t.Fatal(err)
			}
			if err := colorOut.Finish(tc.summary); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(plainBuf.String(), "\x1b[") {
				t.Fatalf("plain output contained ANSI escapes: %q", plainBuf.String())
			}
			if !strings.Contains(colorBuf.String(), "\x1b[") {
				t.Fatalf("colored output missing ANSI escapes: %q", colorBuf.String())
			}
			if got, want := sgr.ReplaceAllString(colorBuf.String(), ""), plainBuf.String(); got != want {
				t.Fatalf("stripped color output != plain output:\ngot:  %q\nwant: %q", got, want)
			}
		})
	}

	for _, format := range []Format{FormatJSON, FormatSARIF} {
		t.Run(string(format)+"-ignores-color", func(t *testing.T) {
			var out, diag bytes.Buffer
			w, err := NewOutputWithFormat(&out, &diag, format, "1.0.0", Selection{})
			if err != nil {
				t.Fatal(err)
			}
			w.SetColor(true)
			if err := w.Write(findingsResult); err != nil {
				t.Fatal(err)
			}
			if err := w.Finish(Summary{Complete: true, InputsScanned: 1, FilesScanned: 1, InputsWithFindings: 1, Findings: 2, Skipped: map[string]int{}}); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), "\x1b[") {
				t.Fatalf("%s output unexpectedly contained ANSI escapes", format)
			}
		})
	}
}
