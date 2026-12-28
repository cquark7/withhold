package detector

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestInspectionPreservesOccurrencesAndByteLocations(t *testing.T) {
	t.Parallel()
	const token = "AKIA4X7Q2W3K7MNDZBXP"
	const prefix = "heading\r\n用户 🚀 "
	text := prefix + token + " dev@example.com " + token + "\r\n"
	d, err := NewInspection("")
	if err != nil {
		t.Fatal(err)
	}
	findings, err := d.Inspect(context.Background(), text)
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings=%v error=%v", findings, err)
	}
	for _, f := range findings {
		value := text[f.Start:f.End]
		if f.StartLine != 2 || f.EndLine != 2 || f.StartColumn != f.Start-len("heading\r\n")+1 || f.EndColumn != f.End-len("heading\r\n")+1 || f.Encoded {
			t.Fatalf("incorrect original location: %+v", f)
		}
		if f.RuleID != "aws-access-token" || value != token {
			t.Fatal("span does not cover the original match")
		}
	}
}

func TestInspectionReportsEncodedSourceAndDistinctMultipartComponents(t *testing.T) {
	t.Parallel()
	d, err := NewInspection("")
	if err != nil {
		t.Fatal(err)
	}
	const token = "AKIA4X7Q2W3K7MNDZBXP"
	const secret = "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"
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		encoded := enc.EncodeToString([]byte("AA? " + strings.Repeat("padding ", 8) + token))
		const prefix = "用户 encoded=("
		findings, err := d.Inspect(context.Background(), prefix+encoded+")")
		if err != nil || len(findings) != 1 || !findings[0].Encoded || findings[0].Start < len(prefix) || findings[0].End > len(prefix)+len(encoded) {
			t.Fatalf("encoded source location: %v, %v", findings, err)
		}
	}
	text := "AWS_ACCESS_KEY_ID=" + token + "\nAWS_SECRET_ACCESS_KEY=" + secret
	findings, err := d.Inspect(context.Background(), text)
	if err != nil || len(findings) != 2 {
		t.Fatalf("multipart findings: %v, %v", findings, err)
	}
	if findings[0].RuleID != "aws-access-token" || findings[0].StartLine != 1 || findings[1].RuleID != "aws-secret-access-key" || findings[1].StartLine != 2 {
		t.Fatal("multipart locations were not preserved")
	}
	var many strings.Builder
	many.WriteString("AWS_ACCESS_KEY_ID=" + token + " ")
	for i := range 101 {
		fmt.Fprintf(&many, "AWS_SECRET_ACCESS_KEY=%s%03d ", secret[:37], i)
	}
	if findings, err := d.Inspect(context.Background(), many.String()); !errors.Is(err, ErrFindingLimit) || findings != nil {
		t.Fatalf("expected incomplete finding report, got %d findings and %v", len(findings), err)
	}

}

func TestInspectionRejectsTruncatedFindings(t *testing.T) {
	t.Parallel()
	d, err := NewInspection("")
	if err != nil {
		t.Fatal(err)
	}
	const value = "AKIA4X7Q2W3K7MNDZBXP"
	if _, err := d.Inspect(context.Background(), strings.Repeat(value+"\n", MaxTextFindings+1)); !errors.Is(err, ErrFindingLimit) {
		t.Fatalf("expected finding limit, got %v", err)
	}
	if hits, err := d.Inspect(context.Background(), "ordinary text"); err != nil || len(hits) != 0 {
		t.Fatalf("failed scan prevented clean engine reuse: %v", err)
	}
}

func TestSourceLocationsAcrossCheckpointsAndLongLines(t *testing.T) {
	t.Parallel()
	text := "用户\r\n" + strings.Repeat("x", sourceBlock*2) + strings.Repeat("\n", sourceBlock) + "end\n"
	index := indexSource(text)
	for _, offset := range []int{0, 1, sourceBlock - 1, sourceBlock, sourceBlock + 1, len(text) - 1, len(text)} {
		prefix := text[:offset]
		line, column := index.position(offset)
		if line != strings.Count(prefix, "\n")+1 || column != offset-strings.LastIndexByte(prefix, '\n') {
			t.Fatalf("incorrect position for byte %d: %d:%d", offset, line, column)
		}
		if actual, err := index.offset(line, column); err != nil || actual != offset {
			t.Fatalf("location roundtrip for %d: %d, %v", offset, actual, err)
		}
	}
}

func TestInspectionChunkedLargeAndSingleLineInputsPreserveLocations(t *testing.T) {
	t.Parallel()
	d, err := NewInspection("")
	if err != nil {
		t.Fatal(err)
	}
	const token = "AKIA4X7Q2W3K7MNDZBXP"
	encoded := base64.StdEncoding.EncodeToString([]byte("AA? " + strings.Repeat("padding ", 8) + token))

	t.Run("multiline", func(t *testing.T) {
		pad := strings.Repeat("ordinary application line with text\n", 4500) // ~162 KiB > chunkThreshold
		text := "用户 line1 " + token + "\n" + pad + "tail " + encoded + "\n"
		findings, err := d.Inspect(context.Background(), text)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 2 {
			t.Fatalf("got %d findings: %+v", len(findings), findings)
		}
		if findings[0].RuleID != "aws-access-token" || findings[0].Encoded || text[findings[0].Start:findings[0].End] != token || findings[0].StartLine != 1 {
			t.Fatalf("first finding mismatch: %+v", findings[0])
		}
		if findings[1].RuleID != "aws-access-token" || !findings[1].Encoded || !strings.Contains(encoded, text[findings[1].Start:findings[1].End]) || findings[1].StartLine != 4502 {
			t.Fatalf("encoded finding mismatch: %+v", findings[1])
		}
	})

	t.Run("single-line", func(t *testing.T) {
		prefix := "用户 " + strings.Repeat("a", 150*1024) + " "
		text := prefix + token + " " + strings.Repeat("b", 10*1024)
		findings, err := d.Inspect(context.Background(), text)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 {
			t.Fatalf("got %d findings: %+v", len(findings), findings)
		}
		f := findings[0]
		if f.RuleID != "aws-access-token" || f.Start != len(prefix) || f.End != len(prefix)+len(token) || f.StartLine != 1 || f.StartColumn != len(prefix)+1 {
			t.Fatalf("single-line finding mismatch: %+v", f)
		}
	})
}

func syntheticPEMPrivateKey() string {
	return "-----BEGIN RSA PRIVATE KEY-----\n" +
		"MIIEowIBAAKCAQEAt8f7q4K2m9P5x1R6v3N8b0C4d7F2h5J9k1L3m6N8p0Q2r4S6\n" +
		"t8U0v2W4x6Y8z0A2b4C6d8E0f2G4h6I8j0K2l4M6n8O0p2Q4r6S8t0U2v4W6x8Y0\n" +
		"z2A4b6C8d0E2f4G6h8I0j2K4l6M8n0O2p4Q6r8S0t2U4v6W8x0Y2z4A6b8C0d2E4\n" +
		"-----END RSA PRIVATE KEY-----"
}

func TestInspectionAcrossChunkBoundaries(t *testing.T) {
	t.Parallel()
	d, err := NewInspection("")
	if err != nil {
		t.Fatal(err)
	}
	const (
		token  = "AKIA4X7Q2W3K7MNDZBXP"
		secret = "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"
	)

	t.Run("pem-straddles-cut", func(t *testing.T) {
		pem := syntheticPEMPrivateKey()
		// Place BEGIN header before chunkThreshold and END footer after the first cut.
		line := strings.Repeat("x", 63) + "\n" // 64 bytes/line
		pad := strings.Repeat(line, chunkThreshold/len(line)-1)
		text := pad + pem + "\n" + strings.Repeat("tail line\n", 100)
		wantStart := len(pad)
		wantEnd := wantStart + len(pem)
		wantStartLine := strings.Count(pad, "\n") + 1
		wantEndLine := wantStartLine + strings.Count(pem, "\n")

		inspected, err := d.Inspect(context.Background(), text)
		if err != nil {
			t.Fatal(err)
		}
		if len(inspected) != 1 {
			t.Fatalf("Inspect got %d findings: %+v", len(inspected), inspected)
		}
		f := inspected[0]
		if f.RuleID != "private-key" || f.Start != wantStart || f.End != wantEnd || f.StartLine != wantStartLine || f.EndLine != wantEndLine {
			t.Fatalf("Inspect boundary PEM mismatch: got %+v want [%d:%d] lines %d-%d", f, wantStart, wantEnd, wantStartLine, wantEndLine)
		}

	})

	t.Run("multipart-proximity-straddles-cut", func(t *testing.T) {
		// aws-secret-access-key is a component-only rule (SkipReport=true, within=5L)
		// that only matches when paired with aws-access-token in the same fragment.
		line := strings.Repeat("a", 63) + "\n" // 64 bytes/line
		pad := strings.Repeat(line, chunkThreshold/len(line)-1)
		// Put AWS_ACCESS_KEY_ID on the last line of chunk 0 and AWS_SECRET_ACCESS_KEY
		// right after the first newline past chunkThreshold.
		mid := "AWS_ACCESS_KEY_ID=" + token + "\n"
		after := "AWS_SECRET_ACCESS_KEY=" + secret + "\n"
		text := pad + mid + after + strings.Repeat("trailing\n", 100)

		inspected, err := d.Inspect(context.Background(), text)
		if err != nil {
			t.Fatal(err)
		}
		if len(inspected) != 2 {
			t.Fatalf("multipart Inspect got %d findings: %+v", len(inspected), inspected)
		}
		if inspected[0].RuleID != "aws-access-token" || inspected[1].RuleID != "aws-secret-access-key" {
			t.Fatalf("multipart rules mismatch: %+v", inspected)
		}
		if text[inspected[0].Start:inspected[0].End] != token || !strings.Contains(text[inspected[1].Start:inspected[1].End], secret) || inspected[0].StartLine != strings.Count(pad, "\n")+1 || inspected[1].StartLine != strings.Count(pad, "\n")+2 {
			t.Fatalf("multipart spans mismatch: %+v", inspected)
		}
	})

	t.Run("encoded-payload-straddles-single-line-cut", func(t *testing.T) {
		// No newlines and no delimiters within 4 KiB of chunkThreshold so chooseChunkCut
		// splits mid-token inside the base64 blob; overlap must detect it once without
		// boundary-clipped duplicates.
		payload := strings.Repeat("A", 3000) + " " + token + " " + strings.Repeat("B", 3000)
		encoded := base64.StdEncoding.EncodeToString([]byte(payload))
		prefix := strings.Repeat("x", chunkThreshold-len(encoded)/2) + `="`
		text := prefix + encoded + `"` + strings.Repeat("y", 8192)

		inspected, err := d.Inspect(context.Background(), text)
		if err != nil {
			t.Fatal(err)
		}
		if len(inspected) != 1 {
			t.Fatalf("encoded boundary Inspect got %d findings: %+v", len(inspected), inspected)
		}
		f := inspected[0]
		if f.RuleID != "aws-access-token" || !f.Encoded || f.StartLine != 1 || f.EndLine != 1 || f.Start < len(prefix) || f.End > len(prefix)+len(encoded) {
			t.Fatalf("encoded boundary mismatch: %+v", f)
		}
	})

	t.Run("single-line-raw-secret-straddles-cut-and-overlap-dedups", func(t *testing.T) {
		// Place a secret directly across chunkThreshold with no chunk delimiters nearby
		// (using '=' which delimits tokens for regexes without triggering chunk cuts),
		// plus another secret inside the overlap zone to confirm single reporting.
		overlapPrefix := strings.Repeat("z", chunkThreshold-4096)
		gapLen := (chunkThreshold - len(token)/2) - (len(overlapPrefix) + 1 + len(token) + 2)
		prefix := overlapPrefix + " " + token + " " + strings.Repeat("q", gapLen) + "="
		text := prefix + token + "=" + strings.Repeat("r", 8192)

		inspected, err := d.Inspect(context.Background(), text)
		if err != nil {
			t.Fatal(err)
		}
		if len(inspected) != 2 {
			t.Fatalf("expected 2 deduplicated findings, got %d: %+v", len(inspected), inspected)
		}
		if inspected[0].Start != len(overlapPrefix)+1 || inspected[1].Start != len(prefix) {
			t.Fatalf("unexpected offsets: %+v", inspected)
		}
	})
}

func TestDetectorInspectIsSafeForConcurrentUse(t *testing.T) {
	t.Parallel()
	d, err := NewInspection("")
	if err != nil {
		t.Fatal(err)
	}
	const token = "AKIA4X7Q2W3K7MNDZBXP"
	small := "token = " + token + "\n"
	large := strings.Repeat("clean line\n", 15000) + small

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := range 16 {
		wg.Go(func() {
			input := small
			if i%2 == 1 {
				input = large
			}
			for range 4 {
				findings, err := d.Inspect(context.Background(), input)
				if err != nil {
					errs <- err
					return
				}
				if len(findings) != 1 {
					errs <- fmt.Errorf("got %d findings, want 1", len(findings))
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func BenchmarkInspectText(b *testing.B) {
	d, err := NewInspection("")
	if err != nil {
		b.Fatal(err)
	}
	for _, test := range []struct{ name, text string }{
		{"small", "ordinary application configuration\n"},
		{"source", strings.Repeat("export const greeting = 'hello world';\n", 1024)},
	} {
		b.Run(test.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(test.text)))
			for b.Loop() {
				findings, err := d.Inspect(context.Background(), test.text)
				if err != nil || len(findings) != 0 {
					b.Fatalf("findings=%v error=%v", findings, err)
				}
			}
		})
	}
}
