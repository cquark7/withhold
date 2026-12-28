package detector

import (
	"context"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/scan"
)

func TestNewInspectionConcurrentSafe(t *testing.T) {
	t.Parallel()
	const sample = "AWS_ACCESS_KEY_ID=AKIA4X7Q2W3K7MNDZBXP\n"
	var wg sync.WaitGroup
	for _, conf := range []string{"", "low", "medium", "high", "MEDIUM", "any"} {
		for range 3 {
			wg.Add(1)
			go func(c string) {
				defer wg.Done()
				d, err := NewInspection(c)
				if err != nil {
					t.Errorf("NewInspection(%q): %v", c, err)
					return
				}
				findings, err := d.Inspect(context.Background(), sample)
				if err != nil || len(findings) == 0 {
					t.Errorf("Inspect(%q): findings=%d err=%v", c, len(findings), err)
				}
			}(conf)
		}
	}
	wg.Wait()
}

func TestPatchedStockRulesPrecompile(t *testing.T) {
	t.Parallel()
	cfg, err := detectorConfig()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scan.New(cfg, append(engineOptions(""), scan.WithPrecompile())...); err != nil {
		t.Fatal(err)
	}
}

func TestTextFindingReportsUTF8RuneColumns(t *testing.T) {
	t.Parallel()
	d, err := NewInspection("")
	if err != nil {
		t.Fatal(err)
	}
	const token = "AKIA4X7Q2W3K7MNDZBXP"
	const prefix = "用户 🚀 "
	findings, err := d.Inspect(context.Background(), prefix+token+"\n")
	if err != nil {
		t.Fatal(err)
	}
	var finding *TextFinding
	for i := range findings {
		if findings[i].RuleID == "aws-access-token" {
			finding = &findings[i]
			break
		}
	}
	if finding == nil {
		t.Fatalf("missing aws-access-token finding: %+v", findings)
	}
	byteStart := len(prefix) + 1
	runeStart := utf8.RuneCountInString(prefix) + 1
	if finding.StartColumn != byteStart || finding.EndColumn != byteStart+len(token) {
		t.Fatalf("byte columns = %d:%d, want %d:%d", finding.StartColumn, finding.EndColumn, byteStart, byteStart+len(token))
	}
	if finding.StartRuneColumn != runeStart || finding.EndRuneColumn != runeStart+utf8.RuneCountInString(token) {
		t.Fatalf("rune columns = %d:%d, want %d:%d", finding.StartRuneColumn, finding.EndRuneColumn, runeStart, runeStart+utf8.RuneCountInString(token))
	}
	if finding.StartRuneColumn >= finding.StartColumn {
		t.Fatalf("rune column %d must be smaller than byte column %d", finding.StartRuneColumn, finding.StartColumn)
	}
}

func TestSourceIndexPositionWithRunesAcrossBlockBoundary(t *testing.T) {
	t.Parallel()
	// Place a 4-byte emoji straddling the 4096-byte sourceBlock boundary (bytes 4094..4097)
	// followed by a token on the same single line, then a second line after a newline.
	line1Prefix := strings.Repeat("a", sourceBlock-2) + "🔑x"
	text := line1Prefix + "TOKEN\n用户Z"
	idx := indexSource(text)

	tokenOffset := len(line1Prefix)
	line, byteCol, runeCol := idx.positionWithRunes(tokenOffset)
	wantByteCol := len(line1Prefix) + 1
	wantRuneCol := utf8.RuneCountInString(line1Prefix) + 1
	if line != 1 || byteCol != wantByteCol || runeCol != wantRuneCol {
		t.Fatalf("across boundary: got (%d,%d,%d), want (1,%d,%d)", line, byteCol, runeCol, wantByteCol, wantRuneCol)
	}

	zOffset := len(text) - 1
	line2, byteCol2, runeCol2 := idx.positionWithRunes(zOffset)
	if line2 != 2 || byteCol2 != len("用户")+1 || runeCol2 != 3 {
		t.Fatalf("line 2: got (%d,%d,%d), want (2,%d,3)", line2, byteCol2, runeCol2, len("用户")+1)
	}
}
