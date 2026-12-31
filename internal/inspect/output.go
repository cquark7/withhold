package inspect

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/cquark7/withhold/internal/detector"
)

type Selection struct {
	Secrets       bool   `json:"secrets"`
	SecretVersion string `json:"secret_version,omitempty"`
	Confidence    string `json:"confidence"`
	MaxBytes      int64  `json:"max_bytes"`
	ScanTimeout   string `json:"scan_timeout"`
}

type ScanError struct {
	Input
	Code string `json:"code"`
}

// Format selects the scan report encoding.
type Format string

const (
	FormatText  Format = "text"
	FormatJSON  Format = "json"
	FormatSARIF Format = "sarif"
)

// Output streams occurrences rather than retaining a repository-wide report
// for text and JSON formats, and assembles a value-free SARIF 2.1.0 document
// when FormatSARIF is selected. Only the first 128 error details are retained;
// the summary counts every error.
type Output struct {
	w           *bufio.Writer
	diagnostics io.Writer
	format      Format
	color       bool
	selection   Selection
	errors      []ScanError
	rows        int
	sarif       *sarifCollector
}

// SetColor enables or disables ANSI 16-color SGR styling for FormatText output.
// Machine-readable formats (JSON, SARIF) are never styled.
func (o *Output) SetColor(enabled bool) {
	o.color = enabled && o.format == FormatText
}

func (o *Output) ansi(code, text string) string {
	if !o.color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func NewOutputWithFormat(w, diagnostics io.Writer, format Format, toolVersion string, selection Selection) (*Output, error) {
	switch format {
	case "", FormatText:
		format = FormatText
	case FormatJSON, FormatSARIF:
	default:
		return nil, fmt.Errorf("inspect: unsupported output format %q", format)
	}
	o := &Output{
		w:           bufio.NewWriter(w),
		diagnostics: diagnostics,
		format:      format,
		selection:   selection,
		errors:      []ScanError{},
	}
	if format == FormatJSON {
		data, err := json.Marshal(selection)
		if err != nil {
			return nil, err
		}
		if _, err := fmt.Fprintf(o.w, `{"schema":1,"detectors":%s,"findings":[`, data); err != nil {
			return nil, err
		}
	}
	if format == FormatSARIF {
		o.sarif = newSARIFCollector(toolVersion)
	}
	return o, nil
}

// SanitizeDisplay escapes strings containing non-printable runes or invalid
// UTF-8 so terminal output cannot be spoofed with control sequences.
func SanitizeDisplay(s string) string {
	return displayPath(s)
}

func displayPath(path string) string {
	if !utf8.ValidString(path) {
		return strconv.QuoteToGraphic(path)
	}
	for _, r := range path {
		if !strconv.IsPrint(r) {
			return strconv.QuoteToGraphic(path)
		}
	}
	return path
}

// diagnosePathError checks a failed path read-only and returns its OS error
// detail without the path prefix, or "" when the path itself is readable.
func diagnosePathError(label string) string {
	if label == "" || strings.HasPrefix(label, "<") {
		return ""
	}
	info, err := os.Lstat(label)
	if err != nil {
		return pathErrorText(err)
	}
	if info.IsDir() {
		dir, err := os.Open(label)
		if err != nil {
			return pathErrorText(err)
		}
		_, readErr := dir.Readdirnames(1)
		closeErr := dir.Close()
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return pathErrorText(readErr)
		}
		if closeErr != nil {
			return pathErrorText(closeErr)
		}
		return ""
	}
	if !info.Mode().IsRegular() {
		return ""
	}
	file, err := os.Open(label)
	if err != nil {
		return pathErrorText(err)
	}
	if closeErr := file.Close(); closeErr != nil {
		return pathErrorText(closeErr)
	}
	return ""
}

func pathErrorText(err error) string {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Err != nil {
		return pathErr.Err.Error()
	}
	return err.Error()
}

// DiagnosticDetail returns a safe, value-free diagnostic string for a failed
// scan result.
func DiagnosticDetail(r Result) string {
	detail := r.Error
	switch r.Error {
	case "walk-error", "read-error", "unsupported-input":
		if pathDetail := diagnosePathError(r.Label()); pathDetail != "" {
			detail = pathDetail
		}
	}
	return fmt.Sprintf("withhold: %s: %s", displayPath(r.Label()), detail)
}

func (o *Output) Write(r Result) error {
	for _, f := range r.Findings {
		switch o.format {
		case FormatJSON:
			data, err := json.Marshal(struct {
				Input
				detector.TextFinding
			}{r.Input, f})
			if err != nil {
				return err
			}
			if o.rows != 0 {
				if _, err := o.w.WriteString(","); err != nil {
					return err
				}
			}
			if _, err := o.w.Write(data); err != nil {
				return err
			}
		case FormatSARIF:
			o.sarif.addFinding(r.Input, f)
		default:
			note := ""
			if f.Encoded {
				note += o.ansi("2", " (encoded source)")
			}
			kindCode := "1;33"
			if f.Kind == "secret" {
				kindCode = "1;31"
			}
			loc := o.ansi("2", fmt.Sprintf(":%d:%d", f.StartLine, f.StartColumn))
			if _, err := fmt.Fprintf(o.w, "%s%s  %s  %s%s\n",
				o.ansi("36", displayPath(r.Label())),
				loc,
				o.ansi(kindCode, f.Kind),
				o.ansi("1", f.RuleID),
				note); err != nil {
				return err
			}
		}
		o.rows++
	}
	if r.Error != "" {
		if len(o.errors) < 128 {
			o.errors = append(o.errors, ScanError{Input: r.Input, Code: r.Error})
		}
		if o.format == FormatText {
			detail := r.Error
			switch r.Error {
			case "walk-error", "read-error", "unsupported-input":
				if pathDetail := diagnosePathError(r.Label()); pathDetail != "" {
					detail = pathDetail
				}
			}
			if _, err := fmt.Fprintf(o.diagnostics, "withhold: %s: %s\n", displayPath(r.Label()), detail); err != nil {
				return err
			}
		}
	}
	if o.format == FormatSARIF {
		return nil
	}
	return o.w.Flush()
}

func (o *Output) Finish(summary Summary) error {
	switch o.format {
	case FormatJSON:
		data, err := json.Marshal(struct {
			Summary       Summary     `json:"summary"`
			Errors        []ScanError `json:"errors"`
			ErrorsOmitted int         `json:"errors_omitted"`
		}{summary, o.errors, max(0, summary.Errors-len(o.errors))})
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(o.w, "],%s\n", data[1:]); err != nil {
			return err
		}
	case FormatSARIF:
		if err := o.sarif.write(o.w, summary, o.errors); err != nil {
			return err
		}
	default:
		if o.rows != 0 {
			if _, err := o.w.WriteString("\n"); err != nil {
				return err
			}
		}
		var skipped []string
		for reason, count := range summary.Skipped {
			skipped = append(skipped, fmt.Sprintf("%s: %d", reason, count))
		}
		sort.Strings(skipped)
		skippedSuffix := ""
		if len(skipped) != 0 {
			skippedSuffix = " Skipped: " + strings.Join(skipped, ", ") + "."
		}
		scannedLabel := formatScannedCount(summary.InputsScanned, summary.FilesScanned)
		switch {
		case !summary.Complete:
			if _, err := fmt.Fprintf(o.w, "%s — %d %s, %d %s (%s scanned).%s\n",
				o.ansi("1;33", "Scan incomplete"),
				summary.Findings, pluralize(summary.Findings, "finding", "findings"),
				summary.Errors, pluralize(summary.Errors, "error", "errors"),
				scannedLabel, skippedSuffix); err != nil {
				return err
			}
		case summary.Findings == 0:
			if summary.InputsScanned == 0 {
				if _, err := fmt.Fprintf(o.w, "%s — no eligible text inputs scanned.%s\n", o.ansi("1;32", "Clean"), skippedSuffix); err != nil {
					return err
				}
			} else {
				if _, err := fmt.Fprintf(o.w, "%s — %s scanned, no secrets found.%s\n", o.ansi("1;32", "Clean"), scannedLabel, skippedSuffix); err != nil {
					return err
				}
			}
		default:
			targetUnit := pluralize(summary.InputsWithFindings, "input", "inputs")
			if summary.FilesScanned == summary.InputsScanned && summary.FilesScanned > 0 {
				targetUnit = pluralize(summary.InputsWithFindings, "file", "files")
			}
			countText := fmt.Sprintf("%d %s", summary.Findings, pluralize(summary.Findings, "finding", "findings"))
			if _, err := fmt.Fprintf(o.w, "%s in %d %s (%s scanned).%s\n",
				o.ansi("1;31", countText),
				summary.InputsWithFindings, targetUnit,
				scannedLabel, skippedSuffix); err != nil {
				return err
			}
		}
	}
	return o.w.Flush()
}

func formatScannedCount(inputs, files int) string {
	if files == inputs && files > 0 {
		return fmt.Sprintf("%d %s", files, pluralize(files, "file", "files"))
	}
	if files > 0 {
		return fmt.Sprintf("%d %s (%d %s)", inputs, pluralize(inputs, "input", "inputs"), files, pluralize(files, "file", "files"))
	}
	return fmt.Sprintf("%d %s", inputs, pluralize(inputs, "input", "inputs"))
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}
