package inspect

import (
	"bufio"
	"bytes"
	"errors"

	"github.com/cquark7/withhold/internal/detector"
)

const (
	boundedLineSlack    = 16
	minBoundedLineLimit = 64 * 1024
)

var errInspectFindingLimit = errors.New("inspection finding limit reached")

func boundedLineLimit(maxBytes int64) int64 {
	limit := maxBytes + boundedLineSlack
	if limit < minBoundedLineLimit {
		return minBoundedLineLimit
	}
	return limit
}

// readBoundedLine reads one newline-terminated line from r, retaining at most
// limit content bytes. Longer lines are drained without accumulating them and
// reported as truncated. hasNUL reports whether a NUL byte appeared anywhere
// in the line, including bytes read while draining a truncated line.
func readBoundedLine(r *bufio.Reader, limit int64) (line string, truncated, hasNUL bool, err error) {
	if limit < 0 {
		limit = 0
	}
	var buf []byte
	for {
		frag, readErr := r.ReadSlice('\n')
		if len(frag) > 0 {
			if bytes.IndexByte(frag, 0) >= 0 {
				hasNUL = true
			}
			if !truncated {
				chunk := frag
				if readErr == nil {
					chunk = frag[:len(frag)-1]
				}
				remaining := limit - int64(len(buf))
				if int64(len(chunk)) > remaining {
					if remaining > 0 {
						buf = append(buf, chunk[:remaining]...)
					}
					truncated = true
				} else {
					buf = append(buf, chunk...)
				}
			}
		}
		if readErr == nil {
			return string(buf), truncated, hasNUL, nil
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			continue
		}
		return string(buf), truncated, hasNUL, readErr
	}
}

func isHunkHeader(line string) bool {
	if len(line) < 4 || line[0] != '@' || line[1] != '@' {
		return false
	}
	i := 0
	for i < len(line) && line[i] == '@' {
		i++
	}
	return i < len(line) && line[i] == ' '
}

// recordResult folds r into summary, enforces the cumulative MaxTextFindings
// cap without emitting findings beyond the limit, and yields r. It returns
// errInspectFindingLimit once the finding cap is reached.
func recordResult(summary *Summary, r Result, yield func(Result) error) error {
	if r.Skipped != "" {
		summary.Skipped[r.Skipped]++
	}
	if r.Error != "" {
		summary.Errors++
		summary.Complete = false
	}
	if r.Scanned {
		summary.InputsScanned++
		if r.Source == "file" {
			summary.FilesScanned++
		}
		summary.BytesScanned += r.Bytes
	}
	hitCumulativeLimit := false
	if len(r.Findings) > 0 && summary.Findings+len(r.Findings) > detector.MaxTextFindings {
		remaining := detector.MaxTextFindings - summary.Findings
		if remaining < 0 {
			remaining = 0
		}
		r.Findings = r.Findings[:remaining]
		hitCumulativeLimit = true
	}
	summary.Findings += len(r.Findings)
	if len(r.Findings) != 0 {
		summary.InputsWithFindings++
	}
	if err := yield(r); err != nil {
		return err
	}
	if r.Error == "finding-limit" {
		return errInspectFindingLimit
	}
	if hitCumulativeLimit || summary.Findings >= detector.MaxTextFindings {
		summary.Complete = false
		summary.Errors++
		if err := yield(Result{Input: Input{Source: "scan"}, Error: "finding-limit"}); err != nil {
			return err
		}
		return errInspectFindingLimit
	}
	return nil
}
