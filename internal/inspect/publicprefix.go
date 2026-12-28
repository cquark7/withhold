package inspect

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/policy"
)

var publicPrefixPattern = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])((?:` + publicPrefixAlternation() + `)[A-Z0-9_]*)[ \t]*(?:"[ \t]*)?[:=]`)

func publicPrefixAlternation() string {
	prefixes := policy.PublicEnvPrefixes()
	quoted := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		quoted[i] = regexp.QuoteMeta(prefix)
	}
	return strings.Join(quoted, "|")
}

// PublicPrefixScanner wraps any Scanner and reports detected secrets assigned
// to client-exposed environment variable prefixes.
type PublicPrefixScanner struct {
	Base Scanner
}

func (s *PublicPrefixScanner) Inspect(ctx context.Context, data []byte) ([]detector.TextFinding, error) {
	if s == nil || s.Base == nil {
		return nil, errors.New("public-prefix scanner requires a base scanner")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base, err := s.Base.Inspect(ctx, data)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	targetLines := make(map[int]bool)
	maxTarget := 0
	for _, finding := range base {
		if finding.Kind != "secret" || finding.StartLine < 1 {
			continue
		}
		if !targetLines[finding.StartLine] {
			targetLines[finding.StartLine] = true
			if finding.StartLine > maxTarget {
				maxTarget = finding.StartLine
			}
		}
	}
	policies := make(map[int]detector.TextFinding)
	if len(targetLines) != 0 {
		lineNo, start := 1, 0
		for start <= len(data) && lineNo <= maxTarget {
			end := len(data)
			if offset := bytes.IndexByte(data[start:], '\n'); offset >= 0 {
				end = start + offset
			}
			if targetLines[lineNo] {
				line := data[start:end]
				if len(line) > 0 && line[len(line)-1] == '\r' {
					line = line[:len(line)-1]
				}
				if span, ok := publicPrefixSpan(line); ok {
					policies[lineNo] = detector.TextFinding{
						RuleID:          "public-prefix-secret",
						Kind:            "policy",
						Start:           start + span[0],
						End:             start + span[1],
						StartLine:       lineNo,
						StartColumn:     span[0] + 1,
						EndLine:         lineNo,
						EndColumn:       span[1] + 1,
						StartRuneColumn: utf8.RuneCount(line[:span[0]]) + 1,
						EndRuneColumn:   utf8.RuneCount(line[:span[1]]) + 1,
					}
				}
			}
			if end >= len(data) {
				break
			}
			start = end + 1
			lineNo++
		}
	}
	appended := make([]detector.TextFinding, 0, len(policies))
	seenLine := make(map[int]bool)
	for _, finding := range base {
		if finding.Kind != "secret" {
			continue
		}
		if seenLine[finding.StartLine] {
			continue
		}
		seenLine[finding.StartLine] = true
		if policy, ok := policies[finding.StartLine]; ok {
			appended = append(appended, policy)
		}
	}
	if len(appended) == 0 {
		return base, nil
	}
	findings := make([]detector.TextFinding, 0, len(base)+len(appended))
	findings = append(findings, base...)
	findings = append(findings, appended...)
	return findings, nil
}

func publicPrefixSpan(line []byte) ([2]int, bool) {
	matches := publicPrefixPattern.FindSubmatchIndex(line)
	if len(matches) < 4 || matches[2] < 0 || matches[3] < 0 {
		return [2]int{}, false
	}
	return [2]int{matches[2], matches[3]}, true
}
