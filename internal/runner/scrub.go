package runner

import (
	"context"
	"io"
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/scrub"
)

const (
	defaultScrubPlaceholder = "[WITHHELD]"
	scrubChunkSize          = 32 * 1024
)

// ScrubSecret identifies one injected secret value to scrub from child
// stdout/stderr. When Name is non-empty, matched values are replaced with
// [WITHHELD:<Name>]; otherwise [WITHHELD] is used.
type ScrubSecret struct {
	Name  string
	Value string
}

func scrubPlaceholderFor(name string) string {
	if name == "" {
		return defaultScrubPlaceholder
	}
	return "[WITHHELD:" + name + "]"
}

type scrubPattern struct {
	pattern     string
	replacement string
}

func buildScrubPatterns(secrets []ScrubSecret) []scrubPattern {
	ordered := append([]ScrubSecret(nil), secrets...)
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Name != ordered[j].Name {
			return ordered[i].Name < ordered[j].Name
		}
		return ordered[i].Value < ordered[j].Value
	})

	byPattern := make(map[string]string, len(ordered)*2)
	var patterns []string
	for _, sec := range ordered {
		if len(sec.Value) < scrub.MinPatternLen {
			continue
		}
		marker := scrubPlaceholderFor(sec.Name)
		for _, variant := range scrub.Variants(sec.Value) {
			if variant == marker {
				continue
			}
			if _, exists := byPattern[variant]; !exists {
				byPattern[variant] = marker
			}
			patterns = append(patterns, variant)
		}
	}

	unique := scrub.UniqueSortedPatterns(patterns)
	out := make([]scrubPattern, 0, len(unique))
	for _, p := range unique {
		out = append(out, scrubPattern{pattern: p, replacement: byPattern[p]})
	}
	return out
}

// outputScrubber masks secret values and their common encoded variants
// incrementally across arbitrary read and newline boundaries without buffering
// interactive prompts that omit '\n'.
type outputScrubber struct {
	patterns []string
	replacer *strings.Replacer
}

func newOutputScrubber(secrets []ScrubSecret) *outputScrubber {
	items := buildScrubPatterns(secrets)
	if len(items) == 0 {
		return nil
	}
	patterns := make([]string, 0, len(items))
	pairs := make([]string, 0, len(items)*2)
	for _, item := range items {
		patterns = append(patterns, item.pattern)
		pairs = append(pairs, item.pattern, item.replacement)
	}
	return &outputScrubber{
		patterns: patterns,
		replacer: strings.NewReplacer(pairs...),
	}
}

func (s *outputScrubber) scrub(ctx context.Context, src io.Reader, dst io.Writer) {
	if s == nil || s.replacer == nil {
		_, _ = io.Copy(dst, src)
		return
	}
	buf := make([]byte, scrubChunkSize)
	var carry []byte
	flushBytes := func(data []byte) bool {
		if len(data) == 0 {
			return true
		}
		out := s.replacer.Replace(string(data))
		_, err := io.WriteString(dst, out)
		return err == nil
	}
	for {
		if ctx != nil && ctx.Err() != nil {
			_ = flushBytes(carry)
			return
		}
		n, err := src.Read(buf)
		if n > 0 {
			combined := make([]byte, 0, len(carry)+n)
			combined = append(combined, carry...)
			combined = append(combined, buf[:n]...)
			if err != nil {
				_ = flushBytes(combined)
				return
			}
			split := scrub.SplitBoundary(string(combined), s.patterns)
			if split > 0 {
				if !flushBytes(combined[:split]) {
					return
				}
			}
			if split < len(combined) {
				carry = append(carry[:0], combined[split:]...)
			} else {
				carry = carry[:0]
			}
		}
		if err != nil {
			if len(carry) > 0 {
				_ = flushBytes(carry)
			}
			return
		}
	}
}
