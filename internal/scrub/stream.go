package scrub

import (
	"sort"
	"strings"
)

// SplitBoundary returns the number of leading bytes of chunk that can be
// emitted safely without losing a match split across reads. Patterns must be
// ordered longest-first. Any trailing partial pattern prefix—including a longer
// pattern whose proper prefix overlaps an earlier shorter match—is held back
// for the next chunk; chunks that neither match nor end in a partial prefix are
// emitted immediately so interactive prompts without a newline are not buffered.
func SplitBoundary(chunk string, patterns []string) int {
	if len(chunk) == 0 || len(patterns) == 0 {
		return len(chunk)
	}
	matches := collectMatches(chunk, patterns)
	consumed := 0
	pendingStart := len(chunk) - pendingPrefix(chunk, patterns)
	for _, m := range matches {
		if m.start < consumed {
			continue
		}
		if pendingStart <= m.start {
			break
		}
		consumed = m.end
		if consumed > pendingStart {
			pendingStart = len(chunk) - pendingPrefix(chunk[consumed:], patterns)
		}
	}
	return pendingStart
}

type match struct {
	start int
	end   int
	order int
}

func collectMatches(s string, patterns []string) []match {
	var matches []match
	for order, pattern := range patterns {
		if pattern == "" || len(pattern) > len(s) {
			continue
		}
		for offset := 0; offset <= len(s)-len(pattern); {
			idx := strings.Index(s[offset:], pattern)
			if idx < 0 {
				break
			}
			start := offset + idx
			matches = append(matches, match{start: start, end: start + len(pattern), order: order})
			offset = start + 1
		}
	}
	if len(matches) == 0 {
		return nil
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].start != matches[j].start {
			return matches[i].start < matches[j].start
		}
		return matches[i].order < matches[j].order
	})
	return matches
}

func pendingPrefix(tail string, patterns []string) int {
	hold := 0
	for _, pattern := range patterns {
		maxK := len(pattern) - 1
		if maxK > len(tail) {
			maxK = len(tail)
		}
		for k := maxK; k > hold; k-- {
			if strings.HasSuffix(tail, pattern[:k]) {
				hold = k
				break
			}
		}
	}
	return hold
}
