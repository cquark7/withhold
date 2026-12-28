package scrub

import "sort"

// plainPlaceholder is the generic redaction marker produced by scrubbers and
// is never safe to scrub as a secret pattern.
const plainPlaceholder = "[WITHHELD]"

// UniqueSortedPatterns filters out patterns shorter than MinPatternLen and the
// generic [WITHHELD] marker, then returns unique patterns ordered longest-first
// (ties broken lexicographically) so overlapping patterns prefer the longest
// secret.
func UniqueSortedPatterns(patterns []string) []string {
	seen := make(map[string]struct{}, len(patterns))
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if len(p) < MinPatternLen || p == plainPlaceholder {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

// BuildPatterns expands each secret value with Variants, appends extra literal
// patterns, and returns the de-duplicated longest-first table via
// UniqueSortedPatterns. Short values and extra patterns are ignored.
func BuildPatterns(values []string, extra []string) []string {
	patterns := make([]string, 0, len(extra))
	for _, value := range values {
		patterns = append(patterns, Variants(value)...)
	}
	patterns = append(patterns, extra...)
	return UniqueSortedPatterns(patterns)
}
