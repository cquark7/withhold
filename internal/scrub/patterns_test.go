package scrub

import (
	"slices"
	"testing"
)

func TestUniqueSortedPatternsFiltersDeduplicatesAndSorts(t *testing.T) {
	t.Parallel()
	in := []string{"abcd", "abcdef", "abce", "", "abc", "[WITHHELD]", "abcdef", "xy", "abcd"}
	got := UniqueSortedPatterns(in)
	want := []string{"abcdef", "abcd", "abce"}
	if !slices.Equal(got, want) {
		t.Fatalf("UniqueSortedPatterns() = %v, want %v", got, want)
	}
	if len(in) != 9 || in[1] != "abcdef" {
		t.Fatalf("UniqueSortedPatterns mutated its input: %v", in)
	}

	got = UniqueSortedPatterns([]string{"[WITHHELD]", "[WITHHELD:API_KEY]", "abcd"})
	want = []string{"[WITHHELD:API_KEY]", "abcd"}
	if !slices.Equal(got, want) {
		t.Fatalf("UniqueSortedPatterns(marker variants) = %v, want %v", got, want)
	}

	if got := UniqueSortedPatterns(nil); len(got) != 0 {
		t.Fatalf("UniqueSortedPatterns(nil) = %v, want empty", got)
	}
}

func TestBuildPatternsExpandsValuesAndExtras(t *testing.T) {
	t.Parallel()
	value := "s3cr3t/value"
	values := []string{value, "dev"}
	extra := []string{"extra-literal", "xyz", "[WITHHELD]", value}
	got := BuildPatterns(values, extra)

	if len(got) == 0 {
		t.Fatal("BuildPatterns returned no patterns")
	}
	if !slices.Contains(got, value) || !slices.Contains(got, "extra-literal") {
		t.Fatalf("BuildPatterns missing literal patterns: %v", got)
	}
	for _, variant := range Variants(value) {
		if !slices.Contains(got, variant) {
			t.Errorf("BuildPatterns missing variant %q", variant)
		}
	}
	seen := make(map[string]struct{}, len(got))
	for i, p := range got {
		if len(p) < MinPatternLen {
			t.Errorf("BuildPatterns kept short pattern %q", p)
		}
		if p == plainPlaceholder {
			t.Errorf("BuildPatterns kept plain placeholder %q", p)
		}
		if _, dup := seen[p]; dup {
			t.Errorf("BuildPatterns returned duplicate %q", p)
		}
		seen[p] = struct{}{}
		if slices.Contains(Variants("dev"), p) {
			t.Errorf("BuildPatterns included pattern %q from short value", p)
		}
		if i > 0 {
			prev := got[i-1]
			if len(prev) < len(p) || (len(prev) == len(p) && prev >= p) {
				t.Fatalf("BuildPatterns order invalid: %q before %q", prev, p)
			}
		}
	}
	if len(values) != 2 || values[0] != value {
		t.Fatalf("BuildPatterns mutated values: %v", values)
	}
	if len(extra) != 4 || extra[0] != "extra-literal" {
		t.Fatalf("BuildPatterns mutated extra: %v", extra)
	}
	if got := BuildPatterns(nil, nil); len(got) != 0 {
		t.Fatalf("BuildPatterns(nil, nil) = %v, want empty", got)
	}
}
