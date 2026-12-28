package scrub

import (
	"encoding/base64"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestVariantsShortAndLarge(t *testing.T) {
	t.Parallel()
	if got := Variants("abc"); len(got) != 0 {
		t.Fatalf("Variants(short) = %v, want empty", got)
	}
	large := strings.Repeat("A", MaxDerivedVariantBytes+1)
	got := Variants(large)
	if len(got) != 1 || got[0] != large {
		t.Fatalf("Variants(large) returned %d items, want literal only", len(got))
	}
}

func TestVariantsEncodingsAndURLUserinfo(t *testing.T) {
	t.Parallel()
	rawURL := "postgres://appuser:Sup3rS3cret!Pass@db.internal:5432/prod"
	got := Variants(rawURL)

	wantPresent := []string{
		rawURL,
		url.QueryEscape(rawURL),
		base64.StdEncoding.EncodeToString([]byte(rawURL)),
		"appuser:Sup3rS3cret!Pass",
		base64.StdEncoding.EncodeToString([]byte("appuser:Sup3rS3cret!Pass")),
		"Sup3rS3cret!Pass",
		url.QueryEscape("Sup3rS3cret!Pass"),
		base64.StdEncoding.EncodeToString([]byte("Sup3rS3cret!Pass")),
	}
	for _, want := range wantPresent {
		if !slices.Contains(got, want) {
			t.Errorf("Variants() missing %q", want)
		}
	}
}

func TestVariantsDoesNotAddDevDefaultPasswordStandalone(t *testing.T) {
	t.Parallel()
	got := Variants("postgres://postgres:postgres@localhost:5432/app")
	if slices.Contains(got, "postgres") {
		t.Fatalf("Variants() unexpectedly added standalone username==password %q", "postgres")
	}
	if !slices.Contains(got, "postgres:postgres") {
		t.Fatalf("Variants() missing user:pass pair")
	}

	gotShort := Variants("postgres://admin:short77@localhost:5432/app")
	if slices.Contains(gotShort, "short77") {
		t.Fatalf("Variants() unexpectedly added <8-char standalone password %q", "short77")
	}
	if !slices.Contains(gotShort, "admin:short77") {
		t.Fatalf("Variants() missing admin:short77 pair")
	}
}

func TestVariantsJSONMultiline(t *testing.T) {
	t.Parallel()
	pem := "-----BEGIN PRIVATE KEY-----\nline1/line2\n-----END PRIVATE KEY-----"
	got := Variants(pem)
	if !slices.Contains(got, `-----BEGIN PRIVATE KEY-----\nline1/line2\n-----END PRIVATE KEY-----`) {
		t.Fatalf("Variants() missing JSON-escaped multiline PEM")
	}
	if !slices.Contains(got, `-----BEGIN PRIVATE KEY-----\nline1\/line2\n-----END PRIVATE KEY-----`) {
		t.Fatalf("Variants() missing JSON forward-slash escaped PEM")
	}
}

func TestVariantsPercentEncodedURLPassword(t *testing.T) {
	t.Parallel()
	rawPass := "LongS3cr3t!P@ss%2FWord99"
	decodedPass := "LongS3cr3t!P@ss/Word99"
	rawURL := "postgres://app:" + rawPass + "@db.internal:5432/app"
	got := Variants(rawURL)

	for _, want := range []string{
		rawPass,
		base64.StdEncoding.EncodeToString([]byte(rawPass)),
		decodedPass,
		base64.StdEncoding.EncodeToString([]byte(decodedPass)),
	} {
		if !slices.Contains(got, want) {
			t.Errorf("Variants() missing %q", want)
		}
	}
}

func TestSplitBoundaryOverlappingAndRepeatedPatterns(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		patterns []string
		chunk    string
		want     int
	}{
		{
			name:     "holds overlapping longer pattern prefix",
			patterns: []string{"secret_long", "secret"},
			chunk:    "hello secret_lo",
			want:     6,
		},
		{
			name:     "holds earlier prefix overlapping later match",
			patterns: []string{"x_secret_long", "secret"},
			chunk:    "x_secret_lo",
			want:     0,
		},
		{
			name:     "commits repeated-char full match without stalling",
			patterns: []string{"aaaa"},
			chunk:    "aaaa",
			want:     4,
		},
		{
			name:     "commits repeated-char match and holds trailing prefix",
			patterns: []string{"aaaa"},
			chunk:    "aaaaa",
			want:     4,
		},
		{
			name:     "flushes non-matching prompt immediately",
			patterns: []string{"secret_long", "secret"},
			chunk:    "Password: ",
			want:     len("Password: "),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SplitBoundary(tc.chunk, tc.patterns); got != tc.want {
				t.Fatalf("SplitBoundary(%q, %v) = %d, want %d", tc.chunk, tc.patterns, got, tc.want)
			}
		})
	}
}
