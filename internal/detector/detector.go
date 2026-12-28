// Package detector owns the offline secrets engine per worker.
package detector

import (
	"context"
	"errors"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
)

const betterleaksModule = "github.com/betterleaks/betterleaks/v2"

var Version = linkedVersion()

func linkedVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == betterleaksModule {
				if dep.Replace != nil {
					dep = dep.Replace
				}
				if dep.Version != "" {
					return strings.TrimPrefix(dep.Version, "v")
				}
			}
		}
	}
	return "unknown"
}

// Detector holds an immutable secret engine and is safe for concurrent use.
type Detector struct {
	engine *scan.Scanner
}

type cachedDetector struct {
	once sync.Once
	det  *Detector
	err  error
}

var (
	detectorCacheMu sync.Mutex
	detectorCache   = map[string]*cachedDetector{}
)

// NewInspection configures offline secret inspection with an optional minimum
// confidence threshold ("low", "medium", "high", or "" / "any" / "off").
func NewInspection(confidence string) (*Detector, error) {
	minimum, err := ParseConfidence(confidence)
	if err != nil {
		return nil, err
	}
	detectorCacheMu.Lock()
	entry, ok := detectorCache[minimum]
	if !ok {
		entry = &cachedDetector{}
		detectorCache[minimum] = entry
	}
	detectorCacheMu.Unlock()
	entry.once.Do(func() {
		entry.det, entry.err = newDetector(minimum)
	})
	return entry.det, entry.err
}

func newDetector(minimum string) (*Detector, error) {
	scanner := &Detector{}
	cfg, err := detectorConfig()
	if err != nil {
		return nil, err
	}
	scanner.engine, err = scan.New(cfg, engineOptions(minimum)...)
	if err != nil {
		return nil, errors.New("cannot initialize stock rules")
	}
	const awsID = "AKIA4X7Q2W3K7MNDZBXP"
	for _, suffix := range []string{"", " # gitleaks:allow", " # betterleaks:allow"} {
		text := `token = "` + awsID + `"` + suffix
		findings, err := scanner.Inspect(context.Background(), text)
		if err != nil || !inspectionHas(findings, text, "aws-access-token", awsID) {
			return nil, errors.New("detector self-test failed")
		}
	}
	const awsSecret = "aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5BcD6"
	for _, test := range []struct {
		text string
		want []struct{ rule, secret string }
	}{
		{awsID, []struct{ rule, secret string }{{"aws-access-token", awsID}}},
		{"AWS_ACCESS_KEY_ID=" + awsID + "\nAWS_SECRET_ACCESS_KEY=" + awsSecret, []struct{ rule, secret string }{
			{"aws-access-token", awsID},
			{"aws-secret-access-key", awsSecret},
		}},
	} {
		findings, err := scanner.Inspect(context.Background(), test.text)
		if err != nil {
			return nil, errors.New("detector self-test failed")
		}
		for _, want := range test.want {
			if !inspectionHas(findings, test.text, want.rule, want.secret) {
				return nil, errors.New("detector self-test failed")
			}
		}
	}
	const dbSecret = "H7m2Q9v4K6r1D8x5"
	uri := "psql://dbuser:" + dbSecret + "@db.internal:5432/app"
	findings, err := scanner.Inspect(context.Background(), uri)
	if err != nil || inspectionHas(findings, uri, "generic-credential-uri", dbSecret) != (minimum != "high") {
		return nil, errors.New("detector self-test failed")
	}
	if minimum == "high" {
		// Check the patched rule even when the requested minimum suppresses it.
		index := slices.IndexFunc(cfg.Rules, func(r config.Rule) bool { return r.ID == "generic-credential-uri" })
		engine, err := scan.New(&config.Config{Rules: cfg.Rules[index : index+1]}, engineOptions("")...)
		if err != nil {
			return nil, errors.New("detector self-test failed")
		}
		probe := Detector{engine: engine}
		findings, err := probe.Inspect(context.Background(), uri)
		if err != nil || !inspectionHas(findings, uri, "generic-credential-uri", dbSecret) {
			return nil, errors.New("detector self-test failed")
		}
	}
	return scanner, nil
}

func engineOptions(minimum string) []scan.Option {
	return []scan.Option{
		scan.WithAllowSignatures(),
		scan.WithMaxDecodeDepth(5),
		scan.WithWorkers(0),
		scan.WithMinimumConfidence(minimum),
	}
}

var (
	stockConfigOnce sync.Once
	stockConfig     *config.Config
	stockConfigErr  error
)

func detectorConfig() (*config.Config, error) {
	stockConfigOnce.Do(func() {
		cfg, err := config.Default()
		if err != nil {
			stockConfigErr = errors.New("cannot load stock rules")
			return
		}
		aws := slices.IndexFunc(cfg.Rules, func(r config.Rule) bool { return r.ID == "aws-access-token" })
		if aws < 0 || len(cfg.Rules[aws].Components) != 1 ||
			cfg.Rules[aws].Components[0].RuleID != "aws-secret-access-key" || !cfg.Rules[aws].Components[0].Optional {
			stockConfigErr = errors.New("cannot configure AWS detection")
			return
		}
		uri := slices.IndexFunc(cfg.Rules, func(r config.Rule) bool { return r.ID == "generic-credential-uri" })
		const postgres = "postgres(?:ql)?|"
		if uri < 0 || strings.Count(cfg.Rules[uri].Regex, postgres) != 1 {
			stockConfigErr = errors.New("cannot configure database URI detection")
			return
		}
		rule := &cfg.Rules[uri]
		rule.Regex = strings.Replace(rule.Regex, postgres, postgres+"psql|", 1)
		rule.Keywords = append(rule.Keywords, "psql://")
		stockConfig = cfg
	})
	return stockConfig, stockConfigErr
}

func inspectionHas(findings []TextFinding, text, rule, secret string) bool {
	for _, finding := range findings {
		if finding.RuleID == rule && finding.Start >= 0 && finding.End <= len(text) && finding.Start <= finding.End &&
			strings.Contains(text[finding.Start:finding.End], secret) {
			return true
		}
	}
	return false
}

type textSource string

func (s textSource) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return yield(sources.Fragment{Raw: string(s), StartLine: 1}, nil)
}

// chunkThreshold is the input size above which text is sliced into ~128 KiB
// overlapping fragments aligned on line (or delimiter) boundaries. Chunking
// bounds per-rule regex windows on large or minified inputs (such as source
// maps) and lets Betterleaks parallelize chunks across workers without copying
// text, while overlap preserves matches, multiline secrets, encoded payloads,
// and multipart proximity windows across chunk cuts.
const (
	chunkThreshold    = 128 << 10
	chunkMaxPeek      = 25 << 10
	chunkOverlapBytes = 16 << 10
	chunkOverlapMax   = 32 << 10
	chunkOverlapLines = 40
)

type chunkBounds struct {
	starts map[int]struct{}
	ends   map[int]struct{}
}

func (b *chunkBounds) touches(start, end int) bool {
	if b == nil {
		return false
	}
	if _, ok := b.starts[start]; ok {
		return true
	}
	_, ok := b.ends[end]
	return ok
}

type chunkedTextSource struct {
	text   string
	bounds *chunkBounds
}

func (s chunkedTextSource) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	text := s.text
	line := 1
	colOffset := 0
	for offset := 0; offset < len(text); {
		if err := ctx.Err(); err != nil {
			return err
		}
		cut := min(offset+chunkThreshold, len(text))
		if cut < len(text) {
			cut = chooseChunkCut(text, offset, cut)
		}
		if offset > 0 && s.bounds != nil {
			s.bounds.starts[offset] = struct{}{}
		}
		if cut < len(text) && s.bounds != nil {
			s.bounds.ends[cut] = struct{}{}
		}
		chunk := text[offset:cut]
		if err := yield(sources.Fragment{
			Raw:               chunk,
			StartLine:         line,
			StartColumnOffset: colOffset,
		}, nil); err != nil {
			return err
		}
		if cut >= len(text) {
			break
		}
		nextOffset := chooseChunkOverlapStart(text, offset, cut)
		advance := text[offset:nextOffset]
		if nl := strings.Count(advance, "\n"); nl > 0 {
			line += nl
			colOffset = len(advance) - strings.LastIndexByte(advance, '\n') - 1
		} else {
			colOffset += len(advance)
		}
		offset = nextOffset
	}
	return nil
}

func chooseChunkCut(text string, start, target int) int {
	// Prefer a newline within the lookahead window so normal lines are never split.
	peekEnd := min(len(text), target+chunkMaxPeek)
	if nl := strings.IndexByte(text[target:peekEnd], '\n'); nl >= 0 {
		return target + nl + 1
	}
	// Fall back to the last newline in the second half of the current chunk.
	half := start + (target-start)/2
	if nl := strings.LastIndexByte(text[half:target], '\n'); nl >= 0 {
		return half + nl + 1
	}
	// Wide line with no newlines (e.g. minified bundle / source map):
	// cut after a token delimiter within a small lookahead window, else on a UTF-8 rune boundary.
	delimEnd := min(len(text), target+4096)
	for i := target; i < delimEnd; i++ {
		if isChunkDelimiter(text[i]) {
			return i + 1
		}
	}
	for target < len(text) && !utf8.RuneStart(text[target]) {
		target++
	}
	return target
}

func chooseChunkOverlapStart(text string, offset, cut int) int {
	minNext := offset + max(1, (cut-offset)/4)
	target := max(minNext, cut-chunkOverlapBytes)
	lineLimit := max(minNext, cut-chunkOverlapMax)

	// Guarantee at least chunkOverlapLines lines before cut (up to chunkOverlapMax)
	// so multiline rules and multipart proximity windows stay intact across cuts.
	linePos := cut
	if linePos > lineLimit && text[linePos-1] == '\n' {
		linePos--
	}
	lines := 0
	for lines < chunkOverlapLines && linePos > lineLimit {
		nl := strings.LastIndexByte(text[lineLimit:linePos], '\n')
		if nl < 0 {
			break
		}
		linePos = lineLimit + nl
		lines++
	}
	if lines == chunkOverlapLines && linePos+1 < target {
		target = linePos + 1
	}

	// Align backward to a line start so multiline chunks begin at column 1.
	if target > lineLimit {
		if nl := strings.LastIndexByte(text[lineLimit:target], '\n'); nl >= 0 {
			return lineLimit + nl + 1
		}
	}

	// Wide single line with no newlines: align backward to a token delimiter
	// within a small lookbehind window, else on a UTF-8 rune boundary.
	delimStart := max(lineLimit, target-4096)
	for i := target - 1; i >= delimStart; i-- {
		if isChunkDelimiter(text[i]) {
			return i + 1
		}
	}
	for target < cut && !utf8.RuneStart(text[target]) {
		target++
	}
	if target <= offset || target >= cut {
		return minNext
	}
	return target
}

func isChunkDelimiter(b byte) bool {
	switch b {
	case ' ', '\t', ',', ';', '}', ']', ')':
		return true
	}
	return false
}

func scanText(ctx context.Context, engine *scan.Scanner, text string, handle scan.Handler) (*chunkBounds, error) {
	if text == "" {
		return nil, ctx.Err()
	}
	var src sources.Source
	var bounds *chunkBounds
	if len(text) > chunkThreshold {
		bounds = &chunkBounds{
			starts: make(map[int]struct{}),
			ends:   make(map[int]struct{}),
		}
		src = chunkedTextSource{text: text, bounds: bounds}
	} else {
		src = textSource(text)
	}
	_, err := engine.Scan(ctx, src, handle)
	return bounds, err
}

func dropBoundaryClipped[T any](items []T, bounds *chunkBounds, span func(T) (int, int), sameGroup func(T, T) bool) []T {
	if bounds == nil || len(items) < 2 {
		return items
	}
	hasTouch := false
	for _, item := range items {
		if bounds.touches(span(item)) {
			hasTouch = true
			break
		}
	}
	if !hasTouch {
		return items
	}
	kept := make([]T, 0, len(items))
	for i, item := range items {
		start, end := span(item)
		if bounds.touches(start, end) && hasEnclosing(items, i, start, end, span, sameGroup) {
			continue
		}
		kept = append(kept, item)
	}
	return kept
}

func hasEnclosing[T any](items []T, index, start, end int, span func(T) (int, int), sameGroup func(T, T) bool) bool {
	target := items[index]
	for i, other := range items {
		if i == index || !sameGroup(target, other) {
			continue
		}
		os, oe := span(other)
		if os <= start && end <= oe && (os < start || end < oe) {
			return true
		}
	}
	return false
}

func visitFinding(f report.Finding, visit func(string, report.Match, report.Location, bool) error) error {
	if err := visit(f.RuleID, f.Match, f.Location, f.DecodeDepth > 0 || len(f.Encodings) != 0); err != nil {
		return err
	}
	for _, set := range f.ComponentSets {
		for _, component := range set.Components {
			encoded := component.DecodeDepth > 0 || len(component.Encodings) != 0
			if err := visit(component.RuleID, component.Match, component.Location, encoded); err != nil {
				return err
			}
		}
	}
	return nil
}
