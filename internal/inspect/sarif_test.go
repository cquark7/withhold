package inspect

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/cquark7/withhold/internal/detector"
)

func TestSARIFOutputValueFreeAndSchemaCompliant(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	w, err := NewOutputWithFormat(&out, &diag, FormatSARIF, "1.2.3", Selection{
		Secrets:       true,
		SecretVersion: detector.Version,
		Confidence:    "medium",
		MaxBytes:      32 << 20,
		ScanTimeout:   "10s",
	})
	if err != nil {
		t.Fatalf("NewOutputWithFormat: %v", err)
	}

	strPtr := func(s string) *string { return &s }

	if err := w.Write(Result{
		Input: Input{Source: "file", Path: strPtr("./src/config.ts")},
		Findings: []detector.TextFinding{
			{
				Kind:        "secret",
				RuleID:      "stripe-access-token",
				StartLine:   4,
				StartColumn: 12,
				EndLine:     4,
				EndColumn:   42,
				Encoded:     true,
			},
			{
				Kind:        "policy",
				RuleID:      "public-prefix-secret",
				StartLine:   9,
				StartColumn: 1,
				EndLine:     9,
				EndColumn:   20,
			},
		},
	}); err != nil {
		t.Fatalf("Write file result: %v", err)
	}

	if err := w.Write(Result{
		Input: Input{Source: "git", Path: strPtr("abcdef123456:deploy/.env")},
		Findings: []detector.TextFinding{
			{
				Kind:        "secret",
				RuleID:      "github-pat",
				StartLine:   2,
				StartColumn: 15,
				EndLine:     2,
				EndColumn:   55,
			},
		},
	}); err != nil {
		t.Fatalf("Write git result: %v", err)
	}

	if err := w.Write(Result{
		Input: Input{Source: "file", Path: strPtr("unreadable.txt")},
		Error: "permission_denied",
	}); err != nil {
		t.Fatalf("Write error result: %v", err)
	}

	if err := w.Finish(Summary{
		InputsScanned:      3,
		FilesScanned:       2,
		InputsWithFindings: 2,
		Findings:           3,
		Errors:             1,
		Complete:           false,
		Skipped:            map[string]int{},
	}); err != nil {
		t.Fatalf("Finish: %v", err)
	}

	if diag.Len() != 0 {
		t.Fatalf("SARIF mode should not write scan errors to diagnostics, got %q", diag.String())
	}

	var doc sarifLog
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v\n%s", err, out.String())
	}
	if doc.Schema != sarifSchemaURL || doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("unexpected SARIF envelope: %+v", doc)
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "withhold" || run.Tool.Driver.Version != "1.2.3" {
		t.Fatalf("unexpected driver: %+v", run.Tool.Driver)
	}
	if run.ColumnKind != "unicodeCodePoints" {
		t.Fatalf("columnKind = %q, want unicodeCodePoints", run.ColumnKind)
	}
	// Rules must be sorted and deduplicated.
	if len(run.Tool.Driver.Rules) != 3 ||
		run.Tool.Driver.Rules[0].ID != "github-pat" ||
		run.Tool.Driver.Rules[1].ID != "public-prefix-secret" ||
		run.Tool.Driver.Rules[2].ID != "stripe-access-token" {
		t.Fatalf("unexpected rules: %+v", run.Tool.Driver.Rules)
	}
	expectedSeverity := map[string]string{
		"github-pat":           "8.0",
		"public-prefix-secret": "5.0",
		"stripe-access-token":  "8.0",
	}
	for _, rule := range run.Tool.Driver.Rules {
		if rule.FullDescription.Text == "" || rule.Help.Text == "" {
			t.Fatalf("rule %s is missing fullDescription or help: %+v", rule.ID, rule)
		}
		if rule.Properties == nil || rule.Properties.SecuritySeverity != expectedSeverity[rule.ID] {
			t.Fatalf("rule %s security-severity = %+v, want %q", rule.ID, rule.Properties, expectedSeverity[rule.ID])
		}
	}
	if len(run.Results) != 3 {
		t.Fatalf("results count = %d, want 3", len(run.Results))
	}
	if run.Results[0].Level != "error" || run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "src/config.ts" {
		t.Fatalf("unexpected first result: %+v", run.Results[0])
	}
	if run.Results[1].Level != "warning" {
		t.Fatalf("policy result level = %q, want warning", run.Results[1].Level)
	}
	gitRes := run.Results[2]
	if gitRes.Locations[0].PhysicalLocation.ArtifactLocation.URI != "deploy/.env" || gitRes.Properties["commit"] != "abcdef123456" {
		t.Fatalf("unexpected git SARIF result: %+v", gitRes)
	}
	if gitRes.PartialFingerprints["withhold/v1"] == "" {
		t.Fatal("missing partialFingerprint")
	}
	assertSARIFKeyAbsent(t, out.Bytes(), "snippet")
	assertSARIFKeyAbsent(t, out.Bytes(), "primaryLocationLineHash")
	if len(run.Invocations) != 1 || run.Invocations[0].ExecutionSuccessful {
		t.Fatalf("expected executionSuccessful=false for incomplete scan: %+v", run.Invocations)
	}
	if len(run.Invocations[0].ToolExecutionNotifications) != 1 || run.Invocations[0].ToolExecutionNotifications[0].Descriptor.ID != "permission_denied" {
		t.Fatalf("unexpected notifications: %+v", run.Invocations[0].ToolExecutionNotifications)
	}
}

func TestSARIFUnicodeColumnsAndRuleMetadata(t *testing.T) {
	t.Parallel()
	scanner := publicPrefixTestScanner(t)
	const prefix = "// café 🔑 "
	const variable = "NEXT_PUBLIC_API_KEY"
	text := prefix + "OPENAI_API_KEY=" + publicPrefixTestSecret + "\n" +
		prefix + variable + "=" + publicPrefixTestSecret + "\n"
	findings, err := scanner.Inspect(context.Background(), []byte(text))
	if err != nil {
		t.Fatal(err)
	}

	policyByteStart := len(prefix) + 1
	policyRuneStart := utf8.RuneCountInString(prefix) + 1
	secretByteStart := len(prefix) + len("OPENAI_API_KEY=") + 1
	secretRuneStart := utf8.RuneCountInString(prefix) + len("OPENAI_API_KEY=") + 1
	if policyRuneStart >= policyByteStart || secretRuneStart >= secretByteStart {
		t.Fatalf("fixture prefix must make rune columns smaller than byte columns: policy=%d/%d secret=%d/%d", policyRuneStart, policyByteStart, secretRuneStart, secretByteStart)
	}

	var aws, policy *detector.TextFinding
	for i := range findings {
		switch findings[i].RuleID {
		case "aws-access-token":
			if findings[i].StartLine == 1 {
				aws = &findings[i]
			}
		case "public-prefix-secret":
			policy = &findings[i]
		}
	}
	if aws == nil || policy == nil {
		t.Fatalf("missing expected findings: %+v", findings)
	}
	if aws.StartColumn != secretByteStart || aws.EndColumn != secretByteStart+len(publicPrefixTestSecret) ||
		aws.StartRuneColumn != secretRuneStart || aws.EndRuneColumn != secretRuneStart+len(publicPrefixTestSecret) {
		t.Fatalf("unexpected byte/rune columns on secret finding: %+v", aws)
	}
	if policy.StartLine != 2 || policy.StartColumn != policyByteStart || policy.EndColumn != policyByteStart+len(variable) ||
		policy.StartRuneColumn != policyRuneStart || policy.EndRuneColumn != policyRuneStart+len(variable) {
		t.Fatalf("unexpected byte/rune columns on policy finding: %+v", policy)
	}

	path := "src/utf8.env"
	raw, doc := writeSARIFResults(t, Result{
		Input:    Input{Source: "file", Path: &path},
		Findings: findings,
	})
	run := doc.Runs[0]
	if run.ColumnKind != "unicodeCodePoints" {
		t.Fatalf("columnKind = %q, want unicodeCodePoints", run.ColumnKind)
	}

	var awsRegion, policyRegion sarifRegion
	for _, result := range run.Results {
		location := result.Locations[0].PhysicalLocation
		switch result.RuleID {
		case "aws-access-token":
			if location.Region.StartLine == 1 {
				awsRegion = location.Region
			}
		case "public-prefix-secret":
			policyRegion = location.Region
		}
	}
	if awsRegion.StartColumn != secretRuneStart || awsRegion.EndColumn != secretRuneStart+len(publicPrefixTestSecret) {
		t.Fatalf("secret SARIF region = %+v, want rune columns %d-%d", awsRegion, secretRuneStart, secretRuneStart+len(publicPrefixTestSecret))
	}
	if awsRegion.StartColumn >= aws.StartColumn || awsRegion.EndColumn >= aws.EndColumn {
		t.Fatalf("SARIF secret columns must be rune columns smaller than byte columns: region=%+v finding=%+v", awsRegion, aws)
	}
	if policyRegion.StartLine != 2 || policyRegion.StartColumn != policyRuneStart || policyRegion.EndColumn != policyRuneStart+len(variable) {
		t.Fatalf("policy SARIF region = %+v, want rune columns %d-%d", policyRegion, policyRuneStart, policyRuneStart+len(variable))
	}
	if policyRegion.StartColumn >= policy.StartColumn || policyRegion.EndColumn >= policy.EndColumn {
		t.Fatalf("SARIF policy columns must be rune columns smaller than byte columns: region=%+v finding=%+v", policyRegion, policy)
	}

	kinds := make(map[string]string)
	for _, finding := range findings {
		kinds[finding.RuleID] = finding.Kind
	}
	for _, rule := range run.Tool.Driver.Rules {
		if rule.FullDescription.Text == "" || rule.Help.Text == "" {
			t.Fatalf("rule %s is missing fullDescription or help: %+v", rule.ID, rule)
		}
		wantSeverity := "5.0"
		if kinds[rule.ID] == "secret" {
			wantSeverity = "8.0"
		}
		if rule.Properties == nil || rule.Properties.SecuritySeverity != wantSeverity {
			t.Fatalf("rule %s security-severity = %+v, want %q", rule.ID, rule.Properties, wantSeverity)
		}
	}

	assertSARIFKeyAbsent(t, raw, "snippet")
	assertSARIFKeyAbsent(t, raw, "primaryLocationLineHash")
	if bytes.Contains(raw, []byte(publicPrefixTestSecret)) {
		t.Fatal("SARIF output must not contain secret values")
	}
}

func TestSARIFPartialFingerprintStableAcrossCommits(t *testing.T) {
	t.Parallel()
	finding := detector.TextFinding{
		Kind:        "secret",
		RuleID:      "github-pat",
		StartLine:   2,
		StartColumn: 15,
		EndLine:     2,
		EndColumn:   55,
	}
	strPtr := func(s string) *string { return &s }
	raw, doc := writeSARIFResults(t,
		Result{
			Input:    Input{Source: "git", Path: strPtr("abcdef123456:deploy/.env")},
			Findings: []detector.TextFinding{finding},
		},
		Result{
			Input:    Input{Source: "git", Path: strPtr("123456abcdef:deploy/.env")},
			Findings: []detector.TextFinding{finding},
		},
	)
	results := doc.Runs[0].Results
	if len(results) != 2 {
		t.Fatalf("results count = %d, want 2", len(results))
	}
	first, second := results[0], results[1]
	if first.PartialFingerprints["withhold/v1"] == "" ||
		first.PartialFingerprints["withhold/v1"] != second.PartialFingerprints["withhold/v1"] {
		t.Fatalf("partialFingerprints differ across commits: %+v vs %+v", first.PartialFingerprints, second.PartialFingerprints)
	}
	if first.Properties["commit"] != "abcdef123456" || second.Properties["commit"] != "123456abcdef" {
		t.Fatalf("properties.commit not preserved: %+v vs %+v", first.Properties, second.Properties)
	}
	assertSARIFKeyAbsent(t, raw, "primaryLocationLineHash")
}

func writeSARIFResults(t *testing.T, results ...Result) ([]byte, sarifLog) {
	t.Helper()
	var out, diag bytes.Buffer
	w, err := NewOutputWithFormat(&out, &diag, FormatSARIF, "1.2.3", Selection{
		Secrets:       true,
		SecretVersion: detector.Version,
		Confidence:    "medium",
		MaxBytes:      32 << 20,
		ScanTimeout:   "10s",
	})
	if err != nil {
		t.Fatalf("NewOutputWithFormat: %v", err)
	}
	findings := 0
	for _, result := range results {
		findings += len(result.Findings)
		if err := w.Write(result); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := w.Finish(Summary{
		InputsScanned:      len(results),
		FilesScanned:       len(results),
		InputsWithFindings: len(results),
		Findings:           findings,
		Complete:           true,
		Skipped:            map[string]int{},
	}); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	var doc sarifLog
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	return out.Bytes(), doc
}

func assertSARIFKeyAbsent(t *testing.T, raw []byte, forbidden string) {
	t.Helper()
	decoded := map[string]any{}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	var walk func(value any)
	walk = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			for key, child := range typed {
				if key == forbidden {
					t.Fatalf("SARIF output must not contain %q", forbidden)
				}
				walk(child)
			}
		case []any:
			for _, child := range typed {
				walk(child)
			}
		}
	}
	walk(decoded)
	if strings.Contains(string(raw), `"`+forbidden+`"`) {
		t.Fatalf("SARIF output must not contain %q", forbidden)
	}
}

func TestNormalizeSARIFURI(t *testing.T) {
	t.Parallel()
	if got := normalizeSARIFURI("./docs/my notes #1/file%20?.env"); got != "docs/my%20notes%20%231/file%2520%3F.env" {
		t.Fatalf("percent-encoded URI = %q", got)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(cwd, "sub dir", "secret #1.env")
	if got := normalizeSARIFURI(inside); got != "sub%20dir/secret%20%231.env" {
		t.Fatalf("inside-cwd URI = %q, want relative percent-encoded path", got)
	}
	outside := filepath.Join(t.TempDir(), "my file.env")
	gotOutside := normalizeSARIFURI(outside)
	if !strings.HasPrefix(gotOutside, "file://") || !strings.HasSuffix(gotOutside, "/my%20file.env") {
		t.Fatalf("outside-cwd URI = %q, want file:// URI", gotOutside)
	}
}
