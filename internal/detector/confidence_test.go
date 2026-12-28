package detector

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/scan"
)

func TestConfidenceNormalizationRejectsInvalidValuesWithoutEchoingThem(t *testing.T) {
	t.Parallel()
	for input, want := range map[string]string{
		"": "", "low": "low", " Medium ": "medium", "HIGH": "high",
		"any": "", " ANY ": "", "off": "", "Off": "",
	} {
		got, err := ParseConfidence(input)
		if err != nil || got != want {
			t.Fatalf("ParseConfidence(%q)=%q, %v", input, got, err)
		}
	}
	if _, err := ParseConfidence("private-invalid-value"); err == nil || strings.Contains(err.Error(), "private-invalid-value") {
		t.Fatal("invalid confidence accepted or echoed")
	}
	if _, err := NewInspection("private-invalid-value"); err == nil || strings.Contains(err.Error(), "private-invalid-value") {
		t.Fatal("invalid confidence accepted or echoed")
	}
}

func TestInspectionUsesUpstreamConfidenceThreshold(t *testing.T) {
	t.Parallel()
	const value = "Zf3D0LXCM3EIMbgJpUNnkRtOfOueHznB"
	text := "api_key = \"" + value + "\"\nservice_token = \"" + value + "\"\nAKIA4X7Q2W3K7MNDZBXP\n"
	for _, test := range []struct {
		confidence string
		want       []string
	}{
		{"", []string{"generic-api-key", "generic-api-key", "aws-access-token"}},
		{"low", []string{"generic-api-key", "generic-api-key", "aws-access-token"}},
		{"medium", []string{"generic-api-key", "aws-access-token"}},
		{"high", []string{"aws-access-token"}},
	} {
		t.Run(test.confidence, func(t *testing.T) {
			d, err := NewInspection(test.confidence)
			if err != nil {
				t.Fatal(err)
			}
			findings, err := d.Inspect(context.Background(), text)
			if err != nil {
				t.Fatal(err)
			}
			var rules []string
			for _, finding := range findings {
				rules = append(rules, finding.RuleID)
			}
			if !reflect.DeepEqual(rules, test.want) {
				t.Fatalf("rules=%v, want %v", rules, test.want)
			}
		})
	}
}

func TestInspectionKeepsUnclassifiedFindingsAndMultipartComponents(t *testing.T) {
	t.Parallel()
	d, err := NewInspection("high")
	if err != nil {
		t.Fatal(err)
	}
	// A high-confidence primary retains its medium-confidence component, as
	// Betterleaks reports them together rather than independently filtering it.
	text := "AWS_ACCESS_KEY_ID=AKIA4X7Q2W3K7MNDZBXP\nAWS_SECRET_ACCESS_KEY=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"
	findings, err := d.Inspect(context.Background(), text)
	if err != nil || len(findings) != 2 {
		t.Fatalf("multipart findings lost: %v, %v", findings, err)
	}
	cfg := &config.Config{Rules: []config.Rule{{ID: "unclassified", Regex: "synthetic-unclassified"}}}
	eng, err := scan.New(cfg, engineOptions("high")...)
	if err != nil {
		t.Fatal(err)
	}
	custom := &Detector{engine: eng}
	findings, err = custom.Inspect(context.Background(), "synthetic-unclassified")
	if err != nil || len(findings) != 1 {
		t.Fatalf("unclassified finding removed: %v, %v", findings, err)
	}
}
