package inspect

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/detector"
)

const publicPrefixTestSecret = "AKIA4X7Q2W3K7MNDZBXP"

func publicPrefixTestScanner(t *testing.T) *PublicPrefixScanner {
	t.Helper()
	base, err := NewLocalScanner("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	return &PublicPrefixScanner{Base: base}
}

func TestPublicPrefixScannerReportsClientExposedSecretWithoutEchoingValue(t *testing.T) {
	t.Parallel()
	scanner := publicPrefixTestScanner(t)
	const variable = "NEXT_PUBLIC_STRIPE_KEY"
	data := []byte(variable + "=" + publicPrefixTestSecret + "\n")
	findings, err := scanner.Inspect(context.Background(), data)
	if err != nil {
		t.Fatal(err)
	}
	var aws, policy *detector.TextFinding
	for i := range findings {
		switch findings[i].RuleID {
		case "aws-access-token":
			aws = &findings[i]
		case "public-prefix-secret":
			policy = &findings[i]
		}
	}
	if aws == nil || aws.Kind != "secret" {
		t.Fatalf("findings=%+v", findings)
	}
	if policy == nil || policy.Kind != "policy" || policy.StartLine != 1 || policy.EndLine != 1 || policy.StartColumn != 1 || policy.EndColumn != len(variable)+1 || policy.Start != 0 || policy.End != len(variable) {
		t.Fatalf("policy=%+v findings=%+v", policy, findings)
	}
	if strings.Contains(fmt.Sprintf("%+v", findings), publicPrefixTestSecret) {
		t.Fatal("secret value exposed in findings")
	}
}

func TestPublicPrefixScannerIgnoresNonClientEnvironment(t *testing.T) {
	t.Parallel()
	scanner := publicPrefixTestScanner(t)
	findings, err := scanner.Inspect(context.Background(), []byte("STRIPE_KEY="+publicPrefixTestSecret+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	var sawSecret bool
	for _, finding := range findings {
		if finding.RuleID == "public-prefix-secret" {
			t.Fatalf("unexpected public-prefix finding: %+v", findings)
		}
		if finding.RuleID == "aws-access-token" && finding.Kind == "secret" {
			sawSecret = true
		}
	}
	if !sawSecret {
		t.Fatalf("base scanner did not report the secret: %+v", findings)
	}
}

func TestPublicPrefixScannerCoversPrefixesAndDeduplicatesPerLine(t *testing.T) {
	t.Parallel()
	fake := scannerFunc(func(context.Context, []byte) ([]detector.TextFinding, error) {
		return []detector.TextFinding{
			{RuleID: "aws-access-token", Kind: "secret", Start: 8, End: 28, StartLine: 2, StartColumn: 1, EndLine: 2, EndColumn: 21},
			{RuleID: "other-secret", Kind: "secret", Start: 30, End: 40, StartLine: 2, StartColumn: 23, EndLine: 2, EndColumn: 33},
		}, nil
	})
	scanner := &PublicPrefixScanner{Base: fake}
	for _, test := range []struct {
		name     string
		line     string
		variable string
	}{
		{"next_public", "NEXT_PUBLIC_API_KEY=secret-value", "NEXT_PUBLIC_API_KEY"},
		{"vite", "VITE_API_KEY=secret-value", "VITE_API_KEY"},
		{"expo_public", "EXPO_PUBLIC_API_KEY: secret-value", "EXPO_PUBLIC_API_KEY"},
		{"nuxt_public", "NUXT_PUBLIC_API_KEY=secret-value", "NUXT_PUBLIC_API_KEY"},
		{"react_app", "REACT_APP_API_KEY: secret-value", "REACT_APP_API_KEY"},
		{"public", "PUBLIC_API_KEY=secret-value", "PUBLIC_API_KEY"},
		{"gatsby", "GATSBY_API_KEY=secret-value", "GATSBY_API_KEY"},
		{"wxt", "WXT_API_KEY=secret-value", "WXT_API_KEY"},
		{"plasmo_public", "PLASMO_PUBLIC_API_KEY=secret-value", "PLASMO_PUBLIC_API_KEY"},
		{"storybook", "STORYBOOK_API_KEY=secret-value", "STORYBOOK_API_KEY"},
		{"tauri_env", "TAURI_ENV_API_KEY=secret-value", "TAURI_ENV_API_KEY"},
		{"json", `"NEXT_PUBLIC_API_KEY": "secret-value"`, "NEXT_PUBLIC_API_KEY"},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := []byte("clean=1\n" + test.line + "\n")
			findings, err := scanner.Inspect(context.Background(), data)
			if err != nil {
				t.Fatal(err)
			}
			var policies []detector.TextFinding
			for _, finding := range findings {
				if finding.RuleID == "public-prefix-secret" {
					policies = append(policies, finding)
				}
			}
			if len(policies) != 1 {
				t.Fatalf("policies=%+v findings=%+v", policies, findings)
			}
			policy := policies[0]
			if policy.Kind != "policy" || policy.StartLine != 2 || policy.EndLine != 2 {
				t.Fatalf("policy=%+v", policy)
			}
			offset := strings.Index(test.line, test.variable)
			if policy.Start != len("clean=1\n")+offset || policy.End != len("clean=1\n")+offset+len(test.variable) || policy.StartColumn != offset+1 || policy.EndColumn != offset+len(test.variable)+1 {
				t.Fatalf("policy=%+v offset=%d", policy, offset)
			}
		})
	}
}

func TestPublicPrefixScannerIgnoresClientSecretPrefix(t *testing.T) {
	t.Parallel()
	fake := scannerFunc(func(context.Context, []byte) ([]detector.TextFinding, error) {
		return []detector.TextFinding{{RuleID: "aws-access-token", Kind: "secret", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 2}}, nil
	})
	scanner := &PublicPrefixScanner{Base: fake}
	findings, err := scanner.Inspect(context.Background(), []byte("CLIENT_SECRET=secret-value\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		if finding.RuleID == "public-prefix-secret" {
			t.Fatalf("client secret prefix was reported: %+v", findings)
		}
	}
}

func TestPublicPrefixScannerRequiresBaseAndRejectsWordPrefixes(t *testing.T) {
	t.Parallel()
	if _, err := (&PublicPrefixScanner{}).Inspect(context.Background(), []byte("x")); err == nil {
		t.Fatal("missing base scanner was accepted")
	}
	fake := scannerFunc(func(context.Context, []byte) ([]detector.TextFinding, error) {
		return []detector.TextFinding{{RuleID: "aws-access-token", Kind: "secret", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 2}}, nil
	})
	scanner := &PublicPrefixScanner{Base: fake}
	findings, err := scanner.Inspect(context.Background(), []byte("MY_NEXT_PUBLIC_API_KEY=secret-value\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		if finding.RuleID == "public-prefix-secret" {
			t.Fatalf("word-prefixed variable was reported: %+v", findings)
		}
	}
}
