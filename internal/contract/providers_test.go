package contract

import (
	"reflect"
	"testing"
)

func TestInferAllowHosts(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		ruleIDs []string
		varName string
		want    []string
	}{
		{
			name:    "rule ID takes precedence over generic var name",
			ruleIDs: []string{"openai-api-key"},
			varName: "LLM_TOKEN",
			want:    []string{"api.openai.com"},
		},
		{
			name:    "slack webhook prefers hooks host",
			ruleIDs: []string{"slack-webhook-url"},
			varName: "SLACK_HOOK",
			want:    []string{"hooks.slack.com"},
		},
		{
			name:    "slack bot token uses slack.com",
			ruleIDs: []string{"slack-bot-token"},
			varName: "SLACK_BOT_TOKEN",
			want:    []string{"slack.com"},
		},
		{
			name:    "well-known var name fallback without rule ID",
			varName: "ANTHROPIC_API_KEY",
			want:    []string{"api.anthropic.com"},
		},
		{
			name:    "github PAT var name fallback",
			varName: "GITHUB_PERSONAL_ACCESS_TOKEN",
			want:    []string{"api.github.com"},
		},
		{
			name:    "multi-tenant AWS is never guessed",
			ruleIDs: []string{"aws-access-token"},
			varName: "AWS_ACCESS_KEY_ID",
			want:    nil,
		},
		{
			name:    "multi-tenant GitLab is never guessed",
			ruleIDs: []string{"gitlab-pat"},
			varName: "GITLAB_TOKEN",
			want:    nil,
		},
		{
			name:    "database URL is never guessed",
			varName: "DATABASE_URL",
			want:    nil,
		},
		{
			name:    "multiple matched rules are deduplicated and sorted",
			ruleIDs: []string{"stripe-access-token", "openai-api-key", "stripe-access-token"},
			varName: "MIXED_KEY",
			want:    []string{"api.openai.com", "api.stripe.com"},
		},
		{
			name:    "vercel ai gateway rule does not misroute to api.vercel.com",
			ruleIDs: []string{"vercel-ai-gateway-key"},
			varName: "LLM_KEY",
			want:    []string{"ai-gateway.vercel.sh"},
		},
		{
			name:    "vercel project token still uses api.vercel.com",
			ruleIDs: []string{"vercel-project-token"},
			varName: "VERCEL_TOKEN",
			want:    []string{"api.vercel.com"},
		},
		{
			name:    "openrouter rule",
			ruleIDs: []string{"openrouter-api-key"},
			varName: "LLM_KEY",
			want:    []string{"openrouter.ai"},
		},
		{
			name:    "gcp gemini rule",
			ruleIDs: []string{"gcp-gemini-api"},
			varName: "LLM_KEY",
			want:    []string{"generativelanguage.googleapis.com"},
		},
		{
			name:    "clerk rule",
			ruleIDs: []string{"clerk-secret-key"},
			varName: "AUTH_KEY",
			want:    []string{"api.clerk.com"},
		},
		{
			name:    "neon rule",
			ruleIDs: []string{"neon-api-key"},
			varName: "DB_KEY",
			want:    []string{"console.neon.tech"},
		},
		{
			name:    "supabase management token rule",
			ruleIDs: []string{"supabase-management-token"},
			varName: "DB_TOKEN",
			want:    []string{"api.supabase.com"},
		},
		{
			name:    "supabase project key is multi-tenant and not guessed",
			ruleIDs: []string{"supabase-project-api-key"},
			varName: "SUPABASE_SERVICE_ROLE_KEY",
			want:    nil,
		},
		{
			name:    "openrouter env alias",
			varName: "OPENROUTER_API_KEY",
			want:    []string{"openrouter.ai"},
		},
		{
			name:    "gemini env alias",
			varName: "GEMINI_API_KEY",
			want:    []string{"generativelanguage.googleapis.com"},
		},
		{
			name:    "clerk env alias",
			varName: "CLERK_SECRET_KEY",
			want:    []string{"api.clerk.com"},
		},
		{
			name:    "neon env alias",
			varName: "NEON_API_KEY",
			want:    []string{"console.neon.tech"},
		},
		{
			name:    "supabase access token env alias",
			varName: "SUPABASE_ACCESS_TOKEN",
			want:    []string{"api.supabase.com"},
		},
		{
			name:    "npm token env alias",
			varName: "NPM_TOKEN",
			want:    []string{"registry.npmjs.org"},
		},
		{
			name:    "twilio auth token env alias",
			varName: "TWILIO_AUTH_TOKEN",
			want:    []string{"api.twilio.com"},
		},
		{
			name:    "slack user token env alias",
			varName: "SLACK_USER_TOKEN",
			want:    []string{"slack.com"},
		},
		{
			name:    "huggingface hub token env alias",
			varName: "HUGGINGFACE_HUB_TOKEN",
			want:    []string{"huggingface.co", "router.huggingface.co"},
		},
		{
			name:    "huggingface rule prefix includes inference router",
			ruleIDs: []string{"huggingface-access-token"},
			want:    []string{"huggingface.co", "router.huggingface.co"},
		},
		{
			name:    "exa env alias remains supported",
			varName: "EXA_API_KEY",
			want:    []string{"api.exa.ai"},
		},
		{
			name:    "stale exa rule prefix was removed",
			ruleIDs: []string{"exa-api-key"},
			varName: "UNRELATED_TOKEN",
			want:    nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := InferAllowHosts(tc.ruleIDs, tc.varName)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("InferAllowHosts(%v, %q) = %#v, want %#v", tc.ruleIDs, tc.varName, got, tc.want)
			}
		})
	}
}

func TestInferPlaceholder(t *testing.T) {
	t.Parallel()
	cases := []struct {
		ruleIDs []string
		varName string
		want    string
	}{
		{[]string{"openai-api-key"}, "LLM_KEY", "sk-*"},
		{nil, "OPENAI_API_KEY", "sk-*"},
		{[]string{"anthropic-api-key"}, "CLAUDE_KEY", "sk-ant-*"},
		{nil, "ANTHROPIC_API_KEY", "sk-ant-*"},
		{[]string{"stripe-access-token"}, "STRIPE_SECRET_KEY", ""},
		{nil, "STRIPE_API_KEY", ""},
		{nil, "GITHUB_TOKEN", ""},
		{nil, "DATABASE_URL", ""},
	}
	for _, tc := range cases {
		if got := InferPlaceholder(tc.ruleIDs, tc.varName); got != tc.want {
			t.Errorf("InferPlaceholder(%v, %q) = %q, want %q", tc.ruleIDs, tc.varName, got, tc.want)
		}
	}
}

func TestInferAllowHostsWithSiblings(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		ruleIDs []string
		varName string
		env     map[string]string
		want    []string
	}{
		{
			name:    "gateway override replaces default provider host",
			ruleIDs: []string{"openai-api-key"},
			varName: "OPENAI_API_KEY",
			env:     map[string]string{"OPENAI_BASE_URL": "https://gateway.acme.dev/v1"},
			want:    []string{"gateway.acme.dev"},
		},
		{
			name:    "invalid gateway url falls back to default provider host",
			ruleIDs: []string{"openai-api-key"},
			varName: "OPENAI_API_KEY",
			env:     map[string]string{"OPENAI_BASE_URL": "http://localhost:11434/v1"},
			want:    []string{"api.openai.com"},
		},
		{
			name:    "supabase project service role infers sibling url",
			varName: "SUPABASE_SERVICE_ROLE_KEY",
			env:     map[string]string{"SUPABASE_URL": "https://abcd1234.supabase.co"},
			want:    []string{"abcd1234.supabase.co"},
		},
		{
			name:    "supabase management token ignores SUPABASE_URL",
			varName: "SUPABASE_ACCESS_TOKEN",
			env:     map[string]string{"SUPABASE_URL": "https://abcd1234.supabase.co"},
			want:    []string{"api.supabase.com"},
		},
		{
			name:    "r2 endpoint correlates with access and secret keys",
			varName: "R2_SECRET_ACCESS_KEY",
			env:     map[string]string{"R2_ENDPOINT": "https://acct.r2.cloudflarestorage.com"},
			want:    []string{"acct.r2.cloudflarestorage.com"},
		},
		{
			name:    "posthog host with https correlates",
			varName: "POSTHOG_API_KEY",
			env:     map[string]string{"POSTHOG_HOST": "https://us.i.posthog.com"},
			want:    []string{"us.i.posthog.com"},
		},
		{
			name:    "gitlab url correlates with gitlab token",
			varName: "GITLAB_TOKEN",
			env:     map[string]string{"GITLAB_URL": "https://git.acme.dev"},
			want:    []string{"git.acme.dev"},
		},
		{
			name:    "sentry dsn never correlates with sentry auth token",
			varName: "SENTRY_AUTH_TOKEN",
			env:     map[string]string{"SENTRY_DSN": "https://pub@o123.ingest.us.sentry.io/456"},
			want:    nil,
		},
		{
			name:    "github url never overrides github token api host",
			varName: "GITHUB_TOKEN",
			env:     map[string]string{"GITHUB_URL": "https://github.com/org/repo"},
			want:    []string{"api.github.com"},
		},
		{
			name:    "local signing secrets excluded even with matching url",
			varName: "APP_SECRET",
			env:     map[string]string{"APP_BASE_URL": "https://app.acme.dev"},
			want:    nil,
		},
		{
			name:    "webhook secret excluded",
			varName: "STRIPE_WEBHOOK_SECRET",
			env:     map[string]string{"STRIPE_API_URL": "https://stripe-proxy.acme.dev"},
			want:    nil,
		},
		{
			name:    "vite public prefix does not correlate sibling url",
			varName: "VITE_API_KEY",
			env:     map[string]string{"VITE_API_URL": "https://api.acme.dev"},
			want:    nil,
		},
		{
			name:    "gatsby public prefix does not correlate sibling url",
			varName: "GATSBY_API_KEY",
			env:     map[string]string{"GATSBY_API_URL": "https://api.acme.dev"},
			want:    nil,
		},
		{
			name:    "wxt public prefix does not correlate sibling url",
			varName: "WXT_API_KEY",
			env:     map[string]string{"WXT_API_URL": "https://api.acme.dev"},
			want:    nil,
		},
		{
			name:    "cleartext http and placeholder hosts rejected",
			varName: "ACME_API_KEY",
			env: map[string]string{
				"ACME_API_URL":  "http://api.acme.dev",
				"ACME_BASE_URL": "https://your-project.supabase.co",
				"ACME_ENDPOINT": "https://api.example.com",
			},
			want: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := InferAllowHostsWithSiblings(tc.ruleIDs, tc.varName, tc.env)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("InferAllowHostsWithSiblings(%v, %q, %v) = %#v, want %#v", tc.ruleIDs, tc.varName, tc.env, got, tc.want)
			}
		})
	}
}
