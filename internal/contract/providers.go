package contract

import (
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/policy"
)

type providerHostRule struct {
	prefixes []string
	hosts    []string
}

// providerHostRules maps unambiguous Betterleaks rule ID prefixes to exact
// single-host API endpoints. Multi-tenant, regional, or self-hosted providers
// (AWS, generic GCP, GitLab, Datadog, Supabase project keys, PostHog, Sentry,
// Shopify) are intentionally omitted so proxy allowlists never guess wrong hosts.
var providerHostRules = []providerHostRule{
	{prefixes: []string{"openai-"}, hosts: []string{"api.openai.com"}},
	{prefixes: []string{"anthropic-"}, hosts: []string{"api.anthropic.com"}},
	{prefixes: []string{"stripe-"}, hosts: []string{"api.stripe.com"}},
	{prefixes: []string{"github-"}, hosts: []string{"api.github.com"}},
	{prefixes: []string{"linear-"}, hosts: []string{"api.linear.app"}},
	{prefixes: []string{"slack-webhook"}, hosts: []string{"hooks.slack.com"}},
	{prefixes: []string{"slack-"}, hosts: []string{"slack.com"}},
	{prefixes: []string{"cloudflare-"}, hosts: []string{"api.cloudflare.com"}},
	{prefixes: []string{"vercel-ai-gateway-"}, hosts: []string{"ai-gateway.vercel.sh"}},
	{prefixes: []string{"vercel-"}, hosts: []string{"api.vercel.com"}},
	{prefixes: []string{"openrouter-"}, hosts: []string{"openrouter.ai"}},
	{prefixes: []string{"gcp-gemini-api"}, hosts: []string{"generativelanguage.googleapis.com"}},
	{prefixes: []string{"clerk-"}, hosts: []string{"api.clerk.com"}},
	{prefixes: []string{"neon-"}, hosts: []string{"console.neon.tech"}},
	{prefixes: []string{"supabase-management-token"}, hosts: []string{"api.supabase.com"}},
	{prefixes: []string{"sendgrid-"}, hosts: []string{"api.sendgrid.com"}},
	{prefixes: []string{"resend-"}, hosts: []string{"api.resend.com"}},
	{prefixes: []string{"twilio-"}, hosts: []string{"api.twilio.com"}},
	{prefixes: []string{"digitalocean-"}, hosts: []string{"api.digitalocean.com"}},
	{prefixes: []string{"discord-"}, hosts: []string{"discord.com"}},
	{prefixes: []string{"telegram-"}, hosts: []string{"api.telegram.org"}},
	{prefixes: []string{"notion-"}, hosts: []string{"api.notion.com"}},
	{prefixes: []string{"figma-"}, hosts: []string{"api.figma.com"}},
	{prefixes: []string{"groq-"}, hosts: []string{"api.groq.com"}},
	{prefixes: []string{"cohere-"}, hosts: []string{"api.cohere.com"}},
	{prefixes: []string{"mistral-"}, hosts: []string{"api.mistral.ai"}},
	{prefixes: []string{"replicate-"}, hosts: []string{"api.replicate.com"}},
	{prefixes: []string{"perplexity-"}, hosts: []string{"api.perplexity.ai"}},
	{prefixes: []string{"brave-"}, hosts: []string{"api.search.brave.com"}},
	{prefixes: []string{"elevenlabs-"}, hosts: []string{"api.elevenlabs.io"}},
	{prefixes: []string{"firecrawl-"}, hosts: []string{"api.firecrawl.dev"}},
	{prefixes: []string{"tavily-"}, hosts: []string{"api.tavily.com"}},
	{prefixes: []string{"xai-"}, hosts: []string{"api.x.ai"}},
	{prefixes: []string{"deepseek-"}, hosts: []string{"api.deepseek.com"}},
	{prefixes: []string{"huggingface-"}, hosts: []string{"huggingface.co", "router.huggingface.co"}},
	{prefixes: []string{"npm-"}, hosts: []string{"registry.npmjs.org"}},
	{prefixes: []string{"pypi-"}, hosts: []string{"upload.pypi.org"}},
	{prefixes: []string{"heroku-"}, hosts: []string{"api.heroku.com"}},
}

// providerVarHosts maps unambiguous uppercase environment variable names to
// known API endpoints when rule IDs are unavailable or generic.
var providerVarHosts = map[string][]string{
	"OPENAI_API_KEY":               {"api.openai.com"},
	"ANTHROPIC_API_KEY":            {"api.anthropic.com"},
	"STRIPE_API_KEY":               {"api.stripe.com"},
	"STRIPE_SECRET_KEY":            {"api.stripe.com"},
	"GITHUB_TOKEN":                 {"api.github.com"},
	"GITHUB_PERSONAL_ACCESS_TOKEN": {"api.github.com"},
	"GH_TOKEN":                     {"api.github.com"},
	"LINEAR_API_KEY":               {"api.linear.app"},
	"NOTION_API_KEY":               {"api.notion.com"},
	"NOTION_TOKEN":                 {"api.notion.com"},
	"SLACK_BOT_TOKEN":              {"slack.com"},
	"SLACK_TOKEN":                  {"slack.com"},
	"SLACK_WEBHOOK_URL":            {"hooks.slack.com"},
	"RESEND_API_KEY":               {"api.resend.com"},
	"SENDGRID_API_KEY":             {"api.sendgrid.com"},
	"VERCEL_TOKEN":                 {"api.vercel.com"},
	"OPENROUTER_API_KEY":           {"openrouter.ai"},
	"GEMINI_API_KEY":               {"generativelanguage.googleapis.com"},
	"CLERK_SECRET_KEY":             {"api.clerk.com"},
	"NEON_API_KEY":                 {"console.neon.tech"},
	"SUPABASE_ACCESS_TOKEN":        {"api.supabase.com"},
	"NPM_TOKEN":                    {"registry.npmjs.org"},
	"TWILIO_AUTH_TOKEN":            {"api.twilio.com"},
	"SLACK_USER_TOKEN":             {"slack.com"},
	"CLOUDFLARE_API_TOKEN":         {"api.cloudflare.com"},
	"BRAVE_API_KEY":                {"api.search.brave.com"},
	"FIGMA_API_KEY":                {"api.figma.com"},
	"FIGMA_ACCESS_TOKEN":           {"api.figma.com"},
	"GROQ_API_KEY":                 {"api.groq.com"},
	"COHERE_API_KEY":               {"api.cohere.com"},
	"MISTRAL_API_KEY":              {"api.mistral.ai"},
	"REPLICATE_API_TOKEN":          {"api.replicate.com"},
	"PERPLEXITY_API_KEY":           {"api.perplexity.ai"},
	"ELEVENLABS_API_KEY":           {"api.elevenlabs.io"},
	"FIRECRAWL_API_KEY":            {"api.firecrawl.dev"},
	"TAVILY_API_KEY":               {"api.tavily.com"},
	"EXA_API_KEY":                  {"api.exa.ai"},
	"XAI_API_KEY":                  {"api.x.ai"},
	"DEEPSEEK_API_KEY":             {"api.deepseek.com"},
	"DIGITALOCEAN_ACCESS_TOKEN":    {"api.digitalocean.com"},
	"DISCORD_BOT_TOKEN":            {"discord.com"},
	"TELEGRAM_BOT_TOKEN":           {"api.telegram.org"},
	"HF_TOKEN":                     {"huggingface.co", "router.huggingface.co"},
	"HUGGINGFACE_API_KEY":          {"huggingface.co", "router.huggingface.co"},
	"HUGGINGFACE_HUB_TOKEN":        {"huggingface.co", "router.huggingface.co"},
}

// InferAllowHosts returns sorted, deduplicated exact API hostnames for
// unambiguous providers based on Betterleaks rule IDs or well-known variable
// names. Returns nil when no unambiguous host is known.
func InferAllowHosts(ruleIDs []string, varName string) []string {
	seen := make(map[string]struct{})
	addHosts := func(hosts []string) {
		for _, h := range hosts {
			if policy.ValidHostname(h) {
				seen[h] = struct{}{}
			}
		}
	}

	for _, raw := range ruleIDs {
		id := strings.ToLower(strings.TrimSpace(raw))
		if id == "" {
			continue
		}
		for _, rule := range providerHostRules {
			matched := false
			for _, prefix := range rule.prefixes {
				if id == prefix || strings.HasPrefix(id, prefix) {
					addHosts(rule.hosts)
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
	}

	if len(seen) == 0 {
		key := strings.ToUpper(strings.TrimSpace(varName))
		if hosts, ok := providerVarHosts[key]; ok {
			addHosts(hosts)
		}
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// InferPlaceholder returns a universal, non-mode-leaking placeholder template
// for providers whose SDKs commonly validate a key prefix locally. Mode-leaking
// prefixes (such as Stripe sk_live_/sk_test_) are intentionally omitted so
// committed withhold.toml files never leak live-vs-test status.
func InferPlaceholder(ruleIDs []string, varName string) string {
	for _, raw := range ruleIDs {
		id := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case strings.HasPrefix(id, "openai-"):
			return "sk-*"
		case strings.HasPrefix(id, "anthropic-"):
			return "sk-ant-*"
		}
	}
	switch strings.ToUpper(strings.TrimSpace(varName)) {
	case "OPENAI_API_KEY":
		return "sk-*"
	case "ANTHROPIC_API_KEY":
		return "sk-ant-*"
	default:
		return ""
	}
}

var siblingSecretSuffixes = []string{
	"_SECRET_ACCESS_KEY",
	"_SERVICE_ROLE_KEY",
	"_ACCESS_KEY_ID",
	"_PRIVATE_TOKEN",
	"_ACCESS_TOKEN",
	"_SESSION_TOKEN",
	"_AUTH_TOKEN",
	"_ANON_KEY",
	"_API_KEY",
	"_TOKEN",
}

var siblingGatewayURLSuffixes = []string{
	"_BASE_URL",
	"_API_BASE",
	"_API_URL",
	"_ENDPOINT_URL",
	"_ENDPOINT",
}

var siblingAPIHostSuffixes = []string{
	"_BASE_URL",
	"_API_BASE",
	"_API_URL",
	"_ENDPOINT_URL",
	"_ENDPOINT",
	"_HOST",
}

var exactSafeURLSiblings = map[string][]string{
	"SUPABASE_SERVICE_ROLE_KEY": {"SUPABASE_URL"},
	"SUPABASE_ANON_KEY":         {"SUPABASE_URL"},
	"GITLAB_TOKEN":              {"GITLAB_URL"},
	"GITLAB_PRIVATE_TOKEN":      {"GITLAB_URL"},
	"GITLAB_ACCESS_TOKEN":       {"GITLAB_URL"},
}

var genericSiblingPrefixes = map[string]struct{}{
	"APP":      {},
	"AUTH":     {},
	"BACKEND":  {},
	"CLIENT":   {},
	"COOKIE":   {},
	"DATABASE": {},
	"DB":       {},
	"FRONTEND": {},
	"JWT":      {},
	"MAIL":     {},
	"MYSQL":    {},
	"NEXTAUTH": {},
	"POSTGRES": {},
	"REDIS":    {},
	"SERVER":   {},
	"SESSION":  {},
	"SITE":     {},
	"SMTP":     {},
	"WEB":      {},
}

func init() {
	for _, prefix := range policy.PublicEnvPrefixes() {
		genericSiblingPrefixes[strings.TrimSuffix(prefix, "_")] = struct{}{}
	}
}

// InferAllowHostsWithSiblings extends InferAllowHosts with conservative
// sibling-URL correlation for dotenv migrations:
//   - If a known single-host provider also has an explicit gateway override
//     sibling (<PREFIX>_BASE_URL / _API_BASE / _API_URL / _ENDPOINT*), the
//     explicit HTTPS gateway host replaces the default static host.
//   - If static inference found no host, unambiguous outbound-API secrets can
//     correlate with matching <PREFIX>_{BASE_URL,API_BASE,API_URL,ENDPOINT*,HOST}
//     (and curated exact _URL pairs such as SUPABASE_URL -> SUPABASE_SERVICE_ROLE_KEY).
//
// Only valid non-loopback, non-placeholder https:// hostnames are accepted,
// and local signing/encryption secrets are always excluded.
func InferAllowHostsWithSiblings(ruleIDs []string, varName string, siblingEnv map[string]string) []string {
	base := InferAllowHosts(ruleIDs, varName)
	key := strings.ToUpper(strings.TrimSpace(varName))
	if key == "" || len(siblingEnv) == 0 || isLocalSigningSecretName(key) {
		return base
	}

	prefix, ok := siblingSecretPrefix(key)
	if len(base) > 0 {
		if ok {
			if override := collectSiblingHTTPSHosts(siblingEnv, prefix, siblingGatewayURLSuffixes, nil); len(override) > 0 {
				return override
			}
		}
		return base
	}

	var extraKeys []string
	if exact, hasExact := exactSafeURLSiblings[key]; hasExact {
		extraKeys = exact
	}
	if !ok && len(extraKeys) == 0 {
		return nil
	}
	if ok && isGenericSiblingPrefix(prefix) {
		prefix = ""
	}
	return collectSiblingHTTPSHosts(siblingEnv, prefix, siblingAPIHostSuffixes, extraKeys)
}

func siblingSecretPrefix(upperKey string) (string, bool) {
	for _, suffix := range siblingSecretSuffixes {
		if strings.HasSuffix(upperKey, suffix) {
			prefix := strings.TrimSuffix(upperKey, suffix)
			if len(prefix) >= 2 {
				return prefix, true
			}
			return "", false
		}
	}
	return "", false
}

func isGenericSiblingPrefix(prefix string) bool {
	_, found := genericSiblingPrefixes[prefix]
	return found
}

func isLocalSigningSecretName(upperKey string) bool {
	if upperKey == "SECRET_KEY" || upperKey == "APP_SECRET" || upperKey == "AUTH_SECRET" || upperKey == "NEXTAUTH_SECRET" {
		return true
	}
	for _, marker := range []string{
		"WEBHOOK_SECRET",
		"SIGNING",
		"JWT_SECRET",
		"SESSION_SECRET",
		"COOKIE_SECRET",
		"ENCRYPTION",
		"CIPHER",
		"PRIVATE_KEY",
	} {
		if strings.Contains(upperKey, marker) {
			return true
		}
	}
	return false
}

func collectSiblingHTTPSHosts(siblingEnv map[string]string, prefix string, suffixes []string, extraKeys []string) []string {
	seen := make(map[string]struct{})
	addFromKey := func(envKey string) {
		raw, exists := siblingEnv[envKey]
		if !exists {
			return
		}
		if host, ok := extractSafeHTTPSHost(raw); ok {
			seen[host] = struct{}{}
		}
	}
	if prefix != "" {
		for _, suffix := range suffixes {
			addFromKey(prefix + suffix)
		}
	}
	for _, envKey := range extraKeys {
		addFromKey(envKey)
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func extractSafeHTTPSHost(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n<>{}$") {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return "", false
	}
	if !policy.ValidHostname(host) {
		return "", false
	}
	if isPlaceholderOrLocalHost(host) {
		return "", false
	}
	return host, true
}

func isPlaceholderOrLocalHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return true
	}
	for _, reserved := range []string{
		"example.com", "example.org", "example.net",
		".example.com", ".example.org", ".example.net",
		".example", ".test", ".invalid",
	} {
		if reserved[0] == '.' {
			if strings.HasSuffix(host, reserved) {
				return true
			}
		} else if host == reserved {
			return true
		}
	}
	for _, label := range strings.Split(host, ".") {
		if strings.HasPrefix(label, "your-") || strings.HasPrefix(label, "replace-") || label == "placeholder" {
			return true
		}
	}
	return false
}
