package contract

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestStarterRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	data, err := RenderStarter(StarterOptions{
		Project:  "orders-api",
		Profiles: []string{"test", "dev"},
		Vars: map[string]Var{
			"STRIPE_API_KEY":        {Secret: true, AllowHosts: []string{"api.stripe.com"}},
			"DATABASE_URL":          {Secret: true},
			"APP_STAGE":             {Fake: "wh_fake_app_stage"},
			"API_URL":               {Fake: "https://api-url.test"},
			"bad-name":              {},
			"NEXT_PUBLIC_ANALYTICS": {Fake: "wh_fake_next_public_analytics"},
		},
	})
	if err != nil {
		t.Fatalf("RenderStarter: %v", err)
	}
	path := filepath.Join(dir, Filename)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("starter did not load: %v\n%s", err, data)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("starter did not validate: %v\n%s", err, data)
	}
	if c.Project != "orders-api" {
		t.Fatalf("starter project = %q", c.Project)
	}
	if c.EffectiveDefaultProfile() != "dev" {
		t.Fatalf("starter EffectiveDefaultProfile = %q, want dev", c.EffectiveDefaultProfile())
	}
	text := string(data)
	for _, want := range []string{
		`project = "orders-api"`, "[secrets]", "[vars]",
		`STRIPE_API_KEY = { allow_hosts = ["api.stripe.com"] }`,
		`DATABASE_URL = {}`,
		`API_URL = { fake = "https://api-url.test" }`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("starter missing %q:\n%s", want, data)
		}
	}
	if strings.Contains(text, "secret = ") || strings.Contains(text, "schema = 1") || strings.Contains(text, "proxy_mode") {
		t.Fatalf("starter emitted redundant boilerplate:\n%s", data)
	}
	allVars := c.AllVars()
	for _, invalid := range []string{"bad-name"} {
		if _, ok := allVars[invalid]; ok {
			t.Fatalf("invalid seed variable %q emitted", invalid)
		}
	}
	if len(allVars) != 5 || len(c.Secrets) != 2 || len(c.PlainVars) != 3 {
		t.Fatalf("starter vars = %d (secrets=%d vars=%d), want 5\n%s", len(allVars), len(c.Secrets), len(c.PlainVars), data)
	}
	if !allVars["STRIPE_API_KEY"].Secret || !allVars["DATABASE_URL"].Secret || allVars["APP_STAGE"].Secret || allVars["NEXT_PUBLIC_ANALYTICS"].Secret {
		t.Fatalf("unexpected starter secret classification: %#v", allVars)
	}
	if len(allVars["DATABASE_URL"].AllowHosts) != 0 {
		t.Fatalf("DATABASE_URL allow_hosts = %v, want empty (direct)", allVars["DATABASE_URL"].AllowHosts)
	}
	if !reflect.DeepEqual(allVars["STRIPE_API_KEY"].AllowHosts, []string{"api.stripe.com"}) {
		t.Fatalf("STRIPE_API_KEY allow_hosts = %v, want [api.stripe.com]", allVars["STRIPE_API_KEY"].AllowHosts)
	}
	if eff, err := c.EffectiveProfile("dev"); err != nil || eff.IsFake() || !eff.IsProxyEnabled() || eff.IsProxyOnly() || eff.IsProduction() {
		t.Fatalf("starter dev profile = %#v, %v", eff, err)
	}
	resolved, err := c.ResolveFake("test")
	if err != nil {
		t.Fatalf("starter did not resolve fake values: %v\n%s", err, data)
	}
	want := map[string]string{
		"API_URL":               "https://api-url.test",
		"APP_STAGE":             "wh_fake_app_stage",
		"DATABASE_URL":          "https://database-url.test",
		"NEXT_PUBLIC_ANALYTICS": "wh_fake_next_public_analytics",
		"STRIPE_API_KEY":        "wh_fake_stripe_api_key",
	}
	if !reflect.DeepEqual(resolved, want) {
		t.Fatalf("starter fake env = %#v, want %#v", resolved, want)
	}
	report, err := Check(context.Background(), dir, c, nil)
	if err != nil || !report.OK {
		t.Fatalf("starter failed check: %#v, %v", report, err)
	}

	// Empty vars and invalid projects still produce a loadable contract.
	minimalPath := filepath.Join(t.TempDir(), Filename)
	minimalData, err := RenderStarter(StarterOptions{Project: "!!! bad project / name"})
	if err != nil {
		t.Fatalf("RenderStarter: %v", err)
	}
	if err := os.WriteFile(minimalPath, minimalData, 0600); err != nil {
		t.Fatal(err)
	}
	minimal, err := Load(minimalPath)
	if err != nil {
		t.Fatalf("sanitized starter did not load: %v", err)
	}
	if err := minimal.Validate(); err != nil {
		t.Fatalf("sanitized starter did not validate: %v", err)
	}
	if resolved, err := minimal.ResolveFake("test"); err != nil || len(resolved) != 0 {
		t.Fatalf("empty starter resolution = %#v, %v", resolved, err)
	}
}

func TestDefaultProjectName(t *testing.T) {
	t.Parallel()
	// Non-git directory uses its basename.
	plain := filepath.Join(t.TempDir(), "my-service")
	if err := os.MkdirAll(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := DefaultProjectName(plain); got != "my-service" {
		t.Fatalf("plain dir project = %q, want my-service", got)
	}

	// Git root uses its own basename; monorepo subdirectories prefix the repo root.
	repo := filepath.Join(t.TempDir(), "acme")
	pkg := filepath.Join(repo, "apps", "web")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := DefaultProjectName(repo); got != "acme" {
		t.Fatalf("git root project = %q, want acme", got)
	}
	if got := DefaultProjectName(pkg); got != "acme-apps-web" {
		t.Fatalf("monorepo subdir project = %q, want acme-apps-web", got)
	}
}

func TestSharedDefaultValidationAndResolution(t *testing.T) {
	t.Parallel()
	// Secret unified views cannot carry defaults into the contract.
	secretWithDefault := &Contract{
		Schema:   1,
		Project:  "demo",
		Profiles: map[string]Profile{"test": {Fake: BoolPtr(true)}},
	}
	secretWithDefault.SetVar("API_KEY", Var{Secret: true, Default: "nope", Fake: "wh_fake"})
	if v := lookupVar(t, secretWithDefault, "API_KEY"); v.Default != "" || !v.Secret {
		t.Fatalf("secret inherited plain defaults: %#v", v)
	}
	if err := validateUnifiedVar("API_KEY", Var{Secret: true, Default: "nope", Fake: "wh_fake"}); err == nil {
		t.Fatal("secret var with shared default was accepted")
	}

	// Enum and URL validation apply to shared default.
	badEnum := &Contract{
		Schema:   1,
		Project:  "demo",
		Profiles: map[string]Profile{"test": {Fake: BoolPtr(true)}},
		PlainVars: map[string]PlainVar{
			"LOG_LEVEL": {Type: "enum", Values: []string{"info", "warn"}, Default: "debug"},
		},
	}
	if err := badEnum.Validate(); err == nil {
		t.Fatal("enum var with invalid shared default was accepted")
	}

	badURL := &Contract{
		Schema:   1,
		Project:  "demo",
		Profiles: map[string]Profile{"test": {Fake: BoolPtr(true)}},
		PlainVars: map[string]PlainVar{
			"API_URL": {Type: "url", Default: "not-a-url"},
		},
	}
	if err := badURL.Validate(); err == nil {
		t.Fatal("url var with invalid shared default was accepted")
	}

	// Profile-specific [profiles.<name>.vars] takes precedence over shared default,
	// and an explicit empty override suppresses the shared default (fail closed).
	c := &Contract{
		Schema:  1,
		Project: "demo",
		Profiles: map[string]Profile{
			"dev":     {},
			"prod":    {Vars: map[string]string{"PORT": "8080"}},
			"staging": {Vars: map[string]string{"PORT": ""}},
		},
		PlainVars: map[string]PlainVar{
			"PORT": {Default: "3000"},
		},
	}
	v := c.PlainVars["PORT"].toVar()
	if got, ok := c.DefaultForProfile("PORT", v, "dev"); !ok || got != "3000" {
		t.Fatalf("DefaultForProfile(dev) = %q, %v; want 3000, true", got, ok)
	}
	if got, ok := c.DefaultForProfile("PORT", v, "prod"); !ok || got != "8080" {
		t.Fatalf("DefaultForProfile(prod) = %q, %v; want 8080, true", got, ok)
	}
	if got, ok := c.DefaultForProfile("PORT", v, "staging"); ok || got != "" {
		t.Fatalf("DefaultForProfile(staging) with empty override = %q, %v; want empty, false", got, ok)
	}

	// ResolveFake falls back to shared default when fake is unset,
	// and fails closed if a profile explicitly sets an empty override on a required var.
	c = &Contract{
		Schema:   1,
		Project:  "demo",
		Profiles: map[string]Profile{"test": {Fake: BoolPtr(true)}},
		PlainVars: map[string]PlainVar{
			"PORT":      {Default: "3000"},
			"LOG_LEVEL": {Default: "info", Fake: "debug"},
		},
	}
	resolved, err := c.ResolveFake("test")
	if err != nil {
		t.Fatal(err)
	}
	if resolved["PORT"] != "3000" || resolved["LOG_LEVEL"] != "debug" {
		t.Fatalf("resolved = %#v", resolved)
	}
	suppressed := &Contract{
		Schema:   1,
		Project:  "demo",
		Profiles: map[string]Profile{"test": {Fake: BoolPtr(true), Vars: map[string]string{"API_URL": ""}}},
		PlainVars: map[string]PlainVar{
			"API_URL": {Type: "url", Default: "http://localhost:3000"},
		},
	}
	if _, err := suppressed.ResolveFake("test"); err == nil {
		t.Fatal("ResolveFake should fail closed when profile.vars.API_URL is explicitly empty")
	}
}

func TestParseDotEnvTemplateAndMerge(t *testing.T) {
	t.Parallel()
	input := strings.Join([]string{
		"# Section header",
		"",
		"# ----",
		"# Listen port",
		"PORT=3000 # inline comment",
		"OPT_PORT= # optional port",
		"THEME_COLOR=#fff",
		"export APP_NAME=\"orders-api\"",
		"# Example comment with sk_live_should_not_appear",
		"LIVE_LEAK=sk_live_secretvalue999",
		"EMPTY_OPT=",
		"PLACEHOLDER=<changeme>",
	}, "\n") + "\n"

	entries, err := ParseDotEnvTemplate(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	vars, warnings, err := BuildTemplateVars(context.Background(), entries, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "LIVE_LEAK") {
		t.Fatalf("expected warning for LIVE_LEAK: %v", warnings)
	}
	if v := vars["PORT"]; v.Default != "3000" || v.Description != "" || v.Secret {
		t.Fatalf("PORT = %#v", v)
	}
	if v := vars["OPT_PORT"]; v.Default != "" || v.IsRequired() {
		t.Fatalf("OPT_PORT with leading inline comment = %#v, want empty optional", v)
	}
	if v := vars["THEME_COLOR"]; v.Default != "#fff" {
		t.Fatalf("THEME_COLOR = %#v, want #fff", v)
	}
	if v := vars["APP_NAME"]; v.Default != "orders-api" || v.Description != "" || v.Secret {
		t.Fatalf("APP_NAME = %#v", v)
	}
	if v := vars["LIVE_LEAK"]; !v.Secret || v.Default != "" || v.Description != "" {
		t.Fatalf("LIVE_LEAK = %#v", v)
	}
	if v := vars["EMPTY_OPT"]; v.IsRequired() || v.Default != "" || v.Description != "" {
		t.Fatalf("EMPTY_OPT = %#v", v)
	}
	if v := vars["PLACEHOLDER"]; v.Default != "" || v.Fake != "wh_fake_placeholder" || v.Description != "" {
		t.Fatalf("PLACEHOLDER = %#v", v)
	}

	profiles, err := ParseProfileList("prod, dev, agent, test, staging")
	if err != nil {
		t.Fatal(err)
	}
	wantOrder := []string{"test", "agent", "dev", "staging", "prod"}
	if !reflect.DeepEqual(profiles, wantOrder) {
		t.Fatalf("ordered profiles = %v, want %v", profiles, wantOrder)
	}

	rendered, err := RenderStarter(StarterOptions{Project: "demo", Profiles: []string{"test", "dev"}, Vars: vars})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rendered), "[secrets]\nLIVE_LEAK = {}") || !strings.Contains(string(rendered), "[vars]\n") || !strings.Contains(string(rendered), `PORT = "3000"`) {
		t.Fatalf("rendered starter did not emit compact secrets and vars:\n%s", rendered)
	}
	if strings.Contains(string(rendered), "description = ") || strings.Contains(string(rendered), "[vars.PORT]") {
		t.Fatalf("rendered starter scraped template comments into descriptions:\n%s", rendered)
	}
	if strings.Contains(string(rendered), "secret = ") {
		t.Fatalf("rendered starter emitted redundant secret fields:\n%s", rendered)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, Filename)
	rawWithComment := append([]byte("# Custom team header comment\n"), rendered...)
	if err := os.WriteFile(path, rawWithComment, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	addedProfiles, addedVars, merged, err := MergeIntoContract(rawWithComment, loaded, []string{"dev", "staging", "prod"}, map[string]Var{
		"PORT":   {Default: "9999"}, // must not overwrite existing
		"REGION": {Default: "us-east-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(addedProfiles, []string{"staging", "prod"}) || !reflect.DeepEqual(addedVars, []string{"REGION"}) {
		t.Fatalf("addedProfiles=%v addedVars=%v", addedProfiles, addedVars)
	}
	if !strings.Contains(string(merged), "# Custom team header comment") || !strings.Contains(string(merged), "# withhold.toml") {
		t.Fatalf("MergeIntoContract dropped existing comments:\n%s", merged)
	}
	if err := os.WriteFile(path, merged, 0o600); err != nil {
		t.Fatal(err)
	}
	after, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if port := lookupVar(t, after, "PORT"); port.Default != "3000" || port.Secret {
		t.Fatalf("merged PORT = %#v", port)
	}
	if region := lookupVar(t, after, "REGION"); region.Default != "us-east-1" || region.Secret {
		t.Fatalf("merged REGION = %#v", region)
	}
	if strings.Contains(string(merged), "secret = ") {
		t.Fatalf("merged contract emitted secret fields:\n%s", merged)
	}
}

func TestDefaultProfileSpecAndRenderDefaults(t *testing.T) {
	t.Parallel()
	dev, _, err := DefaultProfileSpec("dev")
	if err != nil {
		t.Fatal(err)
	}
	if dev.Fake != nil || dev.Proxy != nil || dev.ProxyOnly != nil || dev.Production != nil {
		t.Fatalf("DefaultProfileSpec(dev) = %#v, want zero-boilerplate defaults", dev)
	}
	agent, _, err := DefaultProfileSpec("agent")
	if err != nil {
		t.Fatal(err)
	}
	if agent.Extends != "dev" || agent.ProxyOnly == nil || !*agent.ProxyOnly {
		t.Fatalf("DefaultProfileSpec(agent) = %#v, want extends=dev proxy_only=true", agent)
	}
	local, _, err := DefaultProfileSpec("local")
	if err != nil {
		t.Fatal(err)
	}
	if local.Fake != nil || local.Proxy != nil || local.ProxyOnly != nil || local.Production != nil {
		t.Fatalf("DefaultProfileSpec(local) = %#v, want zero-boilerplate custom profile", local)
	}
	rendered, err := RenderStarter(StarterOptions{Project: "demo", Profiles: []string{"test", "staging"}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(rendered)
	if err != nil {
		t.Fatalf("Rendered starter without dev invalid: %v\n%s", err, rendered)
	}
	if c.DefaultProfile != "staging" {
		t.Fatalf("starter with test,staging default_profile = %q, want staging:\n%s", c.DefaultProfile, rendered)
	}
	if _, ok := c.Profiles["staging"]; !ok {
		t.Fatalf("staging profile missing from parsed contract: %#v", c.Profiles)
	}
	multiRendered, err := RenderStarter(StarterOptions{Project: "demo", Profiles: []string{"test", "staging", "qa"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(multiRendered), "default_profile") {
		t.Fatalf("starter with multiple non-prod live profiles should not guess default_profile:\n%s", multiRendered)
	}
	prodOnlyRendered, err := RenderStarter(StarterOptions{Project: "demo", Profiles: []string{"test", "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(prodOnlyRendered), "default_profile") {
		t.Fatalf("starter with only prod live profile should not set default_profile:\n%s", prodOnlyRendered)
	}
	if _, err := RenderStarter(StarterOptions{
		Project:  "demo",
		Profiles: []string{"test"},
		Vars:     map[string]Var{"BAD": {Secret: true, Default: "nope"}},
	}); err == nil {
		t.Fatal("RenderStarter accepted secret with default")
	}
}

func TestStarterKeepsUnhostedSecretsCleanWithoutProxyMode(t *testing.T) {
	t.Parallel()
	inputVars := map[string]Var{
		"UNHOSTED_SECRET": {Secret: true, Fake: "wh_fake"},
		"HOSTED_SECRET":   {Secret: true, Fake: "wh_fake", AllowHosts: []string{"api.example.com"}},
		"PLAIN_VALUE":     {Default: "3000"},
	}
	rendered, err := RenderStarter(StarterOptions{
		Project:  "proxy-demo",
		Profiles: []string{"test", "dev"},
		Vars:     inputVars,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rendered), "proxy_mode") {
		t.Fatalf("starter emitted removed proxy_mode:\n%s", rendered)
	}
	c, err := Parse(rendered)
	if err != nil {
		t.Fatalf("rendered starter invalid: %v\n%s", err, rendered)
	}
	if v := lookupVar(t, c, "UNHOSTED_SECRET"); len(v.AllowHosts) != 0 {
		t.Fatalf("UNHOSTED_SECRET = %#v, want no allow_hosts", v)
	}
	if v := lookupVar(t, c, "HOSTED_SECRET"); len(v.AllowHosts) != 1 {
		t.Fatalf("HOSTED_SECRET = %#v, want allow_hosts", v)
	}

	existingRaw := []byte("project = \"merge-demo\"\n\n[profiles.test]\nfake = true\n")
	existing, err := Parse(existingRaw)
	if err != nil {
		t.Fatal(err)
	}
	_, addedVars, merged, err := MergeIntoContract(existingRaw, existing, []string{"staging"}, map[string]Var{
		"NEW_SECRET":  {Secret: true},
		"HOST_SECRET": {Secret: true, AllowHosts: []string{"api.example.com"}},
		"NEW_PLAIN":   {Default: "info"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"HOST_SECRET", "NEW_PLAIN", "NEW_SECRET"}; !reflect.DeepEqual(addedVars, want) {
		t.Fatalf("addedVars = %v, want %v", addedVars, want)
	}
	mergedContract, err := Parse(merged)
	if err != nil {
		t.Fatal(err)
	}
	if v := lookupVar(t, mergedContract, "NEW_SECRET"); len(v.AllowHosts) != 0 {
		t.Fatalf("merged NEW_SECRET = %#v, want no allow_hosts", v)
	}
	if v := lookupVar(t, mergedContract, "HOST_SECRET"); !reflect.DeepEqual(v.AllowHosts, []string{"api.example.com"}) {
		t.Fatalf("merged HOST_SECRET = %#v, want allow_hosts", v)
	}
}

func TestShellTemplateIgnoresSectionComments(t *testing.T) {
	t.Parallel()
	input := strings.Join([]string{
		"#!/bin/bash",
		"",
		"# environment",
		"export APP_SETTINGS='app.settings.dev'",
		"export DOMAIN_NAME='example.org'",
		"",
		"# secrets",
		"# export LEGACY_SECRET='commented-out-secret-must-never-leak'",
		"export APP_SECRET='dev-only-placeholder'",
		"",
		"# cloud storage",
		"export CLOUD_REGION='us-east-2'",
		"export SERVICE_API_KEY='<SERVICE_API_KEY>'",
	}, "\n") + "\n"

	entries, err := ParseDotEnvTemplate(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	vars, _, err := BuildTemplateVars(context.Background(), entries, nil)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := RenderStarter(StarterOptions{
		Project:  "demo",
		Profiles: []string{"test", "dev", "staging", "prod"},
		Vars:     vars,
	})
	if err != nil {
		t.Fatal(err)
	}
	text := string(rendered)
	if strings.Contains(text, "description = ") || strings.Contains(text, "[secrets.") || strings.Contains(text, "[vars.") || strings.Contains(text, "commented-out-secret-must-never-leak") {
		t.Fatalf("template comments leaked into descriptions, expanded subtables, or secret content:\n%s", text)
	}
	for _, want := range []string{
		"[secrets]\nAPP_SECRET = {}\nSERVICE_API_KEY = {}\n",
		"[vars]\nAPP_SETTINGS = \"app.settings.dev\"\nCLOUD_REGION = \"us-east-2\"\nDOMAIN_NAME = \"example.org\"\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("rendered starter missing compact block %q:\n%s", want, text)
		}
	}
}
