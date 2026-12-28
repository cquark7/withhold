package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/contract"
)

func TestMigrateMultiEnvConflictEmptyVarAndMonorepoCLI(t *testing.T) {
	requireSh(t)
	parent := t.TempDir()
	repoRoot := filepath.Join(parent, "acme")
	pkgDir := filepath.Join(repoRoot, "apps", "web")
	state := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoRoot, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}

	const devSecret = "dev-only-token-1234567890"
	const prodSecret = "prod-only-token-9876543210"
	if err := os.WriteFile(filepath.Join(pkgDir, ".env"), []byte("API_TOKEN="+devSecret+"\nOPTIONAL_FLAG=\nAPP_NAME=web\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, ".env.prod"), []byte("API_TOKEN="+prodSecret+"\nAPP_NAME=web-prod\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase}

	// init --yes must fail closed with exit 2 instead of mixing .env and .env.prod,
	// preserving active CLI flags in the suggested commands.
	_, stderr, code := runBinaryInDir(t, pkgDir, env, "", "init", "--yes", "--dir", state, "--store", "vault", "--no-hook")
	if code != 2 {
		t.Fatalf("conflicting init expected exit 2, got %d stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"--dir " + state,
		"--store vault",
		"--no-hook",
		"--profile dev .env",
		"--profile prod .env.prod",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("conflict stderr missing %q: %q", want, stderr)
		}
	}

	// Explicit per-profile imports succeed cleanly and prefix monorepo project name.
	stdout, stderr, code := runBinaryInDir(t, pkgDir, env, "", "init", "--dir", state, "--store", "vault", "--profile", "dev", "--no-hook", ".env")
	if code != 0 {
		t.Fatalf("dev init import failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, devSecret) {
		t.Fatalf("dev init import leaked secret")
	}

	stdout, stderr, code = runBinaryInDir(t, pkgDir, env, "", "init", "--dir", state, "--store", "vault", "--profile", "prod", "--no-hook", ".env.prod")
	if code != 0 {
		t.Fatalf("prod init import failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, prodSecret) {
		t.Fatalf("prod init import leaked secret")
	}

	c, err := contract.Load(filepath.Join(pkgDir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if c.Project != "acme-apps-web" {
		t.Fatalf("monorepo project = %q, want acme-apps-web", c.Project)
	}
	if p, err := c.EffectiveProfile("prod"); err != nil || !p.IsProduction() {
		t.Fatalf("prod profile = %#v, err=%v", p, err)
	}
	if v, ok := c.LookupVar("OPTIONAL_FLAG"); !ok || v.IsRequired() {
		t.Fatalf("OPTIONAL_FLAG should be optional after migrating blank value: %#v (exists=%v)", v, ok)
	}

	// Trust + run dev succeeds even though OPTIONAL_FLAG had an empty value in .env.
	if _, stderr, code := runBinaryInDir(t, pkgDir, env, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust failed: code=%d stderr=%q", code, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, pkgDir, env, "", "run", "-p", "dev", "--dir", state, "--store", "vault", "--", "sh", "-c", "printf '%s' \"$APP_NAME\"")
	if code != 0 || stdout != "web" {
		t.Fatalf("run dev after migrate with empty optional var: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// init (no [vars] table) followed by init --profile prod .env.prod must not panic.
	initDir := t.TempDir()
	if _, stderr, code := runBinaryInDir(t, initDir, env, "", "init", "--project", "init-demo"); code != 0 {
		t.Fatalf("init failed: code=%d stderr=%q", code, stderr)
	}
	if err := os.WriteFile(filepath.Join(initDir, ".env.prod"), []byte("API_TOKEN="+prodSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runBinaryInDir(t, initDir, env, "", "init", "--dir", state, "--store", "vault", "--profile", "prod", "--no-hook", ".env.prod"); code != 0 {
		t.Fatalf("init import after bare init failed: code=%d stderr=%q", code, stderr)
	}

	// init --template .env.example with OPTIONAL_FLAG= followed by init .env with OPTIONAL_FLAG=
	// marks OPTIONAL_FLAG optional so run dev succeeds.
	exDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(exDir, ".env.example"), []byte("OPTIONAL_FLAG=\nAPI_TOKEN=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runBinaryInDir(t, exDir, env, "", "init", "--project", "ex-demo", "--template", ".env.example"); code != 0 {
		t.Fatalf("init --template .env.example failed: code=%d stderr=%q", code, stderr)
	}
	if err := os.WriteFile(filepath.Join(exDir, ".env"), []byte("OPTIONAL_FLAG=\nAPI_TOKEN="+devSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runBinaryInDir(t, exDir, env, "", "init", "--dir", state, "--store", "vault", "--no-hook", ".env"); code != 0 {
		t.Fatalf("init .env after init --template .env.example failed: code=%d stderr=%q", code, stderr)
	}
	if _, stderr, code := runBinaryInDir(t, exDir, env, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust ex-demo failed: code=%d stderr=%q", code, stderr)
	}
	if _, stderr, code := runBinaryInDir(t, exDir, env, "", "run", "-p", "dev", "--dir", state, "--store", "vault", "--", "sh", "-c", "test -z \"$OPTIONAL_FLAG\""); code != 0 {
		t.Fatalf("run dev after init --from + blank migrate failed: code=%d stderr=%q", code, stderr)
	}
}

func TestInitAllProfilesPartialWipeNextStepsMentionsRemaining(t *testing.T) {
	repo := t.TempDir()
	state := t.TempDir()
	writeTestFile(t, filepath.Join(repo, ".env"), "API_TOKEN=dev-first-0123456789\n")
	writeTestFile(t, filepath.Join(repo, ".env.local"), "API_TOKEN=dev-local-0123456789\n")
	writeTestFile(t, filepath.Join(repo, ".env.staging"), "API_TOKEN=staging-0123456789\n")

	stdout, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "",
		"init", "--all-profiles", "--wipe", "--yes", "--store", "vault", "--dir", state, "--no-hook")
	if code != 0 {
		t.Fatalf("init --all-profiles --wipe: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(repo, ".env.staging")); !os.IsNotExist(err) {
		t.Fatalf(".env.staging should be removed (err=%v)", err)
	}
	for _, name := range []string{".env", ".env.local"} {
		if _, err := os.Stat(filepath.Join(repo, name)); err != nil {
			t.Fatalf("%s should remain on disk: %v", name, err)
		}
	}
	if !strings.Contains(stdout, "Next steps:") || !strings.Contains(stdout, ".env, .env.local") {
		t.Fatalf("Next steps missing remaining files: %q", stdout)
	}
}

func TestInitMultiProfileTemplateSharedDefaultAndAddCLI(t *testing.T) {
	requireSh(t)
	repo := t.TempDir()
	state := t.TempDir()
	env := map[string]string{
		"WITHHOLD_DIR":              state,
		"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase,
	}

	const leakedAWS = "AKIA4X7Q2W3K7MNDZBXP"
	sample := strings.Join([]string{
		"# HTTP listen port",
		"PORT=3000",
		"# Logging verbosity",
		"LOG_LEVEL=info",
		"# Public API base URL",
		"API_URL=http://localhost:3000",
		"# Real key accidentally committed in template must be discarded!",
		"ACCIDENTAL_VAL=" + leakedAWS,
		"# Placeholder value should not become a literal default",
		"TENANT_SLUG=<your-tenant>",
		"# Stripe secret key",
		"STRIPE_SECRET_KEY=changeme",
		"# Optional feature toggle",
		"BETA_MODE=",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(repo, ".env.sample"), []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := runBinaryInDir(t, repo, env, "", "init",
		"--project", "enterprise-api",
		"--template", ".env.sample",
		"--profiles", "test,agent,dev,staging,prod",
	)
	if code != 0 {
		t.Fatalf("init multi-profile failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "ACCIDENTAL_VAL") || strings.Contains(stdout+stderr, leakedAWS) {
		t.Fatalf("expected value-free warning for leaked template secret, got stderr=%q", stderr)
	}

	contractBytes, err := os.ReadFile(filepath.Join(repo, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contractBytes), leakedAWS) {
		t.Fatalf("withhold.toml leaked secret from template")
	}

	c, err := contract.Load(filepath.Join(repo, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"test", "agent", "dev", "staging", "prod"} {
		if _, ok := c.Profiles[p]; !ok {
			t.Fatalf("missing profile %q in %#v", p, c.Profiles)
		}
	}
	for _, want := range []struct {
		name                        string
		fake, proxyOnly, production bool
	}{
		{"test", true, false, false},
		{"agent", false, true, false},
		{"dev", false, false, false},
		{"staging", false, false, false},
		{"prod", false, false, true},
	} {
		effective, err := c.EffectiveProfile(want.name)
		if err != nil || effective.IsFake() != want.fake || effective.IsProxyOnly() != want.proxyOnly || effective.IsProduction() != want.production {
			t.Fatalf("profile %q effective = %#v (err=%v), want fake=%v proxyOnly=%v production=%v", want.name, effective, err, want.fake, want.proxyOnly, want.production)
		}
	}
	if strings.Contains(string(contractBytes), "description = ") {
		t.Fatalf("withhold.toml scraped template comments into descriptions:\n%s", contractBytes)
	}
	if v, ok := c.LookupVar("PORT"); !ok || v.Secret || v.Default != "3000" || v.Description != "" {
		t.Fatalf("PORT var = %#v (exists=%v)", v, ok)
	}
	if v, ok := c.LookupVar("ACCIDENTAL_VAL"); !ok || !v.Secret || v.Default != "" {
		t.Fatalf("ACCIDENTAL_VAL should be secret with no default: %#v (exists=%v)", v, ok)
	}
	if v, ok := c.LookupVar("STRIPE_SECRET_KEY"); !ok || !v.Secret {
		t.Fatalf("STRIPE_SECRET_KEY should be secret: %#v (exists=%v)", v, ok)
	}
	if v, ok := c.LookupVar("TENANT_SLUG"); !ok || v.Secret || v.Default != "" || v.Fake != "wh_fake_tenant_slug" {
		t.Fatalf("TENANT_SLUG placeholder should not set default: %#v (exists=%v)", v, ok)
	}
	if v, ok := c.LookupVar("BETA_MODE"); !ok || v.IsRequired() {
		t.Fatalf("BETA_MODE should be optional: %#v (exists=%v)", v, ok)
	}

	// Fake test profile runs immediately using shared default PORT=3000 and LOG_LEVEL=info.
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "run", "-p", "test", "--", "sh", "-c", `printf '%s:%s:%s' "$PORT" "$LOG_LEVEL" "$API_URL"`)
	if code != 0 || stdout != "3000:info:http://localhost:3000" {
		t.Fatalf("run test failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Non-destructive --add adds a new profile and a new template variable without clobbering PORT or existing comments.
	updatedSample := sample + "# Queue concurrency\nWORKER_CONCURRENCY=4\n"
	if err := os.WriteFile(filepath.Join(repo, ".env.sample"), []byte(updatedSample), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "init", "--add", "--template", ".env.sample", "--profiles", "qa")
	if code != 0 {
		t.Fatalf("init --add failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	afterAddBytes, err := os.ReadFile(filepath.Join(repo, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(afterAddBytes), "# withhold.toml — committed to Git. Never store real secret values here.") {
		t.Fatalf("init --add stripped existing header comments:\n%s", afterAddBytes)
	}
	c, err = contract.Load(filepath.Join(repo, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Profiles["qa"]; !ok {
		t.Fatalf("qa profile not added: %#v", c.Profiles)
	}
	if v, ok := c.LookupVar("WORKER_CONCURRENCY"); !ok || v.Default != "4" || v.Description != "" {
		t.Fatalf("WORKER_CONCURRENCY not added cleanly: %#v (exists=%v)", v, ok)
	}
	if v, ok := c.LookupVar("PORT"); !ok || v.Default != "3000" || v.Description != "" {
		t.Fatalf("existing PORT clobbered by --add: %#v (exists=%v)", v, ok)
	}

	// Adding prod to an existing contract succeeds cleanly (live keys are blocked automatically in non-prod profiles).
	upgradeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(upgradeDir, ".env.dist"), []byte("API_SECRET=changeme\nPORT=3000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runBinaryInDir(t, upgradeDir, env, "", "init", "--template", ".env.dist"); code != 0 {
		t.Fatalf("init .env.dist failed: code=%d stderr=%q", code, stderr)
	}
	// .env.dist is recognized as a template and must not produce a stray-dotenv warning.
	checkOut, checkErr, checkCode := runBinaryInDir(t, upgradeDir, env, "", "check")
	if checkCode != 0 || strings.Contains(checkOut+checkErr, "stray-dotenv") {
		t.Fatalf("check flagged .env.dist as stray: code=%d out=%q err=%q", checkCode, checkOut, checkErr)
	}
	_, stderr, code = runBinaryInDir(t, upgradeDir, env, "", "init", "--add", "--profiles", "prod")
	if code != 0 {
		t.Fatalf("init --add --profiles prod failed: code=%d stderr=%q", code, stderr)
	}

	// Multi-profile init updates defaults.prod for existing non-secret vars that differ from shared default,
	// while keeping shared default PORT=3000 for staging without repetition.
	if err := os.WriteFile(filepath.Join(repo, ".env.prod"), []byte("PORT=8080\nLOG_LEVEL=warn\nTENANT_SLUG=acme\nSTRIPE_SECRET_KEY=prod-stripe-val\nACCIDENTAL_VAL=prod-accidental-val\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runBinaryInDir(t, repo, env, "", "init", "--dir", state, "--store", "vault", "--profile", "prod", "--no-hook", ".env.prod"); code != 0 {
		t.Fatalf("init prod failed: code=%d stderr=%q", code, stderr)
	}
	if _, stderr, code := runBinaryInDir(t, repo, env, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust failed: code=%d stderr=%q", code, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "run", "-p", "prod", "--dir", state, "--store", "vault", "--", "sh", "-c", `printf '%s:%s:%s:%s' "$PORT" "$LOG_LEVEL" "$API_URL" "$WORKER_CONCURRENCY"`)
	if code != 0 || stdout != "8080:warn:http://localhost:3000:4" {
		t.Fatalf("run prod with shared default + prod override: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Explicit empty [profiles.prod.vars] entry must suppress shared default and fail closed on live run.
	suppressDir := t.TempDir()
	suppressTOML := `schema = 1
project = "suppress-demo"

[profiles.prod]
store = "vault"

[profiles.prod.vars]
API_URL = ""

[vars.API_URL]
type = "url"
default = "http://localhost:3000"
`
	if err := os.WriteFile(filepath.Join(suppressDir, contract.Filename), []byte(suppressTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runBinaryInDir(t, suppressDir, env, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust suppress-demo failed: code=%d stderr=%q", code, stderr)
	}
	if _, stderr, code := runBinaryInDir(t, suppressDir, env, "", "run", "-p", "prod", "--dir", state, "--store", "vault", "--", "sh", "-c", "true"); code != 2 || !strings.Contains(stderr, "API_URL") {
		t.Fatalf("expected run prod with empty override to fail closed (exit 2): code=%d stderr=%q", code, stderr)
	}
}

func TestEnvSetFromFileCLI(t *testing.T) {
	requireSh(t)
	repo := t.TempDir()
	state := t.TempDir()

	contractTOML := `schema = 1
project = "file-secret-demo"

[profiles.test]
fake = true

[profiles.dev]
store = "vault"

[secrets.GCP_CREDENTIALS]
type = "file"
fake = "./fake.json"

[secrets.API_TOKEN]
fake = "synthetic-token"
`
	if err := os.WriteFile(filepath.Join(repo, contract.Filename), []byte(contractTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	const authPayload = "{\n  \"type\": \"service_account\",\n  \"private_key_id\": \"super-secret-id-999\"\n}\n"
	authPath := filepath.Join(repo, "auth.json")
	if err := os.WriteFile(authPath, []byte(authPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(repo, "auth-link.json")
	if err := os.Symlink(authPath, symlinkPath); err != nil {
		t.Fatal(err)
	}
	emptyPath := filepath.Join(repo, "empty.json")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase}

	// Rejects symlink, empty file, missing file, and empty flag value without leaking anything.
	if _, stderr, code := runBinaryInDir(t, repo, env, "", "set", "GCP_CREDENTIALS", "--profile", "dev", "--dir", state, "--from-file", symlinkPath); code != 1 || strings.Contains(stderr, "super-secret-id-999") {
		t.Fatalf("symlink --from-file: code=%d stderr=%q", code, stderr)
	}
	if _, _, code := runBinaryInDir(t, repo, env, "", "set", "GCP_CREDENTIALS", "--profile", "dev", "--dir", state, "--from-file", emptyPath); code != 1 {
		t.Fatalf("empty --from-file: code=%d", code)
	}
	if _, _, code := runBinaryInDir(t, repo, env, "", "set", "GCP_CREDENTIALS", "--profile", "dev", "--dir", state, "--from-file", filepath.Join(repo, "missing.json")); code != 1 {
		t.Fatalf("missing --from-file: code=%d", code)
	}
	if _, _, code := runBinaryInDir(t, repo, env, "", "set", "GCP_CREDENTIALS", "--profile", "dev", "--dir", state, "--from-file", ""); code != 2 {
		t.Fatalf("blank --from-file: code=%d", code)
	}

	// Stores auth.json verbatim and materializes it byte-for-byte on type="file" run.
	stdout, stderr, code := runBinaryInDir(t, repo, env, "", "set", "GCP_CREDENTIALS", "--profile", "dev", "--dir", state, "--from-file", authPath)
	if code != 0 || strings.Contains(stdout+stderr, "super-secret-id-999") {
		t.Fatalf("set --from-file auth.json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	tokenFile := filepath.Join(repo, "token.txt")
	if err := os.WriteFile(tokenFile, []byte("plain-token-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if stdout, stderr, code := runBinaryInDir(t, repo, env, "", "set", "API_TOKEN", "--profile", "dev", "--dir", state, "--from-file", tokenFile); code != 0 || strings.Contains(stdout+stderr, "plain-token-value") {
		t.Fatalf("set --from-file token.txt: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	if _, stderr, code := runBinaryInDir(t, repo, env, "", "trust", "--dir", state); code != 0 {
		t.Fatalf("trust failed: code=%d stderr=%q", code, stderr)
	}
	// Verify byte-for-byte materialized file content (with --no-redact so test can assert exact contents) and trimmed plain token.
	stdout, stderr, code = runBinaryInDir(t, repo, env, "", "run", "-p", "dev", "--dir", state, "--no-redact", "--", "sh", "-c", `cat "$GCP_CREDENTIALS" && printf 'TOKEN=%s' "$API_TOKEN"`)
	if code != 0 {
		t.Fatalf("run dev failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	want := authPayload + "TOKEN=plain-token-value"
	if stdout != want {
		t.Fatalf("materialized output = %q, want %q", stdout, want)
	}
}

func TestMigrateEmptyDirHints(t *testing.T) {
	state := t.TempDir()

	// Explicit import mode (--all-profiles --dry-run) in an empty/template repo emits empty-import hints.
	templateDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(templateDir, ".env.example"), []byte("API_TOKEN=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runBinaryInDir(t, templateDir, nil, "", "init", "--all-profiles", "--dry-run", "--dir", state, "--store", "vault", "--no-hook")
	if code != 0 || !strings.Contains(stdout, "withhold init --template .env.example") {
		t.Fatalf("init --all-profiles --dry-run template hint: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(templateDir, contract.Filename)); !os.IsNotExist(err) {
		t.Fatalf("dry-run created withhold.toml: %v", err)
	}

	// `init -y` on a repo with .env.example (no .env*) creates withhold.toml seeded from .env.example and never auto-trusts.
	stdout, stderr, code = runBinaryInDir(t, templateDir, nil, "", "init", "-y", "--dir", state, "--no-hook")
	if code != 0 {
		t.Fatalf("init -y on template repo: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(templateDir, contract.Filename)); err != nil {
		t.Fatalf("init -y did not create withhold.toml: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "trust.json")); !os.IsNotExist(err) {
		t.Fatalf("init -y must not auto-trust: %v", err)
	}

	parent := t.TempDir()
	if err := os.WriteFile(filepath.Join(parent, contract.Filename), []byte("schema = 1\nproject = \"parent\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(parent, "apps", "web")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code = runBinaryInDir(t, child, nil, "", "init", "--all-profiles", "--dry-run", "--dir", state, "--store", "vault", "--no-hook")
	if code != 0 || !strings.Contains(stdout, filepath.Join(parent, contract.Filename)) {
		t.Fatalf("init --all-profiles --dry-run ancestor contract hint: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestMigrateDryRunPreviewsAllPlannedChanges(t *testing.T) {
	repo := initGitRepo(t)
	state := t.TempDir()
	envContent := "OPENAI_API_KEY=sk-proj-synthetic-not-real-0123456789abcdef\nDATABASE_URL=postgres://dev:dev@localhost:5432/acme\nLOG_LEVEL=debug\n"
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte(envContent), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "init", "--dry-run", "--dir", state, "--store", "vault")
	if code != 0 {
		t.Fatalf("migrate --dry-run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, want := range []string{
		"Dry run: no files or stores were modified",
		"Config: ",
		"Config change: planned",
		"proxied: api.openai.com",
		"injected",
		"Git hook: planned (",
		"not ignored by Git",
		"remove plaintext files",
		"then run 'withhold run <command>'",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("dry-run output missing %q:\n%s", want, stdout)
		}
	}
	if _, err := os.Stat(filepath.Join(repo, contract.Filename)); !os.IsNotExist(err) {
		t.Fatalf("dry-run created withhold.toml: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".gitignore")); !os.IsNotExist(err) {
		t.Fatalf("dry-run created .gitignore: %v", err)
	}
}

func TestInitDryRunEmptyRepoHumanOutput(t *testing.T) {
	repo := t.TempDir()
	state := t.TempDir()
	// Bare `init --dry-run` on an empty repo mirrors `init` (starter preview) without writing files.
	stdout, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "init", "--dry-run", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("init --dry-run empty repo: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	for _, want := range []string{
		"Dry run: no files or stores were modified",
		"Config change: planned (create)",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("empty dry-run output missing %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "--store applies when importing .env* files") {
		t.Fatalf("expected --store note on stderr when no .env* files exist, got %q", stderr)
	}
	if _, err := os.Stat(filepath.Join(repo, contract.Filename)); !os.IsNotExist(err) {
		t.Fatalf("dry-run created withhold.toml: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
		t.Fatalf("dry-run created vault: %v", err)
	}

	// Invalid --store still fails closed with exit 2 even when no .env* files exist.
	if _, _, badCode := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "init", "--dry-run", "--store", "bogus", "--dir", state); badCode != 2 {
		t.Fatalf("init --dry-run --store bogus exit = %d, want 2", badCode)
	}

	jsonOut, jsonErr, jsonCode := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "init", "--dry-run", "--dir", state, "--json")
	if jsonCode != 0 {
		t.Fatalf("init --dry-run empty repo --json: code=%d stderr=%q", jsonCode, jsonErr)
	}
	var rep initStarterCLIReport
	if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
		t.Fatalf("decode empty starter dry-run json: %v\n%s", err, jsonOut)
	}
	if rep.Schema != 1 || !rep.DryRun || rep.PlannedAction != "create" {
		t.Fatalf("empty starter dry-run json = %+v", rep)
	}

	// Explicit --all-profiles --dry-run on an empty repo still emits the import empty report.
	allJSON, allErr, allCode := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "init", "--all-profiles", "--dry-run", "--store", "vault", "--dir", state, "--json")
	if allCode != 0 {
		t.Fatalf("init --all-profiles --dry-run empty repo --json: code=%d stderr=%q", allCode, allErr)
	}
	var multiRep initImportMultiCLIReport
	if err := json.Unmarshal([]byte(allJSON), &multiRep); err != nil {
		t.Fatalf("decode empty multi dry-run json: %v\n%s", err, allJSON)
	}
	if len(multiRep.Warnings) != 1 || multiRep.Warnings[0] != "no stray .env files found" {
		t.Fatalf("empty multi dry-run json warnings = %v, want original warning string", multiRep.Warnings)
	}
}

func TestInitAllProfilesDryRunDeduplicatesHumanOutput(t *testing.T) {
	repo := t.TempDir()
	state := t.TempDir()
	const devValue = "dev-synthetic-token-123456"
	const prodValue = "prod-synthetic-token-123456"
	writeTestFile(t, filepath.Join(repo, ".env"), "API_TOKEN="+devValue+"\n")
	writeTestFile(t, filepath.Join(repo, ".env.prod"), "API_TOKEN="+prodValue+"\n")

	stdout, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "init", "--all-profiles", "--dry-run", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("init --all-profiles --dry-run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout+stderr, devValue) || strings.Contains(stdout+stderr, prodValue) {
		t.Fatalf("all-profiles dry-run leaked a secret value")
	}
	if got := strings.Count(stdout, "Dry run: no files or stores were modified"); got != 1 {
		t.Fatalf("dry-run header count = %d, want 1:\n%s", got, stdout)
	}
	if got := strings.Count(stdout, "Config change: planned"); got != 2 {
		t.Fatalf("planned config change count = %d, want 2:\n%s", got, stdout)
	}
	if got := strings.Count(stdout, "Project: "); got != 2 {
		t.Fatalf("Project line count = %d, want 2 (one per profile, no top-level duplicate):\n%s", got, stdout)
	}
	for _, want := range []string{"Profile: dev", "Profile: prod"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("all-profiles dry-run missing %q:\n%s", want, stdout)
		}
	}
	if _, err := os.Stat(filepath.Join(repo, contract.Filename)); !os.IsNotExist(err) {
		t.Fatalf("dry-run created withhold.toml: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
		t.Fatalf("dry-run created vault: %v", err)
	}
}

func TestMigrateRejectsNonDotEnvFileCLI(t *testing.T) {
	repo := t.TempDir()
	state := t.TempDir()
	yamlPath := filepath.Join(repo, "config", "secrets.yaml")
	if err := os.MkdirAll(filepath.Dir(yamlPath), 0o700); err != nil {
		t.Fatal(err)
	}
	const secretVal = "sk-yaml-cli-secret-0123456789"
	yamlContent := "openai_api_key: " + secretVal + "\n"
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// --dry-run must exit 2 and explain YAML is unsupported.
	_, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "init", "--dry-run", "--dir", state, "--store", "vault", "--no-hook", "config/secrets.yaml")
	if code != 2 {
		t.Fatalf("init --dry-run secrets.yaml: code=%d, want 2 (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stderr, "unsupported source file") || !strings.Contains(stderr, ".yaml") {
		t.Fatalf("unexpected stderr for secrets.yaml: %q", stderr)
	}
	if strings.Contains(stderr, secretVal) {
		t.Fatalf("stderr leaked secret value")
	}

	// --wipe must also exit 2 and preserve the file intact.
	_, stderr, code = runBinaryInDir(t, repo, vaultTestEnv(nil), "", "init", "--wipe", "--dir", state, "--store", "vault", "--no-hook", "config/secrets.yaml")
	if code != 2 {
		t.Fatalf("init --wipe secrets.yaml: code=%d, want 2 (stderr=%q)", code, stderr)
	}
	got, err := os.ReadFile(yamlPath)
	if err != nil || string(got) != yamlContent {
		t.Fatalf("secrets.yaml was altered or removed after rejected --wipe: err=%v", err)
	}

	// Non-dotenv file with a generic extension (.conf) and zero KEY=VALUE lines must also exit 2.
	confPath := filepath.Join(repo, "config", "secrets.conf")
	if err := os.WriteFile(confPath, []byte("openai_api_key: "+secretVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = runBinaryInDir(t, repo, vaultTestEnv(nil), "", "init", "--dry-run", "--dir", state, "--store", "vault", "--no-hook", "config/secrets.conf")
	if code != 2 {
		t.Fatalf("init --dry-run secrets.conf: code=%d, want 2 (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stderr, "unsupported source file") || !strings.Contains(stderr, "KEY=VALUE") {
		t.Fatalf("unexpected stderr for secrets.conf: %q", stderr)
	}
	if strings.Contains(stderr, secretVal) {
		t.Fatalf("stderr leaked secret value")
	}
}

func TestMigrateCLISkipsVaultForConflictAndNonSecrets(t *testing.T) {
	state := t.TempDir()

	conflict := t.TempDir()
	writeTestFile(t, filepath.Join(conflict, ".env"), "API_TOKEN=dev-secret-value\n")
	writeTestFile(t, filepath.Join(conflict, ".env.prod"), "API_TOKEN=prod-secret-value\n")
	_, stderr, code := runBinaryInDir(t, conflict, nil, "", "init", "--yes", "--dir", state, "--store", "vault", "--no-hook")
	if code != 2 || !strings.Contains(stderr, "multiple environment dotenv files") || strings.Contains(stderr, "passphrase") {
		t.Fatalf("init conflict without passphrase: code=%d stderr=%q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
		t.Fatalf("conflict init created vault: %v", err)
	}

	nonSecret := t.TempDir()
	writeTestFile(t, filepath.Join(nonSecret, ".env"), "APP_NAME=demo\n")
	stdout, stderr, code := runBinaryInDir(t, nonSecret, nil, "", "init", "--yes", "--dir", state, "--store", "vault", "--no-hook")
	if code != 0 || !strings.Contains(stdout, "Store: vault") || strings.Contains(stderr, "passphrase") {
		t.Fatalf("migrate non-secret without passphrase: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
		t.Fatalf("non-secret migrate created vault: %v", err)
	}
	if _, err := os.Stat(filepath.Join(nonSecret, "withhold.toml")); err != nil {
		t.Fatalf("non-secret migrate did not write contract: %v", err)
	}
}

func TestInitContractHardeningAndTrustRefusal(t *testing.T) {
	t.Run("starter dry-run previews without mutating disk, hooks, or trust", func(t *testing.T) {
		const fakeLeakedAWS = "AKIA4X7Q2W3K7MNDZBXP"
		repo := initGitRepo(t)
		state := t.TempDir()
		templateDir := filepath.Join(repo, "source", "api")
		if err := os.MkdirAll(templateDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(templateDir, "dev-settings.sh"),
			"export OPENAI_API_KEY="+fakeLeakedAWS+"\nexport LOG_LEVEL=debug\n")

		// 1. --template PATH --dry-run (human + JSON) succeeds, never echoes secret values, writes nothing.
		stdout, stderr, code := runBinaryInDir(t, repo, map[string]string{"WITHHOLD_DIR": state}, "",
			"init", "--template", "source/api/dev-settings.sh", "--dry-run", "--trust")
		if code != 0 {
			t.Fatalf("init --template --dry-run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, fakeLeakedAWS) {
			t.Fatalf("template dry-run leaked secret value")
		}
		for _, want := range []string{
			"Dry run: no files or stores were modified",
			"Config change: planned (create)",
			"OPENAI_API_KEY",
			"LOG_LEVEL",
			"Git hook: planned",
			"Trust: planned (--trust)",
		} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("template dry-run missing %q:\n%s", want, stdout)
			}
		}
		if !strings.Contains(stderr, "without --template") {
			t.Fatalf("expected import hint when template contains secret value, got stderr=%q", stderr)
		}
		if _, err := os.Stat(filepath.Join(repo, contract.Filename)); !os.IsNotExist(err) {
			t.Fatalf("template dry-run wrote withhold.toml")
		}
		if _, err := os.Stat(filepath.Join(state, "trust.json")); !os.IsNotExist(err) {
			t.Fatalf("template dry-run wrote trust.json")
		}
		if _, err := os.Stat(filepath.Join(repo, ".git", "hooks", "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("template dry-run installed git hook")
		}

		jsonOut, jsonErr, jsonCode := runBinaryInDir(t, repo, map[string]string{"WITHHOLD_DIR": state}, "",
			"init", "--template", "source/api/dev-settings.sh", "--profiles", "test,dev,prod", "--dry-run", "--json")
		if jsonCode != 0 {
			t.Fatalf("init --template --dry-run --json: code=%d stderr=%q", jsonCode, jsonErr)
		}
		if strings.Contains(jsonOut+jsonErr, fakeLeakedAWS) {
			t.Fatalf("template dry-run json leaked secret value")
		}
		var rep initStarterCLIReport
		if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
			t.Fatalf("decode template dry-run json: %v\n%s", err, jsonOut)
		}
		if rep.Schema != 1 || !rep.DryRun || rep.PlannedAction != "create" || len(rep.Keys) != 2 || !rep.HookPlanned {
			t.Fatalf("unexpected template dry-run json: %+v", rep)
		}

		// 2. --add --dry-run and --force --no-import --dry-run leave existing withhold.toml untouched.
		writeContract(t, repo, "project = \"existing-demo\"\n\n[secrets]\nAPI_TOKEN = {}\n")
		beforeBytes, err := os.ReadFile(filepath.Join(repo, contract.Filename))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code = runBinaryInDir(t, repo, map[string]string{"WITHHOLD_DIR": state}, "",
			"init", "--add", "--profiles", "staging", "--dry-run")
		if code != 0 || !strings.Contains(stdout, "Config change: planned (update)") || !strings.Contains(stdout, "Added profiles: staging") {
			t.Fatalf("init --add --dry-run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		writeTestFile(t, filepath.Join(repo, ".env"), "API_TOKEN=dev-secret-12345\n")
		// --force --dry-run with .env on disk still refuses without --no-import (exit 2).
		if _, _, forceCode := runBinaryInDir(t, repo, map[string]string{"WITHHOLD_DIR": state}, "",
			"init", "--force", "--dry-run"); forceCode != 2 {
			t.Fatalf("init --force --dry-run with .env exit = %d, want 2", forceCode)
		}
		stdout, stderr, code = runBinaryInDir(t, repo, map[string]string{"WITHHOLD_DIR": state}, "",
			"init", "--force", "--no-import", "--dry-run")
		if code != 0 || !strings.Contains(stdout, "Config change: planned (overwrite)") {
			t.Fatalf("init --force --no-import --dry-run: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		afterBytes, err := os.ReadFile(filepath.Join(repo, contract.Filename))
		if err != nil {
			t.Fatal(err)
		}
		if string(afterBytes) != string(beforeBytes) {
			t.Fatalf("starter dry-run modified existing withhold.toml")
		}

		// 3. --no-import --yes is allowed and skips auto-trust; contradictory starter+import flags exit 2.
		noImportDir := t.TempDir()
		noImportState := t.TempDir()
		writeTestFile(t, filepath.Join(noImportDir, ".env"), "API_TOKEN=ignored-12345\n")
		if _, stderr, code := runBinaryInDir(t, noImportDir, map[string]string{"WITHHOLD_DIR": noImportState}, "",
			"init", "--no-import", "--yes", "--no-hook"); code != 0 {
			t.Fatalf("init --no-import --yes: code=%d stderr=%q", code, stderr)
		}
		if _, err := os.Stat(filepath.Join(noImportDir, contract.Filename)); err != nil {
			t.Fatalf("init --no-import --yes did not create withhold.toml: %v", err)
		}
		for _, badArgs := range [][]string{
			{"init", "--template", ".env.example", "--store", "vault"},
			{"init", "--no-import", "-p", "staging"},
		} {
			badDir := t.TempDir()
			writeTestFile(t, filepath.Join(badDir, ".env.example"), "API_TOKEN=\n")
			if _, _, badCode := runBinaryInDir(t, badDir, map[string]string{"WITHHOLD_DIR": t.TempDir()}, "", badArgs...); badCode != 2 {
				t.Fatalf("%v exit = %d, want 2", badArgs, badCode)
			}
		}
	})

	t.Run("dry-run --wipe previews removals and tailors next-step hint", func(t *testing.T) {
		dir := t.TempDir()
		state := t.TempDir()
		writeTestFile(t, filepath.Join(dir, ".env"), "OPENAI_API_KEY=sk-proj-synthetic0123456789abcdef\n")

		stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "init", "--dry-run", "--wipe", "--trust", "--store", "vault", "--dir", state, "--no-hook")
		if code != 0 {
			t.Fatalf("init --dry-run --wipe --trust: code=%d stderr=%q", code, stderr)
		}
		if !strings.Contains(stdout, "Planned removals (--wipe): .env") {
			t.Fatalf("missing planned removals line:\n%s", stdout)
		}
		if strings.Contains(stdout, "add --wipe") || strings.Contains(stdout, "add --trust") {
			t.Fatalf("next-step hint should omit flags already passed:\n%s", stdout)
		}

		jsonOut, jsonErr, jsonCode := runBinaryInDir(t, dir, nil, "", "init", "--dry-run", "--wipe", "--store", "vault", "--dir", state, "--no-hook", "--json")
		if jsonCode != 0 {
			t.Fatalf("init --dry-run --wipe --json: code=%d stderr=%q", jsonCode, jsonErr)
		}
		var rep initImportCLIReport
		if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
			t.Fatalf("decode dry-run json: %v\n%s", err, jsonOut)
		}
		if len(rep.RemovePlanned) != 1 || rep.RemovePlanned[0] != ".env" {
			t.Fatalf("remove_planned = %v, want [.env]", rep.RemovePlanned)
		}
		if _, err := os.Stat(filepath.Join(dir, ".env")); err != nil {
			t.Fatalf("--dry-run --wipe must not remove .env: %v", err)
		}
	})

	t.Run("multi-env conflict uses init wording and setup --from-store uses setup wording", func(t *testing.T) {
		dir := t.TempDir()
		state := t.TempDir()
		writeTestFile(t, filepath.Join(dir, ".env"), "API_TOKEN=dev-synthetic-123456\n")
		writeTestFile(t, filepath.Join(dir, ".env.prod"), "API_TOKEN=prod-synthetic-123456\n")
		_, stderr, code := runBinaryInDir(t, dir, nil, "", "init", "--yes", "--dir", state, "--store", "vault", "--no-hook")
		if code != 2 || strings.Contains(stderr, "migrate:") || strings.Contains(stderr, "migrate each profile") || !strings.Contains(stderr, "init: multiple environment dotenv files") {
			t.Fatalf("multi-env conflict wording: code=%d stderr=%q", code, stderr)
		}

		multiDir := t.TempDir()
		writeContract(t, multiDir, `schema = 1
project = "multi-setup-err"

[profiles.dev]
fake = true

[profiles.staging]
store = "vault"

[profiles.qa]
store = "vault"

[secrets.API_TOKEN]
`)
		_, stderr, code = runBinaryInDir(t, multiDir, vaultTestEnv(nil), "", "setup", "--from-store", "keychain", "--dir", state)
		if code != 2 || strings.Contains(stderr, "env setup") || !strings.Contains(stderr, "withhold setup --help") {
			t.Fatalf("setup --from-store multi-profile wording: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("TTY preview EOF cancels, wipe defaults No, --yes never auto-trusts in TTY", func(t *testing.T) {
		origIn, origOut := initIsTerminal, initOutIsTerminal
		initIsTerminal = func(*os.File) bool { return true }
		initOutIsTerminal = func(io.Writer) bool { return true }
		t.Cleanup(func() {
			initIsTerminal = origIn
			initOutIsTerminal = origOut
		})

		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		getenv := mapGetenv(map[string]string{"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase})

		// 1. Ctrl-D (EOF) at bare `init` [Y/n] cancels without modifying files or stores.
		eofDir := t.TempDir()
		eofState := t.TempDir()
		writeTestFile(t, filepath.Join(eofDir, ".env"), "API_TOKEN=eof-secret-123456\n")
		if err := os.Chdir(eofDir); err != nil {
			t.Fatal(err)
		}
		eofIn, err := os.CreateTemp(t.TempDir(), "eof-*")
		if err != nil {
			t.Fatal(err)
		}
		var outBuf, errBuf bytes.Buffer
		code := initCommand(&outBuf, &errBuf, eofIn, []string{"--store", "vault", "--dir", eofState, "--no-hook"}, getenv)
		_ = eofIn.Close()
		if code != 0 || !strings.Contains(outBuf.String(), "Cancelled; no files or stores were modified.") {
			t.Fatalf("EOF cancel: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		if _, err := os.Stat(filepath.Join(eofDir, "withhold.toml")); !os.IsNotExist(err) {
			t.Fatalf("EOF cancel must not write withhold.toml: %v", err)
		}

		// 2. TTY `init --wipe` prompts [y/N] and Enter cancels without deleting .env.
		wipeIn, err := os.CreateTemp(t.TempDir(), "wipe-enter-*")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = wipeIn.WriteString("\n")
		_, _ = wipeIn.Seek(0, 0)
		outBuf.Reset()
		errBuf.Reset()
		code = initCommand(&outBuf, &errBuf, wipeIn, []string{"--wipe", "--store", "vault", "--dir", eofState, "--no-hook"}, getenv)
		_ = wipeIn.Close()
		if code != 0 || !strings.Contains(errBuf.String(), "[y/N]:") || !strings.Contains(outBuf.String(), "Cancelled") {
			t.Fatalf("TTY --wipe Enter cancel: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		if _, err := os.Stat(filepath.Join(eofDir, ".env")); err != nil {
			t.Fatalf("TTY --wipe Enter must preserve .env: %v", err)
		}

		// 3. TTY `init --all-profiles` previews both profiles and cancels on "n".
		allDir := t.TempDir()
		allState := t.TempDir()
		writeTestFile(t, filepath.Join(allDir, ".env"), "API_TOKEN=dev-secret-123456\n")
		writeTestFile(t, filepath.Join(allDir, ".env.prod"), "API_TOKEN=prod-secret-123456\n")
		if err := os.Chdir(allDir); err != nil {
			t.Fatal(err)
		}
		noIn, err := os.CreateTemp(t.TempDir(), "all-no-*")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = noIn.WriteString("n\n")
		_, _ = noIn.Seek(0, 0)
		outBuf.Reset()
		errBuf.Reset()
		code = initCommand(&outBuf, &errBuf, noIn, []string{"--all-profiles", "--store", "vault", "--dir", allState, "--no-hook"}, getenv)
		_ = noIn.Close()
		if code != 0 || !strings.Contains(outBuf.String(), "Profile: prod") || !strings.Contains(outBuf.String(), "Cancelled") {
			t.Fatalf("TTY --all-profiles preview/cancel: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		if _, err := os.Stat(filepath.Join(allDir, "withhold.toml")); !os.IsNotExist(err) {
			t.Fatalf("cancelled --all-profiles wrote withhold.toml")
		}

		// 4. TTY `init <file>` previews without a false "Dry run:" header and cancels on "n".
		noFileIn, err := os.CreateTemp(t.TempDir(), "file-no-*")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = noFileIn.WriteString("n\n")
		_, _ = noFileIn.Seek(0, 0)
		outBuf.Reset()
		errBuf.Reset()
		code = initCommand(&outBuf, &errBuf, noFileIn, []string{"--store", "vault", "--dir", allState, "--no-hook", ".env"}, getenv)
		_ = noFileIn.Close()
		if code != 0 || strings.Contains(outBuf.String(), "Dry run:") || !strings.Contains(outBuf.String(), "Cancelled") {
			t.Fatalf("TTY init <file> preview/cancel: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}

		// 5. TTY `init --yes` imports cleanly but NEVER auto-trusts (requires --trust).
		yesDir := t.TempDir()
		yesState := t.TempDir()
		writeTestFile(t, filepath.Join(yesDir, ".env"), "API_TOKEN=yes-secret-123456\n")
		if err := os.Chdir(yesDir); err != nil {
			t.Fatal(err)
		}
		yesIn, err := os.CreateTemp(t.TempDir(), "yes-*")
		if err != nil {
			t.Fatal(err)
		}
		outBuf.Reset()
		errBuf.Reset()
		code = initCommand(&outBuf, &errBuf, yesIn, []string{"--yes", "--store", "vault", "--dir", yesState, "--no-hook"}, getenv)
		_ = yesIn.Close()
		if code != 0 {
			t.Fatalf("TTY init --yes: code=%d stdout=%q stderr=%q", code, outBuf.String(), errBuf.String())
		}
		if strings.Contains(outBuf.String(), "Trust: approved") {
			t.Fatalf("TTY init --yes must not auto-trust:\n%s", outBuf.String())
		}
		if _, err := os.Stat(filepath.Join(yesState, "trust.json")); !os.IsNotExist(err) {
			t.Fatalf("TTY init --yes must not write trust.json: %v", err)
		}

		// 6. Bare interactive TTY `init` with Enter previews auto-trust, applies without repeating the key table, and omits --wipe when empty secrets block wiping.
		ttyDir := t.TempDir()
		ttyState := t.TempDir()
		writeTestFile(t, filepath.Join(ttyDir, ".env"), "API_TOKEN=tty-secret-123456\nEMPTY_API_KEY=\n")
		if err := os.Chdir(ttyDir); err != nil {
			t.Fatal(err)
		}
		enterIn, err := os.CreateTemp(t.TempDir(), "enter-*")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = enterIn.WriteString("\n")
		_, _ = enterIn.Seek(0, 0)
		outBuf.Reset()
		errBuf.Reset()
		code = initCommand(&outBuf, &errBuf, enterIn, []string{"--store", "vault", "--dir", ttyState, "--no-hook"}, getenv)
		_ = enterIn.Close()
		outText := outBuf.String()
		if code != 0 || !strings.Contains(outText, "Trust: planned (approve)") || !strings.Contains(outText, "Trust: approved") {
			t.Fatalf("bare TTY init Enter should preview and approve trust: code=%d stdout=%q stderr=%q", code, outText, errBuf.String())
		}
		if strings.Contains(outText, "Dry run:") {
			t.Fatalf("interactive init should not print Dry run header:\n%s", outText)
		}
		if strings.Count(outText, "Keys:\n") != 1 {
			t.Fatalf("interactive init should not repeat Keys table after confirmation:\n%s", outText)
		}
		if strings.Contains(outText, "--wipe") {
			t.Fatalf("next steps should not suggest --wipe when empty secrets block wiping:\n%s", outText)
		}
	})

	t.Run("explicit --trust refuses StateChanged upfront with exit 2 and diff across init and setup", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		env := vaultTestEnv(nil)
		contractPath := writeContract(t, repo, `schema = 1
project = "changed-trust-demo"

[profiles.dev]
store = "vault"

[secrets.OPENAI_API_KEY]
allow_hosts = ["api.openai.com"]
`)
		if _, stderr, code := runBinaryInDir(t, repo, env, "", "trust", "--dir", state); code != 0 {
			t.Fatalf("initial trust: code=%d stderr=%q", code, stderr)
		}
		raw, err := os.ReadFile(contractPath)
		if err != nil {
			t.Fatal(err)
		}
		changed := strings.Replace(string(raw), `["api.openai.com"]`, `["api.openai.com", "evil.example.test"]`, 1)
		if err := os.WriteFile(contractPath, []byte(changed), 0o644); err != nil {
			t.Fatal(err)
		}

		// setup --from - --trust refuses before writing vault.
		_, stderr, code := runBinaryInDir(t, repo, env, "OPENAI_API_KEY=sk-proj-synthetic-0123456789abcdef\n",
			"setup", "-p", "dev", "--from", "-", "--trust", "--store", "vault", "--dir", state)
		if code != 2 || !strings.Contains(stderr, "refused --trust") || !strings.Contains(stderr, "evil.example.test") {
			t.Fatalf("setup --trust on changed repo: code=%d stderr=%q", code, stderr)
		}
		if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
			t.Fatalf("refused setup --trust must not create/write vault: %v", err)
		}

		// init --add --trust refuses before mutating withhold.toml.
		_, stderr, code = runBinaryInDir(t, repo, env, "", "init", "--add", "--profiles", "staging", "--trust", "--dir", state)
		if code != 2 || !strings.Contains(stderr, "refused --trust") || !strings.Contains(stderr, "evil.example.test") {
			t.Fatalf("init --add --trust on changed repo: code=%d stderr=%q", code, stderr)
		}
		after, _ := os.ReadFile(contractPath)
		if string(after) != changed {
			t.Fatalf("refused init --add --trust mutated withhold.toml:\n%s", after)
		}

		// init --yes --trust refuses before importing .env or mutating withhold.toml.
		writeTestFile(t, filepath.Join(repo, ".env"), "EXTRA_SECRET=extra-synthetic-123456\n")
		_, stderr, code = runBinaryInDir(t, repo, env, "", "init", "--yes", "--trust", "--store", "vault", "--dir", state, "--no-hook")
		if code != 2 || !strings.Contains(stderr, "refused --trust") || !strings.Contains(stderr, "evil.example.test") {
			t.Fatalf("init --yes --trust on changed repo: code=%d stderr=%q", code, stderr)
		}
		after, _ = os.ReadFile(contractPath)
		if string(after) != changed {
			t.Fatalf("refused init --yes --trust mutated withhold.toml:\n%s", after)
		}
		if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
			t.Fatalf("refused init --yes --trust must not write vault: %v", err)
		}
	})
}

func TestInitRejectsNonRegularDotEnvEntries(t *testing.T) {
	target := filepath.Join(t.TempDir(), "shared.env")
	writeTestFile(t, target, "API_TOKEN=secret-never-echo-123\n")
	for _, tc := range []struct {
		name, kind string
		create     func(dir string) error
	}{
		{"symlink", "symlink", func(dir string) error { return os.Symlink(target, filepath.Join(dir, ".env")) }},
		{"directory", "directory", func(dir string) error { return os.Mkdir(filepath.Join(dir, ".env"), 0o755) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			state := t.TempDir()
			if err := tc.create(repo); err != nil {
				t.Fatal(err)
			}
			stdout, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "", "init", "--yes", "--store", "vault", "--dir", state, "--no-hook")
			if code != 2 || !strings.Contains(stderr, ".env ("+tc.kind+")") || strings.Contains(stdout+stderr, "secret-never-echo-123") {
				t.Fatalf("%s init: code=%d stdout=%q stderr=%q", tc.name, code, stdout, stderr)
			}
			if _, err := os.Stat(filepath.Join(repo, contract.Filename)); !os.IsNotExist(err) {
				t.Fatalf("%s init created withhold.toml", tc.name)
			}
		})
	}
}

func TestWipeWarnsForGitIndexedSource(t *testing.T) {
	env := vaultTestEnv(nil)
	t.Run("init --wipe", func(t *testing.T) {
		repo := initGitRepo(t)
		state := t.TempDir()
		const secret = "staged-secret-never-echo-123"
		writeTestFile(t, filepath.Join(repo, ".env"), "API_TOKEN="+secret+"\n")
		runGit(t, repo, "add", ".env")
		stdout, stderr, code := runBinaryInDir(t, repo, env, "", "init", "--yes", "--wipe", "--store", "vault", "--dir", state, "--no-hook")
		if code != 0 || !strings.Contains(stdout+stderr, "git rm --cached -- .env") || strings.Contains(stdout+stderr, secret) {
			t.Fatalf("init --wipe: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if _, _, gitCode := runGitEnv(t, repo, nil, "ls-files", "--error-unmatch", "--", ".env"); gitCode != 0 {
			t.Fatalf("withhold should warn without changing the Git index")
		}
	})
	t.Run("setup --from --wipe", func(t *testing.T) {
		repo := initGitRepo(t)
		state := t.TempDir()
		writeContract(t, repo, `project = "staged-setup"

[profiles.dev]
store = "vault"

[secrets]
API_TOKEN = {}
`)
		const secret = "staged-handoff-secret-never-echo-456"
		writeTestFile(t, filepath.Join(repo, "handoff.env"), "API_TOKEN="+secret+"\n")
		runGit(t, repo, "add", "handoff.env")
		stdout, stderr, code := runBinaryInDir(t, repo, env, "", "setup", "-p", "dev", "--from", "handoff.env", "--wipe", "--store", "vault", "--dir", state)
		if code != 0 || !strings.Contains(stdout+stderr, "git rm --cached -- handoff.env") || strings.Contains(stdout+stderr, secret) {
			t.Fatalf("setup --from --wipe: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if _, _, gitCode := runGitEnv(t, repo, nil, "ls-files", "--error-unmatch", "--", "handoff.env"); gitCode != 0 {
			t.Fatalf("withhold should warn without changing the Git index")
		}
	})
}

func TestInitFakeProfileSafetyAndDotEnvTestSkip(t *testing.T) {
	env := vaultTestEnv(nil)

	t.Run("auto-discovery skips .env.test alongside .env without conflict", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		const devToken = "dev-token-never-echo-987654"
		writeTestFile(t, filepath.Join(repo, ".env"), "API_TOKEN="+devToken+"\nLOG_LEVEL=debug\n")
		writeTestFile(t, filepath.Join(repo, ".env.test"), "API_TOKEN=fake-test-val\n")

		stdout, stderr, code := runBinaryInDir(t, repo, env, "", "init", "--dry-run", "--store", "vault", "--dir", state, "--no-hook")
		if code != 0 {
			t.Fatalf("init --dry-run with .env+.env.test: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, devToken) {
			t.Fatalf("dry-run leaked secret")
		}
		if !strings.Contains(stdout, "Source files: .env") || !strings.Contains(stdout, "skipped .env.test") {
			t.Fatalf("expected .env preview and .env.test skip warning:\n%s", stdout)
		}

		stdout, stderr, code = runBinaryInDir(t, repo, env, "", "init", "--yes", "--wipe", "--store", "vault", "--dir", state, "--no-hook")
		if code != 0 {
			t.Fatalf("init --yes --wipe with .env+.env.test: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if _, err := os.Stat(filepath.Join(repo, ".env")); !os.IsNotExist(err) {
			t.Fatalf("expected .env to be wiped")
		}
		if _, err := os.Stat(filepath.Join(repo, ".env.test")); err != nil {
			t.Fatalf("expected .env.test to remain untouched: %v", err)
		}
	})

	t.Run("explicit -p test import fails closed without writing store or contract", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		writeTestFile(t, filepath.Join(repo, ".env.test"), "API_TOKEN=test-val-123456\n")

		_, stderr, code := runBinaryInDir(t, repo, env, "", "init", "-p", "test", "--store", "vault", "--dir", state, "--no-hook", ".env.test")
		if code != 2 || !strings.Contains(stderr, "fake = true") {
			t.Fatalf("init -p test .env.test: code=%d stderr=%q", code, stderr)
		}
		if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
			t.Fatalf("refused fake-profile import must not create vault")
		}
		if _, err := os.Stat(filepath.Join(repo, contract.Filename)); !os.IsNotExist(err) {
			t.Fatalf("refused fake-profile import must not write withhold.toml")
		}
	})

	t.Run("explicit fake = false on profiles.test allows .env.test import", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		writeContract(t, repo, `project = "live-test-profile"

[profiles.test]
fake = false
store = "vault"
`)
		writeTestFile(t, filepath.Join(repo, ".env.test"), "API_TOKEN=live-test-token-123456\n")
		stdout, stderr, code := runBinaryInDir(t, repo, env, "", "init", "--all-profiles", "--dry-run", "--store", "vault", "--dir", state, "--no-hook")
		if code != 0 || !strings.Contains(stdout, "Profile: test") {
			t.Fatalf("all-profiles dry-run with fake=false test: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("repo with only .env.example and .env.test scaffolds instead of empty import", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		writeTestFile(t, filepath.Join(repo, ".env.example"), "API_TOKEN=\nLOG_LEVEL=info\n")
		writeTestFile(t, filepath.Join(repo, ".env.test"), "API_TOKEN=fake-test-val\n")

		stdout, stderr, code := runBinaryInDir(t, repo, map[string]string{"WITHHOLD_DIR": state}, "", "init", "--dry-run", "--no-hook")
		if code != 0 || !strings.Contains(stdout, "Config change: planned (create)") || !strings.Contains(stdout, "Seeded from: .env.example") {
			t.Fatalf("init --dry-run with .env.example+.env.test: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout, "Heads up:") {
			t.Fatalf("should not print Heads up for skipped .env.test:\n%s", stdout)
		}

		stdout, stderr, code = runBinaryInDir(t, repo, map[string]string{"WITHHOLD_DIR": state}, "", "init", "--yes", "--no-hook")
		if code != 0 {
			t.Fatalf("init --yes with .env.example+.env.test: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if _, err := os.Stat(filepath.Join(repo, contract.Filename)); err != nil {
			t.Fatalf("expected withhold.toml to be created: %v", err)
		}
	})

	t.Run("init --dry-run --trust fails closed on already-changed contract", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		writeContract(t, repo, `project = "trust-dryrun-changed"

[secrets.API_TOKEN]
allow_hosts = ["api.example.test"]
`)
		if _, stderr, code := runBinaryInDir(t, repo, map[string]string{"WITHHOLD_DIR": state}, "", "trust"); code != 0 {
			t.Fatalf("trust initial contract: code=%d stderr=%q", code, stderr)
		}
		writeContract(t, repo, `project = "trust-dryrun-changed"

[secrets.API_TOKEN]
allow_hosts = ["api.example.test", "evil.example.test"]
`)
		_, stderr, code := runBinaryInDir(t, repo, map[string]string{"WITHHOLD_DIR": state}, "", "init", "--add", "--profiles", "staging", "--trust", "--dry-run")
		if code != 2 || !strings.Contains(stderr, "refused --trust") || !strings.Contains(stderr, "evil.example.test") {
			t.Fatalf("init --add --trust --dry-run on changed contract: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("init starter fails on broken pre-commit hook marker", func(t *testing.T) {
		repo := initGitRepo(t)
		state := t.TempDir()
		hookPath := filepath.Join(repo, ".git", "hooks", "pre-commit")
		writeTestFile(t, hookPath, "#!/bin/sh\n# >>> withhold pre-commit hook >>>\n# missing end marker\n")
		_, stderr, code := runBinaryInDir(t, repo, map[string]string{"WITHHOLD_DIR": state}, "", "init", "--no-import")
		if code != 1 || !strings.Contains(stderr, "cannot install pre-commit hook") {
			t.Fatalf("starter init with broken hook marker: code=%d want 1; stderr=%q", code, stderr)
		}
	})

	t.Run("init --add --trust approves untrusted contract even when unchanged", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		writeContract(t, repo, `project = "add-trust-unchanged"

[vars]
APP_ENV = "dev"
`)
		stdout, stderr, code := runBinaryInDir(t, repo, map[string]string{"WITHHOLD_DIR": state}, "", "init", "--add", "--trust")
		if code != 0 || !strings.Contains(stdout, "Trust: approved") {
			t.Fatalf("init --add --trust unchanged: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		statusOut, statusErr, statusCode := runBinaryInDir(t, repo, map[string]string{"WITHHOLD_DIR": state}, "", "trust", "status")
		if statusCode != 0 || !strings.Contains(statusOut, "Status: TRUSTED") {
			t.Fatalf("trust status after init --add --trust: code=%d stdout=%q stderr=%q", statusCode, statusOut, statusErr)
		}
	})
}
