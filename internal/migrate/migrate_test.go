package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/secretstore"
)

const testAWSKey = "AKIA4X7Q2W3K7MNDZBXP"

func newTestDetector(t *testing.T) *detector.Detector {
	t.Helper()
	det, err := detector.NewInspection("")
	if err != nil {
		t.Fatal(err)
	}
	return det
}

func migrateVar(t *testing.T, c *contract.Contract, name string) contract.Var {
	t.Helper()
	v, ok := c.LookupVar(name)
	if !ok {
		t.Fatalf("contract variable %q not found", name)
	}
	return v
}

func TestParseDotEnv(t *testing.T) {
	t.Parallel()
	input := "\ufeff# comment\r\n" +
		"\n" +
		"export FOO=bar\r\n" +
		"SPACED =  value with spaces   # inline comment\n" +
		"SINGLE='literal \\n value' # comment\n" +
		"DOUBLE=\"line1\\nline2\\ttab\\\"quote\\\\slash\"\n" +
		"DUP=first\n" +
		"DUP=second\n" +
		"MALFORMED-1=x\n" +
		"NOEQUALS\n" +
		"EMPTY=\n" +
		"EMPTYQ=\"\"\n" +
		"HASH=#notcomment\n" +
		"WITH_EQUALS=a=b=c\n" +
		"export\tTABBED=yes\n"
	parsed, err := ParseDotEnv(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	entries := parsed.Entries
	got := make(map[string]string, len(entries))
	for _, entry := range entries {
		if _, ok := got[entry.Key]; ok {
			t.Fatalf("duplicate key %q in output", entry.Key)
		}
		got[entry.Key] = entry.Value
	}
	want := map[string]string{
		"FOO":         "bar",
		"SPACED":      "value with spaces",
		"SINGLE":      `literal \n value`,
		"DOUBLE":      "line1\nline2\ttab\"quote\\slash",
		"DUP":         "second",
		"EMPTY":       "",
		"EMPTYQ":      "",
		"HASH":        "#notcomment",
		"WITH_EQUALS": "a=b=c",
		"TABBED":      "yes",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parsed entries = %#v, want %#v", got, want)
	}
}

func TestParseDotEnvValueFreeErrors(t *testing.T) {
	t.Parallel()
	if _, err := ParseDotEnv(iotest.ErrReader(errors.New("PRIVATE_VALUE"))); err == nil {
		t.Fatal("expected read error")
	} else if strings.Contains(err.Error(), "PRIVATE_VALUE") {
		t.Fatalf("error echoed reader detail: %v", err)
	}
	big := "SECRET=" + strings.Repeat("x", maxDotEnvBytes)
	if _, err := ParseDotEnv(strings.NewReader(big)); err == nil {
		t.Fatal("expected size error")
	} else if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "xxxx") {
		t.Fatalf("size error echoed input: %v", err)
	}
}

func TestParseDotEnvRejectsUTF16BOM(t *testing.T) {
	t.Parallel()
	const secret = "synthetic-utf16-secret-value"
	for _, tc := range []struct {
		name string
		bom  []byte
	}{
		{"utf16le", []byte{0xff, 0xfe}},
		{"utf16be", []byte{0xfe, 0xff}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := string(tc.bom) + "API_KEY=" + secret + "\n"
			_, err := ParseDotEnv(strings.NewReader(input))
			if err == nil {
				t.Fatal("expected UTF-16 error")
			}
			if !strings.Contains(err.Error(), "UTF-16") || !strings.Contains(err.Error(), "UTF-8") {
				t.Fatalf("error = %v, want UTF-16/UTF-8 conversion hint", err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error leaked secret value: %v", err)
			}
		})
	}
}

func TestExecuteDryRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	content := strings.Join([]string{
		"FOO_VAL=" + testAWSKey,
		"API_KEY=sk_live_PRIVATE_LIVE_VALUE",
		"NEXT_PUBLIC_API_KEY=sk_test_PRIVATE_PUBLIC_VALUE",
		"APP_NAME=withhold-demo",
		"DATABASE_URL=psql://dbuser:SyntheticPass12345@db.internal:5432/app",
		"lower_case=ignored",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	det := newTestDetector(t)
	store := secretstore.NewMemory()
	report, err := Execute(context.Background(), Options{Dir: dir, DryRun: true}, store, det)
	if err != nil {
		t.Fatal(err)
	}
	if !report.DryRun || len(report.SourceFiles) != 1 || report.SourceFiles[0] != ".env" {
		t.Fatalf("unexpected dry-run report header: %#v", report)
	}
	byName := make(map[string]KeyReport)
	for _, key := range report.Keys {
		byName[key.Name] = key
	}
	if k := byName["FOO_VAL"]; !k.Secret || !k.LiveKey || k.Stored || !slices.Contains(k.RuleIDs, "aws-access-token") {
		t.Fatalf("FOO_VAL classification = %#v", k)
	}
	if k := byName["API_KEY"]; !k.Secret || !k.LiveKey || k.PublicPrefix || k.Stored {
		t.Fatalf("API_KEY classification = %#v", k)
	}
	if k := byName["NEXT_PUBLIC_API_KEY"]; !k.Secret || !k.PublicPrefix || k.LiveKey || k.Stored {
		t.Fatalf("NEXT_PUBLIC_API_KEY classification = %#v", k)
	}
	if k := byName["APP_NAME"]; k.Secret || k.Stored {
		t.Fatalf("APP_NAME classification = %#v", k)
	}
	if k := byName["DATABASE_URL"]; !k.Secret || k.Stored {
		t.Fatalf("DATABASE_URL classification = %#v", k)
	}
	if _, ok := byName["lower_case"]; ok {
		t.Fatal("lowercase key was imported")
	}

	for _, name := range []string{"withhold.toml", ".gitignore"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("dry run created %s", name)
		}
	}
	after, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != content {
		t.Fatal("dry run modified .env")
	}
	listed, err := store.List(context.Background(), report.Project, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 0 {
		t.Fatalf("dry run stored secrets: %v", listed)
	}
	if report.ContractCreated || report.ContractUpdated || report.HookInstalled || len(report.RemovedFiles) != 0 {
		t.Fatalf("dry run reported mutations: %#v", report)
	}
	joined := strings.Join(report.Warnings, "\n")
	for _, needle := range []string{"live credential", "public client prefix", "lower_case"} {
		if !strings.Contains(joined, needle) {
			t.Fatalf("warnings missing %q: %v", needle, report.Warnings)
		}
	}
	assertValueFree(t, report, []string{"PRIVATE_LIVE_VALUE", "PRIVATE_PUBLIC_VALUE", "SyntheticPass12345", testAWSKey})
}

func TestExecuteFullRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	initGitRepo(t, dir)
	secrets := map[string]string{
		"AWS_ACCESS_KEY_ID": testAWSKey,
		"STRIPE_SECRET_KEY": "sk_live_PRIVATE_STRIPE_VALUE",
		"DATABASE_URL":      "psql://dbuser:SyntheticPass12345@db.internal:5432/app",
		"APP_NAME":          "withhold-demo",
		"PUBLIC_API_URL":    "https://api.example.test",
	}
	lines := make([]string, 0, len(secrets)+1)
	for key, value := range secrets {
		lines = append(lines, key+"="+value)
	}
	lines = append(lines, "lower_case=ignored")
	content := strings.Join(lines, "\n") + "\n"
	envPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	gitignorePath := filepath.Join(dir, ".gitignore")
	if err := os.WriteFile(gitignorePath, []byte("node_modules/\n.env.local"), 0o644); err != nil {
		t.Fatal(err)
	}

	store := secretstore.NewMemory()
	report, err := Execute(context.Background(), Options{Dir: dir}, store, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	if report.Project == "" || report.Profile != "dev" || report.Store != "memory" {
		t.Fatalf("unexpected report metadata: %#v", report)
	}
	if !report.ContractCreated || report.ContractUpdated {
		t.Fatalf("contract flags = created:%v updated:%v", report.ContractCreated, report.ContractUpdated)
	}
	if !report.HookInstalled || report.HookPath == "" {
		t.Fatalf("hook not installed: %#v", report)
	}
	if len(report.RemovedFiles) != 0 {
		t.Fatalf("source removed without Wipe: %v", report.RemovedFiles)
	}

	contractPath := filepath.Join(dir, contract.Filename)
	contractBytes, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	c, err := contract.Load(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	if c.Project != report.Project {
		t.Fatalf("contract project = %q, report = %q", c.Project, report.Project)
	}
	for _, key := range []string{"AWS_ACCESS_KEY_ID", "STRIPE_SECRET_KEY", "DATABASE_URL", "APP_NAME", "PUBLIC_API_URL"} {
		if _, ok := c.LookupVar(key); !ok {
			t.Fatalf("contract missing var %q", key)
		}
	}
	if _, ok := c.LookupVar("LOWER_CASE"); ok {
		t.Fatal("contract imported lowercase key")
	}
	for _, secretKey := range []string{"AWS_ACCESS_KEY_ID", "STRIPE_SECRET_KEY", "DATABASE_URL"} {
		v := migrateVar(t, c, secretKey)
		if !v.Secret || v.Default != "" {
			t.Fatalf("secret var %s = %#v", secretKey, v)
		}
		if _, ok := c.Secrets[secretKey]; !ok {
			t.Fatalf("secret var %s was not written under [secrets]", secretKey)
		}
	}
	if v := migrateVar(t, c, "APP_NAME"); v.Secret || v.Default != "withhold-demo" || v.Fake != "" {
		t.Fatalf("APP_NAME = %#v", v)
	}
	if v := migrateVar(t, c, "PUBLIC_API_URL"); v.Default != "https://api.example.test" || v.Fake != "" {
		t.Fatalf("PUBLIC_API_URL = %#v", v)
	}
	if c.EffectiveDefaultProfile() != "dev" {
		t.Fatalf("EffectiveDefaultProfile = %q, want dev", c.EffectiveDefaultProfile())
	}
	if _, ok := c.PlainVars["APP_NAME"]; !ok {
		t.Fatal("APP_NAME was not written under [vars]")
	}
	contractText := string(contractBytes)
	for _, secret := range []string{testAWSKey, "PRIVATE_STRIPE_VALUE", "SyntheticPass12345"} {
		if strings.Contains(contractText, secret) {
			t.Fatalf("contract leaked a secret value")
		}
	}
	for _, want := range []string{"[secrets]", "AWS_ACCESS_KEY_ID", "DATABASE_URL", "[vars]", `APP_NAME = "withhold-demo"`} {
		if !strings.Contains(contractText, want) {
			t.Fatalf("contract missing %q:\n%s", want, contractText)
		}
	}
	if strings.Contains(contractText, "secret = ") || strings.Contains(contractText, "schema = 1") {
		t.Fatalf("contract emitted legacy or redundant boilerplate:\n%s", contractText)
	}

	for _, ref := range []struct{ key, value string }{
		{"AWS_ACCESS_KEY_ID", testAWSKey},
		{"STRIPE_SECRET_KEY", "sk_live_PRIVATE_STRIPE_VALUE"},
		{"DATABASE_URL", "psql://dbuser:SyntheticPass12345@db.internal:5432/app"},
	} {
		got, err := store.Get(context.Background(), secretstore.Ref{Project: c.Project, Profile: "dev", Key: ref.key})
		if err != nil {
			t.Fatal(err)
		}
		if got != ref.value {
			t.Fatalf("stored value mismatch for %s", ref.key)
		}
	}
	if _, err := store.Get(context.Background(), secretstore.Ref{Project: c.Project, Profile: "dev", Key: "APP_NAME"}); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("non-secret key was stored: %v", err)
	}

	gitignoreBytes, err := os.ReadFile(gitignorePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gitignoreBytes) != "node_modules/\n.env.local" {
		t.Fatalf("init modified .gitignore: %q", string(gitignoreBytes))
	}
	if !strings.Contains(strings.Join(report.Warnings, "\n"), "not ignored by Git") {
		t.Fatalf("expected warning for unignored .env in Git repo: %v", report.Warnings)
	}

	// Re-running when the hook is already installed must not report HookInstalled=true.
	report2, err := Execute(context.Background(), Options{Dir: dir}, store, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	if report2.HookInstalled || report2.HookPath != "" {
		t.Fatalf("re-run with existing hook reported HookInstalled=%v HookPath=%q", report2.HookInstalled, report2.HookPath)
	}

	hookBytes, err := os.ReadFile(report.HookPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(hookBytes), "withhold pre-commit hook") {
		t.Fatalf("hook content missing managed block: %s", hookBytes)
	}
	envAfter, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(envAfter) != content {
		t.Fatal("source .env changed when Wipe is false")
	}
	if !sliceContains(report.Keys, "AWS_ACCESS_KEY_ID", true) || sliceContains(report.Keys, "APP_NAME", true) {
		t.Fatalf("KeyReport stored flags wrong: %#v", report.Keys)
	}
	assertValueFree(t, report, []string{"PRIVATE_STRIPE_VALUE", "SyntheticPass12345", testAWSKey})
}

func TestExecuteWipePreservesNoGitignore(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(envPath, []byte("API_TOKEN=supersecretvalue123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := secretstore.NewMemory()
	report, err := Execute(context.Background(), Options{
		Dir:  dir,
		Wipe: true,
	}, store, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(envPath); !os.IsNotExist(err) {
		t.Fatalf("source .env not removed: %v", err)
	}
	if !reflect.DeepEqual(report.RemovedFiles, []string{".env"}) {
		t.Fatalf("RemovedFiles = %v", report.RemovedFiles)
	}
	if _, err := os.Stat(filepath.Join(dir, ".gitignore")); !os.IsNotExist(err) {
		t.Fatal("init created .gitignore")
	}
	if report.HookInstalled || report.HookPath != "" {
		t.Fatalf("hook installed without .git: %#v", report)
	}
	got, err := store.Get(context.Background(), secretstore.Ref{Project: report.Project, Profile: "dev", Key: "API_TOKEN"})
	if err != nil || got != "supersecretvalue123456" {
		t.Fatalf("stored secret = %q, %v", got, err)
	}
}

func TestExecuteCustomProfileCreatesProfile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_KEY=custom-profile-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := secretstore.NewMemory()
	report, err := Execute(context.Background(), Options{
		Dir:      dir,
		Project:  "Orders API",
		Profile:  "staging",
		SkipHook: true,
	}, store, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if c.Project != "Orders-API" || report.Project != "Orders-API" {
		t.Fatalf("project = %q, report = %q", c.Project, report.Project)
	}
	profile, err := c.EffectiveProfile("staging")
	if err != nil || profile.IsFake() || profile.IsProduction() || !profile.IsProxyEnabled() {
		t.Fatalf("staging profile = %#v, err=%v", profile, err)
	}
	if c.DefaultProfile != "staging" {
		t.Fatalf("default_profile = %q, want staging for new contract", c.DefaultProfile)
	}
	if _, ok := c.Profiles["dev"]; !ok {
		t.Fatal("starter dev profile lost")
	}
	if _, ok := c.Profiles["test"]; !ok {
		t.Fatal("starter test profile lost")
	}
	got, err := store.Get(context.Background(), secretstore.Ref{Project: "Orders-API", Profile: "staging", Key: "API_KEY"})
	if err != nil || got != "custom-profile-secret" {
		t.Fatalf("stored secret = %q, %v", got, err)
	}
}

func TestExecuteMergesExistingContract(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	contractPath := filepath.Join(dir, contract.Filename)
	existing := `schema = 1
project = "orders-api"

[profiles.test]
fake = true

[profiles.dev]
store = "keychain"
vars = { EXISTING_FLAG = "keep-me" }

[vars.EXISTING_FLAG]
fake = "wh_fake"

[secrets.API_KEY]
fake = "wh_fake"
`
	if err := os.WriteFile(contractPath, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("EXISTING_FLAG=new-value\nAPI_KEY=sk_live_MERGED_LIVE_VALUE\nNEW_TOKEN=merged-new-secret123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := secretstore.NewMemory()
	report, err := Execute(context.Background(), Options{
		Dir:      dir,
		SkipHook: true,
	}, store, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	if report.ContractCreated || !report.ContractUpdated {
		t.Fatalf("contract flags = created:%v updated:%v", report.ContractCreated, report.ContractUpdated)
	}
	c, err := contract.Load(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	if c.Project != "orders-api" {
		t.Fatalf("project overwritten: %q", c.Project)
	}
	if _, ok := c.Profiles["test"]; !ok {
		t.Fatal("existing test profile lost")
	}
	if v := migrateVar(t, c, "EXISTING_FLAG"); v.Secret || v.Default != "new-value" {
		t.Fatalf("existing var = %#v", v)
	}
	if v := migrateVar(t, c, "API_KEY"); !v.Secret || v.Fake != "wh_fake" {
		t.Fatalf("existing secret var = %#v", v)
	}
	newToken, ok := c.LookupVar("NEW_TOKEN")
	if !ok || !newToken.Secret {
		t.Fatalf("new var = %#v, exists=%v", newToken, ok)
	}
	data, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"sk_live_MERGED_LIVE_VALUE", "merged-new-secret123"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("merged contract leaked value")
		}
	}
	if got, err := store.Get(context.Background(), secretstore.Ref{Project: "orders-api", Profile: "dev", Key: "NEW_TOKEN"}); err != nil || got != "merged-new-secret123" {
		t.Fatalf("stored NEW_TOKEN = %q, %v", got, err)
	}
	if _, err := store.Get(context.Background(), secretstore.Ref{Project: "orders-api", Profile: "dev", Key: "EXISTING_FLAG"}); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatal("existing non-secret var was stored")
	}

	// Migrating a new profile (e.g. prod) into an existing contract adds it with inferred stage.
	if err := os.WriteFile(filepath.Join(dir, ".env.prod"), []byte("API_KEY=sk_live_PROD_ONLY_VALUE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prodReport, err := Execute(context.Background(), Options{
		Dir:      dir,
		Files:    []string{".env.prod"},
		Profile:  "prod",
		SkipHook: true,
	}, store, newTestDetector(t))
	if err != nil {
		t.Fatalf("prod migrate into existing contract failed: %v", err)
	}
	if !prodReport.ContractUpdated {
		t.Fatalf("expected ContractUpdated=true when adding prod profile: %#v", prodReport)
	}
	c, err = contract.Load(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := c.EffectiveProfile("prod"); err != nil || !p.IsProduction() || p.IsFake() {
		t.Fatalf("added prod profile = %#v, err=%v", p, err)
	}
	if got, err := store.Get(context.Background(), secretstore.Ref{Project: "orders-api", Profile: "prod", Key: "API_KEY"}); err != nil || got != "sk_live_PROD_ONLY_VALUE" {
		t.Fatalf("stored prod API_KEY = %q, %v", got, err)
	}

	// Invalid profile name is still rejected.
	if _, err := Execute(context.Background(), Options{Dir: dir, Profile: "INVALID PROFILE", DryRun: true}, store, newTestDetector(t)); err == nil {
		t.Fatal("invalid profile accepted")
	}
}

func TestExecuteRefusesConflictingDotEnvEnvsAndAllowsLocalOverride(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_KEY=dev-secret-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.prod"), []byte("API_KEY=prod-secret-456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := secretstore.NewMemory()
	_, err := Execute(context.Background(), Options{Dir: dir, DryRun: true, Wipe: true}, store, newTestDetector(t))
	if err == nil {
		t.Fatal("expected error when auto-discovering conflicting .env and .env.prod")
	}
	for _, want := range []string{"multiple environment dotenv files", "--profile dev .env", "--profile prod .env.prod", "--wipe"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("conflict error missing %q: %v", want, err)
		}
	}

	// .env + .env.local belong to the same dev environment and merge cleanly.
	localDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(localDir, ".env"), []byte("API_KEY=base-dev-secret\nAPP_NAME=demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, ".env.local"), []byte("API_KEY=override-dev-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Execute(context.Background(), Options{Dir: localDir, SkipHook: true}, store, newTestDetector(t))
	if err != nil {
		t.Fatalf(".env + .env.local failed: %v", err)
	}
	got, err := store.Get(context.Background(), secretstore.Ref{Project: report.Project, Profile: "dev", Key: "API_KEY"})
	if err != nil || got != "override-dev-secret" {
		t.Fatalf("override API_KEY = %q, %v", got, err)
	}
}

func TestExecuteEmptyVarsAndSchemelessURL(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	content := "OPTIONAL_FLAG=\nEMPTY_SECRET=\nREDIS_URL=localhost:6379\nAPP_NAME=demo\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	store := secretstore.NewMemory()
	report, err := Execute(context.Background(), Options{Dir: dir, SkipHook: true}, store, newTestDetector(t))
	if err != nil {
		t.Fatalf("migrate failed: %v", err)
	}
	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if v := migrateVar(t, c, "OPTIONAL_FLAG"); v.IsRequired() || len(c.Profiles["dev"].Vars) != 0 {
		t.Fatalf("OPTIONAL_FLAG should be optional with no default: %#v", v)
	}
	if v := migrateVar(t, c, "EMPTY_SECRET"); !v.Secret || v.IsRequired() {
		t.Fatalf("EMPTY_SECRET should be secret and optional: %#v", v)
	}
	if _, err := store.Get(context.Background(), secretstore.Ref{Project: c.Project, Profile: "dev", Key: "EMPTY_SECRET"}); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("empty secret should not be written to store: %v", err)
	}
	if v := migrateVar(t, c, "REDIS_URL"); v.Type != "" {
		t.Fatalf("schemeless REDIS_URL should not force url type: %#v", v)
	}
	if !strings.Contains(strings.Join(report.Warnings, "\n"), "EMPTY_SECRET") {
		t.Fatalf("expected warning for empty secret: %v", report.Warnings)
	}
}

func TestExecuteExistingInitContractWithoutVarsAndEmptyExistingVars(t *testing.T) {
	t.Parallel()
	// 1. Existing init-generated contract without [vars] table must not panic on migrate.
	dir := t.TempDir()
	contractPath := filepath.Join(dir, contract.Filename)
	starterData, err := contract.RenderStarter(contract.StarterOptions{Project: "demo", Profiles: []string{"test", "dev"}})
	if err != nil {
		t.Fatalf("RenderStarter: %v", err)
	}
	if err := os.WriteFile(contractPath, starterData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.prod"), []byte("API_TOKEN=prod-secret-value\nAPP_NAME=demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := secretstore.NewMemory()
	report, err := Execute(context.Background(), Options{
		Dir:      dir,
		Files:    []string{".env.prod"},
		Profile:  "prod",
		SkipHook: true,
	}, store, newTestDetector(t))
	if err != nil {
		t.Fatalf("migrate into init contract without [vars] failed: %v", err)
	}
	if !report.ContractUpdated {
		t.Fatalf("expected ContractUpdated=true: %#v", report)
	}
	c, err := contract.Load(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.LookupVar("API_TOKEN"); !ok {
		t.Fatalf("API_TOKEN missing after migrate: %#v", c.AllVars())
	}
	if v := migrateVar(t, c, "API_TOKEN"); v.IsRequired() {
		t.Fatalf("API_TOKEN added on secondary profile must be optional for existing profiles: %#v", v)
	}
	if v := migrateVar(t, c, "APP_NAME"); v.IsRequired() {
		t.Fatalf("APP_NAME added on secondary profile must be optional for existing profiles: %#v", v)
	}

	// 2. Existing required vars from init --from become optional when blank in .env,
	//    and stale defaults for the target profile are cleared.
	dir2 := t.TempDir()
	contractPath2 := filepath.Join(dir2, contract.Filename)
	existing := `schema = 1
project = "demo"

[profiles.test]
fake = true

[profiles.dev]
store = "keychain"
vars = { STALE_FLAG = "old-value" }

[vars.OPTIONAL_FLAG]
fake = "wh_fake"

[vars.STALE_FLAG]
fake = "wh_fake"

[secrets.EMPTY_SECRET]
fake = "wh_fake"
`
	if err := os.WriteFile(contractPath2, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, ".env"), []byte("OPTIONAL_FLAG=\nSTALE_FLAG=\nEMPTY_SECRET=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report2, err := Execute(context.Background(), Options{
		Dir:      dir2,
		SkipHook: true,
	}, store, newTestDetector(t))
	if err != nil {
		t.Fatalf("migrate existing empty vars failed: %v", err)
	}
	if !report2.ContractUpdated {
		t.Fatalf("expected ContractUpdated=true for existing empty vars: %#v", report2)
	}
	c2, err := contract.Load(contractPath2)
	if err != nil {
		t.Fatal(err)
	}
	if v := migrateVar(t, c2, "OPTIONAL_FLAG"); v.IsRequired() {
		t.Fatalf("existing OPTIONAL_FLAG remained required: %#v", v)
	}
	if v := migrateVar(t, c2, "STALE_FLAG"); v.IsRequired() || c2.Profiles["dev"].Vars["STALE_FLAG"] != "" {
		t.Fatalf("existing STALE_FLAG kept required or stale default: %#v, dev.vars=%#v", v, c2.Profiles["dev"].Vars)
	}
	if v := migrateVar(t, c2, "EMPTY_SECRET"); !v.Secret || v.IsRequired() {
		t.Fatalf("existing EMPTY_SECRET remained required: %#v", v)
	}

	// 3. Multi-profile migration records defaults.<profile> for existing non-secret vars
	//    when missing for that profile and different from shared default.
	dir3 := t.TempDir()
	contractPath3 := filepath.Join(dir3, contract.Filename)
	shared := `schema = 1
project = "multi-demo"

[profiles.test]
fake = true

[profiles.dev]
store = "keychain"

[vars.PORT]
default = "3000"

[vars.LOG_LEVEL]
default = "info"
`
	if err := os.WriteFile(contractPath3, []byte(shared), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir3, ".env.prod"), []byte("PORT=8080\nLOG_LEVEL=info\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), Options{
		Dir:      dir3,
		Files:    []string{".env.prod"},
		Profile:  "prod",
		SkipHook: true,
	}, store, newTestDetector(t)); err != nil {
		t.Fatalf("multi-profile migrate failed: %v", err)
	}
	c3, err := contract.Load(contractPath3)
	if err != nil {
		t.Fatal(err)
	}
	if got := c3.Profiles["prod"].Vars["PORT"]; got != "8080" {
		t.Fatalf("prod vars.PORT = %q, want 8080", got)
	}
	if _, exists := c3.Profiles["prod"].Vars["LOG_LEVEL"]; exists {
		t.Fatalf("LOG_LEVEL should not write redundant prod.vars matching shared default: %#v", c3.Profiles["prod"].Vars)
	}
}

func TestExecuteNoFilesAndMissingExplicitFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	report, err := Execute(context.Background(), Options{Dir: dir}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.SourceFiles) != 0 || len(report.Keys) != 0 {
		t.Fatalf("unexpected no-file report: %#v", report)
	}
	if len(report.Warnings) != 1 || !strings.Contains(report.Warnings[0], "no stray .env files found") {
		t.Fatalf("warnings = %v", report.Warnings)
	}
	if _, err := os.Stat(filepath.Join(dir, contract.Filename)); !os.IsNotExist(err) {
		t.Fatal("no-file migration created a contract")
	}

	if _, err := Execute(context.Background(), Options{Dir: dir, Files: []string{".env.missing"}, DryRun: true}, nil, nil); err == nil {
		t.Fatal("missing explicit source file accepted")
	}
}

func TestExecuteRequiresStoreForSecrets(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_KEY=secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), Options{Dir: dir, SkipHook: true}, nil, newTestDetector(t)); err == nil {
		t.Fatal("migration without a store accepted secret keys")
	}
	if _, err := os.Stat(filepath.Join(dir, contract.Filename)); !os.IsNotExist(err) {
		t.Fatal("failed migration wrote a contract")
	}
	after, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil || string(after) != "API_KEY=secret-value\n" {
		t.Fatalf("failed migration changed source: %q, %v", after, err)
	}
}

func TestExecuteResolvesStoreFromExistingProfileAndExplicitOverride(t *testing.T) {
	t.Parallel()
	const existing = `schema = 1
project = "store-demo"

[profiles.dev]
store = "vault"
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, contract.Filename), []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_TOKEN=profile-store-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mem := secretstore.NewMemory()
	var openedName string
	opens := 0
	report, err := Execute(context.Background(), Options{
		Dir:       dir,
		StoreName: "keychain",
		SkipHook:  true,
		OpenStore: func(name string) (secretstore.Store, error) {
			opens++
			openedName = name
			return mem, nil
		},
	}, nil, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	if opens != 1 || openedName != "vault" || report.Store != "vault" {
		t.Fatalf("existing profile store not honored: opens=%d store=%q report.Store=%q", opens, openedName, report.Store)
	}
	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Profiles["dev"]; p.Store != "vault" {
		t.Fatalf("dev profile store changed unexpectedly: %#v", p)
	}
	if got, err := mem.Get(context.Background(), secretstore.Ref{Project: "store-demo", Profile: "dev", Key: "API_TOKEN"}); err != nil || got != "profile-store-secret" {
		t.Fatalf("stored value = %q, %v", got, err)
	}

	// Explicit --store updates the existing non-fake profile so the
	// contract and the backend storing secrets agree.
	overrideDir := t.TempDir()
	keychainContract := `schema = 1
project = "override-demo"

[profiles.dev]
store = "keychain"
`
	if err := os.WriteFile(filepath.Join(overrideDir, contract.Filename), []byte(keychainContract), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(overrideDir, ".env"), []byte("API_TOKEN=override-store-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mem = secretstore.NewMemory()
	openedName = ""
	opens = 0
	report, err = Execute(context.Background(), Options{
		Dir:           overrideDir,
		StoreName:     "vault",
		StoreExplicit: true,
		SkipHook:      true,
		OpenStore: func(name string) (secretstore.Store, error) {
			opens++
			openedName = name
			return mem, nil
		},
	}, nil, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	if opens != 1 || openedName != "vault" || report.Store != "vault" || !report.ContractUpdated {
		t.Fatalf("explicit store override failed: opens=%d store=%q report=%#v", opens, openedName, report)
	}
	c, err = contract.Load(filepath.Join(overrideDir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Profiles["dev"]; p.Store != "vault" {
		t.Fatalf("explicit store did not update profile: %#v", p)
	}
	if got, err := mem.Get(context.Background(), secretstore.Ref{Project: "override-demo", Profile: "dev", Key: "API_TOKEN"}); err != nil || got != "override-store-secret" {
		t.Fatalf("stored value = %q, %v", got, err)
	}

	// Dry-run reports the resolved store without opening it.
	dryDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dryDir, ".env"), []byte("API_TOKEN=dry-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err = Execute(context.Background(), Options{
		Dir:           dryDir,
		DryRun:        true,
		StoreName:     "vault",
		StoreExplicit: true,
		OpenStore: func(string) (secretstore.Store, error) {
			t.Fatal("dry-run opened the secret store")
			return nil, nil
		},
	}, nil, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	if report.Store != "vault" {
		t.Fatalf("dry-run report.Store = %q, want vault", report.Store)
	}
}

func TestExecuteSkipsStoreOpenForConflictsNoFilesAndNonSecrets(t *testing.T) {
	t.Parallel()
	failOpen := func(string) (secretstore.Store, error) {
		t.Fatal("secret store was opened before it was needed")
		return nil, nil
	}

	conflictDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(conflictDir, ".env"), []byte("API_TOKEN=dev-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conflictDir, ".env.prod"), []byte("API_TOKEN=prod-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Execute(context.Background(), Options{
		Dir:           conflictDir,
		StoreName:     "vault",
		StoreExplicit: true,
		OpenStore:     failOpen,
	}, nil, newTestDetector(t))
	if err == nil || !strings.Contains(err.Error(), "multiple environment dotenv files") {
		t.Fatalf("conflict error = %v", err)
	}
	if report.Store != "vault" {
		t.Fatalf("conflict report.Store = %q, want vault", report.Store)
	}

	emptyDir := t.TempDir()
	report, err = Execute(context.Background(), Options{
		Dir:           emptyDir,
		StoreName:     "vault",
		StoreExplicit: true,
		OpenStore:     failOpen,
	}, nil, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	if report.Store != "vault" || len(report.Warnings) != 1 || !strings.Contains(report.Warnings[0], "no stray .env files found") {
		t.Fatalf("no-files report = %#v", report)
	}

	nonSecretDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonSecretDir, ".env"), []byte("APP_NAME=demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err = Execute(context.Background(), Options{
		Dir:           nonSecretDir,
		StoreName:     "vault",
		StoreExplicit: true,
		SkipHook:      true,
		OpenStore:     failOpen,
	}, nil, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	if report.Store != "vault" || len(report.Keys) != 1 || report.Keys[0].Secret {
		t.Fatalf("non-secret migration report = %#v", report)
	}
	if _, err := contract.Load(filepath.Join(nonSecretDir, contract.Filename)); err != nil {
		t.Fatalf("non-secret migration did not write contract: %v", err)
	}
}

func TestExecuteClassifiesExpandedSecretNamesAndURLUserinfo(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const userinfoURL = "https://admin:hunter2@internal.corp/pay"
	content := strings.Join([]string{
		"DB_PASS=db-pass-value-123",
		"PASSCODE=123456",
		"SESSION_COOKIE=session-cookie-value",
		"SERVICE_URL=" + userinfoURL,
		"APP_NAME=demo",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	mem := secretstore.NewMemory()
	report, err := Execute(context.Background(), Options{
		Dir:      dir,
		SkipHook: true,
	}, mem, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	secrets := map[string]bool{}
	for _, key := range report.Keys {
		secrets[key.Name] = key.Secret
	}
	for _, name := range []string{"DB_PASS", "PASSCODE", "SESSION_COOKIE", "SERVICE_URL"} {
		if !secrets[name] {
			t.Fatalf("%s was not classified as secret: %#v", name, report.Keys)
		}
	}
	if secrets["APP_NAME"] {
		t.Fatalf("APP_NAME classified as secret: %#v", report.Keys)
	}
	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"DB_PASS", "PASSCODE", "SESSION_COOKIE", "SERVICE_URL"} {
		v := migrateVar(t, c, name)
		if !v.Secret || v.Default != "" {
			t.Fatalf("secret var %s = %#v", name, v)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"db-pass-value-123", "123456", "session-cookie-value", "hunter2", "admin:"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("contract leaked secret material %q", secret)
		}
	}
	assertValueFree(t, report, []string{"db-pass-value-123", "123456", "session-cookie-value", "hunter2"})
}

func TestExecuteGitExposureWarnings(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git executable not available")
	}
	dir := t.TempDir()
	initGitRepo(t, dir)
	sub := filepath.Join(dir, "source", "api")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	// Nested .gitignore ignores ignored.sh; unignored.sh is untracked & unignored; tracked.sh is staged.
	if err := os.WriteFile(filepath.Join(sub, ".gitignore"), []byte("ignored.sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ignored.sh", "unignored.sh", "tracked.sh"} {
		if err := os.WriteFile(filepath.Join(sub, name), []byte("API_TOKEN=synthetic-token-123456\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("git", "-C", dir, "add", "source/api/tracked.sh")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v: %s", err, out)
	}

	det := newTestDetector(t)
	ignoredRep, err := Execute(context.Background(), Options{
		Dir:      dir,
		Files:    []string{"source/api/ignored.sh"},
		DryRun:   true,
		SkipHook: true,
	}, nil, det)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(ignoredRep.Warnings, "\n"), "Git") {
		t.Fatalf("already-ignored file should not emit Git warning: %v", ignoredRep.Warnings)
	}

	unignoredRep, err := Execute(context.Background(), Options{
		Dir:      dir,
		Files:    []string{"source/api/unignored.sh"},
		DryRun:   true,
		SkipHook: true,
	}, nil, det)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(unignoredRep.Warnings, "\n"), "source/api/unignored.sh is not ignored by Git") {
		t.Fatalf("missing unignored warning: %v", unignoredRep.Warnings)
	}

	trackedRep, err := Execute(context.Background(), Options{
		Dir:      dir,
		Files:    []string{"source/api/tracked.sh"},
		DryRun:   true,
		SkipHook: true,
	}, nil, det)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(trackedRep.Warnings, "\n"), "git rm --cached -- source/api/tracked.sh") {
		t.Fatalf("missing tracked warning: %v", trackedRep.Warnings)
	}
	if _, err := os.Stat(filepath.Join(dir, ".gitignore")); !os.IsNotExist(err) {
		t.Fatalf("root .gitignore should not have been created: %v", err)
	}
}

func TestExecutePlainVarsUseDefaultWithoutFake(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	content := strings.Join([]string{
		"PORT=3000",
		"NODE_ENV=development",
		"APP_NAME=web",
		"OPENAI_API_KEY=sk-proj-synthetic-not-real-0123456789abcdef",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Execute(context.Background(), Options{
		Dir:      dir,
		SkipHook: true,
	}, secretstore.NewMemory(), newTestDetector(t))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"PORT":     "3000",
		"NODE_ENV": "development",
		"APP_NAME": "web",
	} {
		v := migrateVar(t, c, name)
		if v.Secret || v.Default != want || v.Fake != "" {
			t.Fatalf("%s = %#v, want default %q with no fake", name, v, want)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "environment variable") {
		t.Fatalf("migrated contract emitted boilerplate description:\n%s", raw)
	}
	if v := migrateVar(t, c, "OPENAI_API_KEY"); !v.Secret {
		t.Fatalf("secret var missing: %#v", v)
	}
	resolved, err := c.ResolveFake("test")
	if err != nil {
		t.Fatalf("ResolveFake(test): %v", err)
	}
	for name, want := range map[string]string{
		"PORT":           "3000",
		"NODE_ENV":       "development",
		"APP_NAME":       "web",
		"OPENAI_API_KEY": "wh_fake_openai_api_key",
	} {
		if resolved[name] != want {
			t.Fatalf("ResolveFake(test)[%s] = %q, want %q", name, resolved[name], want)
		}
	}
	assertValueFree(t, report, []string{"synthetic-not-real"})

	// Plain variables migrated on a non-default profile stay profile-scoped
	// and keep a fake fallback so other fake profiles remain runnable.
	prodDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(prodDir, ".env.prod"), []byte("PORT=4000\nAPI_TOKEN=prod-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), Options{
		Dir:      prodDir,
		Files:    []string{".env.prod"},
		Profile:  "prod",
		SkipHook: true,
	}, secretstore.NewMemory(), newTestDetector(t)); err != nil {
		t.Fatalf("Execute prod: %v", err)
	}
	prodContract, err := contract.Load(filepath.Join(prodDir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if v := migrateVar(t, prodContract, "PORT"); v.Default != "" || prodContract.Profiles["prod"].Vars["PORT"] != "4000" || v.Fake == "" {
		t.Fatalf("prod PORT = %#v, prod.vars=%#v, want profile-scoped default and fake fallback", v, prodContract.Profiles["prod"].Vars)
	}
}

func TestExecuteInstallsHookFromGitSubdirectory(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git executable not available")
	}
	parent := t.TempDir()
	repoRoot := filepath.Join(parent, "acme")
	initGitRepo(t, repoRoot)
	subdir := filepath.Join(repoRoot, "apps", "web")
	if err := os.MkdirAll(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subdir, ".env"), []byte("API_KEY=subdir-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Execute(context.Background(), Options{
		Dir: subdir,
	}, secretstore.NewMemory(), newTestDetector(t))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !report.HookInstalled {
		t.Fatalf("hook not installed from subdirectory: %#v", report)
	}
	wantHook := filepath.Join(repoRoot, ".git", "hooks", "pre-commit")
	if filepath.Clean(report.HookPath) != filepath.Clean(wantHook) {
		t.Fatalf("HookPath = %q, want %q", report.HookPath, wantHook)
	}
	data, err := os.ReadFile(wantHook)
	if err != nil {
		t.Fatalf("hook file missing at git root: %v", err)
	}
	if !strings.Contains(string(data), "withhold pre-commit hook") {
		t.Fatalf("hook content missing managed block: %s", data)
	}
	if _, err := os.Stat(filepath.Join(subdir, ".git")); !os.IsNotExist(err) {
		t.Fatal("hook install created .git in subdirectory")
	}

	// A .git file (worktree/submodule marker) also identifies the repo root.
	markerRoot := t.TempDir()
	nested := filepath.Join(markerRoot, "packages", "api")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, ok := findGitRoot(nested); ok {
		t.Fatal("found git root without .git marker")
	}
	if err := os.WriteFile(filepath.Join(markerRoot, ".git"), []byte("gitdir: elsewhere\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok := findGitRoot(nested); !ok || got != markerRoot {
		t.Fatalf("findGitRoot with .git file = %q, %v; want %q, true", got, ok, markerRoot)
	}
}

func TestExecuteLiveKeyWarningCopyByStage(t *testing.T) {
	t.Parallel()
	devDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(devDir, ".env"), []byte("API_KEY=sk_live_PRIVATE_DEV_VALUE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Execute(context.Background(), Options{Dir: devDir, DryRun: true}, nil, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	devWarnings := strings.Join(report.Warnings, "\n")
	for _, want := range []string{"live credential", "prefer a test key", "-p prod"} {
		if !strings.Contains(devWarnings, want) {
			t.Fatalf("dev warnings missing %q: %v", want, report.Warnings)
		}
	}
	if strings.Contains(devWarnings, "--wipe") {
		t.Fatalf("dev warnings should not be prod-specific: %v", report.Warnings)
	}

	prodDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(prodDir, ".env.prod"), []byte("API_KEY=sk_live_PRIVATE_PROD_VALUE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prodReport, err := Execute(context.Background(), Options{
		Dir:     prodDir,
		Files:   []string{".env.prod"},
		Profile: "prod",
		DryRun:  true,
	}, nil, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	prodWarnings := strings.Join(prodReport.Warnings, "\n")
	for _, want := range []string{"live credential", "plaintext on disk", "--wipe", "rotating", "exposed"} {
		if !strings.Contains(prodWarnings, want) {
			t.Fatalf("prod warnings missing %q: %v", want, prodReport.Warnings)
		}
	}
	if strings.Contains(prodWarnings, "prefer a test key") {
		t.Fatalf("prod warnings carried non-prod guidance: %v", prodReport.Warnings)
	}
	assertValueFree(t, prodReport, []string{"PRIVATE_PROD_VALUE"})

	// Existing custom profile names resolve their explicit production flag.
	customDir := t.TempDir()
	customContract := `schema = 1
project = "custom-prod-demo"

[profiles.test]
fake = true

[profiles.release]
production = true
store = "keychain"
`
	if err := os.WriteFile(filepath.Join(customDir, contract.Filename), []byte(customContract), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, ".env.release"), []byte("API_KEY=sk_live_PRIVATE_RELEASE_VALUE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	customReport, err := Execute(context.Background(), Options{
		Dir:     customDir,
		Files:   []string{".env.release"},
		Profile: "release",
		DryRun:  true,
	}, nil, newTestDetector(t))
	if err != nil {
		t.Fatal(err)
	}
	customWarnings := strings.Join(customReport.Warnings, "\n")
	if !strings.Contains(customWarnings, "--wipe") || strings.Contains(customWarnings, "prefer a test key") {
		t.Fatalf("custom prod stage warning mismatch: %v", customReport.Warnings)
	}
}

func TestParseDotEnvUnclosedQuotesFailClosed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		quote string
	}{
		{"single", "'"},
		{"double", `"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.Join([]string{
				"GOOD=1",
				"BROKEN=" + tc.quote + "unterminated-secret",
				"SWALLOWED=hidden-value",
			}, "\n") + "\n"
			result, err := ParseDotEnv(strings.NewReader(input))
			if err == nil {
				t.Fatalf("ParseDotEnv(%s): expected error, got %#v", tc.name, result)
			}
			for _, want := range []string{"line 2", "BROKEN", "unclosed " + tc.name + "-quoted"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error missing %q: %v", want, err)
				}
			}
			for _, leaked := range []string{"unterminated-secret", "hidden-value"} {
				if strings.Contains(err.Error(), leaked) {
					t.Fatalf("error leaked %q: %v", leaked, err)
				}
			}
		})
	}

	// Execute fails closed before mutation with a usage error.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("GOOD=1\nBROKEN=\"unterminated-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Execute(context.Background(), Options{Dir: dir, DryRun: true}, nil, newTestDetector(t))
	if err == nil || !errors.Is(err, ErrUsage) {
		t.Fatalf("Execute unclosed quote error = %v, want usage error", err)
	}
	if !strings.Contains(err.Error(), ".env") || !strings.Contains(err.Error(), "BROKEN") || !strings.Contains(err.Error(), "unclosed double-quoted") {
		t.Fatalf("Execute error missing source context: %v", err)
	}
	if strings.Contains(err.Error(), "unterminated-value") {
		t.Fatalf("Execute error leaked value: %v", err)
	}
}

func initGitRepo(t *testing.T, dir string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git executable not available")
	}
	cmd := exec.Command("git", "init", "--quiet", dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v: %s", err, out)
	}
}

func assertValueFree(t *testing.T, report Report, secrets []string) {
	t.Helper()
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data) + "\n" + strings.Join(report.Warnings, "\n")
	for _, secret := range secrets {
		if strings.Contains(text, secret) {
			t.Fatalf("report or warnings echoed secret value")
		}
	}
}

func sliceContains(keys []KeyReport, name string, stored bool) bool {
	for _, key := range keys {
		if key.Name == name {
			return key.Stored == stored
		}
	}
	return false
}

func TestExecuteInfersAllowHosts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	envContent := strings.Join([]string{
		"OPENAI_API_KEY=sk-proj-synthetic-not-real-0123456789abcdef",
		"DATABASE_URL=postgres://user:pass@localhost:5432/app",
		"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
		"PORT=3000",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(envContent), 0o600); err != nil {
		t.Fatal(err)
	}
	store := secretstore.NewMemory()
	report, err := Execute(context.Background(), Options{
		Dir:      dir,
		Profile:  "dev",
		SkipHook: true,
	}, store, newTestDetector(t))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatalf("contract.Load: %v", err)
	}
	if got := migrateVar(t, c, "OPENAI_API_KEY").AllowHosts; len(got) != 1 || got[0] != "api.openai.com" {
		t.Fatalf("OPENAI_API_KEY allow_hosts = %#v, want [api.openai.com]", got)
	}
	if got := migrateVar(t, c, "DATABASE_URL").AllowHosts; len(got) != 0 {
		t.Fatalf("DATABASE_URL should not infer allow_hosts, got %#v", got)
	}
	if got := migrateVar(t, c, "AWS_ACCESS_KEY_ID").AllowHosts; len(got) != 0 {
		t.Fatalf("AWS_ACCESS_KEY_ID should not infer allow_hosts, got %#v", got)
	}
	if p, err := c.EffectiveProfile("dev"); err != nil || p.IsFake() || !p.IsProxyEnabled() || p.IsProduction() {
		t.Fatalf("dev profile = %#v, err=%v", p, err)
	}
	if c.EffectiveDefaultProfile() != "dev" {
		t.Fatalf("effective default_profile = %q, want dev", c.EffectiveDefaultProfile())
	}
	var foundOpenAI bool
	for _, k := range report.Keys {
		if k.Name == "OPENAI_API_KEY" {
			foundOpenAI = true
			if len(k.AllowHosts) != 1 || k.AllowHosts[0] != "api.openai.com" {
				t.Fatalf("report OPENAI_API_KEY allow_hosts = %#v", k.AllowHosts)
			}
		}
	}
	if !foundOpenAI {
		t.Fatal("OPENAI_API_KEY missing from report")
	}
}

func TestParseDotEnvMultilineAndInterpolation(t *testing.T) {
	t.Parallel()
	input := strings.Join([]string{
		"DB_HOST=db.internal",
		"DB_PASS=\"s3cr3t-pass-xyz\"",
		"DATABASE_URL=\"postgres://app:${DB_PASS}@${DB_HOST}:5432/prod\"",
		"LITERAL_DOLLAR='keep-$DB_HOST-literal'",
		"CERT_PEM=\"-----BEGIN PRIVATE KEY-----",
		"MIIBVQIBADANBgkqhkiG9w0",
		"-----END PRIVATE KEY-----\"",
		"SINGLE_MULTI='line one",
		"line two'",
		"DYNAMIC_CMD=$(echo should-warn)",
		"MISSING_REF=${UNSET_VAR}/path",
		`PASS_WITH_DOLLAR="$hunter2"`,
		`BCRYPT_HASH="$2b$12$N9qo8uLOickgx2ZMRZoMye"`,
	}, "\n") + "\n"

	parsed, err := ParseDotEnv(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseDotEnv: %v", err)
	}
	byKey := make(map[string]string, len(parsed.Entries))
	for _, e := range parsed.Entries {
		byKey[e.Key] = e.Value
	}
	if byKey["DATABASE_URL"] != "postgres://app:s3cr3t-pass-xyz@db.internal:5432/prod" {
		t.Fatalf("DATABASE_URL = %q", byKey["DATABASE_URL"])
	}
	if byKey["LITERAL_DOLLAR"] != "keep-$DB_HOST-literal" {
		t.Fatalf("LITERAL_DOLLAR = %q", byKey["LITERAL_DOLLAR"])
	}
	if !strings.Contains(byKey["CERT_PEM"], "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----") {
		t.Fatalf("CERT_PEM = %q", byKey["CERT_PEM"])
	}
	if byKey["SINGLE_MULTI"] != "line one\nline two" {
		t.Fatalf("SINGLE_MULTI = %q", byKey["SINGLE_MULTI"])
	}
	joinedWarnings := strings.Join(parsed.Warnings, "\n")
	for _, wantKey := range []string{"DYNAMIC_CMD", "MISSING_REF", "PASS_WITH_DOLLAR", "BCRYPT_HASH"} {
		if !strings.Contains(joinedWarnings, wantKey) {
			t.Fatalf("expected warning for %s, got %q", wantKey, parsed.Warnings)
		}
	}
	for _, leaked := range []string{"s3cr3t-pass-xyz", "should-warn", "UNSET_VAR", "hunter2", "N9qo8uLOickgx2ZMRZoMye"} {
		if strings.Contains(joinedWarnings, leaked) {
			t.Fatalf("warnings leaked fragment %q: %q", leaked, parsed.Warnings)
		}
	}
}

func TestExecuteHonorsInheritedProfileStore(t *testing.T) {
	t.Parallel()
	const existing = `schema = 1
project = "extends-migrate-demo"

[profiles.dev]
store = "vault"

[profiles.staging]
extends = "dev"
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, contract.Filename), []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.staging"), []byte("API_TOKEN=staging-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mem := secretstore.NewMemory()
	var openedName string
	report, err := Execute(context.Background(), Options{
		Dir:       dir,
		Files:     []string{".env.staging"},
		Profile:   "staging",
		StoreName: "keychain",
		SkipHook:  true,
		OpenStore: func(name string) (secretstore.Store, error) {
			openedName = name
			return mem, nil
		},
	}, nil, newTestDetector(t))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if openedName != "vault" || report.Store != "vault" {
		t.Fatalf("inherited profile store not honored: opened=%q report.Store=%q", openedName, report.Store)
	}
	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Profiles["staging"]; p.Store != "" {
		t.Fatalf("staging.store should remain inherited (empty), got %q", p.Store)
	}
}

func TestExecuteMixedSecretsUseAllowHostsWithoutProxyMode(t *testing.T) {
	t.Parallel()
	// New contract with mixed HTTP + non-HTTP secrets: HTTP secrets infer allow_hosts,
	// non-HTTP secrets stay clean ({}) with zero proxy_mode boilerplate.
	dir := t.TempDir()
	content := strings.Join([]string{
		"OPENAI_API_KEY=sk-proj-synthetic-not-real-0123456789abcdef",
		"DATABASE_URL=postgres://user:pass@localhost:5432/app",
		"APP_NAME=demo",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	store := secretstore.NewMemory()
	if _, err := Execute(context.Background(), Options{
		Dir:      dir,
		SkipHook: true,
	}, store, newTestDetector(t)); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := c.EffectiveProfile("dev"); err != nil || p.IsFake() || !p.IsProxyEnabled() {
		t.Fatalf("dev profile = %#v, %v", p, err)
	}
	if c.EffectiveDefaultProfile() != "dev" {
		t.Fatalf("EffectiveDefaultProfile = %q, want dev", c.EffectiveDefaultProfile())
	}
	if got := migrateVar(t, c, "OPENAI_API_KEY").AllowHosts; !reflect.DeepEqual(got, []string{"api.openai.com"}) {
		t.Fatalf("OPENAI_API_KEY allow_hosts = %v, want [api.openai.com]", got)
	}
	if got := migrateVar(t, c, "DATABASE_URL").AllowHosts; len(got) != 0 {
		t.Fatalf("DATABASE_URL allow_hosts = %v, want empty", got)
	}
	if _, ok := c.PlainVars["APP_NAME"]; !ok {
		t.Fatal("APP_NAME missing from [vars]")
	}
	raw, err := os.ReadFile(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[secrets]", `OPENAI_API_KEY = { allow_hosts = ["api.openai.com"], placeholder = "sk-*" }`, `DATABASE_URL = {}`, "[vars]", `APP_NAME = "demo"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("contract missing %q:\n%s", want, raw)
		}
	}
	if strings.Contains(string(raw), "proxy_mode") {
		t.Fatalf("contract emitted removed proxy_mode:\n%s", raw)
	}

	// Existing contract with custom default_profile keeps it on migrate.
	existingDir := t.TempDir()
	existingContract := `project = "existing-demo"
default_profile = "test"
`
	if err := os.WriteFile(filepath.Join(existingDir, contract.Filename), []byte(existingContract), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(existingDir, ".env"), []byte("OPENAI_API_KEY=sk-proj-synthetic-not-real-0123456789abcdef\nDATABASE_URL=postgres://user:pass@localhost:5432/app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), Options{
		Dir:      existingDir,
		SkipHook: true,
	}, secretstore.NewMemory(), newTestDetector(t)); err != nil {
		t.Fatalf("Execute existing contract: %v", err)
	}
	merged, err := contract.Load(filepath.Join(existingDir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if merged.DefaultProfile != "test" {
		t.Fatalf("existing contract default_profile changed to %q", merged.DefaultProfile)
	}
}

func TestExecuteNewProdContractDoesNotSetProdDefaultProfile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env.prod"), []byte("API_TOKEN=prod-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), Options{
		Dir:      dir,
		Files:    []string{".env.prod"},
		Profile:  "prod",
		SkipHook: true,
	}, secretstore.NewMemory(), newTestDetector(t)); err != nil {
		t.Fatalf("Execute prod: %v", err)
	}
	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if c.DefaultProfile == "prod" {
		t.Fatalf("prod profile was set as default_profile on new contract")
	}
}

func TestExecuteDiscoversMonorepoSubdirHints(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, rel := range []string{
		filepath.Join("backend", ".env"),
		filepath.Join("apps", "web", ".env.local"),
		filepath.Join("node_modules", "pkg", ".env"),
		filepath.Join("deep", "a", "b", ".env"),
	} {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("API_TOKEN=secret12345\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := secretstore.NewMemory()
	report, err := Execute(context.Background(), Options{
		Dir:      dir,
		DryRun:   true,
		SkipHook: true,
	}, store, newTestDetector(t))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	want := []string{
		filepath.Join("apps", "web", ".env.local"),
		filepath.Join("backend", ".env"),
	}
	if !reflect.DeepEqual(report.SubdirHints, want) {
		t.Fatalf("SubdirHints = %#v, want %#v", report.SubdirHints, want)
	}
}

func TestExecuteMultiProfileKeepsExistingProxyProfileValidAndWarnsOnInvalidKeys(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := secretstore.NewMemory()
	det := newTestDetector(t)

	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(
		"OPENAI_API_KEY=sk-proj-synthetic-not-real-0123456789abcdef\nAPP_URL=http://localhost:3000\nBAD-VAR-NAME=ignored\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	devReport, err := Execute(context.Background(), Options{
		Dir:      dir,
		Profile:  "dev",
		SkipHook: true,
	}, store, det)
	if err != nil {
		t.Fatalf("dev Execute: %v", err)
	}
	foundBadKeyWarn := false
	for _, w := range devReport.Warnings {
		if strings.Contains(w, "skipped line 3: invalid variable name") {
			foundBadKeyWarn = true
		}
		if strings.Contains(w, "BAD-VAR-NAME") {
			t.Fatalf("warning echoed malformed key name: %v", devReport.Warnings)
		}
	}
	if !foundBadKeyWarn {
		t.Fatalf("expected warning for line 3 invalid variable name, got %v", devReport.Warnings)
	}

	if err := os.WriteFile(filepath.Join(dir, "staging.sh"), []byte(
		"export INTERNAL_STG_TOKEN=stg_tok_1234567890\nexport STAGING_HOST=https://stg.example.test\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), Options{
		Dir:      dir,
		Profile:  "staging",
		Files:    []string{"staging.sh"},
		SkipHook: true,
	}, store, det); err != nil {
		t.Fatalf("staging Execute: %v", err)
	}

	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatalf("Load contract: %v", err)
	}
	chk, err := contract.Check(context.Background(), dir, c, det)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	for _, issue := range chk.Issues {
		if issue.Severity == "error" {
			t.Fatalf("unexpected contract check error after multi-profile migrate: %+v", issue)
		}
	}
	tok, ok := c.LookupVar("INTERNAL_STG_TOKEN")
	if !ok || !tok.Secret || len(tok.AllowHosts) != 0 || tok.IsRequired() {
		t.Fatalf("INTERNAL_STG_TOKEN = %#v, want optional direct secret", tok)
	}
	host, ok := c.LookupVar("STAGING_HOST")
	if !ok || host.Secret || host.IsRequired() || c.Profiles["staging"].Vars["STAGING_HOST"] != "https://stg.example.test" {
		t.Fatalf("STAGING_HOST = %#v, staging.vars=%#v, want optional plain var with staging default", host, c.Profiles["staging"].Vars)
	}
}

func TestExecuteSkipsRestrictedEnvVarsAndTransitionsDevToProxy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	det := newTestDetector(t)
	store := secretstore.NewMemory()

	// Step 1: Migrate a DB-only .env containing ENV=development and restricted NODE_OPTIONS.
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(
		"DATABASE_URL=postgres://dev:dev@localhost:5432/acme\nENV=development\nNODE_OPTIONS=--max-old-space-size=4096\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Execute(context.Background(), Options{
		Dir:      dir,
		Profile:  "dev",
		SkipHook: true,
	}, store, det)
	if err != nil {
		t.Fatalf("step 1 Execute: %v", err)
	}
	warnedRestricted := false
	for _, w := range report.Warnings {
		if strings.Contains(w, "NODE_OPTIONS") && strings.Contains(w, "restricted") {
			warnedRestricted = true
		}
	}
	if !warnedRestricted {
		t.Fatalf("expected warning skipping NODE_OPTIONS, got %v", report.Warnings)
	}
	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := c.LookupVar("ENV"); !ok || v.Secret || v.Default != "development" {
		t.Fatalf("ENV = %#v (ok=%v), want plain default=development", v, ok)
	}

	// Step 2: Migrate an HTTP API key into the existing DB-only contract. Both
	// secrets coexist cleanly without mutating DATABASE_URL.
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(
		"OPENAI_API_KEY=sk-test-1234567890abcdef1234567890\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), Options{
		Dir:      dir,
		Profile:  "dev",
		SkipHook: true,
	}, store, det); err != nil {
		t.Fatalf("step 2 Execute: %v", err)
	}
	c, err = contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if db, ok := c.LookupVar("DATABASE_URL"); !ok || len(db.AllowHosts) != 0 {
		t.Fatalf("DATABASE_URL after adding HTTP secret = %#v (ok=%v), want direct secret", db, ok)
	}
	if ai, ok := c.LookupVar("OPENAI_API_KEY"); !ok || !reflect.DeepEqual(ai.AllowHosts, []string{"api.openai.com"}) {
		t.Fatalf("OPENAI_API_KEY = %#v (ok=%v), want allow_hosts=[api.openai.com]", ai, ok)
	}
	chk, err := contract.Check(context.Background(), dir, c, det)
	if err != nil {
		t.Fatal(err)
	}
	for _, issue := range chk.Issues {
		if issue.Severity == "error" {
			t.Fatalf("unexpected check error after direct->proxy transition: %+v", issue)
		}
	}
}

func TestExecuteRejectsNonDotEnvFilesWithoutWiping(t *testing.T) {
	t.Parallel()
	det := newTestDetector(t)
	cases := []struct {
		name    string
		relPath string
		content string
		secret  string
	}{
		{
			name:    "yaml file",
			relPath: filepath.Join("config", "secrets.yaml"),
			content: "api_key: sk-yaml-secret-do-not-leak\ndatabase_url: postgres://u:p@localhost/db\n",
			secret:  "sk-yaml-secret-do-not-leak",
		},
		{
			name:    "json file",
			relPath: filepath.Join("config", "secrets.json"),
			content: "{\"OPENAI_API_KEY\": \"sk-json-secret-do-not-leak\"}\n",
			secret:  "sk-json-secret-do-not-leak",
		},
		{
			name:    "toml file with equals syntax",
			relPath: filepath.Join("config", "secrets.toml"),
			content: "[secrets]\nOPENAI_API_KEY = \"sk-toml-secret-do-not-leak\"\n",
			secret:  "sk-toml-secret-do-not-leak",
		},
		{
			name:    "arbitrary extension with no KEY=VALUE assignments",
			relPath: filepath.Join("config", "secrets.conf"),
			content: "# comment\napi_key: sk-conf-secret-do-not-leak\nother_key: value\n",
			secret:  "sk-conf-secret-do-not-leak",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			fullPath := filepath.Join(dir, tc.relPath)
			if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(fullPath, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}

			for _, dryRun := range []bool{true, false} {
				store := secretstore.NewMemory()
				_, err := Execute(context.Background(), Options{
					Dir:      dir,
					Files:    []string{tc.relPath},
					DryRun:   dryRun,
					Wipe:     !dryRun,
					SkipHook: true,
				}, store, det)
				if err == nil {
					t.Fatalf("dryRun=%v: expected error for non-dotenv file %s", dryRun, tc.relPath)
				}
				if !strings.Contains(err.Error(), "unsupported source file") {
					t.Fatalf("dryRun=%v: unexpected error %v", dryRun, err)
				}
				if strings.Contains(err.Error(), tc.secret) {
					t.Fatalf("dryRun=%v: error leaked secret content: %v", dryRun, err)
				}
				// File must still exist with original contents (never wiped).
				got, readErr := os.ReadFile(fullPath)
				if readErr != nil {
					t.Fatalf("dryRun=%v: source file disappeared or unreadable: %v", dryRun, readErr)
				}
				if string(got) != tc.content {
					t.Fatalf("dryRun=%v: source file was modified", dryRun)
				}
				if _, statErr := os.Stat(filepath.Join(dir, contract.Filename)); !os.IsNotExist(statErr) {
					t.Fatalf("dryRun=%v: withhold.toml should not have been created", dryRun)
				}
				if _, statErr := os.Stat(filepath.Join(dir, ".gitignore")); !os.IsNotExist(statErr) {
					t.Fatalf("dryRun=%v: .gitignore should not have been created", dryRun)
				}
			}
		})
	}
}

func TestExecuteAllProfilesPreflightsAllSourcesBeforeMutation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, content := range map[string]string{
		".env":         "API_TOKEN=synthetic-dev-token-0001\n",
		".env.staging": "API_TOKEN=\"unterminated\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := secretstore.NewMemory()
	_, err := ExecuteAllProfiles(context.Background(), Options{
		Dir:       dir,
		Wipe:      true,
		SkipHook:  true,
		StoreName: "vault",
		OpenStore: func(string) (secretstore.Store, error) {
			return store, nil
		},
	}, nil, newTestDetector(t))
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("ExecuteAllProfiles error = %v, want ErrUsage", err)
	}
	if !strings.Contains(err.Error(), ".env.staging") || !strings.Contains(err.Error(), "unclosed double-quoted") {
		t.Fatalf("error = %v", err)
	}
	for _, name := range []string{".env", ".env.staging"} {
		if _, statErr := os.Stat(filepath.Join(dir, name)); statErr != nil {
			t.Fatalf("source file %s was removed: %v", name, statErr)
		}
	}
	for _, name := range []string{contract.Filename, ".gitignore"} {
		if _, statErr := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(statErr) {
			t.Fatalf("%s was created before all-profile preflight (err=%v)", name, statErr)
		}
	}
	keys, listErr := store.List(context.Background(), contract.DefaultProjectName(dir), "dev")
	if listErr != nil || len(keys) != 0 {
		t.Fatalf("store mutated before preflight: keys=%v err=%v", keys, listErr)
	}
}

func TestExecuteAllProfilesDeferredWipePreservesUnsafeSources(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for name, content := range map[string]string{
		".env":         "API_TOKEN=sk_test_dev_value_0001\nDUP_KEY=first\n",
		".env.local":   "DUP_KEY=second\n",
		".env.staging": "API_TOKEN=sk_test_staging_value_0002\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mem := secretstore.NewMemory()
	multi, err := ExecuteAllProfiles(context.Background(), Options{
		Dir:      dir,
		Wipe:     true,
		SkipHook: true,
		OpenStore: func(string) (secretstore.Store, error) {
			return mem, nil
		},
	}, nil, newTestDetector(t))
	if err != nil {
		t.Fatalf("ExecuteAllProfiles: %v", err)
	}
	if !reflect.DeepEqual(multi.RemovedFiles, []string{".env.staging"}) {
		t.Fatalf("RemovedFiles = %v, want only .env.staging", multi.RemovedFiles)
	}
	for _, preserved := range []string{".env", ".env.local"} {
		if _, err := os.Stat(filepath.Join(dir, preserved)); err != nil {
			t.Fatalf("duplicate source %s was removed: %v", preserved, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ".env.staging")); !os.IsNotExist(err) {
		t.Fatalf("safe staging source was not removed (err=%v)", err)
	}
}

func TestExecuteAllProfilesUsesSeparateStorePerName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	contractTOML := "project = \"multi-store\"\n\n" +
		"[profiles.dev]\nstore = \"keychain\"\n\n" +
		"[profiles.prod]\nstore = \"vault\"\nproduction = true\n"
	if err := os.WriteFile(filepath.Join(dir, contract.Filename), []byte(contractTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_TOKEN=sk_test_dev_secret_value_0001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.prod"), []byte("API_TOKEN=sk_test_prod_secret_value_0002\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	stores := map[string]secretstore.Store{
		"keychain": secretstore.NewMemory(),
		"vault":    secretstore.NewMemory(),
	}
	openCalls := make(map[string]int)
	_, err := ExecuteAllProfiles(context.Background(), Options{
		Dir:      dir,
		SkipHook: true,
		OpenStore: func(name string) (secretstore.Store, error) {
			openCalls[name]++
			return stores[name], nil
		},
	}, nil, newTestDetector(t))
	if err != nil {
		t.Fatalf("ExecuteAllProfiles: %v", err)
	}
	if openCalls["keychain"] != 1 || openCalls["vault"] != 1 {
		t.Fatalf("openCalls = %v, want 1 each for keychain and vault", openCalls)
	}
	if got, err := stores["keychain"].Get(context.Background(), secretstore.Ref{Project: "multi-store", Profile: "dev", Key: "API_TOKEN"}); err != nil || got != "sk_test_dev_secret_value_0001" {
		t.Fatalf("keychain dev secret mismatch: err=%v present=%v", err, got != "")
	}
	if got, err := stores["vault"].Get(context.Background(), secretstore.Ref{Project: "multi-store", Profile: "prod", Key: "API_TOKEN"}); err != nil || got != "sk_test_prod_secret_value_0002" {
		t.Fatalf("vault prod secret mismatch: err=%v present=%v", err, got != "")
	}
}

func TestExecuteUpdatesNonDefaultProfilePlainVarOverrides(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	det := newTestDetector(t)
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("API_URL=http://localhost:3000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), Options{Dir: dir, SkipHook: true}, secretstore.NewMemory(), det); err != nil {
		t.Fatalf("initial dev Execute: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.staging"), []byte("API_URL=https://v1.staging.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), Options{Dir: dir, Profile: "staging", Files: []string{".env.staging"}, SkipHook: true}, secretstore.NewMemory(), det); err != nil {
		t.Fatalf("staging v1 Execute: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.staging"), []byte("API_URL=https://v2.staging.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), Options{Dir: dir, Profile: "staging", Files: []string{".env.staging"}, SkipHook: true}, secretstore.NewMemory(), det); err != nil {
		t.Fatalf("staging v2 Execute: %v", err)
	}
	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Profiles["staging"].Vars["API_URL"]; got != "https://v2.staging.example" {
		t.Fatalf("staging API_URL = %q, want updated override", got)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.staging"), []byte("API_URL=http://localhost:3000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), Options{Dir: dir, Profile: "staging", Files: []string{".env.staging"}, SkipHook: true}, secretstore.NewMemory(), det); err != nil {
		t.Fatalf("staging reset Execute: %v", err)
	}
	c, err = contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := c.Profiles["staging"].Vars["API_URL"]; exists {
		t.Fatalf("staging API_URL override still present after matching default: %v", c.Profiles["staging"].Vars)
	}
}

func TestExecuteInfersSiblingAllowHosts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	det := newTestDetector(t)
	dotenv := strings.Join([]string{
		"OPENAI_BASE_URL=https://gateway.acme.dev/v1",
		"OPENAI_API_KEY=sk-test-1234567890abcdef1234567890abcdef",
		"SUPABASE_URL=https://abcd1234.supabase.co",
		"SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.signaturevalue123456",
		"R2_ENDPOINT=https://acct123.r2.cloudflarestorage.com",
		"R2_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
		"R2_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"SENTRY_DSN=https://pub@o123.ingest.us.sentry.io/456",
		"SENTRY_AUTH_TOKEN=sntrys_fake_token_value_1234567890",
		"APP_URL=https://app.acme.dev",
		"APP_SECRET=local_cookie_signing_secret_value_123456",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(dotenv), 0o600); err != nil {
		t.Fatal(err)
	}

	dryRep, err := Execute(context.Background(), Options{Dir: dir, DryRun: true, SkipHook: true}, secretstore.NewMemory(), det)
	if err != nil {
		t.Fatalf("dry-run Execute: %v", err)
	}
	dryByKey := make(map[string]KeyReport, len(dryRep.Keys))
	for _, k := range dryRep.Keys {
		dryByKey[k.Name] = k
	}
	if !reflect.DeepEqual(dryByKey["OPENAI_API_KEY"].AllowHosts, []string{"gateway.acme.dev"}) {
		t.Fatalf("dry-run OPENAI_API_KEY allow_hosts = %v, want [gateway.acme.dev]", dryByKey["OPENAI_API_KEY"].AllowHosts)
	}
	if !reflect.DeepEqual(dryByKey["SUPABASE_SERVICE_ROLE_KEY"].AllowHosts, []string{"abcd1234.supabase.co"}) {
		t.Fatalf("dry-run SUPABASE_SERVICE_ROLE_KEY allow_hosts = %v, want [abcd1234.supabase.co]", dryByKey["SUPABASE_SERVICE_ROLE_KEY"].AllowHosts)
	}
	if !reflect.DeepEqual(dryByKey["R2_ACCESS_KEY_ID"].AllowHosts, []string{"acct123.r2.cloudflarestorage.com"}) ||
		!reflect.DeepEqual(dryByKey["R2_SECRET_ACCESS_KEY"].AllowHosts, []string{"acct123.r2.cloudflarestorage.com"}) {
		t.Fatalf("dry-run R2 allow_hosts = (%v, %v)", dryByKey["R2_ACCESS_KEY_ID"].AllowHosts, dryByKey["R2_SECRET_ACCESS_KEY"].AllowHosts)
	}
	if len(dryByKey["SENTRY_AUTH_TOKEN"].AllowHosts) != 0 {
		t.Fatalf("SENTRY_AUTH_TOKEN unexpectedly inferred from SENTRY_DSN: %v", dryByKey["SENTRY_AUTH_TOKEN"].AllowHosts)
	}
	if len(dryByKey["APP_SECRET"].AllowHosts) != 0 {
		t.Fatalf("APP_SECRET unexpectedly inferred from APP_URL: %v", dryByKey["APP_SECRET"].AllowHosts)
	}

	if _, err := Execute(context.Background(), Options{Dir: dir, SkipHook: true}, secretstore.NewMemory(), det); err != nil {
		t.Fatalf("live Execute: %v", err)
	}
	c, err := contract.Load(filepath.Join(dir, contract.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Secrets["OPENAI_API_KEY"].AllowHosts; !reflect.DeepEqual(got, []string{"gateway.acme.dev"}) {
		t.Fatalf("contract OPENAI_API_KEY allow_hosts = %v, want [gateway.acme.dev]", got)
	}
	if got := c.Secrets["SUPABASE_SERVICE_ROLE_KEY"].AllowHosts; !reflect.DeepEqual(got, []string{"abcd1234.supabase.co"}) {
		t.Fatalf("contract SUPABASE_SERVICE_ROLE_KEY allow_hosts = %v, want [abcd1234.supabase.co]", got)
	}
}

func TestParseDotEnvMetadataAndDuplicateWarnings(t *testing.T) {
	t.Parallel()
	input := strings.Join([]string{
		"FIRST=one",
		"FIRST=two",
		"GOOD=three",
		"MALFORMED LINE",
		"DYNAMIC=$(echo hidden)",
	}, "\n") + "\n"
	parsed, err := ParseDotEnv(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Assignments != 4 || parsed.SkippedLines != 1 {
		t.Fatalf("Assignments=%d SkippedLines=%d, want 4/1", parsed.Assignments, parsed.SkippedLines)
	}
	if !reflect.DeepEqual(parsed.DuplicateKeys, []string{"FIRST"}) {
		t.Fatalf("DuplicateKeys = %v", parsed.DuplicateKeys)
	}
	if len(parsed.Entries) != 3 {
		t.Fatalf("Entries = %#v", parsed.Entries)
	}
	joined := strings.Join(parsed.Warnings, "\n")
	for _, want := range []string{"FIRST", "assigned more than once", "skipped line 4", "DYNAMIC"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("warnings missing %q: %v", want, parsed.Warnings)
		}
	}
	for _, leaked := range []string{"one", "two", "three", "hidden"} {
		if strings.Contains(joined, leaked) {
			t.Fatalf("warnings leaked %q: %v", leaked, parsed.Warnings)
		}
	}
	if reason := WipeBlockReason(parsed, 1); !strings.Contains(reason, "FIRST") {
		t.Fatalf("WipeBlockReason = %q, want duplicate reason", reason)
	}
}

func TestExecuteWipePreservesCrossFileDuplicates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	files := map[string]string{
		".env":       "API_TOKEN=first_token_12345\n",
		".env.local": "API_TOKEN=second_token_67890\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := Execute(context.Background(), Options{
		Dir:      dir,
		Files:    []string{".env", ".env.local"},
		Wipe:     true,
		SkipHook: true,
	}, secretstore.NewMemory(), newTestDetector(t))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(report.RemovedFiles) != 0 {
		t.Fatalf("RemovedFiles = %v, want none for cross-file duplicate", report.RemovedFiles)
	}
	for name := range files {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("source %s was removed: %v", name, err)
		}
		if reason, ok := report.unsafeWipe[name]; !ok || !strings.Contains(reason, "multiple source files") {
			t.Fatalf("unsafeWipe[%s] = %q (ok=%v)", name, reason, ok)
		}
	}
	joined := strings.Join(report.Warnings, "\n")
	if !strings.Contains(joined, `variable "API_TOKEN" is assigned in multiple source files`) {
		t.Fatalf("missing cross-file duplicate warning: %v", report.Warnings)
	}
	if strings.Contains(joined, "first_token_12345") || strings.Contains(joined, "second_token_67890") {
		t.Fatalf("warnings leaked token values: %v", report.Warnings)
	}
}

func TestExecuteRejectsNULStringSecretBeforeMutation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := filepath.Join(dir, ".env")
	if err := os.WriteFile(src, []byte("API_TOKEN=nul-never-echo\x00tail\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := secretstore.NewMemory()
	_, err := Execute(context.Background(), Options{
		Dir:       dir,
		Files:     []string{".env"},
		Wipe:      true,
		SkipHook:  true,
		StoreName: "vault",
	}, store, newTestDetector(t))
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("Execute NUL error = %v, want ErrUsage", err)
	}
	for _, want := range []string{"API_TOKEN", "NUL (0x00)", "--type file"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error missing %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "nul-never-echo") {
		t.Fatalf("error leaked value: %v", err)
	}
	if _, statErr := os.Stat(src); statErr != nil {
		t.Fatalf("source file was removed: %v", statErr)
	}
	for _, path := range []string{filepath.Join(dir, contract.Filename), filepath.Join(dir, ".gitignore")} {
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("%s was created before NUL rejection (err=%v)", filepath.Base(path), statErr)
		}
	}
	if _, getErr := store.Get(context.Background(), secretstore.Ref{Project: contract.DefaultProjectName(dir), Profile: "dev", Key: "API_TOKEN"}); !errors.Is(getErr, secretstore.ErrNotFound) {
		t.Fatalf("NUL secret should not be stored; err=%v", getErr)
	}
}

func TestExecuteWipePreservesEmptyAndMalformedFiles(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		file    string
		content string
		wantKey string
	}{
		{
			name:    "empty file",
			file:    "empty.env",
			content: "",
		},
		{
			name:    "comments only",
			file:    "comments-only.env",
			content: "# only comments\n# API_KEY=not-set\n",
		},
		{
			name:    "malformed with one valid key",
			file:    "malformed.env",
			content: "NOT_AN_ASSIGNMENT\n123_BAD=nope\nVALID_API_KEY=valid_tok_synthetic_012345\n",
			wantKey: "VALID_API_KEY",
		},
		{
			name:    "duplicate assignments",
			file:    "duplicate.env",
			content: "VALID_API_KEY=valid_tok_synthetic_012345\nVALID_API_KEY=valid_tok_synthetic_678901\n",
			wantKey: "VALID_API_KEY",
		},
		{
			name:    "empty secret value",
			file:    "empty-secret.env",
			content: "VALID_API_KEY=\n",
			wantKey: "VALID_API_KEY",
		},
	}

	det := newTestDetector(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src := filepath.Join(dir, tc.file)
			if err := os.WriteFile(src, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			rep, err := Execute(context.Background(), Options{
				Dir:      dir,
				Files:    []string{tc.file},
				Wipe:     true,
				SkipHook: true,
			}, secretstore.NewMemory(), det)
			if err != nil {
				t.Fatalf("Execute(%s): %v", tc.file, err)
			}
			if len(rep.RemovedFiles) != 0 {
				t.Fatalf("RemovedFiles = %v, want empty (file must not be wiped)", rep.RemovedFiles)
			}
			if _, statErr := os.Stat(src); statErr != nil {
				t.Fatalf("source file %s was deleted despite being empty/malformed: %v", tc.file, statErr)
			}
			foundWarning := false
			for _, w := range rep.Warnings {
				if strings.Contains(w, "skipped --wipe for "+tc.file) {
					foundWarning = true
					break
				}
			}
			if !foundWarning {
				t.Fatalf("expected skipped --wipe warning for %s, got %v", tc.file, rep.Warnings)
			}
			if tc.wantKey != "" {
				foundKey := false
				for _, k := range rep.Keys {
					if k.Name == tc.wantKey {
						foundKey = true
						break
					}
				}
				if !foundKey {
					t.Fatalf("expected valid key %s to still be imported, got %+v", tc.wantKey, rep.Keys)
				}
			}
		})
	}
}

func TestExecutePreservesWipeOnInvalidPlainURLAndRoutesSharedSecrets(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	existing := `schema = 1
project = "migrate-edge-demo"

[vars]
APP_URL = { type = "url", default = "https://good.example.com" }

[secrets]
SHARED_TOKEN = { shared = true }
LOCAL_SECRET = {}
`
	if err := os.WriteFile(filepath.Join(dir, contract.Filename), []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, ".env")
	content := "APP_URL=not-a-valid-url\nSHARED_TOKEN=shared-val-123456\nLOCAL_SECRET=local-val-123456\n"
	if err := os.WriteFile(src, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	mem := secretstore.NewMemory()
	rep, err := Execute(context.Background(), Options{
		Dir:      dir,
		Files:    []string{".env"},
		Wipe:     true,
		SkipHook: true,
	}, mem, newTestDetector(t))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(rep.RemovedFiles) != 0 {
		t.Fatalf("RemovedFiles = %v, want empty because APP_URL was not persisted", rep.RemovedFiles)
	}
	if _, statErr := os.Stat(src); statErr != nil {
		t.Fatalf(".env was deleted despite invalid APP_URL: %v", statErr)
	}
	gotShared, err := mem.Get(context.Background(), secretstore.Ref{Project: "_shared", Profile: "default", Key: "SHARED_TOKEN"})
	if err != nil || gotShared != "shared-val-123456" {
		t.Fatalf("shared secret not stored in _shared/default: val=%q err=%v", gotShared, err)
	}
	if _, err := mem.Get(context.Background(), secretstore.Ref{Project: "migrate-edge-demo", Profile: "dev", Key: "SHARED_TOKEN"}); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("shared secret was also written to project profile: err=%v", err)
	}
	gotLocal, err := mem.Get(context.Background(), secretstore.Ref{Project: "migrate-edge-demo", Profile: "dev", Key: "LOCAL_SECRET"})
	if err != nil || gotLocal != "local-val-123456" {
		t.Fatalf("local secret not stored in project profile: val=%q err=%v", gotLocal, err)
	}
}
