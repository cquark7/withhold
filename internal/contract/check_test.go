package contract

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/detector"
)

func newTestDetector(t *testing.T) *detector.Detector {
	t.Helper()
	det, err := detector.NewInspection("")
	if err != nil {
		t.Fatal(err)
	}
	return det
}

const (
	testAWSKey   = "AKIA4X7Q2W3K7MNDZBXP"
	testDBSecret = "psql://dbuser:SyntheticPass12345@db.internal:5432/app"
)

func TestCheckWarningsAndPublicPrefix(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("PRIVATE"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte("PRIVATE"), 0600); err != nil {
		t.Fatal(err)
	}
	c := validContract()
	report, err := Check(context.Background(), dir, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !report.OK || report.Project != "orders-api" || len(report.Issues) != 1 {
		t.Fatalf("unexpected report: %#v", report)
	}
	issue := report.Issues[0]
	if issue.Severity != "warning" || issue.Code != "stray-dotenv" || issue.Target != ".env" {
		t.Fatalf("unexpected stray issue: %#v", issue)
	}

	c = validContract()
	c.SetVar("NEXT_PUBLIC_API_KEY", Var{Secret: true, Fake: "wh_fake"})
	report, err = Check(context.Background(), t.TempDir(), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.OK {
		t.Fatal("secret with public prefix reported OK")
	}
	found := false
	for _, issue := range report.Issues {
		if issue.Code == "public-prefix-secret" && issue.Severity == "error" && issue.Target == "NEXT_PUBLIC_API_KEY" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing public-prefix-secret issue: %#v", report.Issues)
	}

	// A non-secret public variable is allowed.
	c = validContract()
	c.SetVar("VITE_PUBLIC_MODE", Var{Secret: false, Fake: "wh_fake"})
	report, err = Check(context.Background(), t.TempDir(), c, nil)
	if err != nil || !report.OK {
		t.Fatalf("non-secret public variable rejected: %#v, %v", report, err)
	}
}

func TestCheckLiveKeysNeverEchoValues(t *testing.T) {
	t.Parallel()
	c := validContract()
	updateVar(c, "API_KEY", func(v *Var) { v.Fake = "sk_live_PRIVATE_LIVE_VALUE" })
	dev := c.Profiles["dev"]
	dev.Vars = map[string]string{"OPTIONAL_FLAG": "sk_live_PRIVATE_DEFAULT_VALUE"}
	c.Profiles["dev"] = dev
	report, err := Check(context.Background(), t.TempDir(), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.OK {
		t.Fatal("live keys reported OK")
	}
	count := 0
	for _, issue := range report.Issues {
		if issue.Code == "live-key-in-contract" && issue.Severity == "error" {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("live key issues = %d, want 2: %#v", count, report.Issues)
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "PRIVATE_LIVE_VALUE") || strings.Contains(string(data), "PRIVATE_DEFAULT_VALUE") {
		t.Fatalf("report echoed a live value: %s", data)
	}
	for _, issue := range report.Issues {
		if strings.Contains(issue.Message, "PRIVATE") {
			t.Fatalf("issue message echoed a value: %#v", issue)
		}
	}
}

func TestCheckDetectorRealSecretsAndSyntheticMarkers(t *testing.T) {
	t.Parallel()
	det := newTestDetector(t)
	ctx := context.Background()
	for _, probe := range []string{testDBSecret, "wh_fake:" + testAWSKey} {
		findings, err := det.Inspect(ctx, "PROBE="+probe)
		if err != nil {
			t.Fatal(err)
		}
		secretFound := false
		for _, finding := range findings {
			if finding.Kind == "secret" {
				secretFound = true
			}
		}
		if !secretFound {
			t.Fatalf("fixture not detected as a secret by the test detector")
		}
	}

	// Valid contracts with synthetic test values pass with a real detector.
	if report, err := Check(ctx, t.TempDir(), validContract(), det); err != nil || !report.OK {
		t.Fatalf("synthetic contract failed check: %#v, %v", report, err)
	}

	c := validContract()
	c.SetVar("DATABASE_URL", Var{Type: "url", Fake: testDBSecret})
	c.SetVar("MARKER_TEST", Var{Fake: "wh_fake:" + testAWSKey})
	c.SetVar("MARKER_DEFAULT", Var{Fake: "wh_fake"})
	dev := c.Profiles["dev"]
	dev.Vars = map[string]string{"MARKER_DEFAULT": "wh_fake:" + testAWSKey}
	c.Profiles["dev"] = dev
	report, err := Check(ctx, t.TempDir(), c, det)
	if err != nil {
		t.Fatal(err)
	}
	if report.OK {
		t.Fatal("contract containing real secrets reported OK")
	}
	targets := map[string]int{}
	for _, issue := range report.Issues {
		if issue.Code == "real-secret-in-contract" && issue.Severity == "error" {
			targets[issue.Target]++
		}
	}
	if targets["DATABASE_URL"] != 1 {
		t.Fatalf("DATABASE_URL real-secret issue missing: %#v", report.Issues)
	}
	if targets["MARKER_DEFAULT"] != 1 {
		t.Fatalf("MARKER_DEFAULT real-secret issue missing: %#v", report.Issues)
	}
	if targets["MARKER_TEST"] != 0 {
		t.Fatalf("synthetic-marked test value flagged: %#v", report.Issues)
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, secretPart := range []string{"SyntheticPass12345", testAWSKey} {
		if strings.Contains(string(data), secretPart) {
			t.Fatalf("report echoed a secret value")
		}
	}

	// Enum values are screened like defaults so live keys or real secrets inside
	// values = [...] cannot hide in the committed contract.
	c = validContract()
	c.SetVar("MODE_ENUM", Var{
		Type:   "enum",
		Values: []string{"safe", testAWSKey},
		Fake:   "safe",
	})
	report, err = Check(ctx, t.TempDir(), c, det)
	if err != nil {
		t.Fatal(err)
	}
	if report.OK {
		t.Fatal("real secret inside enum values reported OK")
	}
	found := false
	for _, issue := range report.Issues {
		if issue.Code == "real-secret-in-contract" && issue.Severity == "error" && issue.Target == "MODE_ENUM" && strings.Contains(issue.Message, "enum value") {
			found = true
		}
		if strings.Contains(issue.Message, testAWSKey) || strings.Contains(issue.Target, testAWSKey) {
			t.Fatalf("enum issue echoed secret: %#v", issue)
		}
	}
	if !found {
		t.Fatalf("enum value real-secret issue missing: %#v", report.Issues)
	}
}

func TestCheckErrorsAndCancellation(t *testing.T) {
	t.Parallel()
	if _, err := Check(context.Background(), t.TempDir(), nil, nil); err == nil {
		t.Fatal("nil contract accepted")
	}
	c := validContract()
	c.Schema = 2
	if _, err := Check(context.Background(), t.TempDir(), c, nil); err == nil {
		t.Fatal("invalid contract accepted by Check")
	}
	if _, err := Check(context.Background(), filepath.Join(t.TempDir(), "missing"), validContract(), nil); err == nil {
		t.Fatal("missing workspace directory accepted")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	det := newTestDetector(t)
	if _, err := Check(ctx, t.TempDir(), validContract(), det); err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled check error = %v", err)
	}
}

func TestBuildStatusValueFreeAndDeterministic(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{".env", ".env.local", ".env.example"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("PRIVATE"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := validContract()
	status := BuildStatus(dir, c, "test")
	if status.Project != "orders-api" || status.Profile != "test" {
		t.Fatalf("status metadata mismatch: %#v", status)
	}
	wantProfiles := []string{"agent-dev", "dev", "test"}
	if !reflect.DeepEqual(status.Profiles, wantProfiles) {
		t.Fatalf("profiles = %#v, want %#v", status.Profiles, wantProfiles)
	}
	wantVars := []string{"API_KEY", "API_URL", "APP_STAGE", "OPTIONAL_FLAG"}
	if len(status.Vars) != len(wantVars) {
		t.Fatalf("vars = %#v", status.Vars)
	}
	for i, name := range wantVars {
		if status.Vars[i].Name != name {
			t.Fatalf("var %d = %q, want %q", i, status.Vars[i].Name, name)
		}
	}
	if !status.Vars[0].Secret || !status.Vars[0].Required || status.Vars[0].Type != "" || !status.Vars[0].HasFake || len(status.Vars[0].AllowHosts) != 3 {
		t.Fatalf("unexpected API_KEY status: %#v", status.Vars[0])
	}
	if status.Vars[1].Type != "url" || status.Vars[2].Type != "enum" {
		t.Fatalf("unexpected type status: %#v", status.Vars)
	}
	if wantStray := []string{".env", ".env.local"}; !reflect.DeepEqual(status.StrayDotEnv, wantStray) {
		t.Fatalf("stray = %#v, want %#v", status.StrayDotEnv, wantStray)
	}
	data, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{
		"sk_test_wh_fake_0000000000000000",
		"https://example.test/api",
		"https://dev.example.test/api",
		"PRIVATE",
	} {
		if strings.Contains(string(data), private) {
			t.Fatalf("status echoed private contract data")
		}
	}
	status2 := BuildStatus(dir, c, "test")
	if !reflect.DeepEqual(status, status2) {
		t.Fatal("BuildStatus output is not deterministic")
	}

	empty := BuildStatus(dir, nil, "dev")
	if empty.Project != "" || empty.Profile != "dev" || len(empty.Profiles) != 0 ||
		len(empty.Vars) != 0 || len(empty.StrayDotEnv) != 0 {
		t.Fatalf("nil contract status = %#v", empty)
	}
	if empty.Profiles == nil || empty.Vars == nil || empty.StrayDotEnv == nil {
		t.Fatal("status slices are nil")
	}
}

func TestCheckAndTemplateRejectURLUserinfo(t *testing.T) {
	t.Parallel()
	c := validContract()
	c.SetVar("SERVICE_URL", Var{
		Description: "Service URL",
		Secret:      false,
		Type:        "url",
		Default:     "https://alice:s3cr3t@localhost/v1",
	})
	report, err := Check(context.Background(), t.TempDir(), c, newTestDetector(t))
	if err != nil {
		t.Fatalf("Check error: %v", err)
	}
	if report.OK {
		t.Fatalf("expected URL userinfo in default to fail Check: %+v", report)
	}
	found := false
	for _, issue := range report.Issues {
		if issue.Target == "SERVICE_URL" && issue.Code == "real-secret-in-contract" {
			found = true
			if strings.Contains(issue.Message, "s3cr3t") {
				t.Fatalf("Check echoed password: %s", issue.Message)
			}
		}
	}
	if !found {
		t.Fatalf("missing real-secret-in-contract issue for SERVICE_URL: %+v", report.Issues)
	}

	vars, warnings, err := BuildTemplateVars(context.Background(), []TemplateEntry{
		{Key: "SERVICE_URL", Value: "https://alice:s3cr3t@localhost/v1"},
	}, newTestDetector(t))
	if err != nil {
		t.Fatalf("BuildTemplateVars error: %v", err)
	}
	v := vars["SERVICE_URL"]
	if !v.Secret || v.Default != "" {
		t.Fatalf("SERVICE_URL should be marked secret with empty default: %+v", v)
	}
	if len(warnings) == 0 {
		t.Fatal("expected warning when discarding URL userinfo from template")
	}
}

func TestCheckSigV4IncompletePairWarning(t *testing.T) {
	t.Parallel()
	halfPair := &Contract{
		Schema:  1,
		Project: "demo",
		Secrets: map[string]Secret{
			"AWS_ACCESS_KEY_ID":     {},
			"AWS_SECRET_ACCESS_KEY": {AllowHosts: []string{"*.s3.us-east-1.amazonaws.com"}},
		},
	}
	halfPair.EnsureBuiltInProfiles()
	rep, err := Check(context.Background(), t.TempDir(), halfPair, nil)
	if err != nil {
		t.Fatalf("Check half pair: %v", err)
	}
	if !rep.OK {
		t.Fatalf("half-pair warning should not fail non-strict Check: %+v", rep)
	}
	found := false
	for _, issue := range rep.Issues {
		if issue.Severity == "warning" && issue.Code == "sigv4-incomplete-pair" && issue.Target == "AWS_SECRET_ACCESS_KEY" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected sigv4-incomplete-pair warning, got: %+v", rep.Issues)
	}

	fullPair := &Contract{
		Schema:  1,
		Project: "demo",
		Secrets: map[string]Secret{
			"R2_ACCESS_KEY_ID":     {AllowHosts: []string{"acct.r2.cloudflarestorage.com"}},
			"R2_SECRET_ACCESS_KEY": {AllowHosts: []string{"acct.r2.cloudflarestorage.com"}},
		},
	}
	fullPair.EnsureBuiltInProfiles()
	repFull, err := Check(context.Background(), t.TempDir(), fullPair, nil)
	if err != nil {
		t.Fatalf("Check full pair: %v", err)
	}
	for _, issue := range repFull.Issues {
		if issue.Code == "sigv4-incomplete-pair" {
			t.Fatalf("unexpected sigv4-incomplete-pair warning on complete pair: %+v", issue)
		}
	}
}

func TestCheckAndStatusDetectNestedMonorepoDotEnv(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustWrite := func(rel string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("SECRET=synthetic\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("apps/web/.env.local")
	mustWrite("services/api/sub/.env")
	mustWrite("apps/web/.env.example")
	mustWrite("node_modules/pkg/.env")
	mustWrite(".git/.env")
	mustWrite("testdata/.env")
	mustWrite("too/deep/level/four/.env")
	if err := os.Symlink(filepath.Join(dir, "apps", "web", ".env.local"), filepath.Join(dir, "apps", ".env")); err != nil {
		t.Fatal(err)
	}

	c := validContract()
	rep, err := Check(context.Background(), dir, c, nil)
	if err != nil {
		t.Fatalf("Check monorepo: %v", err)
	}
	gotTargets := make([]string, 0)
	for _, issue := range rep.Issues {
		if issue.Code == "stray-dotenv" {
			gotTargets = append(gotTargets, issue.Target)
		}
	}
	want := []string{"apps/web/.env.local", "services/api/sub/.env"}
	if !reflect.DeepEqual(gotTargets, want) {
		t.Fatalf("Check stray targets = %v, want %v", gotTargets, want)
	}

	status := BuildStatus(dir, c, "")
	if !reflect.DeepEqual(status.StrayDotEnv, want) {
		t.Fatalf("BuildStatus StrayDotEnv = %v, want %v", status.StrayDotEnv, want)
	}
}
