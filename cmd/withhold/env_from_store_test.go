package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/secretstore/localvault"
)

func TestSetupFromStoreAmbiguousProfilesFailsClosed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state := t.TempDir()
	contractPath := writeContract(t, dir, `schema = 1
project = "multi-setup-err"

[profiles.dev]
fake = true

[profiles.staging]
store = "vault"

[profiles.qa]
store = "vault"

[secrets.API_TOKEN]
`)
	before, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runBinaryInDir(t, dir, vaultTestEnv(nil), "", "setup", "--from-store", "keychain", "--dir", state)
	if code != 2 || strings.TrimSpace(stderr) == "" {
		t.Fatalf("ambiguous setup --from-store: code=%d stderr=%q", code, stderr)
	}
	after, err := os.ReadFile(contractPath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("failed setup modified withhold.toml: err=%v before=%q after=%q", err, before, after)
	}
	if _, err := os.Stat(filepath.Join(state, "vault.enc")); !os.IsNotExist(err) {
		t.Fatalf("failed setup created destination vault: %v", err)
	}
}

func TestEnvSetupFromStoreFlagValidationAndCompletion(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `schema = 1
project = "from-store-flags"

[profiles.dev]
store = "vault"

[secrets.API_TOKEN]
description = "API token"
`)

	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "empty --from-store",
			args:    []string{"setup", "--from-store=", "--dir", state},
			wantErr: "--from-store requires a store name",
		},
		{
			name:    "invalid --from-store",
			args:    []string{"setup", "--from-store", "bogus", "--store", "vault", "--dir", state},
			wantErr: `unknown secret store "bogus"`,
		},
		{
			name:    "--from-store with --from",
			args:    []string{"setup", "--from-store", "keychain", "--from", "a.env", "--dir", state},
			wantErr: "--from-store cannot be combined with --from",
		},
		{
			name:    "--from-store with --wipe",
			args:    []string{"setup", "--from-store", "keychain", "--wipe", "--dir", state},
			wantErr: "--from-store cannot be combined with --wipe",
		},
		{
			name:    "--all-profiles without --from-store",
			args:    []string{"setup", "--all-profiles", "--dir", state},
			wantErr: "--all-profiles requires --from-store",
		},
		{
			name:    "--shared without --from-store",
			args:    []string{"setup", "--shared", "--dir", state},
			wantErr: "--shared requires --from-store",
		},
		{
			name:    "--all-profiles with --shared",
			args:    []string{"setup", "--from-store", "keychain", "--all-profiles", "--shared", "--dir", state},
			wantErr: "--all-profiles and --shared cannot be combined",
		},
		{
			name:    "--all-profiles with -p",
			args:    []string{"setup", "--from-store", "keychain", "--all-profiles", "-p", "dev", "--dir", state},
			wantErr: "--all-profiles and --profile cannot be combined",
		},
		{
			name:    "--shared with -p",
			args:    []string{"setup", "--from-store", "keychain", "--shared", "-p", "dev", "--dir", state},
			wantErr: "--shared and --profile cannot be combined",
		},
		{
			name:    "--shared with --trust",
			args:    []string{"setup", "--from-store", "keychain", "--shared", "--trust", "--dir", state},
			wantErr: "--trust cannot be used with --shared",
		},
		{
			name:    "same source and destination store",
			args:    []string{"setup", "-p", "dev", "--from-store", "vault", "--store", "vault", "--dir", state},
			wantErr: `source and destination stores are both "vault"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "", tc.args...)
			if code != 2 || !strings.Contains(stderr, tc.wantErr) {
				t.Fatalf("%s: code=%d stderr=%q (want %q)", tc.name, code, stderr, tc.wantErr)
			}
		})
	}

	// Source open/list failure MUST exit 2 and happen before destination vault.enc is created.
	t.Run("unavailable source exits 2 and creates no destination vault", func(t *testing.T) {
		freshState := t.TempDir()
		_, stderr, code := runBinaryInDir(t, repo, vaultTestEnv(nil), "",
			"setup", "-p", "dev", "--from-store", "openbao", "--store", "vault", "--dir", freshState)
		if code != 2 || !strings.Contains(stderr, "openbao requires an address") {
			t.Fatalf("unavailable openbao source: code=%d stderr=%q", code, stderr)
		}
		if _, err := os.Stat(filepath.Join(freshState, "vault.enc")); !os.IsNotExist(err) {
			t.Fatalf("vault.enc should not be created when openbao source fails to open")
		}

		badOpEnv := vaultTestEnv(map[string]string{"WITHHOLD_1PASSWORD_BIN": "/nonexistent/withhold-op-binary"})
		_, stderr, code = runBinaryInDir(t, repo, badOpEnv, "",
			"setup", "-p", "dev", "--from-store", "1password", "--store", "vault", "--dir", freshState)
		if code != 2 {
			t.Fatalf("unavailable 1password source exit code = %d, want 2 (stderr=%q)", code, stderr)
		}
		if _, err := os.Stat(filepath.Join(freshState, "vault.enc")); !os.IsNotExist(err) {
			t.Fatalf("vault.enc should not be created when 1password source fails to list")
		}

		// Nonexistent source vault.enc fails cleanly with exit 2 without prompting for passphrase.
		_, stderr, code = runBinaryInDir(t, repo, map[string]string{}, "",
			"setup", "-p", "dev", "--from-store", "vault", "--store", "1password", "--dir", freshState)
		if code != 2 || !strings.Contains(stderr, "does not exist") || strings.Contains(stderr, "passphrase") {
			t.Fatalf("missing source vault.enc: code=%d stderr=%q", code, stderr)
		}
		_, stderr, code = runBinaryInDir(t, t.TempDir(), map[string]string{}, "",
			"setup", "--shared", "--from-store", "vault", "--store", "1password", "--dir", freshState)
		if code != 2 || !strings.Contains(stderr, "does not exist") || strings.Contains(stderr, "passphrase") {
			t.Fatalf("missing source vault.enc (--shared): code=%d stderr=%q", code, stderr)
		}
	})

	// Completion offers store names for --from-store.
	var out, diag bytes.Buffer
	if code := dispatch([]string{"_complete", "setup", "--from-store", ""}, &out, &diag, os.Stdin, mapGetenv(nil)); code != 0 {
		t.Fatalf("completion failed: code=%d stderr=%q", code, diag.String())
	}
	got := strings.Fields(out.String())
	for _, want := range []string{"keychain", "vault", "1password", "openbao"} {
		if !slices.Contains(got, want) {
			t.Fatalf("--from-store completion missing %q in %v", want, got)
		}
	}
}

func TestEnvSetupFromStoreEndToEnd(t *testing.T) {
	t.Parallel()
	_, baseEnv := setupFakeOp(t)
	baseEnv = vaultTestEnv(baseEnv)
	work := t.TempDir()

	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `schema = 1
project = "copy-demo"

[profiles.dev]
store = "vault"

[profiles.agent]
extends = "dev"
proxy_only = true

[profiles.staging]
extends = "dev"
store = "vault"

[secrets.API_TOKEN]
description = "Primary API token"

[secrets.OPTIONAL_TOKEN]
description = "Optional token"
required = false

[secrets.STAGING_ONLY]
description = "Staging-specific token"
required = false

[secrets.OPENAI_API_KEY]
allow_hosts = ["api.openai.com"]
shared = true

[secrets.TLS_TEXT]
type = "file"
filename = "cert.pem"
required = false

[secrets.TLS_BIN]
type = "file"
filename = "client.p12"
required = false
`)

	const (
		devAPI       = "dev-api-secret-value-111"
		devOptional  = "dev-optional-secret-222"
		stagingOnly  = "staging-only-secret-333"
		sharedOpenAI = "sk-proj-shared-copy-444"
		pemText      = "-----BEGIN CERTIFICATE-----\nCOPYTESTCERTDATA\n-----END CERTIFICATE-----\n"
	)
	binBytes := []byte{0x30, 0x82, 0x00, 0x09, 0xff, 0x00, 0xfe, 0x10, 0x20, 0x30}

	// Seed source store (1password) across dev, staging, and _shared/default.
	seed := func(val string, args ...string) {
		t.Helper()
		stdout, stderr, code := runBinaryInDir(t, repo, baseEnv, val+"\n", args...)
		if code != 0 {
			t.Fatalf("seed %v: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
	}
	seed(devAPI, "set", "API_TOKEN", "-p", "dev", "--store", "1password", "--dir", state)
	seed(devOptional, "set", "OPTIONAL_TOKEN", "-p", "dev", "--store", "1password", "--dir", state)
	seed(stagingOnly, "set", "STAGING_ONLY", "-p", "staging", "--store", "1password", "--dir", state)
	seed(sharedOpenAI, "set", "OPENAI_API_KEY", "--shared", "--store", "1password", "--dir", state)

	pemFile := filepath.Join(work, "cert.pem")
	writeTestFile(t, pemFile, pemText)
	if _, stderr, code := runBinaryInDir(t, repo, baseEnv, "", "set", "TLS_TEXT", "-p", "dev", "--from-file", pemFile, "--store", "1password", "--dir", state); code != 0 {
		t.Fatalf("seed TLS_TEXT: code=%d stderr=%q", code, stderr)
	}
	binFile := filepath.Join(work, "client.p12")
	if err := os.WriteFile(binFile, binBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runBinaryInDir(t, repo, baseEnv, "", "set", "TLS_BIN", "-p", "dev", "--from-file", binFile, "--store", "1password", "--dir", state); code != 0 {
		t.Fatalf("seed TLS_BIN: code=%d stderr=%q", code, stderr)
	}

	openVault := func(t *testing.T, stDir string) *localvault.Vault {
		t.Helper()
		v, err := localvault.Open(localvault.Options{
			Path:       filepath.Join(stDir, "vault.enc"),
			Passphrase: []byte(vaultTestPassphrase),
		})
		if err != nil {
			t.Fatalf("open vault: %v", err)
		}
		return v
	}

	t.Run("all-profiles copies required optional binary file and preserves extends", func(t *testing.T) {
		stdout, stderr, code := runBinaryInDir(t, repo, baseEnv, "",
			"setup", "--from-store", "1password", "--store", "vault", "--all-profiles", "--trust", "--dir", state)
		if code != 0 {
			t.Fatalf("all-profiles copy: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		combined := stdout + stderr
		for _, secret := range []string{devAPI, devOptional, stagingOnly, sharedOpenAI, "COPYTESTCERTDATA"} {
			if strings.Contains(combined, secret) {
				t.Fatalf("from-store output leaked %q:\n%s", secret, combined)
			}
		}
		if !strings.Contains(stdout, "Copied 6 secret(s) across 2 profile(s) for copy-demo from 1password to vault (0 skipped already set, 0 missing in source).") {
			t.Fatalf("unexpected summary:\n%s", stdout)
		}
		if !strings.Contains(stdout, "Approved trust for copy-demo.") {
			t.Fatalf("expected --trust approval:\n%s", stdout)
		}

		ctx := context.Background()
		v := openVault(t, state)
		// Verify dev received required, optional, UTF-8 file, and binary .p12 file.
		if got, err := v.Get(ctx, secretstore.Ref{Project: "copy-demo", Profile: "dev", Key: "API_TOKEN"}); err != nil || got != devAPI {
			t.Fatalf("dev/API_TOKEN mismatch (%v)", err)
		}
		if got, err := v.Get(ctx, secretstore.Ref{Project: "copy-demo", Profile: "dev", Key: "OPTIONAL_TOKEN"}); err != nil || got != devOptional {
			t.Fatalf("dev/OPTIONAL_TOKEN mismatch (%v)", err)
		}
		if got, err := v.Get(ctx, secretstore.Ref{Project: "copy-demo", Profile: "dev", Key: "TLS_TEXT"}); err != nil || got != pemText {
			t.Fatalf("dev/TLS_TEXT mismatch (%v)", err)
		}
		rawBin, err := v.Get(ctx, secretstore.Ref{Project: "copy-demo", Profile: "dev", Key: "TLS_BIN"})
		if err != nil {
			t.Fatalf("dev/TLS_BIN get: %v", err)
		}
		decodedBin, isBin, decErr := decodeFileSecret(rawBin)
		if decErr != nil || !isBin || !bytes.Equal(decodedBin, binBytes) {
			t.Fatalf("dev/TLS_BIN decoded mismatch: isBin=%v err=%v", isBin, decErr)
		}
		// Verify staging received STAGING_ONLY and did NOT duplicate inherited dev/API_TOKEN.
		if got, err := v.Get(ctx, secretstore.Ref{Project: "copy-demo", Profile: "staging", Key: "STAGING_ONLY"}); err != nil || got != stagingOnly {
			t.Fatalf("staging/STAGING_ONLY mismatch (%v)", err)
		}
		if _, err := v.Get(ctx, secretstore.Ref{Project: "copy-demo", Profile: "staging", Key: "API_TOKEN"}); err != secretstore.ErrNotFound {
			t.Fatalf("staging/API_TOKEN must NOT duplicate inherited dev key, got err=%v", err)
		}
		// Verify shared secret copied once.
		if got, err := v.Get(ctx, secretstore.Ref{Project: "_shared", Profile: "default", Key: "OPENAI_API_KEY"}); err != nil || got != sharedOpenAI {
			t.Fatalf("_shared/default/OPENAI_API_KEY mismatch (%v)", err)
		}
	})

	t.Run("non-destructive skip vs --all overwrite preserves source", func(t *testing.T) {
		const rotatedDevAPI = "dev-api-secret-rotated-999"
		seed(rotatedDevAPI, "set", "API_TOKEN", "-p", "dev", "--store", "1password", "--dir", state)

		// Without --all, existing destination keys are skipped.
		stdout, stderr, code := runBinaryInDir(t, repo, baseEnv, "",
			"setup", "-p", "dev", "--from-store", "1password", "--store", "vault", "--dir", state)
		if code != 0 {
			t.Fatalf("skip existing: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "Copied 0 secret(s) for copy-demo/dev from 1password to vault (5 skipped already set, 0 missing in source).") {
			t.Fatalf("unexpected skip summary:\n%s", stdout)
		}
		v := openVault(t, state)
		if got, err := v.Get(context.Background(), secretstore.Ref{Project: "copy-demo", Profile: "dev", Key: "API_TOKEN"}); err != nil || got != devAPI {
			t.Fatalf("expected original value preserved without --all (%v)", err)
		}

		// With --all, destination keys are overwritten.
		stdout, stderr, code = runBinaryInDir(t, repo, baseEnv, "",
			"setup", "-p", "dev", "--from-store", "1password", "--store", "vault", "--all", "--dir", state)
		if code != 0 {
			t.Fatalf("overwrite --all: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "Copied 5 secret(s) for copy-demo/dev from 1password to vault (0 skipped already set, 0 missing in source).") {
			t.Fatalf("unexpected overwrite summary:\n%s", stdout)
		}
		v = openVault(t, state)
		if got, err := v.Get(context.Background(), secretstore.Ref{Project: "copy-demo", Profile: "dev", Key: "API_TOKEN"}); err != nil || got != rotatedDevAPI {
			t.Fatalf("expected rotated value after --all (%v)", err)
		}

		// Source (1password) must still retain its key untouched.
		inspectOut, stderr, code := runBinaryInDir(t, repo, baseEnv, "", "status", "API_TOKEN", "-p", "dev", "--store", "1password", "--dir", state)
		if code != 0 || !strings.Contains(inspectOut, "Source: stored (dev)") {
			t.Fatalf("source key should remain untouched: code=%d out=%q err=%q", code, inspectOut, stderr)
		}
	})

	t.Run("mixed per-profile stores under --all-profiles without --store", func(t *testing.T) {
		mixedRepo := t.TempDir()
		mixedState := t.TempDir()
		writeContract(t, mixedRepo, `schema = 1
project = "copy-demo"

[profiles.dev]
store = "vault"

[profiles.staging]
store = "1password"

[secrets.API_TOKEN]
description = "API token"

[secrets.OPENAI_API_KEY]
allow_hosts = ["api.openai.com"]
shared = true
`)
		writeTestFile(t, filepath.Join(mixedState, "config.toml"), "schema = 1\n\n[stores]\ndefault = \"1password\"\n")
		// Omit --store: dev targets vault (differs from 1password), staging and _shared target 1password (skipped).
		stdout, stderr, code := runBinaryInDir(t, mixedRepo, baseEnv, "",
			"setup", "--from-store", "1password", "--all-profiles", "--dir", mixedState)
		if code != 0 {
			t.Fatalf("mixed stores copy: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "Copied 1 secret(s) across 1 profile(s)") ||
			!strings.Contains(stdout, "Skipped profile(s) already targeting 1password: staging.") ||
			!strings.Contains(stdout, "Skipped shared secrets (_shared/default) already targeting 1password.") {
			t.Fatalf("unexpected mixed-store summary:\n%s", stdout)
		}

		// When ALL target profiles already use source store, fail closed with exit 2.
		allSameRepo := t.TempDir()
		writeContract(t, allSameRepo, `schema = 1
project = "copy-demo"

[profiles.dev]
store = "1password"

[secrets.API_TOKEN]
description = "API token"
`)
		_, stderr, code = runBinaryInDir(t, allSameRepo, baseEnv, "",
			"setup", "--from-store", "1password", "--all-profiles", "--dir", mixedState)
		if code != 2 || !strings.Contains(stderr, `no target profile has a destination store different from "1password"`) {
			t.Fatalf("all-same-store fail closed: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("standalone --shared copy without withhold.toml", func(t *testing.T) {
		empty := t.TempDir()
		sharedState := t.TempDir()
		stdout, stderr, code := runBinaryInDir(t, empty, baseEnv, "",
			"setup", "--from-store", "1password", "--store", "vault", "--shared", "--dir", sharedState)
		if code != 0 {
			t.Fatalf("shared copy: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, sharedOpenAI) {
			t.Fatalf("shared copy leaked secret")
		}
		if !strings.Contains(stdout, "Copied 1 shared secret(s) from 1password to vault (0 skipped already set).") {
			t.Fatalf("unexpected shared copy summary:\n%s", stdout)
		}
		v := openVault(t, sharedState)
		if got, err := v.Get(context.Background(), secretstore.Ref{Project: "_shared", Profile: "default", Key: "OPENAI_API_KEY"}); err != nil || got != sharedOpenAI {
			t.Fatalf("vault shared secret mismatch (%v)", err)
		}
	})

	t.Run("proxy_only single-profile skips non-HTTP shared secrets and reports partial failure", func(t *testing.T) {
		proxyRepo := t.TempDir()
		proxyState := t.TempDir()
		writeContract(t, proxyRepo, `schema = 1
project = "copy-demo"

[profiles.agent]
store = "vault"
proxy_only = true

[secrets.OPENAI_API_KEY]
allow_hosts = ["api.openai.com"]
shared = true

[secrets.SHARED_NON_HTTP]
shared = true
required = false
`)
		if _, sErr, c := runBinaryInDir(t, proxyRepo, baseEnv, "shared-non-http-value-555\n", "set", "SHARED_NON_HTTP", "--shared", "--store", "1password", "--dir", proxyState); c != 0 {
			t.Fatalf("seed SHARED_NON_HTTP: code=%d stderr=%q", c, sErr)
		}
		stdout, stderr, code := runBinaryInDir(t, proxyRepo, baseEnv, "",
			"setup", "-p", "agent", "--from-store", "1password", "--store", "vault", "--dir", proxyState)
		if code != 0 {
			t.Fatalf("proxy_only single-profile copy: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		v := openVault(t, proxyState)
		if got, err := v.Get(context.Background(), secretstore.Ref{Project: "_shared", Profile: "default", Key: "OPENAI_API_KEY"}); err != nil || got != sharedOpenAI {
			t.Fatalf("expected HTTP shared key copied (%v)", err)
		}
		if _, err := v.Get(context.Background(), secretstore.Ref{Project: "_shared", Profile: "default", Key: "SHARED_NON_HTTP"}); err != secretstore.ErrNotFound {
			t.Fatalf("non-HTTP shared key must NOT be copied for proxy_only profile, got err=%v", err)
		}

		// Partial failure: 1 good secret copies + 1 invalid URL fails validation -> exit 2 + reports partial copy count.
		partialRepo := t.TempDir()
		partialState := t.TempDir()
		writeContract(t, partialRepo, `schema = 1
project = "partial-copy"

[profiles.dev]
store = "vault"

[secrets.AAA_GOOD]
description = "Good token"

[secrets.ZZZ_BAD_URL]
type = "url"
description = "URL secret"
`)
		if _, sErr, c := runBinaryInDir(t, partialRepo, baseEnv, "good-token-val-777\n", "set", "AAA_GOOD", "-p", "dev", "--store", "1password", "--dir", partialState); c != 0 {
			t.Fatalf("seed AAA_GOOD: code=%d stderr=%q", c, sErr)
		}
		// Store a non-URL value into 1password by temporarily declaring it as string.
		tmpRepo := t.TempDir()
		writeContract(t, tmpRepo, `schema = 1
project = "partial-copy"

[profiles.dev]
store = "1password"

[secrets.ZZZ_BAD_URL]
`)
		if _, sErr, c := runBinaryInDir(t, tmpRepo, baseEnv, "not-a-url\n", "set", "ZZZ_BAD_URL", "-p", "dev", "--store", "1password", "--dir", partialState); c != 0 {
			t.Fatalf("seed bad url: code=%d stderr=%q", c, sErr)
		}
		_, stderr, code = runBinaryInDir(t, partialRepo, baseEnv, "",
			"setup", "-p", "dev", "--from-store", "1password", "--store", "vault", "--dir", partialState)
		if code != 2 || !strings.Contains(stderr, "copied 1 secret(s) before 1 failure(s)") {
			t.Fatalf("partial failure: code=%d stderr=%q", code, stderr)
		}
	})
}

func TestFromStoreReportMissingRequiredFollowUps(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	r := &fromStoreProjectRun{
		out:             &out,
		diagnostics:     &diag,
		plan:            &fromStorePlan{contract: &contract.Contract{Project: "copy-demo"}, singleProfileTarget: "dev", singleProfileDestStore: "openbao"},
		srcRaw:          secretstore.NewMemory(),
		copiedCount:     2,
		skippedExisting: 1,
		missingRequired: []missingRequiredSecret{
			{key: "API_TOKEN", profile: "dev", store: "openbao"},
			{key: "SHARED_TOKEN", store: "openbao", shared: true},
		},
	}
	if code := r.report(); code != 1 {
		t.Fatalf("report missing required code = %d, want 1; out=%q diag=%q", code, out.String(), diag.String())
	}
	for _, want := range []string{
		"2 required secret(s) are missing from both source and destination",
		"withhold set API_TOKEN -p dev --store openbao",
		"withhold set SHARED_TOKEN --shared --store openbao",
	} {
		if !strings.Contains(diag.String(), want) {
			t.Fatalf("follow-up diagnostics missing %q: %q", want, diag.String())
		}
	}

	out.Reset()
	diag.Reset()
	r.missingRequired = nil
	if code := r.report(); code != 0 || !strings.Contains(out.String(), "Copied 2 secret(s)") {
		t.Fatalf("report without missing required: code=%d out=%q diag=%q", code, out.String(), diag.String())
	}

	out.Reset()
	diag.Reset()
	repo := t.TempDir()
	state := t.TempDir()
	contractPath := writeContract(t, repo, `schema = 1
project = "copy-demo"

[profiles.dev]
store = "openbao"
`)
	loaded, err := contract.Load(contractPath)
	if err != nil {
		t.Fatalf("load contract: %v", err)
	}
	r.plan.contractPath = contractPath
	r.plan.contract = loaded
	r.stateDir = state
	r.o.trust = true
	r.getenv = noEnv
	r.missingRequired = []missingRequiredSecret{{key: "API_TOKEN", profile: "dev", store: "openbao"}}
	if code := r.report(); code != 1 {
		t.Fatalf("report with --trust and missing required code = %d, want 1; out=%q diag=%q", code, out.String(), diag.String())
	}
	if !strings.Contains(out.String(), "Approved trust for copy-demo.") {
		t.Fatalf("report with --trust did not approve trust: out=%q diag=%q", out.String(), diag.String())
	}
	if !strings.Contains(diag.String(), "withhold set API_TOKEN -p dev --store openbao") {
		t.Fatalf("report with --trust lost missing required follow-up: diag=%q", diag.String())
	}
}

func TestBulkWritesBatchOnePasswordCalls(t *testing.T) {
	t.Parallel()
	_, baseEnv := setupFakeOp(t)
	baseEnv = vaultTestEnv(baseEnv)
	opLog := baseEnv["FAKE_OP_LOG"]

	resetOpLog := func(t *testing.T) {
		t.Helper()
		if err := os.WriteFile(opLog, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	countOpCalls := func(t *testing.T) []string {
		t.Helper()
		raw, err := os.ReadFile(opLog)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if strings.TrimSpace(line) != "" {
				lines = append(lines, line)
			}
		}
		return lines
	}

	t.Run("env setup --from batches profile and shared writes", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		writeContract(t, repo, `schema = 1
project = "batch-from"

[profiles.dev]
store = "1password"

[secrets.KEY_1]
[secrets.KEY_2]
[secrets.KEY_3]
[secrets.KEY_4]
[secrets.SHARED_A]
shared = true
[secrets.SHARED_B]
shared = true
`)
		handoff := filepath.Join(t.TempDir(), "handoff.env")
		writeTestFile(t, handoff, "KEY_1=val-1\nKEY_2=val-2\nKEY_3=val-3\nKEY_4=val-4\nSHARED_A=s-a\nSHARED_B=s-b\n")

		resetOpLog(t)
		stdout, stderr, code := runBinaryInDir(t, repo, baseEnv, "",
			"setup", "-p", "dev", "--from", handoff, "--trust", "--dir", state)
		if code != 0 {
			t.Fatalf("env setup --from: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		// 1 list shared + 2 calls (get+create) for profile + 2 calls (get+create) for shared = 5 total.
		calls := countOpCalls(t)
		if len(calls) != 5 {
			t.Fatalf("env setup --from made %d op calls, want 5:\n%s", len(calls), strings.Join(calls, "\n"))
		}
	})

	t.Run("env setup --from-store batches destination writes", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		writeContract(t, repo, `schema = 1
project = "batch-copy"

[profiles.dev]
store = "1password"

[secrets.KEY_1]
[secrets.KEY_2]
[secrets.KEY_3]
[secrets.KEY_4]
`)
		v, err := localvault.Open(localvault.Options{
			Path:       filepath.Join(state, "vault.enc"),
			Passphrase: []byte(vaultTestPassphrase),
			KDF:        vaultKDF,
		})
		if err != nil {
			t.Fatalf("open vault: %v", err)
		}
		for _, k := range []string{"KEY_1", "KEY_2", "KEY_3", "KEY_4"} {
			if err := v.Set(context.Background(), secretstore.Ref{Project: "batch-copy", Profile: "dev", Key: k}, "val-"+k); err != nil {
				t.Fatalf("seed vault %s: %v", k, err)
			}
		}

		resetOpLog(t)
		stdout, stderr, code := runBinaryInDir(t, repo, baseEnv, "",
			"setup", "-p", "dev", "--from-store", "vault", "--store", "1password", "--dir", state)
		if code != 0 {
			t.Fatalf("env setup --from-store: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		// 1 dest list + 2 calls (get+create) for 4 keys = 3 total.
		calls := countOpCalls(t)
		if len(calls) != 3 {
			t.Fatalf("env setup --from-store made %d op calls, want 3:\n%s", len(calls), strings.Join(calls, "\n"))
		}
	})

	t.Run("migrate batches secret writes into one profile write", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		writeTestFile(t, filepath.Join(repo, ".env"), strings.Join([]string{
			"STRIPE_SECRET_KEY=sk_test_000000000000000000000001",
			"OPENAI_API_KEY=sk-proj-synthetic-batch-test-token-1234567890",
			"GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz",
			"DATABASE_URL=postgres://user:syntheticpass@localhost:5432/app",
		}, "\n")+"\n")

		resetOpLog(t)
		stdout, stderr, code := runBinaryInDir(t, repo, baseEnv, "",
			"init", "--yes", "--project", "batch-mig", "-p", "dev", "--store", "1password", "--no-hook", "--dir", state)
		if code != 0 {
			t.Fatalf("migrate: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		// 2 calls (get+create) for all 4 migrated secrets.
		calls := countOpCalls(t)
		if len(calls) != 2 {
			t.Fatalf("migrate made %d op calls, want 2:\n%s", len(calls), strings.Join(calls, "\n"))
		}
	})

	t.Run("mcp rescue batches server secret writes", func(t *testing.T) {
		repo := t.TempDir()
		state := t.TempDir()
		mcpCfg := filepath.Join(repo, "mcp.json")
		writeTestFile(t, mcpCfg, `{
  "mcpServers": {
    "batch-srv": {
      "command": "node",
      "args": ["server.js"],
      "env": {
        "GITHUB_TOKEN": "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
        "OPENAI_API_KEY": "sk-proj-synthetic-mcp-batch-token-1234567890",
        "STRIPE_SECRET_KEY": "sk_test_000000000000000000000002"
      }
    }
  }
}`)

		resetOpLog(t)
		stdout, stderr, code := runBinaryInDir(t, repo, baseEnv, "",
			"mcp", "rescue", "--store", "1password", "--dir", state, mcpCfg)
		if code != 0 {
			t.Fatalf("mcp rescue: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		// 2 calls (get+create) for all 3 secrets on the server.
		calls := countOpCalls(t)
		if len(calls) != 2 {
			t.Fatalf("mcp rescue made %d op calls, want 2:\n%s", len(calls), strings.Join(calls, "\n"))
		}
	})
}

func TestSetupFromStoreInheritedRequiredSecrets(t *testing.T) {
	t.Parallel()
	// Use fake 1password as source and local vault as destination so the test
	// runs fully offline without OS keychain access.
	_, opEnv := setupFakeOp(t)
	baseEnv := vaultTestEnv(opEnv)

	repo := t.TempDir()
	state := t.TempDir()
	writeContract(t, repo, `project = "inherit-copy-demo"

[profiles.dev]
store = "1password"

[profiles.staging]
extends = "dev"
store = "vault"

[secrets]
SHARED_PARENT_KEY = {}
STAGING_ONLY_KEY = {}
`)

	// Seed parent key on dev in 1password, and STAGING_ONLY_KEY on staging in 1password.
	if _, stderr, code := runBinaryInDir(t, repo, baseEnv, "parent-secret-value-123\n",
		"set", "SHARED_PARENT_KEY", "-p", "dev", "--store", "1password", "--dir", state); code != 0 {
		t.Fatalf("seed dev parent key: code=%d stderr=%q", code, stderr)
	}
	if _, stderr, code := runBinaryInDir(t, repo, baseEnv, "staging-secret-value-123\n",
		"set", "STAGING_ONLY_KEY", "-p", "staging", "--store", "1password", "--dir", state); code != 0 {
		t.Fatalf("seed staging key: code=%d stderr=%q", code, stderr)
	}

	// Direction 1: copying only staging to vault (with --store vault overriding ancestor lookup too)
	// must report SHARED_PARENT_KEY missing when vault has neither staging nor dev copy.
	stdout, stderr, code := runBinaryInDir(t, repo, baseEnv, "",
		"setup", "-p", "staging", "--from-store", "1password", "--store", "vault", "--dir", state)
	if code != 1 || !strings.Contains(stdout+stderr, "SHARED_PARENT_KEY") {
		t.Fatalf("single-profile copy with uncopied ancestor: code=%d want 1; stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Direction 2: once dev has SHARED_PARENT_KEY in vault, copying staging to vault must exit 0.
	if _, stderr, code := runBinaryInDir(t, repo, baseEnv, "parent-secret-value-123\n",
		"set", "SHARED_PARENT_KEY", "-p", "dev", "--store", "vault", "--dir", state); code != 0 {
		t.Fatalf("seed dev key in vault: code=%d stderr=%q", code, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, repo, baseEnv, "",
		"setup", "-p", "staging", "--from-store", "1password", "--store", "vault", "--dir", state)
	if code != 0 {
		t.Fatalf("single-profile copy when destination ancestor satisfies required key: code=%d want 0; stdout=%q stderr=%q", code, stdout, stderr)
	}
}
