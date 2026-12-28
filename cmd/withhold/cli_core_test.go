package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestInit(t *testing.T) {
	t.Parallel()
	t.Run("default and overwrite protection", func(t *testing.T) {
		dir := t.TempDir()
		stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "init")
		if code != 0 || !strings.Contains(stdout, "Created") || !strings.Contains(stdout, "withhold check") || !strings.Contains(stdout, "withhold run -p test") {
			t.Fatalf("init: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		contractPath := filepath.Join(dir, "withhold.toml")
		data, err := os.ReadFile(contractPath)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for _, want := range []string{"project = ", "withhold run -p test", "withhold setup"} {
			if !strings.Contains(text, want) {
				t.Fatalf("starter missing %q:\n%s", want, text)
			}
		}
		writeTestFile(t, contractPath, "# sentinel\n")
		_, stderr, code = runBinaryInDir(t, dir, nil, "", "init")
		if code != 1 || !strings.Contains(stderr, "already exists") || !strings.Contains(stderr, "--force") {
			t.Fatalf("second init: code=%d stderr=%q", code, stderr)
		}
		unchanged, err := os.ReadFile(contractPath)
		if err != nil || string(unchanged) != "# sentinel\n" {
			t.Fatalf("existing contract changed: %q err=%v", unchanged, err)
		}
		stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "init", "--force")
		if code != 0 || !strings.Contains(stdout, "Created") {
			t.Fatalf("init --force: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		data, err = os.ReadFile(contractPath)
		if err != nil || !strings.Contains(string(data), "project = ") {
			t.Fatalf("force did not overwrite: %v %q", err, data)
		}
	})

	t.Run("from template seeds vars safely", func(t *testing.T) {
		dir := t.TempDir()
		writeTestFile(t, filepath.Join(dir, ".env.example"), "# Auth token for API\nAPI_TOKEN=super-secret-example-value-42\n# Public app URL\nexport APP_URL=http://localhost:3000\nPORT=3000\nOPTIONAL_FLAG=\n")
		stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "init", "--template", ".env.example", "--project", "demo-app")
		if code != 0 {
			t.Fatalf("init --template .env.example: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, "super-secret-example-value-42") {
			t.Fatalf("init output echoed secret value: %q %q", stdout, stderr)
		}
		data, err := os.ReadFile(filepath.Join(dir, "withhold.toml"))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for _, want := range []string{
			`project = "demo-app"`,
			"[secrets]\nAPI_TOKEN = {}",
			"[vars]",
			`APP_URL = "http://localhost:3000"`,
			`PORT = "3000"`,
			`OPTIONAL_FLAG = { required = false }`,
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("starter missing %q:\n%s", want, text)
			}
		}
		if strings.Contains(text, "description = ") || strings.Contains(text, "Auth token for API") || strings.Contains(text, "Public app URL") {
			t.Fatalf("starter scraped comments into descriptions:\n%s", text)
		}
		if strings.Contains(text, "super-secret-example-value-42") {
			t.Fatalf("starter leaked secret value:\n%s", text)
		}
		if strings.Contains(text, "secret = true") {
			t.Fatalf("starter used legacy secret field:\n%s", text)
		}
	})

	t.Run("auto-seeds from .env.example on fresh init", func(t *testing.T) {
		dir := t.TempDir()
		writeTestFile(t, filepath.Join(dir, ".env.example"), "# Auth token for API\nAPI_TOKEN=super-secret-example-value-42\nPORT=3000\n")
		stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "init", "--project", "auto-demo")
		if code != 0 {
			t.Fatalf("auto-seed init: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "seeded 2 var(s) from .env.example") {
			t.Fatalf("expected auto-seed message in stdout:\n%s", stdout)
		}
		if strings.Contains(stdout, "Tip: found .env.example") {
			t.Fatalf("auto-seed init should not emit obsolete tip:\n%s", stdout)
		}
		if strings.Contains(stdout+stderr, "super-secret-example-value-42") {
			t.Fatalf("auto-seed init echoed secret value: %q %q", stdout, stderr)
		}
		data, err := os.ReadFile(filepath.Join(dir, "withhold.toml"))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for _, want := range []string{`project = "auto-demo"`, "[secrets]\nAPI_TOKEN = {}", `PORT = "3000"`} {
			if !strings.Contains(text, want) {
				t.Fatalf("auto-seeded contract missing %q:\n%s", want, text)
			}
		}
		if strings.Contains(text, "description = ") {
			t.Fatalf("auto-seeded contract scraped comments into descriptions:\n%s", text)
		}
		if strings.Contains(text, "super-secret-example-value-42") {
			t.Fatalf("auto-seeded contract leaked secret value:\n%s", text)
		}

		// Adding a profile later with --add without --template must not re-import removed vars from .env.example.
		writeTestFile(t, filepath.Join(dir, ".env.example"), "API_TOKEN=\nPORT=3000\nUNWANTED_EXTRA=1\n")
		stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "init", "--add", "--profiles", "staging")
		if code != 0 {
			t.Fatalf("init --add --profiles staging: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		updated, err := os.ReadFile(filepath.Join(dir, "withhold.toml"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(updated), "UNWANTED_EXTRA") {
			t.Fatalf("init --add without --template unexpectedly imported .env.example vars:\n%s", updated)
		}
		if !strings.Contains(string(updated), "[profiles.staging]") {
			t.Fatalf("init --add did not add staging profile:\n%s", updated)
		}

		// A corrupt/binary auto-detected template warns instead of failing fresh init.
		badDir := t.TempDir()
		writeTestFile(t, filepath.Join(badDir, ".env.example"), "BAD=\x00binary")
		stdout, stderr, code = runBinaryInDir(t, badDir, nil, "", "init")
		if code != 0 || !strings.Contains(stdout, "Created") || !strings.Contains(stderr, "Warning: skipped .env.example") {
			t.Fatalf("corrupt auto-template init: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("missing template and invalid usage", func(t *testing.T) {
		dir := t.TempDir()
		_, stderr, code := runBinaryInDir(t, dir, nil, "", "init", "--template", ".env.example")
		if code != 1 || !strings.Contains(stderr, ".env.example") {
			t.Fatalf("missing .env.example: code=%d stderr=%q", code, stderr)
		}
		if _, err := os.Stat(filepath.Join(dir, "withhold.toml")); !os.IsNotExist(err) {
			t.Fatalf("contract created despite missing .env.example: %v", err)
		}
		_, stderr, code = runBinaryInDir(t, dir, nil, "", "init", "--add", "--force")
		if code != 2 {
			t.Fatalf("--add --force: code=%d stderr=%q", code, stderr)
		}
		_, stderr, code = runBinaryInDir(t, dir, nil, "", "init", "--profiles", "INVALID")
		if code != 2 {
			t.Fatalf("invalid profiles: code=%d stderr=%q", code, stderr)
		}
		_, stderr, code = runBinaryInDir(t, dir, nil, "", "init", "--no-import", "one", "two")
		if code != 2 {
			t.Fatalf("extra positional with --no-import: code=%d stderr=%q", code, stderr)
		}
		_, stderr, code = runBinaryInDir(t, dir, nil, "", "init", "--no-import", filepath.Join(dir, "missing"))
		if code != 2 || !strings.Contains(stderr, "cannot be combined with dotenv import flags or file arguments") {
			t.Fatalf("positional with --no-import: code=%d stderr=%q", code, stderr)
		}
		file := filepath.Join(dir, "plain.txt")
		writeTestFile(t, file, "x")
		_, stderr, code = runBinaryInDir(t, dir, nil, "", "init", "--no-import", file)
		if code != 2 || !strings.Contains(stderr, "cannot be combined with dotenv import flags or file arguments") {
			t.Fatalf("file positional with --no-import: code=%d stderr=%q", code, stderr)
		}
	})
}

const coreContract = `schema = 1
project = "core-demo"

[profiles.test]
fake = true

[profiles.dev]
store = "keychain"

[secrets.API_TOKEN]
description = "API token used for upstream requests"
fake = "wh_fake_token"

[vars.APP_URL]
description = "Public app URL"
required = false
type = "url"
fake = "https://example.test"

[vars.DEBUG]
fake = "wh_fake_debug"
`

func TestEnvStatusAndCheck(t *testing.T) {
	t.Parallel()
	t.Run("status text and json are value-free", func(t *testing.T) {
		dir := t.TempDir()
		writeContract(t, dir, coreContract)
		writeTestFile(t, filepath.Join(dir, ".env"), "ENV_SECRET=super-secret-dotenv-value\n")
		stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "status")
		if code != 0 {
			t.Fatalf("status: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		for _, want := range []string{
			"Project: core-demo",
			"Config: ",
			"withhold.toml",
			"dev (store=keychain)",
			"test (fake)",
			"API_TOKEN  secret  required  string  fake=yes",
			"APP_URL    plain   optional  url     fake=yes",
			"DEBUG      plain   required  string  fake=yes",
			"API token used for upstream requests",
			"Public app URL",
			".env",
		} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("status missing %q:\n%s", want, stdout)
			}
		}
		for _, leak := range []string{"wh_fake_token", "https://example.test", "super-secret-dotenv-value"} {
			if strings.Contains(stdout+stderr, leak) {
				t.Fatalf("status leaked %q: %q %q", leak, stdout, stderr)
			}
		}
		stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "status", "--json")
		if code != 0 {
			t.Fatalf("status --json: code=%d stderr=%q", code, stderr)
		}
		var report struct {
			Schema   int      `json:"schema"`
			Project  string   `json:"project"`
			Profiles []string `json:"profiles"`
			Vars     []struct {
				Name     string `json:"name"`
				Secret   bool   `json:"secret"`
				Required bool   `json:"required"`
				Type     string `json:"type"`
				HasFake  bool   `json:"has_fake"`
			} `json:"vars"`
			StrayDotEnv []string `json:"stray_dotenv"`
		}
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("status json: %s (%v)", stdout, err)
		}
		if report.Schema != 1 || report.Project != "core-demo" || len(report.Profiles) != 2 || report.Profiles[0] != "dev" || report.Profiles[1] != "test" || len(report.Vars) != 3 || report.Vars[0].Name != "API_TOKEN" || !report.Vars[0].Secret || !report.Vars[0].Required || !report.Vars[0].HasFake || len(report.StrayDotEnv) != 1 || report.StrayDotEnv[0] != ".env" {
			t.Fatalf("unexpected status payload: %+v", report)
		}
		if strings.Contains(stdout, "wh_fake_token") || strings.Contains(stdout, "super-secret-dotenv-value") {
			t.Fatalf("status json leaked values: %s", stdout)
		}
	})

	t.Run("status reports trust and git hook state", func(t *testing.T) {
		dir := initGitRepo(t)
		state := t.TempDir()
		writeContract(t, dir, coreContract)

		// Initially untrusted and hook not installed.
		stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "status", "--dir", state)
		if code != 0 {
			t.Fatalf("status initial: code=%d stderr=%q", code, stderr)
		}
		for _, want := range []string{
			"Trust: untrusted (run 'withhold trust' before live runs)",
			"Git hook: not installed (run 'withhold hook install')",
		} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("initial status missing %q:\n%s", want, stdout)
			}
		}
		jsonOut, stderr, code := runBinaryInDir(t, dir, nil, "", "status", "--dir", state, "--json")
		if code != 0 {
			t.Fatalf("status initial --json: code=%d stderr=%q", code, stderr)
		}
		var report envStatusReport
		if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
			t.Fatalf("decode status json: %v\n%s", err, jsonOut)
		}
		if report.Schema != 1 || report.Trust != "untrusted" || report.GitHook != "not_installed" {
			t.Fatalf("initial json schema=%d trust=%q git_hook=%q, want 1/untrusted/not_installed", report.Schema, report.Trust, report.GitHook)
		}

		// Approve trust and install hook.
		if _, stderr, code := runBinaryInDir(t, dir, nil, "", "trust", "--dir", state); code != 0 {
			t.Fatalf("trust: code=%d stderr=%q", code, stderr)
		}
		if _, stderr, code := runBinaryInDir(t, dir, nil, "", "hook", "install"); code != 0 {
			t.Fatalf("hook install: code=%d stderr=%q", code, stderr)
		}
		stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "status", "--dir", state)
		if code != 0 {
			t.Fatalf("status trusted+hook: code=%d stderr=%q", code, stderr)
		}
		for _, want := range []string{"Trust: trusted\n", "Git hook: installed\n"} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("trusted status missing %q:\n%s", want, stdout)
			}
		}

		// Edit a security-sensitive field and verify Trust reports changed with inline diff.
		writeContract(t, dir, coreContract+"\n[secrets.EXTRA_KEY]\n")
		stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "status", "--dir", state)
		if code != 0 || !strings.Contains(stdout, "Trust: changed") || !strings.Contains(stdout, "+ secret EXTRA_KEY") {
			t.Fatalf("changed status: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		jsonOut, stderr, code = runBinaryInDir(t, dir, nil, "", "status", "--dir", state, "--json")
		if code != 0 {
			t.Fatalf("changed status --json: code=%d stderr=%q", code, stderr)
		}
		if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
			t.Fatalf("decode changed json: %v", err)
		}
		if report.Trust != "changed" || report.GitHook != "installed" || len(report.TrustChanges) == 0 {
			t.Fatalf("changed json trust=%q git_hook=%q trust_changes=%v, want changed/installed/non-empty", report.Trust, report.GitHook, report.TrustChanges)
		}
	})

	t.Run("status profile and usage failures", func(t *testing.T) {
		dir := t.TempDir()
		writeContract(t, dir, coreContract)
		stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "status", "--profile", "test")
		if code != 0 || !strings.Contains(stdout, "Profile: test") {
			t.Fatalf("status profile: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		_, stderr, code = runBinaryInDir(t, dir, nil, "", "status", "--profile", "missing")
		if code != 2 || !strings.Contains(stderr, "missing") || !strings.Contains(stderr, "dev, test") {
			t.Fatalf("unknown profile: code=%d stderr=%q", code, stderr)
		}
		// Dropped top-level env and migrate commands fail closed with exit 2.
		for _, dropped := range [][]string{{"env"}, {"env", "status"}, {"migrate"}} {
			_, stderr, code = runBinaryInDir(t, dir, nil, "", dropped...)
			if code != 2 || !strings.Contains(stderr, "unknown command") {
				t.Fatalf("dropped %v: code=%d stderr=%q", dropped, code, stderr)
			}
		}
		_, stderr, code = runBinaryInDir(t, dir, nil, "", "status", "API_TOKEN", "extra")
		if code != 2 {
			t.Fatalf("status extra: code=%d stderr=%q", code, stderr)
		}
		empty := t.TempDir()
		if err := os.Mkdir(filepath.Join(empty, ".git"), 0700); err != nil {
			t.Fatal(err)
		}
		_, stderr, code = runBinaryInDir(t, empty, nil, "", "status")
		if code != 2 || !strings.Contains(stderr, "no withhold.toml") {
			t.Fatalf("missing contract status: code=%d stderr=%q", code, stderr)
		}
		_, stderr, code = runBinaryInDir(t, empty, nil, "", "check")
		if code != 2 || !strings.Contains(stderr, "no withhold.toml") {
			t.Fatalf("missing contract check: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("check clean and stray warning", func(t *testing.T) {
		cleanDir := t.TempDir()
		writeContract(t, cleanDir, coreContract)
		stdout, stderr, code := runBinaryInDir(t, cleanDir, nil, "", "check")
		if code != 0 || !strings.Contains(stdout, "OK: core-demo (0 errors, 0 warnings)") || strings.Contains(stdout+stderr, "wh_fake") {
			t.Fatalf("clean check: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		stdout, stderr, code = runBinaryInDir(t, cleanDir, nil, "", "check", "--json")
		if code != 0 {
			t.Fatalf("clean check json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		var report struct {
			Schema  int    `json:"schema"`
			OK      bool   `json:"ok"`
			Project string `json:"project"`
		}
		if err := json.Unmarshal([]byte(stdout), &report); err != nil || report.Schema != 1 || !report.OK || report.Project != "core-demo" {
			t.Fatalf("clean check json payload: %s (%v)", stdout, err)
		}

		strayDir := t.TempDir()
		writeContract(t, strayDir, coreContract)
		writeTestFile(t, filepath.Join(strayDir, ".env.local"), "STRAY_SECRET=do-not-echo-this-value\n")
		stdout, stderr, code = runBinaryInDir(t, strayDir, nil, "", "check")
		if code != 0 || !strings.Contains(stdout, "[WARN] stray-dotenv (.env.local):") || !strings.Contains(stdout, "OK: core-demo (0 errors, 1 warning)") {
			t.Fatalf("stray check: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, "do-not-echo-this-value") {
			t.Fatalf("stray check leaked value: %q %q", stdout, stderr)
		}
	})

	t.Run("check live key and public prefix secret fail", func(t *testing.T) {
		dir := t.TempDir()
		writeContract(t, dir, `schema = 1
project = "bad-demo"

[profiles.test]
fake = true

[secrets.LIVE_KEY]
fake = "sk_live_abc123def456"

[secrets.NEXT_PUBLIC_API_KEY]
fake = "wh_fake_public"
`)
		stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "check")
		if code != 1 || !strings.Contains(stdout, "[ERROR] live-key-in-contract (LIVE_KEY)") || !strings.Contains(stdout, "[ERROR] public-prefix-secret (NEXT_PUBLIC_API_KEY)") || !strings.Contains(stdout, "FAIL: bad-demo (3 errors, 0 warnings)") {
			t.Fatalf("bad check: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, "sk_live_abc123def456") || strings.Contains(stdout+stderr, "wh_fake_public") {
			t.Fatalf("bad check leaked values: %q %q", stdout, stderr)
		}
		stdout, _, code = runBinaryInDir(t, dir, nil, "", "check", "--json")
		if code != 1 {
			t.Fatalf("bad check json: code=%d stdout=%q", code, stdout)
		}
		var report struct {
			OK     bool `json:"ok"`
			Issues []struct {
				Severity string `json:"severity"`
				Code     string `json:"code"`
			} `json:"issues"`
		}
		if err := json.Unmarshal([]byte(stdout), &report); err != nil || report.OK {
			t.Fatalf("bad check json payload: %s (%v)", stdout, err)
		}
		codes := map[string]bool{}
		for _, issue := range report.Issues {
			codes[issue.Code] = true
		}
		if !codes["live-key-in-contract"] || !codes["public-prefix-secret"] {
			t.Fatalf("missing expected issue codes: %+v", report.Issues)
		}
	})
}

const coreRunContract = `schema = 1
project = "run-demo"

[profiles.test]
fake = true

[profiles.dev]
store = "keychain"

[secrets.API_TOKEN]
fake = "wh_fake_token"

[vars.APP_URL]
type = "url"
fake = "https://example.test"
`

func TestRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeContract(t, dir, coreRunContract)
	helper := currentTestBinary(t)
	envCommand := []string{helper, "-test.run=^TestHelperProcessEnv$"}
	argsCommand := []string{helper, "-test.run=^TestHelperProcessArgs$"}

	t.Run("clean room env and pass-env", func(t *testing.T) {
		t.Parallel()
		state := t.TempDir()
		parent := map[string]string{
			"WITHHOLD_DIR":   state,
			"OPENAI_API_KEY": "sk-parent-should-not-leak",
			"PASS_ME":        "parent-pass-value",
			"NOT_PASSED":     "parent-hidden-value",
		}
		runArgs := func(args ...string) (string, string, int) {
			return runBinaryInDir(t, dir, parent, "", append(append([]string{"run"}, args...), envCommand...)...)
		}
		stdout, stderr, code := runArgs("-p", "test", "--")
		if code != 0 || stderr != "" {
			t.Fatalf("run env: code=%d stderr=%q", code, stderr)
		}
		child := parseEnvLines(t, stdout)
		for key, want := range map[string]string{
			"API_TOKEN":         "wh_fake_token",
			"APP_URL":           "https://example.test",
			"WITHHOLD_PROFILE":  "test",
			"WITHHOLD_MODE":     "fake",
			"WITHHOLD_RESTRICT": "fake",
		} {
			if got := child[key]; got != want {
				t.Fatalf("child env %s=%q, want %q; env=%v", key, got, want, child)
			}
		}
		if _, ok := child["WITHHOLD_STAGE"]; ok {
			t.Fatalf("WITHHOLD_STAGE should not be exported: %v", child)
		}
		for _, key := range []string{"OPENAI_API_KEY", "PASS_ME", "NOT_PASSED"} {
			if _, ok := child[key]; ok {
				t.Fatalf("child env leaked parent variable %s", key)
			}
		}

		stdout, stderr, code = runArgs("-p", "test", "--pass-env", "PASS_ME", "--")
		if code != 0 || stderr != "" {
			t.Fatalf("run pass-env: code=%d stderr=%q", code, stderr)
		}
		child = parseEnvLines(t, stdout)
		if child["PASS_ME"] != "parent-pass-value" {
			t.Fatalf("PASS_ME not passed: %v", child["PASS_ME"])
		}
		for _, key := range []string{"OPENAI_API_KEY", "NOT_PASSED"} {
			if _, ok := child[key]; ok {
				t.Fatalf("pass-env leaked %s", key)
			}
		}

		stdout, stderr, code = runArgs("--pass-env", "PASS_ME", "-p", "test", "--")
		if code != 0 || stderr != "" {
			t.Fatalf("run option before profile: code=%d stderr=%q", code, stderr)
		}
		child = parseEnvLines(t, stdout)
		if child["PASS_ME"] != "parent-pass-value" || child["WITHHOLD_PROFILE"] != "test" {
			t.Fatalf("unexpected env: %v", child)
		}
	})

	t.Run("child arguments and help", func(t *testing.T) {
		t.Parallel()
		isoEnv := map[string]string{"WITHHOLD_DIR": t.TempDir()}
		args := append(append([]string{"run", "-p", "test", "--"}, argsCommand...), "--", "foo", "--bar", "-v")
		stdout, stderr, code := runBinaryInDir(t, dir, isoEnv, "", args...)
		if code != 0 || stdout != "foo|--bar|-v\n" || stderr != "" {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
		args = append(append([]string{"run", "-p", "test"}, argsCommand...), "--", "--help")
		stdout, stderr, code = runBinaryInDir(t, dir, isoEnv, "", args...)
		if code != 0 || stdout != "--help\n" || strings.Contains(stdout, "Usage: withhold run") || stderr != "" {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
		stdout, stderr, code = runBinaryInDir(t, dir, isoEnv, "", "run", "-p", "test", "--help")
		if code != 0 || !strings.Contains(stdout, "Usage: withhold run") || !strings.Contains(stdout, "Exit codes:") {
			t.Fatalf("run -p test --help: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("exit codes and failures", func(t *testing.T) {
		t.Parallel()
		isoEnv := map[string]string{"WITHHOLD_DIR": t.TempDir()}
		_, stderr, code := runBinaryInDir(t, dir, isoEnv, "", "run", "-p", "test", "--", helper, "-test.run=^TestHelperProcessExit7$")
		if code != 7 || stderr != "" {
			t.Fatalf("exit propagation: code=%d stderr=%q", code, stderr)
		}
		_, stderr, code = runBinaryInDir(t, dir, isoEnv, "", "run", "-p", "test", "--", "withhold-no-such-command-xyz")
		if code != 127 || !strings.Contains(stderr, "withhold:") || !strings.Contains(stderr, "withhold-no-such-command-xyz") {
			t.Fatalf("missing binary: code=%d stderr=%q", code, stderr)
		}
		_, stderr, code = runBinaryInDir(t, dir, isoEnv, "", "run", "-p", "dev", "--dir", t.TempDir(), "--", helper, "-test.run=^TestHelperProcessArgs$", "--", "hi")
		if code != 2 || !strings.Contains(stderr, "not trusted") {
			t.Fatalf("untrusted profile: code=%d stderr=%q", code, stderr)
		}
		_, stderr, code = runBinaryInDir(t, dir, isoEnv, "", "run", "-p", "missing", "--", helper, "-test.run=^TestHelperProcessArgs$", "--", "hi")
		if code != 2 || !strings.Contains(stderr, "not defined") || !strings.Contains(stderr, "dev, test") {
			t.Fatalf("missing profile: code=%d stderr=%q", code, stderr)
		}
		for _, args := range [][]string{
			{"run"},
			{"run", "-p", "test"},
			{"run", "-p", "test", "--"},
			{"run", "--bogus", "--", "env"},
			{"run", "-p", "test", "--pass-env", "", "--", "env"},
			{"run", "-p", "test", "--pass-env", "FOO=bar", "--", "env"},
		} {
			_, _, code := runBinaryInDir(t, dir, isoEnv, "", args...)
			if code != 2 {
				t.Fatalf("%v: code=%d, want 2", args, code)
			}
		}
	})

	t.Run("stray dotenv warning and strict failure", func(t *testing.T) {
		t.Parallel()
		isoEnv := map[string]string{"WITHHOLD_DIR": t.TempDir()}
		strayDir := t.TempDir()
		writeContract(t, strayDir, coreRunContract)
		writeTestFile(t, filepath.Join(strayDir, ".env"), "STRAY_SECRET=never-echo-this\n")
		stdout, stderr, code := runBinaryInDir(t, strayDir, isoEnv, "", append(append([]string{"run", "-p", "test", "--"}, argsCommand...), "--", "ok")...)
		if code != 0 || stdout != "ok\n" || !strings.Contains(stderr, "warning") || !strings.Contains(stderr, ".env") {
			t.Fatalf("stray warning: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, "never-echo-this") {
			t.Fatalf("stray warning leaked value")
		}
		stdout, stderr, code = runBinaryInDir(t, strayDir, isoEnv, "", append(append([]string{"run", "-p", "test", "--strict", "--"}, argsCommand...), "--", "ok")...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "stray") || !strings.Contains(stderr, ".env") {
			t.Fatalf("strict stray: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
}

func TestScanStagedAndHome(t *testing.T) {
	t.Parallel()
	const secret = "AKIA4X7Q2W3K7MNDZBXP"
	state := t.TempDir()

	t.Run("staged reports aws and public prefix", func(t *testing.T) {
		repo := initGitRepo(t)
		writeTestFile(t, filepath.Join(repo, "app.js"), "NEXT_PUBLIC_AWS_KEY="+secret+"\n")
		runGit(t, repo, "add", "app.js")
		stdout, stderr, code := runBinaryInDir(t, repo, nil, "", "scan", "--staged", "--json", "--dir", state)
		if code != 1 {
			t.Fatalf("staged scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("staged scan leaked secret: %q %q", stdout, stderr)
		}
		var payload struct {
			Schema   int `json:"schema"`
			Findings []struct {
				RuleID string `json:"rule_id"`
				Source string `json:"source"`
			} `json:"findings"`
			Summary struct {
				Complete bool `json:"complete"`
				Findings int  `json:"findings"`
			} `json:"summary"`
		}
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("staged json: %s (%v)", stdout, err)
		}
		rules := map[string]int{}
		for _, finding := range payload.Findings {
			rules[finding.RuleID]++
		}
		if payload.Schema != 1 || !payload.Summary.Complete || payload.Summary.Findings != len(payload.Findings) || rules["aws-access-token"] == 0 || rules["public-prefix-secret"] == 0 {
			t.Fatalf("staged findings: %+v", payload)
		}
	})

	t.Run("staged validation", func(t *testing.T) {
		dir := t.TempDir()
		for _, args := range [][]string{
			{"scan", "--staged", "--bogus"},
			{"scan", "--staged", "file.txt"},
		} {
			_, _, code := runBinaryInDir(t, dir, nil, "", args...)
			if code != 2 {
				t.Fatalf("%v: code=%d, want 2", args, code)
			}
		}
		_, stderr, code := runBinaryInDir(t, dir, nil, "", "scan", "--staged", "--dir", state)
		if code != 2 || !strings.Contains(stderr, "withhold:") {
			t.Fatalf("staged outside repo: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("repo dotfiles", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, filepath.Join(root, ".claude", "settings.local.json"), `{"token":"`+secret+`"}`+"\n")
		stdout, stderr, code := runBinaryInDir(t, root, nil, "", "scan", "--dir", state, ".")
		if code != 1 || !strings.Contains(stdout, "aws-access-token") || !strings.Contains(stdout, "settings.local.json") || strings.Contains(stdout+stderr, secret) {
			t.Fatalf("workspace dotfile scan: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})
}

func TestHook(t *testing.T) {
	t.Parallel()
	t.Run("install status block commit and remove", func(t *testing.T) {
		repo := initGitRepo(t)
		state := t.TempDir()
		stdout, stderr, code := runBinaryInDir(t, repo, nil, "", "hook", "install", "--cmd", binaryPath)
		if code != 0 || !strings.Contains(stdout, "Installed Git pre-commit hook") || !strings.Contains(stdout, "pre-commit") {
			t.Fatalf("hook install: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "hook", "status", "--json")
		if code != 0 {
			t.Fatalf("hook status: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		var status struct {
			Schema       int    `json:"schema"`
			Installed    bool   `json:"installed"`
			HookPath     string `json:"hook_path"`
			HasOtherCode bool   `json:"has_other_code"`
		}
		if err := json.Unmarshal([]byte(stdout), &status); err != nil || status.Schema != 1 || !status.Installed || status.HasOtherCode || !strings.HasSuffix(status.HookPath, "pre-commit") {
			t.Fatalf("hook status payload: %s (%v)", stdout, err)
		}
		stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "hook", "install", "--cmd", binaryPath, "--json")
		if code != 0 {
			t.Fatalf("hook install json: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if err := json.Unmarshal([]byte(stdout), &status); err != nil || status.Schema != 1 || !status.Installed || status.HasOtherCode || status.HookPath == "" {
			t.Fatalf("hook install json payload: %s (%v)", stdout, err)
		}

		const secret = "AKIA4X7Q2W3K7MNDZBXP"
		writeTestFile(t, filepath.Join(repo, "secret.txt"), "token = \""+secret+"\"\n")
		runGit(t, repo, "add", "secret.txt")
		commitOut, commitErr, commitCode := runGitEnv(t, repo, map[string]string{"WITHHOLD_DIR": state}, "commit", "-m", "secret")
		if commitCode == 0 {
			t.Fatalf("commit with staged secret succeeded: stdout=%q stderr=%q", commitOut, commitErr)
		}
		if strings.Contains(commitOut+commitErr, secret) {
			t.Fatalf("hook output leaked secret: %q %q", commitOut, commitErr)
		}
		if _, _, headCode := runGitEnv(t, repo, nil, "rev-parse", "--verify", "HEAD"); headCode == 0 {
			t.Fatalf("commit was created despite hook failure")
		}

		runGit(t, repo, "rm", "--cached", "-q", "secret.txt")
		if err := os.Remove(filepath.Join(repo, "secret.txt")); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(repo, "clean.txt"), "hello world\n")
		runGit(t, repo, "add", "clean.txt")
		commitOut, commitErr, commitCode = runGitEnv(t, repo, map[string]string{"WITHHOLD_DIR": state}, "commit", "-m", "clean")
		if commitCode != 0 {
			t.Fatalf("clean commit was blocked: code=%d stdout=%q stderr=%q", commitCode, commitOut, commitErr)
		}

		stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "hook", "remove")
		if code != 0 || !strings.Contains(stdout, "Removed") {
			t.Fatalf("hook remove: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if _, err := os.Stat(status.HookPath); !os.IsNotExist(err) {
			t.Fatalf("hook still exists after remove: %v", err)
		}
		stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "hook", "remove")
		if code != 0 || !strings.Contains(stdout, "Git pre-commit hook not installed") {
			t.Fatalf("second hook remove: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		stdout, _, code = runBinaryInDir(t, repo, nil, "", "hook", "status", "--json")
		if code != 0 {
			t.Fatalf("hook status after remove: code=%d stdout=%q", code, stdout)
		}
		if err := json.Unmarshal([]byte(stdout), &status); err != nil || status.Installed {
			t.Fatalf("hook still reported installed: %s (%v)", stdout, err)
		}
	})

	t.Run("preserves custom hook code", func(t *testing.T) {
		repo := initGitRepo(t)
		hooksDir := filepath.Join(repo, ".git", "hooks")
		hookPath := filepath.Join(hooksDir, "pre-commit")
		writeTestFile(t, hookPath, "#!/bin/sh\necho custom\n")
		if err := os.Chmod(hookPath, 0755); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := runBinaryInDir(t, repo, nil, "", "hook", "install", "--cmd", binaryPath)
		if code != 0 || !strings.Contains(stdout, "preserved") {
			t.Fatalf("install custom: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		stdout, _, code = runBinaryInDir(t, repo, nil, "", "hook", "status", "--json")
		if code != 0 || !strings.Contains(stdout, `"has_other_code": true`) {
			t.Fatalf("custom status: code=%d stdout=%q", code, stdout)
		}
		stdout, stderr, code = runBinaryInDir(t, repo, nil, "", "hook", "remove")
		if code != 0 || !strings.Contains(stdout, "preserved") {
			t.Fatalf("remove custom: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("usage errors", func(t *testing.T) {
		dir := t.TempDir()
		stdout, _, code := runBinaryInDir(t, dir, nil, "", "hook")
		if code != 0 || !strings.Contains(stdout, "Usage: withhold hook") {
			t.Fatalf("hook bare: code=%d stdout=%q", code, stdout)
		}
		for _, args := range [][]string{
			{"hook", "bogus"},
			{"hook", "install", "git"},
			{"hook", "status", "--cmd", "x"},
			{"hook", "status", "extra"},
		} {
			_, _, code := runBinaryInDir(t, dir, nil, "", args...)
			if code != 2 {
				t.Fatalf("%v: code=%d, want 2", args, code)
			}
		}
		_, stderr, code := runBinaryInDir(t, dir, nil, "", "hook", "status")
		if code != 1 || !strings.Contains(stderr, "withhold:") {
			t.Fatalf("hook outside repo: code=%d stderr=%q", code, stderr)
		}
	})
}

func TestHelpFlagsAndInvalidUsage(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, args := range [][]string{{"help", "--help"}, {"help", "-h"}} {
		stdout, stderr, code := runBinaryInDir(t, dir, nil, "", args...)
		if code != 0 || !strings.Contains(stdout, "Usage: withhold <command> [options]") || stderr != "" {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
	}
	_, stderr, code := runBinaryInDir(t, dir, nil, "", "help", "mcp", "set", "extra")
	if code != 2 || strings.Contains(stderr, "withhold help --help") || !strings.Contains(stderr, "withhold --help") {
		t.Fatalf("help invalid usage: code=%d stderr=%q", code, stderr)
	}
	_, stderr, code = runBinaryInDir(t, dir, nil, "", "help", "mcp", "bogus")
	if code != 2 || !strings.Contains(stderr, "unknown subcommand") {
		t.Fatalf("help unknown subcommand: code=%d stderr=%q", code, stderr)
	}
}

func TestHelpPolish(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stdout, stderr, code := runBinaryInDir(t, dir, nil, "", "help", "run")
	if code != 0 || !strings.Contains(stdout, "withhold run [options] [--] <command...>") || !strings.Contains(stdout, "-p, --profile") || !strings.Contains(stdout, "--proxy-trace") || !strings.Contains(stdout, "default_profile") {
		t.Fatalf("run help usage: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "help", "mcp")
	if code != 0 || !strings.Contains(stdout, "set <server> <VAR_NAME>") || !strings.Contains(stdout, "withhold mcp <subcommand> --help") {
		t.Fatalf("mcp help: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "mcp", "rescue", "--help")
	if code != 0 || !strings.Contains(stdout, "--cmd PATH") || !strings.Contains(stdout, "--allow-host VAR=HOST") || strings.Contains(stdout, "--from-file") {
		t.Fatalf("mcp rescue help: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	stdout, stderr, code = runBinaryInDir(t, dir, nil, "", "help", "status")
	if code != 0 || !strings.Contains(stdout, "withhold status [VAR_NAME] [options]") || !strings.Contains(stdout, "--shared") {
		t.Fatalf("status help: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestScanExits130OnSIGINT(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("SIGINT subprocess test is POSIX-only")
	}
	dir := t.TempDir()
	// Put a synthetic Stripe-format token in first.txt so scan prints one line
	// on stdout before blocking on stdin "-", giving us a deterministic signal
	// that Betterleaks initialized and SIGINT handlers are installed.
	writeTestFile(t, filepath.Join(dir, "first.txt"), "STRIPE_KEY=sk_live_51H7SyntheticTestKey0123456789\n")

	cmd := exec.Command(binaryPath, "scan", "--max-bytes", "64k", "first.txt", "-")
	cmd.Dir = dir
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdinPipe.Close()
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(stdoutPipe)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("read first finding line: %v", err)
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("Signal(os.Interrupt): %v", err)
	}
	// Release blocking stdin read on platforms where closing fd 0 does not
	// interrupt an in-flight read syscall once SIGINT cancels the context.
	time.Sleep(50 * time.Millisecond)
	_ = stdinPipe.Close()
	_, _ = reader.ReadBytes(0) // drain remaining stdout so child cannot block on write
	waitErr := cmd.Wait()
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() != 130 {
		t.Fatalf("scan SIGINT waitErr = %v (code=%v), want exit 130", waitErr, exitErr)
	}
}
