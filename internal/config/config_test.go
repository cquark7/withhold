package config

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestDefaultsAndValidate(t *testing.T) {
	t.Parallel()
	want := Config{
		Schema: 1,
		Scan: Scan{
			Confidence: "medium",
			MaxBytes:   "32m",
			Timeout:    "10s",
			Exclude:    []string{},
		},
		Stores: Stores{Default: "keychain"},
		Run:    Run{PassEnv: []string{}, RequireTTYForInjected: false},
		Shared: map[string]SharedSecret{},
	}
	got := Defaults()
	if got.Run.RequireTTYForInjected {
		t.Fatal("require_tty_for_injected must default to false")
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("defaults mismatch:\n got: %#v\nwant: %#v", got, want)
	}
	c := Defaults()
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults failed validation: %v", err)
	}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("validation changed defaults:\n got: %#v\nwant: %#v", c, want)
	}
}

func TestDefaultDirUsesUserConfigDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		base, err := os.UserConfigDir()
		if err != nil {
			t.Fatal(err)
		}
		dir, err := DefaultDir()
		if err != nil {
			t.Fatal(err)
		}
		if want := filepath.Join(base, "withhold"); dir != want {
			t.Fatalf("Windows default directory = %q, want %q", dir, want)
		}
		return
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	dir, err := DefaultDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".config", "withhold"); dir != want {
		t.Fatalf("default directory = %q, want %q", dir, want)
	}
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	dir, err = DefaultDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(xdg, "withhold"); dir != want {
		t.Fatalf("XDG directory = %q, want %q", dir, want)
	}
}

func TestLoadMissingImplicitExplicitAndPartial(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	defaults := Defaults()
	if got, err := Load(path, false, defaults); err != nil || !reflect.DeepEqual(got, defaults) {
		t.Fatal("missing optional file changed defaults")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("configuration read wrote a file")
	}
	if _, err := Load(path, true, defaults); err == nil {
		t.Fatal("missing explicit file accepted")
	}

	text := `schema = 1
[scan]
confidence = " HIGH "
[stores]
default = "vault"
`
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path, true, defaults)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Schema != 1 || c.Scan.Confidence != "high" || c.Scan.MaxBytes != "32m" || c.Scan.Timeout != "10s" {
		t.Fatalf("scan defaults or settings lost: %#v", c.Scan)
	}
	if c.Stores.Default != "vault" {
		t.Fatalf("partial configuration did not preserve defaults: %#v", c)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != text {
		t.Fatal("configuration read modified the file")
	}
}

func TestLoadSharedSecretsAndNonInteractiveInjected(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	text := `schema = 1
[run]
require_tty_for_injected = true
[shared.OPENAI_API_KEY]
allow_hosts = ["api.openai.com", "*.supabase.co"]
allow_methods = ["GET", "POST"]
allow_paths = ["/v1/*", "/health"]
[shared.STRIPE_SECRET_KEY]
allow_hosts = ["api.stripe.com"]
`
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path, true, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !c.Run.RequireTTYForInjected {
		t.Fatal("require_tty_for_injected was not loaded")
	}
	wantOpenAI := SharedSecret{
		AllowHosts:   []string{"api.openai.com", "*.supabase.co"},
		AllowMethods: []string{"GET", "POST"},
		AllowPaths:   []string{"/v1/*", "/health"},
	}
	if !reflect.DeepEqual(c.Shared["OPENAI_API_KEY"], wantOpenAI) {
		t.Fatalf("OPENAI_API_KEY shared policy mismatch: %#v", c.Shared["OPENAI_API_KEY"])
	}
	stripe := c.Shared["STRIPE_SECRET_KEY"]
	if !reflect.DeepEqual(stripe.AllowHosts, []string{"api.stripe.com"}) {
		t.Fatalf("STRIPE_SECRET_KEY shared policy mismatch: %#v", stripe)
	}
}

func TestLoadRejectsInvalidTOMLWithoutEchoingValues(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	defaults := Defaults()
	for _, text := range []string{
		``,
		`schema = 2`,
		`schema = "PRIVATE"`,
		`schema = 1.0`,
		`schema = 1
unknown = "PRIVATE"`,
		`schema = 1
schema = 1`,
		`schema = 1
[Scan]
confidence = "high"`,
		`schema = 1
[scan]
confidence = "low"
confidence = "high"`,
		`schema = 1
[scan]
max_bytes = 42`,
		`{"schema":1,"scan":{"exclude":["PRIVATE"]}}`,
		`schema = 1
[scan]
max_bytes = nan`,
		`schema = 1
[scan]
max_bytes = inf`,
		`schema = 1
[shared]
openai_api_key = { allow_hosts = ["PRIVATE"] }`,
		`schema = 1
[shared.openai_api_key]
allow_hosts = ["PRIVATE"]`,
		`schema = 1
[shared.OPENAI_API_KEY]
Allow_Hosts = ["PRIVATE"]`,
		`schema = 1
[Shared]`,
		`schema = 1
[run]
Allow_Non_Interactive_Direct = true`,
	} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path, true, defaults); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("invalid config accepted or private value exposed: %v", err)
		}
	}
}

func TestLoadRejectsNonregularOversizedAndDeeplyNested(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	defaults := Defaults()
	if _, err := Load(dir, true, defaults); err == nil {
		t.Fatal("directory accepted as configuration")
	}
	path := filepath.Join(dir, "config.toml")
	deep := "schema = 1\n[scan]\nexclude = " + strings.Repeat("[", 40) + `"PRIVATE"` + strings.Repeat("]", 40)
	for _, text := range []string{
		strings.Repeat(" ", 1<<20+1),
		deep,
	} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path, true, defaults); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("excessive configuration accepted or value exposed: %v", err)
		}
	}
	link := filepath.Join(dir, "link.toml")
	if os.Symlink(path, link) == nil {
		if _, err := Load(link, true, defaults); err == nil {
			t.Fatal("configuration symlink followed")
		}
	}
}

func TestDecodeTOMLRejectsAmbiguousConfigWithoutExposingValues(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		``, `Schema = 1`, `schema = 1.0`,
		"schema = 1\nschema = 1\n", `schema = "PRIVATE"`,
		"schema = 1\nunknown = \"PRIVATE\"\n",
		"schema = 1\n[shared.openai_api_key]\nallow_hosts = [\"PRIVATE\"]\n",
		"schema = 1\n[shared.OPENAI_API_KEY]\nAllow_Hosts = [\"PRIVATE\"]\n",
		"schema = 1\n[shared.OPENAI_API_KEY]\nallow_hosts = [\"api.openai.com\"]\n[Shared]\n",
	} {
		c := Defaults()
		if err := decodeTOML([]byte(text), &c); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("invalid config %q accepted or values exposed: %v", text, err)
		}
	}
	c := Defaults()
	if err := decodeTOML([]byte("schema = 1\n[scan]\nconfidence = \"low\"\n"), &c); err != nil || c.Scan.Confidence != "low" || c.Scan.MaxBytes != "32m" {
		t.Fatalf("valid partial config did not merge defaults: %v, %#v", err, c)
	}
	c = Defaults()
	if err := decodeTOML([]byte("schema = 1\n[shared.OPENAI_API_KEY]\nallow_hosts = [\"api.openai.com\"]\n"), &c); err != nil ||
		!reflect.DeepEqual(c.Shared["OPENAI_API_KEY"].AllowHosts, []string{"api.openai.com"}) {
		t.Fatalf("valid shared config rejected: %v, %#v", err, c.Shared)
	}
}

func TestValidateScanSettingsAndStores(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value, want string
		ok          bool
	}{
		{" Medium ", "medium", true},
		{" OFF ", "", true},
		{"PRIVATE", "", false},
	} {
		c := Defaults()
		c.Scan.Confidence = tc.value
		err := c.Validate()
		if (err == nil) != tc.ok || (err != nil && strings.Contains(err.Error(), "PRIVATE")) {
			t.Fatalf("confidence %q: unexpected error %v", tc.value, err)
		}
		if err == nil && c.Scan.Confidence != tc.want {
			t.Fatalf("confidence %q normalized to %q, want %q", tc.value, c.Scan.Confidence, tc.want)
		}
	}

	for _, tc := range []struct {
		value string
		want  int64
	}{
		{"1", 1},
		{"1024", 1024},
		{"1k", 1024},
		{"2K", 2 * 1024},
		{"32m", 32 * 1024 * 1024},
		{"128M", 128 * 1024 * 1024},
		{"134217728", 128 * 1024 * 1024},
	} {
		got, err := Size(tc.value)
		if err != nil || got != tc.want {
			t.Fatalf("Size(%q) = %d, %v; want %d", tc.value, got, err, tc.want)
		}
	}
	for _, value := range []string{"", "0", "-1", "129m", "1g", "12x", " 1m", "1.5m", "PRIVATE"} {
		c := Defaults()
		c.Scan.MaxBytes = value
		if err := c.Validate(); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("max_bytes %q: unexpected error %v", value, err)
		}
	}

	for _, value := range []string{"10s", "1.5s", "500ms"} {
		c := Defaults()
		c.Scan.Timeout = value
		if err := c.Validate(); err != nil {
			t.Fatalf("timeout %q rejected: %v", value, err)
		}
	}
	for _, value := range []string{"", "0s", "-1s", "bogus", "PRIVATE"} {
		c := Defaults()
		c.Scan.Timeout = value
		if err := c.Validate(); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("timeout %q: unexpected error %v", value, err)
		}
	}

	for _, store := range []string{"keychain", "vault", "1password", "openbao"} {
		c := Defaults()
		c.Stores.Default = store
		if err := c.Validate(); err != nil {
			t.Fatalf("store %q rejected: %v", store, err)
		}
	}
	for _, store := range []string{"", "file", "Keychain", " keychain"} {
		c := Defaults()
		c.Stores.Default = store
		if err := c.Validate(); err == nil {
			t.Fatalf("store %q accepted", store)
		}
	}

	c := Defaults()
	c.Scan.Exclude = []string{"testdata/fixtures", "./out", "testdata/fixtures"}
	if err := c.Validate(); err != nil || !reflect.DeepEqual(c.Scan.Exclude, []string{"testdata/fixtures", "./out"}) {
		t.Fatalf("scan.exclude not normalized: %v %#v", err, c.Scan.Exclude)
	}
	for _, bad := range []string{"", " ", "\t", "bad\x00path"} {
		c := Defaults()
		c.Scan.Exclude = []string{bad}
		if err := c.Validate(); err == nil || strings.Contains(err.Error(), "bad") {
			t.Fatalf("invalid scan.exclude %q accepted or echoed: %v", bad, err)
		}
	}
}

func TestLoadRejectsConfidentialSectionAsUnknownField(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	text := "schema = 1\n[confidential]\nterms = [\"PRIVATE\"]\n"
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path, true, Defaults())
	if err == nil {
		t.Fatal("[confidential] section was accepted")
	}
	if !strings.Contains(err.Error(), "unknown fields") {
		t.Fatalf("expected unknown-field rejection, got: %v", err)
	}
	if strings.Contains(err.Error(), "v0.2.0") {
		t.Fatalf("legacy v0.2.0 hint still present: %v", err)
	}
	if strings.Contains(err.Error(), "PRIVATE") {
		t.Fatalf("error echoed private value: %v", err)
	}
}

func TestEnvironmentOverrides(t *testing.T) {
	t.Parallel()
	c := Defaults()
	env := map[string]string{
		"WITHHOLD_MAX_BYTES":    "64m",
		"WITHHOLD_SCAN_TIMEOUT": "30s",
		"WITHHOLD_CONFIDENCE":   " HIGH ",
	}
	c.Environment(func(key string) string { return env[key] })
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Scan.MaxBytes != "64m" || c.Scan.Timeout != "30s" || c.Scan.Confidence != "high" {
		t.Fatalf("environment overrides not applied: %#v", c)
	}

	c = Defaults()
	c.Run.RequireTTYForInjected = true
	c.Environment(func(key string) string {
		if key == "WITHHOLD_REQUIRE_TTY_FOR_INJECTED" {
			return "false"
		}
		return ""
	})
	if !c.Run.RequireTTYForInjected {
		t.Fatal("require_tty_for_injected must not be overridable by environment")
	}
}

func TestValidateRunPassEnv(t *testing.T) {
	t.Parallel()
	c := Defaults()
	c.Run.PassEnv = []string{"CUSTOM_TOOL_DIR", "FOO_BAR", "CUSTOM_TOOL_DIR"}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid run.pass_env rejected: %v", err)
	}
	if !reflect.DeepEqual(c.Run.PassEnv, []string{"CUSTOM_TOOL_DIR", "FOO_BAR"}) {
		t.Fatalf("run.pass_env not normalized/deduplicated: %#v", c.Run.PassEnv)
	}
	for _, bad := range []string{"", " ", "FOO=BAR", "FOO BAR", "FOO\x00BAR", "WITHHOLD_VAULT_PASSPHRASE", "withhold_profile"} {
		c := Defaults()
		c.Run.PassEnv = []string{bad}
		if err := c.Validate(); err == nil {
			t.Fatalf("invalid run.pass_env %q was accepted", bad)
		}
	}
}

func TestValidateSharedSecrets(t *testing.T) {
	t.Parallel()
	valid := map[string]SharedSecret{
		"OPENAI_API_KEY": {
			AllowHosts:   []string{"api.openai.com", "localhost", "127.0.0.1", "*.supabase.co", "*.co.uk"},
			AllowMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
			AllowPaths:   []string{"/", "/*", "/v1/*", "/v1/models"},
		},
		"DIRECT_KEY": {},
	}
	c := Defaults()
	c.Shared = valid
	if err := c.Validate(); err != nil {
		t.Fatalf("valid shared policies rejected: %v", err)
	}
	if !reflect.DeepEqual(c.Shared, valid) {
		t.Fatalf("validation changed shared policies: %#v", c.Shared)
	}

	for _, key := range []string{
		"openai_api_key", "OpenAI_KEY", "1KEY", "BAD-KEY", "BAD.KEY", "WITHHOLD_TOKEN", "WITHHOLD_",
		"NODE_OPTIONS", "PATH", "LD_PRELOAD", "HTTP_PROXY", "SSL_CERT_FILE",
	} {
		c := Defaults()
		c.Shared = map[string]SharedSecret{key: {AllowHosts: []string{"api.example.com"}}}
		if err := c.Validate(); err == nil {
			t.Fatalf("invalid shared key %q accepted", key)
		}
	}
	for _, host := range []string{
		"", "*", "*.com", "*.", "*..example.com", "foo.*.example.com", "*.*.example.com",
		"https://api.example.com", "api.example.com/v1", "api.example.com:443",
		"api example.com", "*.example.com:443", "*.example.com/path", "*.example.com.",
		"-bad.example.com", "bad-.example.com", "bad..example.com", "bad_host.example.com",
		"*.127.0.0.1", "*.0.0.1",
	} {
		c := Defaults()
		c.Shared = map[string]SharedSecret{"OPENAI_API_KEY": {AllowHosts: []string{host}}}
		if err := c.Validate(); err == nil {
			t.Fatalf("invalid shared allow_hosts %q accepted", host)
		}
	}
	c = Defaults()
	c.Shared = map[string]SharedSecret{"OPENAI_API_KEY": {AllowHosts: []string{"https://PRIVATE"}}}
	if err := c.Validate(); err == nil || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatalf("invalid shared host accepted or value exposed: %v", err)
	}
	for _, method := range []string{"", "get", "TRACE", "CONNECT", "GET ", "POST,GET"} {
		c := Defaults()
		c.Shared = map[string]SharedSecret{"OPENAI_API_KEY": {
			AllowHosts:   []string{"api.openai.com"},
			AllowMethods: []string{method},
		}}
		if err := c.Validate(); err == nil {
			t.Fatalf("invalid shared allow_methods %q accepted", method)
		}
	}
	for _, path := range []string{"", "v1", "/v1?q=1", "/v1#frag", "/v1 *", "/v1*", "/v1/*/x", "/foo*bar", "/a\tb", "/a\nb"} {
		c := Defaults()
		c.Shared = map[string]SharedSecret{"OPENAI_API_KEY": {
			AllowHosts: []string{"api.openai.com"},
			AllowPaths: []string{path},
		}}
		if err := c.Validate(); err == nil {
			t.Fatalf("invalid shared allow_paths %q accepted", path)
		}
	}
	for _, tc := range []struct {
		name string
		s    SharedSecret
	}{
		{"allow_methods without allow_hosts", SharedSecret{AllowMethods: []string{"GET"}}},
		{"allow_paths without allow_hosts", SharedSecret{AllowPaths: []string{"/v1/*"}}},
		{"placeholder without allow_hosts", SharedSecret{Placeholder: "sk-*"}},
		{"approve without allow_hosts", SharedSecret{Approve: true}},
		{"approve_methods without allow_hosts", SharedSecret{ApproveMethods: []string{"POST"}}},
	} {
		c := Defaults()
		c.Shared = map[string]SharedSecret{"OPENAI_API_KEY": tc.s}
		if err := c.Validate(); err == nil {
			t.Fatalf("%s accepted without allow_hosts", tc.name)
		}
	}
}

func TestSharedSecretPlaceholderAndApprovalPolicy(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	text := `schema = 1
[shared.OPENAI_API_KEY]
allow_hosts = ["api.openai.com"]
allow_methods = ["GET", "POST"]
placeholder = "sk-*"
approve = true
approve_methods = ["POST", "DELETE"]
`
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path, true, Defaults())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	want := SharedSecret{
		AllowHosts:     []string{"api.openai.com"},
		AllowMethods:   []string{"GET", "POST"},
		Placeholder:    "sk-*",
		Approve:        true,
		ApproveMethods: []string{"POST", "DELETE"},
	}
	if !reflect.DeepEqual(c.Shared["OPENAI_API_KEY"], want) {
		t.Fatalf("shared policy mismatch:\n got: %#v\nwant: %#v", c.Shared["OPENAI_API_KEY"], want)
	}

	roundTripData, err := TOML(c)
	if err != nil {
		t.Fatalf("TOML: %v", err)
	}
	roundTripPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(roundTripPath, roundTripData, 0600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(roundTripPath, true, Defaults())
	if err != nil {
		t.Fatalf("reload TOML snapshot: %v\n%s", err, roundTripData)
	}
	if err := reloaded.Validate(); err != nil {
		t.Fatalf("validated TOML snapshot: %v\n%s", err, roundTripData)
	}
	if !reflect.DeepEqual(reloaded.Shared["OPENAI_API_KEY"], want) {
		t.Fatalf("TOML round-trip lost shared policy:\n got: %#v\nwant: %#v\n%s", reloaded.Shared["OPENAI_API_KEY"], want, roundTripData)
	}

	for _, placeholder := range []string{
		"sk-*", "*_KEY", "wh:*", "a*b", strings.Repeat("a", 127) + "*",
	} {
		c := Defaults()
		c.Shared = map[string]SharedSecret{"OPENAI_API_KEY": {
			AllowHosts:  []string{"api.openai.com"},
			Placeholder: placeholder,
		}}
		if err := c.Validate(); err != nil {
			t.Fatalf("valid shared placeholder %q rejected: %v", placeholder, err)
		}
	}
	for _, placeholder := range []string{
		"PRIVATE *", "*", "**", "no-star", "a*b*c", "sk-\t*", "sk-\n*",
		"sk-\x00*", strings.Repeat("a", 128) + "*",
	} {
		c := Defaults()
		c.Shared = map[string]SharedSecret{"OPENAI_API_KEY": {
			AllowHosts:  []string{"api.openai.com"},
			Placeholder: placeholder,
		}}
		err := c.Validate()
		if err == nil {
			t.Fatalf("invalid shared placeholder %q accepted", placeholder)
		}
		if strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("shared placeholder error echoed value: %v", err)
		}
	}

	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		c := Defaults()
		c.Shared = map[string]SharedSecret{"OPENAI_API_KEY": {
			AllowHosts:     []string{"api.openai.com"},
			Approve:        true,
			ApproveMethods: []string{method},
		}}
		if err := c.Validate(); err != nil {
			t.Fatalf("valid shared approve_methods %q rejected: %v", method, err)
		}
	}
	for _, method := range []string{"", "get", "TRACE", "CONNECT", "GET ", "POST,GET"} {
		c := Defaults()
		c.Shared = map[string]SharedSecret{"OPENAI_API_KEY": {
			AllowHosts:     []string{"api.openai.com"},
			ApproveMethods: []string{method},
		}}
		if err := c.Validate(); err == nil {
			t.Fatalf("invalid shared approve_methods %q accepted", method)
		}
	}
}

func TestPerStoreConfigAndEnvPrecedence(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	text := `schema = 1
[stores]
default = "1password"

[stores.1password]
vault = "Employee"
account = "acme"
bin = "/opt/homebrew/bin/op"

[stores.openbao]
addr = "https://bao.example.com"
mount = "kv"
prefix = "apps"
namespace = "eng"
`
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path, true, Defaults())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	wantOP := OnePasswordStore{Vault: "Employee", Account: "acme", Bin: "/opt/homebrew/bin/op"}
	if got := c.Stores.OnePasswordConfig(); got != wantOP {
		t.Fatalf("OnePasswordConfig = %+v, want %+v", got, wantOP)
	}
	wantBao := OpenBaoStore{Addr: "https://bao.example.com", Mount: "kv", Prefix: "apps", Namespace: "eng"}
	if got := c.Stores.OpenBaoConfig(); got != wantBao {
		t.Fatalf("OpenBaoConfig = %+v, want %+v", got, wantBao)
	}

	// TOML round-trip preserves nested store routing tables.
	snap, err := TOML(c)
	if err != nil {
		t.Fatalf("TOML: %v", err)
	}
	snapPath := filepath.Join(t.TempDir(), "snap.toml")
	if err := os.WriteFile(snapPath, snap, 0600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(snapPath, true, Defaults())
	if err != nil || reloaded.Validate() != nil {
		t.Fatalf("reload TOML failed: %v\n%s", err, snap)
	}
	if reloaded.Stores.OnePasswordConfig() != wantOP || reloaded.Stores.OpenBaoConfig() != wantBao {
		t.Fatalf("round-trip lost store config: op=%+v bao=%+v", reloaded.Stores.OnePasswordConfig(), reloaded.Stores.OpenBaoConfig())
	}

	// Environment variables override file values without clobbering unset fields.
	envMap := map[string]string{
		"WITHHOLD_1PASSWORD_VAULT":   "Shared",
		"BAO_ADDR":                   "https://override.example.com",
		"WITHHOLD_OPENBAO_NAMESPACE": "prod",
	}
	c.Environment(func(k string) string { return envMap[k] })
	if got := c.Stores.OnePasswordConfig(); got.Vault != "Shared" || got.Account != "acme" || got.Bin != "/opt/homebrew/bin/op" {
		t.Fatalf("1password env override = %+v", got)
	}
	if got := c.Stores.OpenBaoConfig(); got.Addr != "https://override.example.com" || got.Namespace != "prod" || got.Mount != "kv" || got.Prefix != "apps" {
		t.Fatalf("openbao env override = %+v", got)
	}

	// Whitespace-only ambient store env vars count as unset and must not break offline validation.
	wsCfg := Defaults()
	wsCfg.Environment(func(k string) string {
		if k == "VAULT_ADDR" || k == "WITHHOLD_1PASSWORD_VAULT" {
			return "   "
		}
		return ""
	})
	if err := wsCfg.Validate(); err != nil {
		t.Fatalf("whitespace-only ambient store env failed Validate: %v", err)
	}
	if wsCfg.Stores.OpenBao != nil || wsCfg.Stores.OnePassword != nil {
		t.Fatalf("whitespace-only ambient store env populated store config: %+v", wsCfg.Stores)
	}

	// Credentials are strictly rejected in config.toml (unknown fields + URL userinfo).
	for _, bad := range []string{
		"schema = 1\n[stores.openbao]\ntoken = \"secret-tok\"\n",
		"schema = 1\n[stores.1password]\ntoken = \"secret-tok\"\n",
		"schema = 1\n[stores.openbao]\naddr = \"https://user:secret-pass@bao.example.com\"\n",
		"schema = 1\n[stores.openbao]\naddr = \"https://user:secret-pass@bao.example.com:badport\"\n",
		"schema = 1\n[stores.openbao]\naddr = \"https://bao.example.com?token=secret-tok\"\n",
		"schema = 1\n[stores.openbao]\naddr = \"https://bao.example.com#frag\"\n",
		"schema = 1\n[stores.1password]\nvault = \"   \"\n",
	} {
		p := filepath.Join(t.TempDir(), "bad.toml")
		if err := os.WriteFile(p, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, loadErr := Load(p, true, Defaults())
		if loadErr == nil {
			loadErr = cfg.Validate()
		}
		if loadErr == nil {
			t.Fatalf("expected error for invalid store config:\n%s", bad)
		}
		if strings.Contains(loadErr.Error(), "secret-tok") || strings.Contains(loadErr.Error(), "secret-pass") {
			t.Fatalf("error echoed secret: %v", loadErr)
		}
	}

	// Empty store sub-tables normalize to nil so defaults stay clean.
	emptyPath := filepath.Join(t.TempDir(), "empty.toml")
	if err := os.WriteFile(emptyPath, []byte("schema = 1\n[stores.1password]\n[stores.openbao]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ec, err := Load(emptyPath, true, Defaults())
	if err != nil || ec.Validate() != nil {
		t.Fatalf("empty store sub-tables failed: %v", err)
	}
	if ec.Stores.OnePassword != nil || ec.Stores.OpenBao != nil {
		t.Fatalf("empty store sub-tables not normalized to nil: %+v", ec.Stores)
	}
}

func TestUpsertSharedSecretReplacesMultilineInlineTable(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.toml")
	initial := "schema = 1\n\n[shared]\nFOO = {\n  allow_hosts = [\n    \"old.example.com\",\n  ],\n}\nBAR = { allow_hosts = [\"keep.example.com\"] }\n"
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UpsertSharedSecret(path, "FOO", SharedSecret{AllowHosts: []string{"new.example.com"}}); err != nil {
		t.Fatalf("UpsertSharedSecret: %v", err)
	}
	cfg, err := Load(path, true, Defaults())
	if err != nil {
		t.Fatalf("Load after update: %v", err)
	}
	if !reflect.DeepEqual(cfg.Shared["FOO"].AllowHosts, []string{"new.example.com"}) {
		t.Fatalf("FOO.AllowHosts = %v, want [new.example.com]", cfg.Shared["FOO"].AllowHosts)
	}
	if !reflect.DeepEqual(cfg.Shared["BAR"].AllowHosts, []string{"keep.example.com"}) {
		t.Fatalf("BAR.AllowHosts = %v, want [keep.example.com]", cfg.Shared["BAR"].AllowHosts)
	}
}
