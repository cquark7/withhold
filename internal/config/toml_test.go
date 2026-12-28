package config

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestTOMLRoundTripsThroughLoad(t *testing.T) {
	t.Parallel()
	cases := []func(*Config){
		func(*Config) {},
		func(c *Config) {
			c.Scan = Scan{Confidence: "high", MaxBytes: "64m", Timeout: "1m", Exclude: []string{"out", "testdata/fixtures"}}
			c.Stores.Default = "openbao"
			c.Run.RequireTTYForInjected = true
			c.Shared = map[string]SharedSecret{
				"OPENAI_API_KEY": {
					AllowHosts:   []string{"api.openai.com", "*.supabase.co"},
					AllowMethods: []string{"GET", "POST"},
					AllowPaths:   []string{"/v1/*", "/health"},
				},
				"DIRECT_KEY": {},
			}
		},
	}
	for _, mutate := range cases {
		c := Defaults()
		mutate(&c)
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		data, err := TOML(c)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte("schema = 1")) {
			t.Fatalf("TOML snapshot lacks schema: %s", data)
		}
		path := filepath.Join(t.TempDir(), "config.toml")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(path, true, Defaults())
		if err != nil {
			t.Fatalf("snapshot is not reloadable: %v\n%s", err, data)
		}
		if err := loaded.Validate(); err != nil {
			t.Fatalf("snapshot failed validation: %v\n%s", err, data)
		}
		if !reflect.DeepEqual(loaded, c) {
			t.Fatalf("snapshot roundtrip mismatch:\n got: %#v\nwant: %#v\ntoml:\n%s", loaded, c, data)
		}
	}
}

func TestTOMLRendersRunAndSortedSharedSections(t *testing.T) {
	t.Parallel()
	c := Defaults()
	c.Shared = map[string]SharedSecret{
		"Z_KEY": {},
		"A_KEY": {AllowHosts: []string{"api.example.com"}},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	data, err := TOML(c)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.Contains(s, "require_tty_for_injected = false") {
		t.Fatalf("effective TOML lacks require_tty_for_injected: %s", data)
	}
	a := strings.Index(s, "[shared.A_KEY]")
	z := strings.Index(s, "[shared.Z_KEY]")
	if a < 0 || z < 0 || a > z {
		t.Fatalf("shared sections missing or unsorted:\n%s", data)
	}
}

func TestExampleLoadsAndValidates(t *testing.T) {
	t.Parallel()
	data := Example()
	if !bytes.Contains(data, []byte("schema = 1")) || !bytes.Contains(data, []byte("#")) {
		t.Fatalf("example is not a commented starter: %s", data)
	}
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path, true, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, Defaults()) {
		t.Fatalf("starter changed defaults: %#v", c)
	}
}

func TestUpsertSharedSecretPreservesCommentsAndAvoidsEnvBleed(t *testing.T) {
	t.Setenv("WITHHOLD_CONFIDENCE", "high")
	t.Setenv("WITHHOLD_MAX_BYTES", "64m")

	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	initial := `# top user comment
schema = 1

[scan]
# keep scan comment
confidence = "low"

[shared.EXISTING_KEY]
allow_hosts = ["api.existing.test"]
`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := UpsertSharedSecret(path, "CUSTOM_API", SharedSecret{
		AllowHosts: []string{"api.custom.test"},
	}); err != nil {
		t.Fatalf("UpsertSharedSecret insert: %v", err)
	}
	if err := UpsertSharedSecret(path, "EXISTING_KEY", SharedSecret{
		AllowHosts:  []string{"api.existing.test", "v2.existing.test"},
		Placeholder: "sk-*",
	}); err != nil {
		t.Fatalf("UpsertSharedSecret update: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"# top user comment",
		"# keep scan comment",
		`confidence = "low"`,
		"[shared.CUSTOM_API]",
		`allow_hosts = ["api.custom.test"]`,
		"[shared.EXISTING_KEY]",
		`allow_hosts = ["api.existing.test", "v2.existing.test"]`,
		`placeholder = "sk-*"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("updated config.toml missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, `confidence = "high"`) || strings.Contains(text, `64m`) {
		t.Fatalf("env overrides leaked into config.toml:\n%s", text)
	}

	loaded, err := Load(path, true, Defaults())
	if err != nil {
		t.Fatalf("Load updated config: %v", err)
	}
	if err := loaded.Validate(); err != nil {
		t.Fatalf("Validate updated config: %v", err)
	}
	if !reflect.DeepEqual(loaded.Shared["CUSTOM_API"].AllowHosts, []string{"api.custom.test"}) {
		t.Fatalf("CUSTOM_API = %+v", loaded.Shared["CUSTOM_API"])
	}
	if loaded.Shared["EXISTING_KEY"].Placeholder != "sk-*" {
		t.Fatalf("EXISTING_KEY = %+v", loaded.Shared["EXISTING_KEY"])
	}

	// Creating a brand-new config.toml works cleanly too.
	freshPath := filepath.Join(t.TempDir(), "config.toml")
	if err := UpsertSharedSecret(freshPath, "INTERNAL_KEY", SharedSecret{AllowHosts: []string{"internal.example.test"}}); err != nil {
		t.Fatalf("UpsertSharedSecret create: %v", err)
	}
	freshLoaded, err := Load(freshPath, true, Defaults())
	if err != nil || !reflect.DeepEqual(freshLoaded.Shared["INTERNAL_KEY"].AllowHosts, []string{"internal.example.test"}) {
		t.Fatalf("fresh config load: %+v, err=%v", freshLoaded, err)
	}
}
