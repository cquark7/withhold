package contract

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/policy"
)

func validContract() *Contract {
	return &Contract{
		Schema:         1,
		Project:        "orders-api",
		DefaultProfile: "test",
		Profiles: map[string]Profile{
			"test":      {Fake: BoolPtr(true), Vars: map[string]string{"API_URL": "https://example.test/api"}},
			"dev":       {Store: "keychain", Vars: map[string]string{"API_URL": "https://dev.example.test/api"}},
			"agent-dev": {Extends: "dev", ProxyOnly: BoolPtr(true), Store: "openbao"},
		},
		Secrets: map[string]Secret{
			"API_KEY": {
				Description: "API key",
				Fake:        "sk_test_wh_fake_0000000000000000",
				AllowHosts:  []string{"api.stripe.com", "localhost", "127.0.0.1"},
			},
		},
		PlainVars: map[string]PlainVar{
			"APP_STAGE": {
				Description: "Runtime stage",
				Type:        "enum",
				Values:      []string{"test", "dev", "staging"},
				Fake:        "test",
			},
			"API_URL": {
				Type: "url",
				Fake: "https://example.test/api",
			},
			"OPTIONAL_FLAG": {
				Fake: "on",
			},
		},
	}
}

func lookupVar(t *testing.T, c *Contract, name string) Var {
	t.Helper()
	v, ok := c.LookupVar(name)
	if !ok {
		t.Fatalf("variable %q not found", name)
	}
	return v
}

func writeContract(t *testing.T, dir, text string) string {
	t.Helper()
	path := filepath.Join(dir, Filename)
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadValidContract(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := writeContract(t, dir, `schema = 1
project = "orders-api"
default_profile = "test"

[profiles.test]
fake = true
vars = { API_URL = "https://example.test/api" }

[profiles.dev]
store = "keychain"
vars = { API_URL = "https://dev.example.test/api" }

[profiles.agent-dev]
extends = "dev"
proxy_only = true
store = "openbao"

[vars.APP_STAGE]
description = "Runtime stage"
type = "enum"
values = ["test", "dev"]
fake = "test"

[vars.API_URL]
description = "API URL"
type = "url"
fake = "https://example.test/api"

[secrets.API_KEY]
description = "API key"
required = true
fake = "sk_test_wh_fake_0000000000000000"
allow_live = true
allow_hosts = ["api.stripe.com", "localhost", "127.0.0.1", "*.example.com"]
allow_methods = ["GET", "POST"]
allow_paths = ["/v1/*"]

[vars.OPTIONAL_FLAG]
required = false
fake = "on"
`)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("loaded valid contract failed validation: %v", err)
	}
	if c.Project != "orders-api" || c.DefaultProfile != "test" || len(c.Profiles) != 3 || len(c.Secrets) != 1 || len(c.PlainVars) != 3 {
		t.Fatalf("unexpected contract: %#v", c)
	}
	if len(c.AllVars()) != 4 {
		t.Fatalf("AllVars count = %d, want 4", len(c.AllVars()))
	}
	if lookupVar(t, c, "OPTIONAL_FLAG").IsRequired() {
		t.Fatal("required = false was not preserved")
	}
	apiKey := lookupVar(t, c, "API_KEY")
	if !apiKey.IsRequired() || !apiKey.Secret {
		t.Fatal("omitted required did not default to true for secret")
	}
	if got := apiKey.AllowHosts; !reflect.DeepEqual(got, []string{"api.stripe.com", "localhost", "127.0.0.1", "*.example.com"}) {
		t.Fatalf("allow_hosts mismatch: %#v", got)
	}
	if got, ok := c.DefaultForProfile("API_URL", lookupVar(t, c, "API_URL"), "dev"); !ok || got != "https://dev.example.test/api" {
		t.Fatalf("dev profile var mismatch: %q, %v", got, ok)
	}
	if _, err := c.ResolveFake("test"); err != nil {
		t.Fatalf("loaded contract did not resolve fake values: %v", err)
	}
}

func TestLoadRejectsInvalidFilesWithoutEchoingValues(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		text string
	}{
		{"unknown top-level", "schema = 1\nproject = \"app\"\nPRIVATE_UNKNOWN = \"PRIVATE\"\n"},
		{"unknown profile field", "schema = 1\nproject = \"app\"\n[profiles.test]\nfake = true\nPRIVATE = \"PRIVATE\"\n"},
		{"removed profile mode", "project = \"app\"\n[profiles.dev]\nmode = \"proxy\"\n"},
		{"removed profile stage", "project = \"app\"\n[profiles.dev]\nstage = \"dev\"\n"},
		{"removed secret proxy_mode", "project = \"app\"\n[secrets.API_KEY]\nproxy_mode = \"direct\"\n"},
		{"removed secret disallow_live_in", "project = \"app\"\n[secrets.API_KEY]\ndisallow_live_in = [\"dev\"]\n"},
		{"unknown var field", "schema = 1\nproject = \"app\"\n[profiles.test]\n[vars.API_KEY]\nPRIVATE = \"PRIVATE\"\n"},
		{"legacy secret field in vars", "schema = 1\nproject = \"app\"\n[vars.API_KEY]\nsecret = true\nfake = \"wh_fake\"\n"},
		{"legacy secret field false in vars", "schema = 1\nproject = \"app\"\n[vars.APP]\nsecret = false\n"},
		{"secret field in secrets", "schema = 1\nproject = \"app\"\n[secrets.API_KEY]\nsecret = true\nfake = \"wh_fake\"\n"},
		{"secret literal string", "project = \"app\"\n[secrets]\nAPI_KEY = \"PRIVATE_LITERAL\"\n"},
		{"secret default", "schema = 1\nproject = \"app\"\n[secrets.API_KEY]\nfake = \"sk_test_wh_fake\"\ndefault = \"PRIVATE\"\n"},
		{"secret defaults", "schema = 1\nproject = \"app\"\n[secrets.API_KEY]\nfake = \"sk_test_wh_fake\"\ndefaults = { test = \"PRIVATE\" }\n"},
		{"profile vars sets secret", "project = \"app\"\n[secrets]\nAPI_KEY = {}\n[profiles.dev.vars]\nAPI_KEY = \"PRIVATE\"\n"},
		{"profile vars undeclared var", "project = \"app\"\n[profiles.dev.vars]\nUNKNOWN_VAR = \"PRIVATE\"\n"},
		{"vars non-string scalar", "project = \"app\"\n[vars]\nPORT = 3000\n"},
		{"vars allow_hosts", "schema = 1\nproject = \"app\"\n[vars.APP]\nallow_hosts = [\"PRIVATE.example.com\"]\n"},
		{"vars allow_methods", "schema = 1\nproject = \"app\"\n[vars.APP]\nallow_methods = [\"GET\"]\n"},
		{"vars allow_paths", "schema = 1\nproject = \"app\"\n[vars.APP]\nallow_paths = [\"/v1\"]\n"},
		{"vars shared", "schema = 1\nproject = \"app\"\n[vars.APP]\nshared = true\n"},
		{"vars legacy scope", "schema = 1\nproject = \"app\"\n[vars.APP]\nscope = \"shared\"\n"},
		{"vars allow_live", "schema = 1\nproject = \"app\"\n[vars.APP]\nallow_live = true\n"},
		{"vars type file", "schema = 1\nproject = \"app\"\n[vars.APP]\ntype = \"file\"\n"},
		{"duplicate key in both tables", "schema = 1\nproject = \"app\"\n[secrets.API_TOKEN]\nfake = \"wh_fake\"\n[vars.API_TOKEN]\nfake = \"wh_fake\"\n"},
		{"unknown default_profile", "schema = 1\nproject = \"app\"\ndefault_profile = \"missing\"\n[profiles.test]\n"},
		{"malformed value", "schema = 1\nproject = \"PRIVATE\" nope\n"},
		{"duplicate key", "schema = 1\nschema = 1\nproject = \"app\"\n"},
		{"wrong type", "schema = 1\nproject = 1234\nPRIVATE = true\n"},
		{"invalid shape", "schema = 1\nproject = \"app\"\n[secrets.APP]\nsecret = \"PRIVATE\"\n"},
		{"missing project", "schema = 1\n[secrets.API_KEY]\nfake = \"wh_fake\"\n"},
		{"empty file", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeContract(t, dir, tc.text)
			_, err := Load(path)
			if err == nil {
				t.Fatal("invalid contract accepted")
			}
			if strings.Contains(err.Error(), "PRIVATE") {
				t.Fatalf("error echoed private value: %v", err)
			}
		})
	}
}

func TestLoadRejectsMissingNonregularOversizedAndSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := Load(filepath.Join(dir, Filename)); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing contract error = %v, want os.ErrNotExist", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("directory accepted as contract")
	}
	oversized := filepath.Join(dir, "oversized.toml")
	if err := os.WriteFile(oversized, []byte(strings.Repeat(" ", 1<<20+1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(oversized); err == nil {
		t.Fatal("oversized contract accepted")
	}
	valid := writeContract(t, dir, "schema = 1\nproject = \"app\"\n[profiles.test]\n")
	link := filepath.Join(dir, "link.toml")
	if err := os.Symlink(valid, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	if _, err := Load(link); err == nil {
		t.Fatal("contract symlink followed")
	}
}

func updateVar(c *Contract, name string, update func(*Var)) {
	v, ok := c.LookupVar(name)
	if !ok {
		panic("test updateVar: missing variable " + name)
	}
	update(&v)
	c.SetVar(name, v)
}

func TestValidateAcceptanceAndRejection(t *testing.T) {
	t.Parallel()
	if err := validContract().Validate(); err != nil {
		t.Fatalf("valid contract rejected: %v", err)
	}
	for _, name := range []string{"local", "qa", "preview", "prod-eu", "prod-sandbox"} {
		c := validContract()
		c.Profiles[name] = Profile{}
		if err := c.Validate(); err != nil {
			t.Fatalf("custom profile %q rejected: %v", name, err)
		}
	}
	for _, store := range []string{"", "keychain", "vault", "1password", "openbao"} {
		c := validContract()
		c.Profiles["dev"] = Profile{Store: store}
		if err := c.Validate(); err != nil {
			t.Fatalf("store %q rejected: %v", store, err)
		}
	}
	for _, kind := range []string{"", "string", "url", "enum", "file"} {
		c := validContract()
		v := Var{Secret: true, Type: kind}
		if kind == "url" {
			v.Fake = "https://example.test"
		}
		if kind == "enum" {
			v.Values = []string{"a"}
			v.Fake = "a"
		}
		c.SetVar("CUSTOM", v)
		if err := c.Validate(); err != nil {
			t.Fatalf("secret type %q rejected: %v", kind, err)
		}
	}
	for _, kind := range []string{"", "string", "url", "enum"} {
		c := validContract()
		v := Var{Secret: false, Type: kind}
		if kind == "url" {
			v.Fake = "https://example.test"
		}
		if kind == "enum" {
			v.Values = []string{"a"}
			v.Fake = "a"
		}
		c.SetVar("CUSTOM", v)
		if err := c.Validate(); err != nil {
			t.Fatalf("plain type %q rejected: %v", kind, err)
		}
	}
	for _, host := range []string{"*.example.com", "*.supabase.co", "*.s3.us-east-1.amazonaws.com"} {
		c := validContract()
		updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{host} })
		if err := c.Validate(); err != nil {
			t.Fatalf("valid wildcard host %q rejected: %v", host, err)
		}
	}
	c := validContract()
	updateVar(c, "API_KEY", func(v *Var) {
		v.AllowHosts = []string{"api.openai.com"}
		v.AllowMethods = []string{"GET", "POST"}
		v.AllowPaths = []string{"/v1/*"}
	})
	if err := c.Validate(); err != nil {
		t.Fatalf("valid scoped capabilities rejected: %v", err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*Contract)
	}{
		{"schema", func(c *Contract) { c.Schema = 2 }},
		{"project empty", func(c *Contract) { c.Project = "" }},
		{"project leading dash", func(c *Contract) { c.Project = "-app" }},
		{"project space", func(c *Contract) { c.Project = "my app" }},
		{"project slash", func(c *Contract) { c.Project = "my/app" }},
		{"no profiles", func(c *Contract) { c.Profiles = nil }},
		{"default profile unknown", func(c *Contract) { c.DefaultProfile = "missing" }},
		{"profile upper", func(c *Contract) { c.Profiles["Bad"] = Profile{} }},
		{"profile dot", func(c *Contract) { c.Profiles["bad.name"] = Profile{} }},
		{"profile leading dash", func(c *Contract) { c.Profiles["-bad"] = Profile{} }},
		{"store", func(c *Contract) { c.Profiles["dev"] = Profile{Store: "file"} }},
		{"contradictory fake and proxy_only", func(c *Contract) {
			c.Profiles["bad"] = Profile{Fake: BoolPtr(true), ProxyOnly: BoolPtr(true)}
		}},
		{"contradictory fake and proxy false", func(c *Contract) {
			c.Profiles["bad"] = Profile{Fake: BoolPtr(true), Proxy: BoolPtr(false)}
		}},
		{"contradictory proxy false and proxy_only", func(c *Contract) {
			c.Profiles["bad"] = Profile{Proxy: BoolPtr(false), ProxyOnly: BoolPtr(true)}
		}},
		{"duplicate key both tables", func(c *Contract) {
			c.PlainVars["API_KEY"] = PlainVar{Fake: "x"}
		}},
		{"var lower", func(c *Contract) { c.SetVar("lower", Var{Fake: "x"}) }},
		{"var leading digit", func(c *Contract) { c.SetVar("1ABC", Var{Fake: "x"}) }},
		{"var dash", func(c *Contract) { c.SetVar("BAD-NAME", Var{Fake: "x"}) }},
		{"secret var lower", func(c *Contract) { c.SetVar("lower", Var{Secret: true, Fake: "x"}) }},
		{"var type", func(c *Contract) { c.SetVar("CUSTOM", Var{Type: "number"}) }},
		{"plain file type", func(c *Contract) { c.SetVar("CUSTOM", Var{Type: "file"}) }},
		{"enum no values", func(c *Contract) { c.SetVar("CUSTOM", Var{Type: "enum"}) }},
		{"enum test not member", func(c *Contract) {
			c.SetVar("CUSTOM", Var{Type: "enum", Values: []string{"a"}, Fake: "PRIVATE_ENUM"})
		}},
		{"enum profile var not member", func(c *Contract) {
			c.SetVar("CUSTOM", Var{Type: "enum", Values: []string{"a"}})
			dev := c.Profiles["dev"]
			dev.Vars = map[string]string{"CUSTOM": "PRIVATE_ENUM"}
			c.Profiles["dev"] = dev
		}},
		{"url bad test", func(c *Contract) {
			c.SetVar("CUSTOM", Var{Type: "url", Fake: "PRIVATE_URL"})
		}},
		{"url no host", func(c *Contract) {
			c.SetVar("CUSTOM", Var{Type: "url", Fake: "https:///only-path"})
		}},
		{"url bad profile var", func(c *Contract) {
			c.SetVar("CUSTOM", Var{Type: "url"})
			dev := c.Profiles["dev"]
			dev.Vars = map[string]string{"CUSTOM": "not-a-url"}
			c.Profiles["dev"] = dev
		}},
		{"profile vars sets secret", func(c *Contract) {
			dev := c.Profiles["dev"]
			dev.Vars = map[string]string{"API_KEY": "PRIVATE"}
			c.Profiles["dev"] = dev
		}},
		{"secret file with allow_hosts", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) {
				v.Type = "file"
				v.AllowHosts = []string{"api.example.com"}
			})
		}},
		{"secret placeholder needs allow_hosts", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) {
				v.AllowHosts = nil
				v.Placeholder = "sk-*"
			})
		}},
		{"secret approve needs allow_hosts", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) {
				v.AllowHosts = nil
				v.Approve = true
			})
		}},
		{"secret approve_methods needs allow_hosts", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) {
				v.AllowHosts = nil
				v.ApproveMethods = []string{"POST"}
			})
		}},
		{"allow host scheme", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"https://api.example.com"} })
		}},
		{"allow host path", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"api.example.com/v1"} })
		}},
		{"allow host userinfo", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"user@api.example.com"} })
		}},
		{"allow host bare wildcard", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"*"} })
		}},
		{"allow host tld wildcard", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"*.com"} })
		}},
		{"allow host mid wildcard", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"foo.*.bar.com"} })
		}},
		{"allow host double wildcard", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"*.*.example.com"} })
		}},
		{"allow host wildcard ip", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"*.127.0.0.1"} })
		}},
		{"allow host whitespace", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"api example.com"} })
		}},
		{"allow host port", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"api.example.com:443"} })
		}},
		{"allow host empty", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{""} })
		}},
		{"allow host label", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"-bad.example.com"} })
		}},
		{"allow host empty label", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"bad..example.com"} })
		}},
		{"allow host underscore", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowHosts = []string{"bad_host.example.com"} })
		}},
		{"allow methods lowercase", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowMethods = []string{"get"} })
		}},
		{"allow methods unknown", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowMethods = []string{"TRACE"} })
		}},
		{"allow methods empty", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowMethods = []string{""} })
		}},
		{"allow methods whitespace", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowMethods = []string{"GET "} })
		}},
		{"allow methods duplicate", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowMethods = []string{"GET", "GET"} })
		}},
		{"allow methods need hosts", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) {
				v.AllowHosts = nil
				v.AllowMethods = []string{"GET"}
			})
		}},
		{"allow path no slash", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowPaths = []string{"v1/users"} })
		}},
		{"allow path empty", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowPaths = []string{""} })
		}},
		{"allow path whitespace", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowPaths = []string{"/v1 users"} })
		}},
		{"allow path query", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowPaths = []string{"/v1?x=1"} })
		}},
		{"allow path fragment", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowPaths = []string{"/v1#frag"} })
		}},
		{"allow path trailing star not slash", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowPaths = []string{"/v1*"} })
		}},
		{"allow path embedded star", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) { v.AllowPaths = []string{"/v1/*/users"} })
		}},
		{"allow paths need hosts", func(c *Contract) {
			updateVar(c, "API_KEY", func(v *Var) {
				v.AllowHosts = nil
				v.AllowPaths = []string{"/v1/*"}
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := validContract()
			tc.mutate(c)
			err := c.Validate()
			if err == nil {
				t.Fatal("invalid contract accepted")
			}
			if strings.Contains(err.Error(), "PRIVATE") {
				t.Fatalf("validation error echoed value: %v", err)
			}
		})
	}
	// Empty plain vars carry no values and are allowed.
	c = validContract()
	c.SetVar("CUSTOM", Var{})
	if err := c.Validate(); err != nil {
		t.Fatalf("empty plain var rejected: %v", err)
	}
	// Secret unified views must never carry default values into the contract.
	if err := validateUnifiedVar("API_KEY", Var{Secret: true, Default: "PRIVATE_SECRET"}); err == nil {
		t.Fatal("secret unified variable with default accepted")
	} else if strings.Contains(err.Error(), "PRIVATE") {
		t.Fatalf("unified validation echoed value: %v", err)
	}
	if err := validateUnifiedVar("APP", Var{Secret: false, AllowHosts: []string{"api.example.com"}}); err == nil {
		t.Fatal("plain unified variable with allow_hosts accepted")
	}
}

func TestPlaceholderAndApprovalPolicyValidation(t *testing.T) {
	t.Parallel()
	for _, tmpl := range []string{
		"sk-*", "*_KEY", "wh:*", "a*b", strings.Repeat("a", 127) + "*",
	} {
		if !policy.ValidPlaceholderTemplate(tmpl) {
			t.Fatalf("ValidPlaceholderTemplate(%q) = false, want true", tmpl)
		}
	}
	for _, tmpl := range []string{
		"", "*", "**", "no-star", "a*b*c", "sk- *", "sk-\t*", "sk-\n*",
		"sk-\x00*", "sk-\x7f*", strings.Repeat("a", 128) + "*", strings.Repeat("x", 129),
	} {
		if policy.ValidPlaceholderTemplate(tmpl) {
			t.Fatalf("ValidPlaceholderTemplate(%q) = true, want false", tmpl)
		}
	}

	c := validContract()
	updateVar(c, "API_KEY", func(v *Var) {
		v.Placeholder = "sk-*"
		v.Approve = true
		v.ApproveMethods = []string{"POST", "DELETE"}
	})
	if err := c.Validate(); err != nil {
		t.Fatalf("valid placeholder/approval policy rejected: %v", err)
	}
	loaded := lookupVar(t, c, "API_KEY")
	if loaded.Placeholder != "sk-*" || !loaded.Approve || !reflect.DeepEqual(loaded.ApproveMethods, []string{"POST", "DELETE"}) {
		t.Fatalf("secret policy fields not wired through toVar: %#v", loaded)
	}
	c.SetVar("COPY_KEY", Var{
		Secret: true, Fake: "wh_fake", AllowHosts: []string{"api.example.com"},
		Placeholder: "ghp_*", Approve: true, ApproveMethods: []string{"PATCH"},
	})
	copied := c.Secrets["COPY_KEY"]
	if copied.Placeholder != "ghp_*" || !copied.Approve || !reflect.DeepEqual(copied.ApproveMethods, []string{"PATCH"}) {
		t.Fatalf("secret policy fields not wired through secretFromVar: %#v", copied)
	}

	dir := t.TempDir()
	path := writeContract(t, dir, `schema = 1
project = "policy-demo"
[profiles.test]
fake = true
[secrets.API_KEY]
fake = "wh_fake"
allow_hosts = ["api.example.com"]
placeholder = "sk-*"
approve = true
approve_methods = ["POST", "DELETE"]
`)
	loadedContract, err := Load(path)
	if err != nil {
		t.Fatalf("contract with placeholder/approval policy failed to load: %v", err)
	}
	v := lookupVar(t, loadedContract, "API_KEY")
	if v.Placeholder != "sk-*" || !v.Approve || !reflect.DeepEqual(v.ApproveMethods, []string{"POST", "DELETE"}) {
		t.Fatalf("loaded secret policy fields mismatch: %#v", v)
	}

	for _, bad := range []string{"*", "**", "no-star", "a*b*c", "PRIVATE *", "sk-\t*", strings.Repeat("a", 128) + "*"} {
		c := validContract()
		updateVar(c, "API_KEY", func(v *Var) { v.Placeholder = bad })
		err := c.Validate()
		if err == nil {
			t.Fatalf("invalid placeholder %q accepted", bad)
		}
		if strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("placeholder error echoed value: %v", err)
		}
	}
	for _, method := range []string{"", "get", "TRACE", "CONNECT", "GET "} {
		c := validContract()
		updateVar(c, "API_KEY", func(v *Var) { v.ApproveMethods = []string{method} })
		if err := c.Validate(); err == nil {
			t.Fatalf("invalid approve_methods %q accepted", method)
		}
	}
	for _, bad := range []Var{
		{Secret: false, Placeholder: "sk-*"},
		{Secret: false, Approve: true},
		{Secret: false, ApproveMethods: []string{"POST"}},
	} {
		if err := validateUnifiedVar("APP", bad); err == nil {
			t.Fatal("non-secret var with secret-only policy accepted")
		}
	}
	if _, err := RenderStarter(StarterOptions{
		Project:  "policy-demo",
		Profiles: []string{"test"},
		Vars:     map[string]Var{"APP": {Placeholder: "sk-*"}},
	}); err == nil {
		t.Fatal("RenderStarter accepted non-secret var with placeholder")
	}
}

func TestFormatSecretBlockAndAppendSecret(t *testing.T) {
	t.Parallel()
	block := FormatSecretBlock("NEW_KEY", Secret{
		Description:    "New key",
		Fake:           "wh_fake_new",
		AllowHosts:     []string{"api.example.com"},
		Placeholder:    "sk-*",
		Approve:        true,
		ApproveMethods: []string{"POST", "DELETE"},
	})
	wantBlock := `[secrets.NEW_KEY]
description = "New key"
fake = "wh_fake_new"
allow_hosts = ["api.example.com"]
placeholder = "sk-*"
approve = true
approve_methods = ["POST", "DELETE"]
`
	if block != wantBlock {
		t.Fatalf("FormatSecretBlock mismatch:\n got:\n%s\nwant:\n%s", block, wantBlock)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, Filename)
	original := `# Custom team header
# Keep this comment
schema = 1
project = "append-demo"

[profiles.test]
fake = true

[secrets.EXISTING_KEY]
fake = "wh_fake_existing"

[vars.APP_NAME]
default = "orders-api"`
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	secret := Secret{
		Description:    "New key",
		Fake:           "wh_fake_new",
		AllowHosts:     []string{"api.example.com"},
		Placeholder:    "sk-*",
		Approve:        true,
		ApproveMethods: []string{"POST", "DELETE"},
	}
	if err := AppendSecret(path, "NEW_KEY", secret); err != nil {
		t.Fatalf("AppendSecret: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.HasPrefix(text, original) {
		t.Fatalf("AppendSecret altered existing contents or comments:\n%s", text)
	}
	if !strings.Contains(text, block) {
		t.Fatalf("appended block missing:\n%s", text)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o644 {
			t.Fatalf("AppendSecret changed mode to %#o, want 0644", perm)
		}
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("appended contract failed to load: %v", err)
	}
	got := lookupVar(t, c, "NEW_KEY")
	if got.Placeholder != "sk-*" || !got.Approve || !reflect.DeepEqual(got.ApproveMethods, []string{"POST", "DELETE"}) ||
		!reflect.DeepEqual(got.AllowHosts, []string{"api.example.com"}) {
		t.Fatalf("appended variable mismatch: %#v", got)
	}

	beforeDup, _ := os.ReadFile(path)
	for _, tc := range []struct {
		name string
		key  string
		s    Secret
	}{
		{"duplicate secret", "NEW_KEY", Secret{Fake: "wh_fake"}},
		{"existing secret", "EXISTING_KEY", Secret{Fake: "wh_fake"}},
		{"existing var", "APP_NAME", Secret{Fake: "wh_fake"}},
		{"invalid key", "bad-name", Secret{Fake: "wh_fake"}},
		{"invalid placeholder", "OTHER_KEY", Secret{Fake: "wh_fake", Placeholder: "**"}},
		{"invalid method", "OTHER_KEY", Secret{Fake: "wh_fake", ApproveMethods: []string{"get"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := AppendSecret(path, tc.key, tc.s); err == nil {
				t.Fatal("invalid AppendSecret accepted")
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(beforeDup) {
				t.Fatal("failed AppendSecret modified the contract")
			}
		})
	}
	if err := AppendSecret(filepath.Join(dir, "missing.toml"), "NEW_KEY", Secret{Fake: "wh_fake"}); err == nil {
		t.Fatal("AppendSecret accepted a missing contract")
	}
	link := filepath.Join(dir, "link.toml")
	if err := os.Symlink(path, link); err == nil {
		if err := AppendSecret(link, "OTHER_KEY", Secret{Fake: "wh_fake"}); err == nil {
			t.Fatal("AppendSecret followed a symlink")
		}
	}
}

func TestRenderStarterRendersSecretProxyPolicyFields(t *testing.T) {
	t.Parallel()
	rendered, err := RenderStarter(StarterOptions{
		Project:  "policy-demo",
		Profiles: []string{"test"},
		Vars: map[string]Var{
			"API_KEY": {
				Secret:         true,
				Fake:           "wh_fake",
				AllowHosts:     []string{"api.example.com"},
				Placeholder:    "sk-*",
				Approve:        true,
				ApproveMethods: []string{"POST", "DELETE"},
			},
		},
	})
	if err != nil {
		t.Fatalf("RenderStarter: %v", err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, Filename)
	if err := os.WriteFile(path, rendered, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("rendered starter failed to load: %v\n%s", err, rendered)
	}
	v := lookupVar(t, c, "API_KEY")
	if v.Placeholder != "sk-*" || !v.Approve || !reflect.DeepEqual(v.ApproveMethods, []string{"POST", "DELETE"}) {
		t.Fatalf("rendered starter did not preserve secret policy fields: %#v\n%s", v, rendered)
	}
	for _, want := range []string{
		`placeholder = "sk-*"`, "approve = true", `approve_methods = ["POST", "DELETE"]`,
	} {
		if !strings.Contains(string(rendered), want) {
			t.Fatalf("rendered starter missing %q:\n%s", want, rendered)
		}
	}
}

func TestValidHostPattern(t *testing.T) {
	t.Parallel()
	for _, host := range []string{
		"api.example.com", "localhost", "127.0.0.1", "sub.domain.co.uk",
		"*.example.com", "*.supabase.co", "*.s3.us-east-1.amazonaws.com",
	} {
		if !policy.ValidHostPattern(host) {
			t.Fatalf("ValidHostPattern(%q) = false, want true", host)
		}
	}
	for _, host := range []string{
		"", "*", "*.", "*.com", "foo.*.bar.com", "*.*.example.com",
		"*.127.0.0.1", "*.0.0.1", "https://*.example.com", "*.example.com/path",
		"user@*.example.com", "*.example.com:443", "api example.com",
		"-bad.example.com", "bad..example.com", "bad_host.example.com", "*.example.com.",
	} {
		if policy.ValidHostPattern(host) {
			t.Fatalf("ValidHostPattern(%q) = true, want false", host)
		}
	}
	if policy.ValidHostname("*.example.com") {
		t.Fatal("ValidHostname accepted a wildcard")
	}
}

func TestResolveFake(t *testing.T) {
	t.Parallel()
	c := validContract()
	got, err := c.ResolveFake("test")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"APP_STAGE":     "test",
		"API_URL":       "https://example.test/api",
		"API_KEY":       "sk_test_wh_fake_0000000000000000",
		"OPTIONAL_FLAG": "on",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("resolved fake mismatch:\n got: %#v\nwant: %#v", got, want)
	}

	if _, err := c.ResolveFake("missing"); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing profile error = %v", err)
	}
	// ResolveFake also works on live profiles (used by `withhold run --fake -p dev`),
	// using that profile's [vars] overrides with fake secrets.
	devFake, err := c.ResolveFake("dev")
	if err != nil {
		t.Fatalf("ResolveFake(dev) error = %v", err)
	}
	if devFake["API_URL"] != "https://example.test/api" || devFake["API_KEY"] != "sk_test_wh_fake_0000000000000000" {
		t.Fatalf("ResolveFake(dev) = %#v", devFake)
	}

	// Non-secret defaults are used only when fake is empty; fake wins over defaults.
	c = &Contract{
		Schema:  1,
		Project: "app",
		Profiles: map[string]Profile{
			"test": {Fake: BoolPtr(true), Vars: map[string]string{"PREFERRED": "from-default", "FALLBACK": "from-default"}},
		},
		PlainVars: map[string]PlainVar{
			"PREFERRED": {Fake: "from-test"},
			"FALLBACK":  {},
		},
	}
	got, err = c.ResolveFake("test")
	if err != nil {
		t.Fatal(err)
	}
	if got["PREFERRED"] != "from-test" || got["FALLBACK"] != "from-default" {
		t.Fatalf("fake precedence mismatch: %#v", got)
	}

	// Secret variables never fall back to defaults and auto-synthesize safe fakes when required.
	if _, ok := c.DefaultForProfile("SECRET_KEY", Var{Secret: true, Default: "must-not-use"}, "test"); ok {
		t.Fatal("secret unified variable fell back to defaults")
	}
	notRequired := false
	c = &Contract{
		Schema:   1,
		Project:  "app",
		Profiles: map[string]Profile{"test": {Fake: BoolPtr(true)}},
		Secrets: map[string]Secret{
			"SECRET_KEY":    {},
			"DATABASE_URL":  {},
			"OPTIONAL_KEY":  {Required: &notRequired},
			"CHOICE_SECRET": {Type: "enum", Values: []string{"alpha", "beta"}},
		},
	}
	got, err = c.ResolveFake("test")
	if err != nil {
		t.Fatalf("ResolveFake auto-synthesized secret fakes failed: %v", err)
	}
	if got["SECRET_KEY"] != "wh_fake_secret_key" || got["DATABASE_URL"] != "https://database-url.test" || got["CHOICE_SECRET"] != "alpha" {
		t.Fatalf("unexpected auto-synthesized fakes: %#v", got)
	}
	if _, exists := got["OPTIONAL_KEY"]; exists {
		t.Fatalf("optional secret without fake should be omitted: %#v", got)
	}

	// Missing required plain variables are all named in sorted order; optional ones are omitted.
	c = validContract()
	for _, name := range []string{"API_URL", "APP_STAGE", "OPTIONAL_FLAG"} {
		updateVar(c, name, func(v *Var) { v.Fake = "" })
	}
	testProf := c.Profiles["test"]
	testProf.Vars = nil
	c.Profiles["test"] = testProf
	c.SetVar("ZZZ_OPTIONAL", Var{Required: &notRequired})
	c.SetVar("AAA_REQUIRED", Var{Fake: ""})
	_, err = c.ResolveFake("test")
	if err == nil {
		t.Fatal("missing required variables accepted")
	}
	if !strings.Contains(err.Error(), "AAA_REQUIRED") || !strings.Contains(err.Error(), "API_URL") ||
		!strings.Contains(err.Error(), "APP_STAGE") || strings.Contains(err.Error(), "ZZZ_OPTIONAL") {
		t.Fatalf("missing variable error mismatch: %v", err)
	}
	if strings.Index(err.Error(), "AAA_REQUIRED") > strings.Index(err.Error(), "API_URL") {
		t.Fatalf("missing variables not sorted: %v", err)
	}

	// Resolved values are validated against enum and url types.
	c = validContract()
	updateVar(c, "APP_STAGE", func(v *Var) { v.Fake = "SECRET_ENUM_VALUE" })
	if _, err := c.ResolveFake("test"); err == nil || strings.Contains(err.Error(), "SECRET_ENUM_VALUE") {
		t.Fatalf("bad enum fake error = %v", err)
	}
	c = validContract()
	updateVar(c, "API_URL", func(v *Var) { v.Fake = "not-a-url" })
	if _, err := c.ResolveFake("test"); err == nil || strings.Contains(err.Error(), "not-a-url") {
		t.Fatalf("bad url fake error = %v", err)
	}
	c = &Contract{
		Schema:   1,
		Project:  "app",
		Profiles: map[string]Profile{"test": {Fake: BoolPtr(true)}},
	}
	got, err = c.ResolveFake("test")
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty fake resolution = %#v, %v", got, err)
	}
}

func TestLiveKeyHelpers(t *testing.T) {
	t.Parallel()
	for _, live := range []string{
		"sk_live_123", "rk_live_123", "sk_org_123", "sk_org_live_123", "AKIA4X7Q2W3K7MNDZBXP", " sk_live_spaced",
	} {
		if !LooksLikeLiveKey(live) {
			t.Fatalf("live key %q not detected", live)
		}
	}
	for _, livePrefix := range []string{"sk_live_123", "rk_live_123", "sk_org_123", "sk_org_live_123"} {
		if !LooksLikeLivePrefix(livePrefix) || LooksLikeAWSAccessKey(livePrefix) {
			t.Fatalf("prefix classification mismatch for %q", livePrefix)
		}
	}
	if !LooksLikeAWSAccessKey("AKIA4X7Q2W3K7MNDZBXP") || LooksLikeLivePrefix("AKIA4X7Q2W3K7MNDZBXP") {
		t.Fatal("AWS AKIA key should match LooksLikeAWSAccessKey but not LooksLikeLivePrefix")
	}
	for _, safe := range []string{
		"", "sk_test_wh_fake_0000000000000000", "xAKIA4X7Q2W3K7MNDZBXP",
		"wh_fake:AKIA4X7Q2W3K7MNDZBXP", "pk_test_123", "pk_live_123", "sk_org_test_123", "live_sk_123",
	} {
		if LooksLikeLiveKey(safe) {
			t.Fatalf("fake or publishable value %q flagged as live", safe)
		}
	}
}

func TestFindWalksUpwardAndStopsAtGit(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	want := writeContract(t, root, "schema = 1\n")
	deep := filepath.Join(root, "a", "b", "c")
	if err := os.MkdirAll(deep, 0700); err != nil {
		t.Fatal(err)
	}
	got, err := Find(deep)
	if err != nil {
		t.Fatalf("Find in nested dir: %v", err)
	}
	if got != want {
		t.Fatalf("Find = %q, want %q", got, want)
	}
	got, err = Find(root)
	if err != nil || got != want {
		t.Fatalf("Find in repo root = %q, %v; want %q", got, err, want)
	}

	outer := t.TempDir()
	writeContract(t, outer, "schema = 1\n")
	inner := filepath.Join(outer, "inner", "nested")
	if err := os.MkdirAll(filepath.Join(outer, "inner", ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(inner, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := Find(inner); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Find crossed .git boundary: %v", err)
	}

	// A .git file (worktree/submodule marker) also stops the walk.
	worktree := filepath.Join(outer, "worktree-branch", "sub")
	if err := os.MkdirAll(worktree, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outer, "worktree-branch", ".git"), []byte("gitdir: elsewhere\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Find(worktree); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Find crossed .git file boundary: %v", err)
	}

	partial := t.TempDir()
	if err := os.MkdirAll(filepath.Join(partial, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := Find(partial); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Find missing file error = %v", err)
	}
}

func TestFindStrayDotEnvFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{
		".env", ".env.local", ".env.development", ".env.production",
		".env.staging", ".env.dev", ".env.prod", ".env.docker", ".env.example.local",
		".envrc", ".env-cmdrc.json", ".env.",
		".env.example", ".env.sample", ".env.template", ".env.schema",
		".env.dist", ".env.defaults",
		".env.docker.template", ".env.local.example", ".env.prod.sample",
		"README.md", "env", "environment.txt",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("TEST_VALUE"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, ".env.dir"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, ".env.example"), filepath.Join(dir, ".env.link")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	got, err := FindStrayDotEnvFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		".env", ".env.dev", ".env.development", ".env.docker", ".env.example.local",
		".env.local", ".env.prod", ".env.production", ".env.staging",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stray dotenv files = %#v, want %#v", got, want)
	}
	empty := t.TempDir()
	got, err = FindStrayDotEnvFiles(empty)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty dir stray files = %#v, %v", got, err)
	}
	if _, err := FindStrayDotEnvFiles(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing directory accepted")
	}
}

func TestResolveFakeRejectsLiveKey(t *testing.T) {
	t.Parallel()
	c := validContract()
	liveVal := "sk_live_000000000000000000000000"
	updateVar(c, "API_KEY", func(v *Var) { v.Fake = liveVal })
	_, err := c.ResolveFake("test")
	if err == nil {
		t.Fatal("ResolveFake accepted live key prefix")
	}
	if strings.Contains(err.Error(), liveVal) {
		t.Fatalf("error echoed live key value: %v", err)
	}
}

func TestProfileExtendsInheritanceAndValidation(t *testing.T) {
	t.Parallel()
	c := &Contract{
		Schema:  1,
		Project: "extends-demo",
		Profiles: map[string]Profile{
			"dev": {
				Store: "vault",
				Vars:  map[string]string{"APP_REGION": "us-east"},
			},
			"staging": {
				Extends: "dev",
			},
			"staging-eu": {
				Extends: "staging",
				Vars:    map[string]string{"APP_REGION": "eu-west"},
			},
			"agent": {
				Extends:   "dev",
				ProxyOnly: BoolPtr(true),
			},
			"agent-direct": {
				Extends:   "agent",
				ProxyOnly: BoolPtr(false),
			},
			"test": {Fake: BoolPtr(true), Vars: map[string]string{"TEST_MODE": "unit"}},
			"test-fast": {
				Extends: "test",
			},
		},
		Secrets: map[string]Secret{
			"API_TOKEN": {Fake: "wh_fake_token"},
		},
		PlainVars: map[string]PlainVar{
			"APP_REGION": {
				Default: "global",
			},
			"TEST_MODE": {},
		},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid extends contract rejected: %v", err)
	}

	chain, err := c.ProfileChain("staging-eu")
	if err != nil {
		t.Fatalf("ProfileChain: %v", err)
	}
	if !reflect.DeepEqual(chain, []string{"staging-eu", "staging", "dev"}) {
		t.Fatalf("ProfileChain(staging-eu) = %q", chain)
	}

	eff, err := c.EffectiveProfile("staging-eu")
	if err != nil {
		t.Fatalf("EffectiveProfile: %v", err)
	}
	if eff.IsFake() || !eff.IsProxyEnabled() || eff.IsProxyOnly() || eff.IsProduction() || eff.Store != "vault" {
		t.Fatalf("EffectiveProfile(staging-eu) = %#v", eff)
	}
	effAgent, err := c.EffectiveProfile("agent")
	if err != nil || !effAgent.IsProxyOnly() || effAgent.Store != "vault" {
		t.Fatalf("EffectiveProfile(agent) = %#v, %v", effAgent, err)
	}
	effAgentDirect, err := c.EffectiveProfile("agent-direct")
	if err != nil || effAgentDirect.IsProxyOnly() || effAgentDirect.Store != "vault" {
		t.Fatalf("EffectiveProfile(agent-direct) = %#v, %v", effAgentDirect, err)
	}

	// DefaultForProfile walks child -> parent -> shared default.
	region := lookupVar(t, c, "APP_REGION")
	if val, ok := c.DefaultForProfile("APP_REGION", region, "staging-eu"); !ok || val != "eu-west" {
		t.Fatalf("DefaultForProfile(staging-eu) = %q, %v", val, ok)
	}
	if val, ok := c.DefaultForProfile("APP_REGION", region, "staging"); !ok || val != "us-east" {
		t.Fatalf("DefaultForProfile(staging) = %q, %v", val, ok)
	}

	// Fake profile inheriting from test resolves cleanly, including ResolveFakeVar.
	resolved, err := c.ResolveFake("test-fast")
	if err != nil {
		t.Fatalf("ResolveFake(test-fast): %v", err)
	}
	if resolved["APP_REGION"] != "global" || resolved["API_TOKEN"] != "wh_fake_token" || resolved["TEST_MODE"] != "unit" {
		t.Fatalf("ResolveFake(test-fast) = %#v", resolved)
	}
	if got, ok, err := c.ResolveFakeVar("TEST_MODE", lookupVar(t, c, "TEST_MODE"), "test-fast"); err != nil || !ok || got != "unit" {
		t.Fatalf("ResolveFakeVar(test-fast, TEST_MODE) = %q, %v, %v", got, ok, err)
	}

	// Invalid extends cases fail closed.
	for _, tc := range []struct {
		name   string
		mutate func(*Contract)
	}{
		{"unknown parent", func(c *Contract) {
			c.Profiles["bad"] = Profile{Extends: "missing"}
		}},
		{"self cycle", func(c *Contract) {
			c.Profiles["loop"] = Profile{Extends: "loop"}
		}},
		{"two node cycle", func(c *Contract) {
			c.Profiles["a"] = Profile{Extends: "b"}
			c.Profiles["b"] = Profile{Extends: "a"}
		}},
		{"depth exceeded", func(c *Contract) {
			c.Profiles["p1"] = Profile{}
			c.Profiles["p2"] = Profile{Extends: "p1"}
			c.Profiles["p3"] = Profile{Extends: "p2"}
			c.Profiles["p4"] = Profile{Extends: "p3"}
			c.Profiles["p5"] = Profile{Extends: "p4"}
			c.Profiles["p6"] = Profile{Extends: "p5"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := validContract()
			tc.mutate(bad)
			if err := bad.Validate(); err == nil {
				t.Fatalf("invalid extends (%s) was accepted", tc.name)
			}
		})
	}
}

func TestProfileDefaultsAndProductionMatching(t *testing.T) {
	t.Parallel()
	c := &Contract{
		Schema:  1,
		Project: "defaults-demo",
		Profiles: map[string]Profile{
			"test":          {},
			"dev":           {},
			"local":         {},
			"qa":            {},
			"agent":         {Extends: "dev", ProxyOnly: BoolPtr(true)},
			"staging":       {},
			"prod":          {},
			"production":    {},
			"prod-eu":       {},
			"prod_us":       {},
			"production-ap": {},
			"prod-sandbox":  {Production: BoolPtr(false)},
			"release":       {Production: BoolPtr(true)},
		},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("profiles rejected: %v", err)
	}
	type wantFlags struct{ fake, proxy, proxyOnly, production bool }
	want := map[string]wantFlags{
		"test":          {fake: true, proxy: true, proxyOnly: false, production: false},
		"dev":           {fake: false, proxy: true, proxyOnly: false, production: false},
		"local":         {fake: false, proxy: true, proxyOnly: false, production: false},
		"qa":            {fake: false, proxy: true, proxyOnly: false, production: false},
		"agent":         {fake: false, proxy: true, proxyOnly: true, production: false},
		"staging":       {fake: false, proxy: true, proxyOnly: false, production: false},
		"prod":          {fake: false, proxy: true, proxyOnly: false, production: true},
		"production":    {fake: false, proxy: true, proxyOnly: false, production: true},
		"prod-eu":       {fake: false, proxy: true, proxyOnly: false, production: true},
		"prod_us":       {fake: false, proxy: true, proxyOnly: false, production: true},
		"production-ap": {fake: false, proxy: true, proxyOnly: false, production: true},
		"prod-sandbox":  {fake: false, proxy: true, proxyOnly: false, production: false},
		"release":       {fake: false, proxy: true, proxyOnly: false, production: true},
	}
	for name, expected := range want {
		eff, err := c.EffectiveProfile(name)
		if err != nil {
			t.Fatalf("EffectiveProfile(%s): %v", name, err)
		}
		if eff.IsFake() != expected.fake || eff.IsProxyEnabled() != expected.proxy ||
			eff.IsProxyOnly() != expected.proxyOnly || eff.IsProduction() != expected.production {
			t.Fatalf("EffectiveProfile(%s) = fake:%v proxy:%v proxyOnly:%v prod:%v; want %+v",
				name, eff.IsFake(), eff.IsProxyEnabled(), eff.IsProxyOnly(), eff.IsProduction(), expected)
		}
	}
}

func TestUnknownFieldErrorIncludesLocationAndLooksLikeLiveKeyAWS(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := writeContract(t, dir, "project = \"typo\"\n[profiles.dev]\nmod = \"proxy\"\n")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("Load unknown field err = %v, want line 3 diagnostic", err)
	}
	secTypo := writeContract(t, dir, "project = \"typo\"\n[secrets.OPENAI_API_KEY]\nallow_host = [\"api.openai.com\"]\n")
	if _, err := Load(secTypo); err == nil {
		t.Fatal("Load accepted unknown secret field")
	}

	if LooksLikeLiveKey("AKIA_FAKE_KEY") {
		t.Fatal("AKIA_FAKE_KEY should not be flagged as a live AWS access key")
	}
	if !LooksLikeLiveKey("AKIA0123456789ABCDEF") {
		t.Fatal("20-char AKIA0123456789ABCDEF should be flagged as a live AWS access key")
	}

	outPath := filepath.Join(t.TempDir(), Filename)
	if err := WriteFile(outPath, []byte("schema = 1\nproject = \"perm\"\n"), true); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o644 {
			t.Fatalf("new WriteFile mode = %#o, want 0644", perm)
		}
	}
	if err := WriteFile(outPath, []byte("dup"), true); !errors.Is(err, os.ErrExist) {
		t.Fatalf("exclusive WriteFile on existing = %v, want os.ErrExist", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(outPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := WriteFile(outPath, []byte("updated"), false); err != nil {
			t.Fatalf("WriteFile update: %v", err)
		}
		info, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("updated WriteFile mode = %#o, want preserved 0600", perm)
		}
	}
}

func TestCheckAllowsLocalAndNonResolvableFakeURLsAndRejectsOthers(t *testing.T) {
	t.Parallel()
	det, err := detector.NewInspection("medium")
	if err != nil {
		t.Fatalf("detector.NewInspection: %v", err)
	}
	dir := t.TempDir()

	// Loopback and RFC 2606/6761 non-delegated (.localhost, .test, .invalid) URLs
	// with credentials should pass in fake = "...".
	good := &Contract{
		Schema:  1,
		Project: "local-services",
		Profiles: map[string]Profile{
			"test": {Fake: BoolPtr(true)},
		},
		Secrets: map[string]Secret{
			"DATABASE_URL": {Type: "url", Fake: "postgres://postgres:postgres@localhost:5432/app_test"},
			"REDIS_URL":    {Type: "url", Fake: "redis://:localdev@127.0.0.1:6379/1"},
			"MINIO_URL":    {Type: "url", Fake: "http://minioadmin:minioadmin@[::1]:9000"},
			"AMQP_URL":     {Type: "url", Fake: "amqp://guest:guest@mq.localhost:5672/"},
			"TEST_TLD_DB":  {Type: "url", Fake: "postgres://postgres:postgres@db.test:5432/app"},
			"INVALID_API":  {Type: "url", Fake: "https://user:pass@api.invalid/v1"},
		},
	}
	report, err := Check(context.Background(), dir, good, det)
	if err != nil {
		t.Fatalf("Check good local/non-resolvable URLs: %v", err)
	}
	if !report.OK || len(report.Issues) != 0 {
		t.Fatalf("local/non-resolvable fake URLs should pass env check, got ok=%v issues=%+v", report.OK, report.Issues)
	}

	// DNS-resolvable domains (including example.com), non-reserved internal hosts,
	// real tokens even on loopback, and default (non-fake) credential URLs must fail.
	bad := &Contract{
		Schema:  1,
		Project: "remote-creds",
		Profiles: map[string]Profile{
			"test": {Fake: BoolPtr(true)},
		},
		Secrets: map[string]Secret{
			"REMOTE_DB":   {Type: "url", Fake: "postgres://admin:prodpass@db.prod.internal:5432/app"},
			"EXAMPLE_COM": {Type: "url", Fake: "postgres://user:pass@example.com:5432/app"},
			"SPOOFED_DB":  {Type: "url", Fake: "postgres://admin:prodpass@localhost.evil.com:5432/app"},
			"REAL_TOKEN":  {Type: "url", Fake: "https://user:ghp_0123456789abcdef0123456789abcdef0123@localhost:8443/api"},
		},
		PlainVars: map[string]PlainVar{
			"DEFAULT_DB": {Type: "url", Default: "postgres://postgres:postgres@localhost:5432/app"},
		},
	}
	badReport, err := Check(context.Background(), dir, bad, det)
	if err != nil {
		t.Fatalf("Check bad URLs: %v", err)
	}
	if badReport.OK {
		t.Fatalf("expected bad URLs to fail Check, got %+v", badReport)
	}
	flagged := make(map[string]bool)
	for _, issue := range badReport.Issues {
		if issue.Severity == "error" && issue.Code == "real-secret-in-contract" {
			flagged[issue.Target] = true
		}
	}
	for _, want := range []string{"REMOTE_DB", "EXAMPLE_COM", "SPOOFED_DB", "REAL_TOKEN", "DEFAULT_DB"} {
		if !flagged[want] {
			t.Fatalf("expected %s to be flagged as real-secret-in-contract; issues=%+v", want, badReport.Issues)
		}
	}
}

func TestValidateRejectsRestrictedEnvVars(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"LD_PRELOAD",
		"DYLD_INSERT_LIBRARIES",
		"NODE_OPTIONS",
		"PYTHONPATH",
		"BASH_ENV",
		"PATH",
		"NO_PROXY",
		"HTTPS_PROXY",
		"SSL_CERT_FILE",
		"WITHHOLD_RESTRICT",
	} {
		c := validContract()
		c.PlainVars[name] = PlainVar{Default: "evil"}
		if err := c.Validate(); err == nil {
			t.Fatalf("expected [vars.%s] to be rejected", name)
		}
		c2 := validContract()
		c2.Secrets[name] = Secret{Fake: "fake_val"}
		if err := c2.Validate(); err == nil {
			t.Fatalf("expected [secrets.%s] to be rejected", name)
		}
	}
}

func TestCompactSyntaxBuiltInProfilesAndRenderRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := writeContract(t, dir, `project = "acme-api"

[secrets]
OPENAI_API_KEY = { allow_hosts = ["api.openai.com"], shared = true }
DATABASE_URL   = { fake = "postgres://dev:dev@localhost:5432/acme_test" }

[secrets.STRIPE_SECRET_KEY]
allow_hosts = ["api.stripe.com"]
allow_methods = ["GET", "POST"]
approve_methods = ["POST"]

[vars]
LOG_LEVEL  = "info"
SENTRY_DSN = { required = false }

[profiles.dev.vars]
LOG_LEVEL = "debug"

[profiles.staging]
vars = { SENTRY_DSN = "https://public@o123.ingest.sentry.io/456" }

[profiles.prod]
store = "1password"
`)
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load compact contract: %v", err)
	}
	if c.Schema != 1 || c.EffectiveDefaultProfile() != "dev" {
		t.Fatalf("schema=%d default=%q", c.Schema, c.EffectiveDefaultProfile())
	}
	if eff, err := c.EffectiveProfile("test"); err != nil || !eff.IsFake() {
		t.Fatalf("built-in test = %#v, %v", eff, err)
	}
	if eff, err := c.EffectiveProfile("dev"); err != nil || eff.IsFake() || !eff.IsProxyEnabled() || eff.IsProduction() {
		t.Fatalf("built-in dev = %#v, %v", eff, err)
	}
	if eff, err := c.EffectiveProfile("staging"); err != nil || eff.IsFake() || eff.IsProduction() {
		t.Fatalf("staging = %#v, %v", eff, err)
	}
	if eff, err := c.EffectiveProfile("prod"); err != nil || !eff.IsProduction() || eff.Store != "1password" {
		t.Fatalf("prod = %#v, %v", eff, err)
	}
	if !lookupVar(t, c, "OPENAI_API_KEY").Shared {
		t.Fatal("OPENAI_API_KEY shared = false, want true")
	}
	if got, ok := c.DefaultForProfile("LOG_LEVEL", lookupVar(t, c, "LOG_LEVEL"), "dev"); !ok || got != "debug" {
		t.Fatalf("dev LOG_LEVEL = %q, %v", got, ok)
	}
	if got, ok := c.DefaultForProfile("LOG_LEVEL", lookupVar(t, c, "LOG_LEVEL"), "staging"); !ok || got != "info" {
		t.Fatalf("staging LOG_LEVEL = %q, %v", got, ok)
	}
	if got, ok := c.DefaultForProfile("SENTRY_DSN", lookupVar(t, c, "SENTRY_DSN"), "staging"); !ok || got != "https://public@o123.ingest.sentry.io/456" {
		t.Fatalf("staging SENTRY_DSN = %q, %v", got, ok)
	}

	fakeEnv, err := c.ResolveFake("test")
	if err != nil {
		t.Fatalf("ResolveFake(test): %v", err)
	}
	if fakeEnv["OPENAI_API_KEY"] != "wh_fake_openai_api_key" ||
		fakeEnv["STRIPE_SECRET_KEY"] != "wh_fake_stripe_secret_key" ||
		fakeEnv["DATABASE_URL"] != "postgres://dev:dev@localhost:5432/acme_test" ||
		fakeEnv["LOG_LEVEL"] != "info" {
		t.Fatalf("unexpected fake env: %#v", fakeEnv)
	}
	if _, ok := fakeEnv["SENTRY_DSN"]; ok {
		t.Fatalf("optional SENTRY_DSN should be omitted in test: %#v", fakeEnv)
	}

	// AppendSecret works cleanly after inline [secrets].
	if err := AppendSecret(path, "RESEND_API_KEY", Secret{AllowHosts: []string{"api.resend.com"}}); err != nil {
		t.Fatalf("AppendSecret after inline [secrets]: %v", err)
	}
	afterAppend, err := Load(path)
	if err != nil {
		t.Fatalf("Load after AppendSecret: %v", err)
	}
	if v := lookupVar(t, afterAppend, "RESEND_API_KEY"); !v.Secret || !reflect.DeepEqual(v.AllowHosts, []string{"api.resend.com"}) {
		t.Fatalf("appended secret = %#v", v)
	}

	// Render produces clean, canonical, round-trip TOML.
	rendered, err := Render(c)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	text := string(rendered)
	for _, want := range []string{
		`project = "acme-api"`,
		`OPENAI_API_KEY = { allow_hosts = ["api.openai.com"], shared = true }`,
		`[secrets.STRIPE_SECRET_KEY]`,
		`LOG_LEVEL = "info"`,
		`SENTRY_DSN = { required = false }`,
		`[profiles.dev.vars]`,
		`[profiles.prod]`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("rendered TOML missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "schema = 1") || strings.Contains(text, "[profiles.test]") {
		t.Fatalf("rendered TOML emitted redundant defaults:\n%s", text)
	}
}

func TestExtendsDevRoundTripImplicitProfilesAndTomlEscaping(t *testing.T) {
	t.Parallel()
	// 1. extends = "dev" preserves proxy_only and inherits store across Render+Parse.
	src := `project = "roundtrip-demo"

[secrets]
OPENAI_API_KEY = { allow_hosts = ["api.openai.com"] }

[vars]
ENV = "development"
CALLBACK_URL = "https://app.example.test/cb?a=1&b=2"

[profiles.dev]
store = "vault"

[profiles.agent]
extends = "dev"
proxy_only = true
`
	c, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	effBefore, err := c.EffectiveProfile("agent")
	if err != nil {
		t.Fatalf("EffectiveProfile(agent): %v", err)
	}
	if !effBefore.IsProxyOnly() || effBefore.Store != "vault" {
		t.Fatalf("before Render agent = %#v, want proxy_only=true store=vault", effBefore)
	}
	rendered, err := Render(c)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if strings.Contains(string(rendered), `\u0026`) {
		t.Fatalf("Render HTML-escaped '&' in URL:\n%s", rendered)
	}
	reparsed, err := Parse(rendered)
	if err != nil {
		t.Fatalf("re-Parse: %v", err)
	}
	effAfter, err := reparsed.EffectiveProfile("agent")
	if err != nil {
		t.Fatalf("re-parsed EffectiveProfile(agent): %v", err)
	}
	if !reflect.DeepEqual(effAfter, effBefore) {
		t.Fatalf("agent changed across Render+Parse: before=%#v after=%#v\n%s", effBefore, effAfter, rendered)
	}

	// 2. Explicit [profiles.dev] proxy = false pin is preserved across Render.
	pinned, err := Parse([]byte("project = \"pin-demo\"\n\n[profiles.dev]\nproxy = false\n\n[secrets]\nDATABASE_URL = {}\n"))
	if err != nil {
		t.Fatalf("Parse pinned proxy=false: %v", err)
	}
	pinnedRendered, err := Render(pinned)
	if err != nil {
		t.Fatalf("Render pinned proxy=false: %v", err)
	}
	if !strings.Contains(string(pinnedRendered), `proxy = false`) {
		t.Fatalf("Render dropped explicit proxy = false:\n%s", pinnedRendered)
	}

	// 3. Prod-only contract with proxy = false and mixed allow_hosts/direct secrets passes Check.
	prodOnly, err := Parse([]byte("project = \"prod-direct\"\n\n[profiles.prod]\nproxy = false\n\n[secrets]\nOPENAI_API_KEY = { allow_hosts = [\"api.openai.com\"] }\nDATABASE_URL = {}\n"))
	if err != nil {
		t.Fatalf("Parse prod-only: %v", err)
	}
	chk, err := Check(context.Background(), t.TempDir(), prodOnly, nil)
	if err != nil {
		t.Fatalf("Check prod-only: %v", err)
	}
	for _, issue := range chk.Issues {
		if issue.Severity == "error" {
			t.Fatalf("unexpected error on prod-only contract: %+v", issue)
		}
	}

	// 4. AppendSecret surfaces restricted-var errors directly rather than "invalid TOML".
	path := filepath.Join(t.TempDir(), Filename)
	if err := os.WriteFile(path, []byte("project = \"append-demo\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := AppendSecret(path, "NODE_OPTIONS", Secret{}); err == nil {
		t.Fatal("AppendSecret accepted restricted environment variable")
	}
}

func TestSecretFilenameValidationAndRendering(t *testing.T) {
	t.Parallel()
	valid, err := Parse([]byte("project = \"demo\"\n\n[secrets]\nAPPLE_KEY = { type = \"file\", filename = \"AuthKey_123.p8\" }\n"))
	if err != nil {
		t.Fatalf("Parse valid filename: %v", err)
	}
	if valid.Secrets["APPLE_KEY"].Filename != "AuthKey_123.p8" {
		t.Fatalf("Filename = %q, want AuthKey_123.p8", valid.Secrets["APPLE_KEY"].Filename)
	}
	rendered, err := Render(valid)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(string(rendered), `filename = "AuthKey_123.p8"`) {
		t.Fatalf("Render omitted filename:\n%s", rendered)
	}

	invalid := []string{
		"project = \"demo\"\n\n[secrets]\nAPI_KEY = { filename = \"key.pem\" }\n",
		"project = \"demo\"\n\n[secrets]\nKEY = { type = \"file\", filename = \"../escape.p8\" }\n",
		"project = \"demo\"\n\n[secrets]\nKEY = { type = \"file\", filename = \"dir/key.p8\" }\n",
		"project = \"demo\"\n\n[secrets]\nKEY = { type = \"file\", filename = \"bad name.p8\" }\n",
		"project = \"demo\"\n\n[secrets]\nKEY = { type = \"file\", filename = \"..\" }\n",
		"project = \"demo\"\n\n[secrets]\nKEY = { type = \"file\", filename = \"C:key.p8\" }\n",
	}
	for _, raw := range invalid {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("Parse accepted invalid filename contract:\n%s", raw)
		}
	}
}

func TestStrictEgressInheritanceValidationAndRender(t *testing.T) {
	t.Parallel()
	raw := `project = "agent-app"

[profiles.agent]
extends = "dev"
proxy_only = true
strict_egress = true
allow_egress = ["Registry.npmjs.org", "registry.npmjs.org", "*.github.com"]

[profiles.agent-narrow]
extends = "agent"
allow_egress = ["api.github.com"]

[profiles.agent-inherited]
extends = "agent"

[profiles.agent-relaxed]
extends = "agent"
strict_egress = false
allow_egress = []

[secrets]
OPENAI_API_KEY = { allow_hosts = ["api.openai.com"] }
`
	c, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse valid strict_egress contract: %v", err)
	}
	devEff, err := c.EffectiveProfile("dev")
	if err != nil || devEff.IsStrictEgress() || len(devEff.AllowEgress) != 0 {
		t.Fatalf("dev effective = %+v, err=%v; want strict_egress=false, empty allow_egress", devEff, err)
	}
	agentEff, err := c.EffectiveProfile("agent")
	if err != nil || !agentEff.IsStrictEgress() || !reflect.DeepEqual(agentEff.AllowEgress, []string{"registry.npmjs.org", "*.github.com"}) {
		t.Fatalf("agent effective = %+v, err=%v", agentEff, err)
	}
	inhEff, err := c.EffectiveProfile("agent-inherited")
	if err != nil || !inhEff.IsStrictEgress() || !reflect.DeepEqual(inhEff.AllowEgress, []string{"registry.npmjs.org", "*.github.com"}) {
		t.Fatalf("agent-inherited effective = %+v, err=%v", inhEff, err)
	}
	narrowEff, err := c.EffectiveProfile("agent-narrow")
	if err != nil || !narrowEff.IsStrictEgress() || !reflect.DeepEqual(narrowEff.AllowEgress, []string{"api.github.com"}) {
		t.Fatalf("agent-narrow effective = %+v, err=%v", narrowEff, err)
	}
	relaxedEff, err := c.EffectiveProfile("agent-relaxed")
	if err != nil || relaxedEff.IsStrictEgress() || len(relaxedEff.AllowEgress) != 0 {
		t.Fatalf("agent-relaxed effective = %+v, err=%v", relaxedEff, err)
	}

	rendered, err := Render(c)
	if err != nil {
		t.Fatalf("Render strict_egress contract: %v", err)
	}
	if !strings.Contains(string(rendered), "strict_egress = true") || !strings.Contains(string(rendered), "allow_egress = ") {
		t.Fatalf("Render dropped strict_egress/allow_egress:\n%s", rendered)
	}

	invalidCases := []struct {
		name string
		toml string
	}{
		{
			name: "allow_egress without strict_egress",
			toml: "project = \"app\"\n[profiles.dev]\nallow_egress = [\"api.github.com\"]\n",
		},
		{
			name: "fake with strict_egress",
			toml: "project = \"app\"\n[profiles.test]\nstrict_egress = true\n",
		},
		{
			name: "proxy false with strict_egress",
			toml: "project = \"app\"\n[profiles.dev]\nproxy = false\nstrict_egress = true\n",
		},
		{
			name: "child disables strict_egress without clearing inherited allow_egress",
			toml: "project = \"app\"\n[profiles.base]\nstrict_egress = true\nallow_egress = [\"api.github.com\"]\n[profiles.child]\nextends = \"base\"\nstrict_egress = false\n",
		},
		{
			name: "bare wildcard in allow_egress",
			toml: "project = \"app\"\n[profiles.dev]\nstrict_egress = true\nallow_egress = [\"*\"]\n",
		},
		{
			name: "scheme in allow_egress",
			toml: "project = \"app\"\n[profiles.dev]\nstrict_egress = true\nallow_egress = [\"https://api.github.com\"]\n",
		},
		{
			name: "port in allow_egress",
			toml: "project = \"app\"\n[profiles.dev]\nstrict_egress = true\nallow_egress = [\"api.github.com:443\"]\n",
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.toml)); err == nil {
				t.Fatalf("Parse(%s) accepted invalid strict_egress contract", tc.name)
			}
		})
	}
}

func TestParseUnknownFieldNamesAndWildcardValidation(t *testing.T) {
	t.Parallel()
	const secretVal = "never-echo-this-value-9876"

	cases := []struct {
		name      string
		toml      string
		wantField string
	}{
		{
			name:      "secret typo",
			toml:      "schema = 1\nproject = \"app\"\n[secrets.API_KEY]\nallow_host = [\"" + secretVal + "\"]\n",
			wantField: "allow_host",
		},
		{
			name:      "profile typo",
			toml:      "schema = 1\nproject = \"app\"\n[profiles.dev]\nstrict_egres = true\n",
			wantField: "strict_egres",
		},
		{
			name:      "var typo",
			toml:      "schema = 1\nproject = \"app\"\n[vars.APP_URL]\ndefalt = \"" + secretVal + "\"\n",
			wantField: "defalt",
		},
		{
			name:      "top-level typo",
			toml:      "schema = 1\nproject = \"app\"\ndefault_prof = \"" + secretVal + "\"\n",
			wantField: "default_prof",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.toml))
			if err == nil {
				t.Fatal("expected error for unknown field")
			}
			if !strings.Contains(err.Error(), tc.wantField) {
				t.Fatalf("error %q missing unknown field name %q", err.Error(), tc.wantField)
			}
			if strings.Contains(err.Error(), secretVal) {
				t.Fatalf("error echoed secret value: %v", err)
			}
		})
	}

	if _, err := Parse([]byte("schema = 1\nproject = \"app\"\n[secrets.API_KEY]\nallow_hosts = [\"*.com\"]\n")); err == nil || !strings.Contains(err.Error(), "two labels") {
		t.Fatalf("*.com error = %v, want rejection mentioning two labels", err)
	}
}

func TestCheckStrayDotEnvHints(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	c, err := Parse([]byte(`
schema = 1
project = "monorepo"

[profiles.offline]
fake = true

[secrets]
API_KEY = {}
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	files := map[string]string{
		".env":                      "API_KEY=a\n",
		".env.local":                "API_KEY=b\n",
		".env.staging":              "API_KEY=c\n",
		".env.prod":                 "API_KEY=d\n",
		".env.test":                 "API_KEY=e\n",
		".env.offline":              "API_KEY=f\n",
		"apps/api/.env":             "API_KEY=g\n",
		"apps/api/.env.staging":     "API_KEY=h\n",
		"apps/api/.env.test":        "API_KEY=i\n",
		"apps/nested/withhold.toml": "schema = 1\nproject = \"nested\"\n[profiles.preview]\nfake = true\n",
		"apps/nested/.env.preview":  "API_KEY=j\n",
		"my app/.env":               "API_KEY=k\n",
	}
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	report, err := Check(context.Background(), dir, c, nil)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	gotByTarget := make(map[string]string)
	for _, issue := range report.Issues {
		if issue.Code == "stray-dotenv" {
			gotByTarget[issue.Target] = issue.Message
		}
	}

	wantSubstr := map[string]string{
		".env":                     "run 'withhold init .env --dry-run'",
		".env.local":               "run 'withhold init .env.local --dry-run'",
		".env.staging":             "run 'withhold init -p staging .env.staging --dry-run'",
		".env.prod":                "run 'withhold init -p prod .env.prod --dry-run'",
		".env.test":                `profile "test" uses fake values (fake = true)`,
		".env.offline":             `profile "offline" uses fake values (fake = true)`,
		"apps/api/.env":            "run 'cd apps/api && withhold init .env --dry-run'",
		"apps/api/.env.staging":    "run 'cd apps/api && withhold init -p staging .env.staging --dry-run'",
		"apps/api/.env.test":       `profile "test" uses fake values (fake = true)`,
		"apps/nested/.env.preview": `profile "preview" uses fake values (fake = true)`,
		"my app/.env":              `run 'cd "my app" && withhold init .env --dry-run'`,
	}
	for target, want := range wantSubstr {
		msg, ok := gotByTarget[target]
		if !ok {
			t.Fatalf("missing stray-dotenv issue for %q (got keys: %v)", target, gotByTarget)
		}
		if !strings.Contains(msg, want) {
			t.Errorf("stray-dotenv(%q) = %q, want substring %q", target, msg, want)
		}
		if strings.Contains(want, "fake = true") && strings.Contains(msg, "withhold init") {
			t.Errorf("stray-dotenv(%q) for fake profile should not suggest withhold init: %q", target, msg)
		}
	}
}
