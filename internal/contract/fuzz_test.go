package contract

import "testing"

func FuzzParseContract(f *testing.F) {
	seeds := []string{
		`project = "demo"`,
		`project = "demo"
default_profile = "staging"

[secrets.API_KEY]
allow_hosts = ["api.example.com"]
allow_methods = ["GET", "POST"]
allow_paths = ["/v1/*"]

[secrets.CERT_FILE]
type = "file"
filename = "cert.pem"
required = false
fake = "wh_fake_cert"

[vars]
MODE = "dev"
DEBUG = { type = "enum", values = ["on", "off"], default = "off" }
API_URL = { type = "url", fake = "https://api.test" }

[profiles.staging]
extends = "dev"
strict_egress = true
allow_egress = ["*.example.com"]
`,
		`project = "team-app"
default_profile = "agent"

[secrets.OPENAI_API_KEY]
description = "OpenAI key"
allow_hosts = ["api.openai.com"]
allow_methods = ["POST"]
placeholder = "sk-*"
approve = true
approve_methods = ["POST"]
fake = "sk-fake"

[secrets.SHARED_TOKEN]
shared = true
required = false

[vars.PORT]
default = "8080"
required = false

[profiles.agent]
extends = "dev"
proxy_only = true
vars = { PORT = "9000" }
`,
		`project = "x"

[profiles.production]
production = false
`,
		"project = \"broken\n[profiles.test",
		`project = "x"
[secrets]
API_KEY = "placeholder-value"
`,
		`project = "x"
[secrets.CERT]
type = "file"
allow_hosts = ["api.example.com"]
`,
		`project = "x"
[profiles.dev]
fake = true
strict_egress = true
allow_egress = ["api.example.com"]
`,
		`project = "x"
[secrets.API_KEY]
unknown_field = true
`,
		`project = "x"
[secrets]
KEY = {}
[vars]
KEY = "v"
`,
		`project = "x"
[secrets.API_KEY]
allow_hosts = ["*.com"]
`,
		`project = "x"
[secrets.CERT]
type = "file"
filename = "../x"
`,
		`project = "x"
[profiles.a]
extends = "b"
[profiles.b]
extends = "a"
`,
	}
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			return
		}
		if c == nil {
			t.Fatal("Parse returned nil contract without error")
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("Parse returned contract failing Validate: %v", err)
		}
		_, _ = Render(c)
	})
}
