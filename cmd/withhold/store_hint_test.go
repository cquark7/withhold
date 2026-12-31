package main

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/secretstore/localvault"
)

func TestExplicitStoreFlagPreservedInFollowUpHints(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stateDir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "withhold.toml"), `
schema = 1
project = "hint-demo"

[secrets]
MY_KEY = { allow_hosts = ["api.example.com"] }
SHARED_KEY = { allow_hosts = ["api.example.com"], shared = true }
`)
	env := map[string]string{
		"WITHHOLD_DIR":              stateDir,
		"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase,
	}

	t.Run("set undeclared var preserves --store", func(t *testing.T) {
		_, stderr, code := runBinaryInDir(t, dir, env, "some-value\n", "set", "NEW_KEY", "-p", "dev", "--store", "vault")
		if code != 2 {
			t.Fatalf("code=%d stderr=%q", code, stderr)
		}
		if !strings.Contains(stderr, "withhold set NEW_KEY -p dev --store vault --add") {
			t.Fatalf("stderr missing --store vault: %q", stderr)
		}
	})

	t.Run("status inspect missing project and shared secret preserves --store", func(t *testing.T) {
		stdout, stderr, code := runBinaryInDir(t, dir, env, "", "status", "MY_KEY", "-p", "dev", "--store", "vault")
		if code != 0 {
			t.Fatalf("project inspect: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "withhold set MY_KEY -p dev --store vault") {
			t.Fatalf("project inspect missing --store vault: %q", stdout)
		}

		stdout, stderr, code = runBinaryInDir(t, dir, env, "", "status", "SHARED_KEY", "--shared", "--store", "vault")
		if code != 0 {
			t.Fatalf("shared inspect: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "withhold set SHARED_KEY --shared --store vault") {
			t.Fatalf("shared inspect missing --store vault: %q", stdout)
		}
	})

	t.Run("bare status preserves --store in store presence hint", func(t *testing.T) {
		stdout, stderr, code := runBinaryInDir(t, dir, env, "", "status", "--store", "vault")
		if code != 0 {
			t.Fatalf("status: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "withhold status -p dev --store vault") {
			t.Fatalf("status missing --store vault: %q", stdout)
		}
	})

	t.Run("setup --from stdin and empty file preserve --store", func(t *testing.T) {
		_, stderr, code := runBinaryInDir(t, dir, env, "not a dotenv line\n", "setup", "-p", "dev", "--store", "vault", "--from", "-")
		if code != 2 {
			t.Fatalf("malformed stdin: code=%d stderr=%q", code, stderr)
		}
		if !strings.Contains(stderr, "withhold setup -p dev --store vault --from -") {
			t.Fatalf("malformed stdin missing --store vault: %q", stderr)
		}

		_, stderr, code = runBinaryInDir(t, dir, env, "# only a comment\n", "setup", "-p", "dev", "--store", "vault", "--from", "-")
		if code != 2 {
			t.Fatalf("empty stdin: code=%d stderr=%q", code, stderr)
		}
		if !strings.Contains(stderr, "withhold setup -p dev --store vault --from -") {
			t.Fatalf("empty stdin missing --store vault: %q", stderr)
		}

		emptyEnv := filepath.Join(dir, "empty.env")
		writeTestFile(t, emptyEnv, "# empty\n")
		_, stderr, code = runBinaryInDir(t, dir, env, "", "setup", "-p", "dev", "--store", "vault", "--from", emptyEnv)
		if code != 2 {
			t.Fatalf("empty file: code=%d stderr=%q", code, stderr)
		}
		if !strings.Contains(stderr, "withhold set <VAR_NAME> -p dev --store vault --from-file <path>") {
			t.Fatalf("empty file missing --store vault: %q", stderr)
		}
	})

	t.Run("run --shared proxy-only, dry-run, restricted var, and require_tty preserve --store", func(t *testing.T) {
		sharedState := t.TempDir()
		cfgPath := filepath.Join(sharedState, "config.toml")
		writeTestFile(t, cfgPath, "schema = 1\n[run]\nrequire_tty_for_injected = true\n[shared.CUSTOM_RAW]\n")
		if err := os.Chmod(cfgPath, 0o600); err != nil {
			t.Fatal(err)
		}
		v, err := localvault.Open(localvault.Options{
			Path:       filepath.Join(sharedState, "vault.enc"),
			Passphrase: []byte(vaultTestPassphrase),
		})
		if err != nil {
			t.Fatalf("localvault.Open: %v", err)
		}
		ctx := context.Background()
		if err := v.Set(ctx, secretstore.Ref{Project: sharedSecretProject, Profile: sharedSecretProfile, Key: "CUSTOM_RAW"}, "raw-value-1"); err != nil {
			t.Fatal(err)
		}
		if err := v.Set(ctx, secretstore.Ref{Project: sharedSecretProject, Profile: sharedSecretProfile, Key: "LD_PRELOAD"}, "/tmp/bad.so"); err != nil {
			t.Fatal(err)
		}
		_ = v.Close()

		sEnv := map[string]string{
			"WITHHOLD_DIR":              sharedState,
			"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase,
		}

		// --proxy-only (live)
		_, stderr, code := runBinaryInDir(t, dir, sEnv, "", "run", "--shared", "--store", "vault", "--proxy-only", "--var", "CUSTOM_RAW", "--", "true")
		if code != 2 || !strings.Contains(stderr, "withhold set CUSTOM_RAW --shared --store vault --allow-host <host>") {
			t.Fatalf("proxy-only live: code=%d stderr=%q", code, stderr)
		}

		// --proxy-only (--dry-run)
		_, stderr, code = runBinaryInDir(t, dir, sEnv, "", "run", "--shared", "--store", "vault", "--proxy-only", "--dry-run", "--var", "CUSTOM_RAW", "--", "true")
		if code != 2 || !strings.Contains(stderr, "withhold set CUSTOM_RAW --shared --store vault --allow-host <host>") {
			t.Fatalf("proxy-only dry-run: code=%d stderr=%q", code, stderr)
		}

		// restricted var removal hint (discovered from store when --var is omitted)
		restrictedState := t.TempDir()
		rv, err := localvault.Open(localvault.Options{
			Path:       filepath.Join(restrictedState, "vault.enc"),
			Passphrase: []byte(vaultTestPassphrase),
		})
		if err != nil {
			t.Fatalf("localvault.Open: %v", err)
		}
		if err := rv.Set(ctx, secretstore.Ref{Project: sharedSecretProject, Profile: sharedSecretProfile, Key: "LD_PRELOAD"}, "/tmp/bad.so"); err != nil {
			t.Fatal(err)
		}
		_ = rv.Close()
		rEnv := map[string]string{
			"WITHHOLD_DIR":              restrictedState,
			"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase,
		}
		_, stderr, code = runBinaryInDir(t, dir, rEnv, "", "run", "--shared", "--store", "vault", "--", "true")
		if code != 2 || !strings.Contains(stderr, "withhold unset LD_PRELOAD --shared --store vault") {
			t.Fatalf("restricted var: code=%d stderr=%q", code, stderr)
		}

		// non-TTY require_tty_for_injected hint
		_, stderr, code = runBinaryInDir(t, dir, sEnv, "", "run", "--shared", "--store", "vault", "--var", "CUSTOM_RAW", "--", "true")
		if code != 2 || !strings.Contains(stderr, "withhold set CUSTOM_RAW --shared --store vault --allow-host <host>") {
			t.Fatalf("require_tty_for_injected: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("init --store vault next steps preserve --store", func(t *testing.T) {
		initDir := t.TempDir()
		initState := t.TempDir()
		writeTestFile(t, filepath.Join(initDir, ".env.staging"), "API_TOKEN=tok_synthetic_init_store_test_12345\n")
		iEnv := map[string]string{
			"WITHHOLD_DIR":              initState,
			"WITHHOLD_VAULT_PASSPHRASE": vaultTestPassphrase,
		}
		stdout, stderr, code := runBinaryInDir(t, initDir, iEnv, "", "init", "-p", "staging", "--store", "vault", "--yes", ".env.staging")
		if code != 0 {
			t.Fatalf("init: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
		if !strings.Contains(stdout, "withhold run --store vault <command>") {
			t.Fatalf("init next-step run missing --store vault:\n%s", stdout)
		}
		if !strings.Contains(stdout, "withhold init -p staging --store vault --wipe .env.staging") {
			t.Fatalf("init next-step wipe missing -p staging --store vault:\n%s", stdout)
		}
	})
}

// TestStoreFlagPreservedInCommandHints is a structural AST guard that catches
// newly added follow-up hints for store-bearing commands (set/unset/setup) in
// env*.go, run*.go, and init_import.go if they forget to propagate --store.
func TestStoreFlagPreservedInCommandHints(t *testing.T) {
	t.Parallel()
	cmdHintRe := regexp.MustCompile(`withhold (set|unset|setup)\b`)
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if !strings.HasPrefix(name, "env") && !strings.HasPrefix(name, "run") && name != "init_import.go" {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			// Find any string literal argument containing a follow-up set/unset/setup command.
			matchedLit := ""
			for _, arg := range call.Args {
				lit, ok := arg.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				unquoted, err := strconv.Unquote(lit.Value)
				if err != nil {
					continue
				}
				if !cmdHintRe.MatchString(unquoted) {
					continue
				}
				// Skip generic usage examples (e.g. 'withhold set ...') and prose references
				// to commands already printed on prior lines (Run the 'withhold set' commands above).
				if strings.Contains(unquoted, "e.g. 'withhold ") || strings.Contains(unquoted, "the 'withhold set' commands above") {
					continue
				}
				matchedLit = unquoted
				break
			}
			if matchedLit == "" {
				return true
			}
			if strings.Contains(matchedLit, "--store") {
				return true
			}
			hasStoreArg := false
			for _, arg := range call.Args {
				ast.Inspect(arg, func(sub ast.Node) bool {
					switch x := sub.(type) {
					case *ast.Ident:
						if x.Name == "storeSuffix" || x.Name == "storeFlagSuffix" {
							hasStoreArg = true
						}
					case *ast.CallExpr:
						if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "storeFlagSuffix" {
							hasStoreArg = true
						}
					}
					return !hasStoreArg
				})
			}
			if !hasStoreArg {
				pos := fset.Position(call.Pos())
				t.Errorf("%s:%d: command hint %q omits --store propagation (use storeFlagSuffix)", pos.Filename, pos.Line, matchedLit)
			}
			return true
		})
	}
}
