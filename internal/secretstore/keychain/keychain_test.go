//go:build darwin

package keychain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cquark7/withhold/internal/secretstore"
)

type callRecord struct {
	argv  []string
	stdin []byte
}

type fakeSecurity struct {
	mu        sync.Mutex
	values    map[string]string
	calls     []callRecord
	failErr   error
	forceExit int
}

func newFakeSecurity() *fakeSecurity {
	return &fakeSecurity{values: make(map[string]string)}
}

func (f *fakeSecurity) run(ctx context.Context, argv []string, stdin []byte) (secretstore.ExecResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, callRecord{
		argv:  append([]string(nil), argv...),
		stdin: append([]byte(nil), stdin...),
	})
	if f.failErr != nil {
		return secretstore.ExecResult{}, f.failErr
	}
	if f.forceExit != 0 {
		return secretstore.ExecResult{ExitCode: f.forceExit}, nil
	}
	if len(argv) < 2 || argv[0] != "/usr/bin/security" {
		return secretstore.ExecResult{ExitCode: 1}, nil
	}
	key := func(service, account string) string { return service + "\x00" + account }
	switch argv[1] {
	case "-i":
		line := strings.TrimSpace(string(stdin))
		args, err := splitCommand(line)
		if err != nil || len(args) == 0 {
			return secretstore.ExecResult{ExitCode: 1}, nil
		}
		if args[0] != "add-generic-password" {
			return secretstore.ExecResult{ExitCode: 1}, nil
		}
		svc, acct, val, ok := extractFlags(args[1:])
		if !ok {
			return secretstore.ExecResult{ExitCode: 1}, nil
		}
		f.values[key(svc, acct)] = val
		return secretstore.ExecResult{}, nil
	case "find-generic-password":
		svc, acct, _, ok := extractFlags(argv[2:])
		if !ok {
			return secretstore.ExecResult{ExitCode: 1}, nil
		}
		val, found := f.values[key(svc, acct)]
		if !found {
			return secretstore.ExecResult{ExitCode: 44}, nil
		}
		return secretstore.ExecResult{Stdout: []byte(val + "\n")}, nil
	case "delete-generic-password":
		svc, acct, _, ok := extractFlags(argv[2:])
		if !ok {
			return secretstore.ExecResult{ExitCode: 1}, nil
		}
		k := key(svc, acct)
		if _, found := f.values[k]; !found {
			return secretstore.ExecResult{ExitCode: 44}, nil
		}
		delete(f.values, k)
		return secretstore.ExecResult{}, nil
	default:
		return secretstore.ExecResult{ExitCode: 1}, nil
	}
}

func extractFlags(args []string) (service, account, value string, ok bool) {
	var haveS, haveA bool
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-s":
			if i+1 >= len(args) {
				return "", "", "", false
			}
			i++
			service, haveS = args[i], true
		case "-a":
			if i+1 >= len(args) {
				return "", "", "", false
			}
			i++
			account, haveA = args[i], true
		case "-w":
			if i+1 < len(args) {
				i++
				value = args[i]
			}
		case "-U":
		}
	}
	return service, account, value, haveS && haveA
}

func splitCommand(line string) ([]string, error) {
	var args []string
	var current strings.Builder
	inArg := false
	quoted := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && quoted && i+1 < len(line):
			i++
			current.WriteByte(line[i])
			inArg = true
		case c == '"':
			quoted = !quoted
			inArg = true
		case (c == ' ' || c == '\t') && !quoted:
			if inArg {
				args = append(args, current.String())
				current.Reset()
				inArg = false
			}
		default:
			current.WriteByte(c)
			inArg = true
		}
	}
	if quoted {
		return nil, errors.New("unterminated quote")
	}
	if inArg {
		args = append(args, current.String())
	}
	return args, nil
}

func newFakeKeychain(t *testing.T, indexPath string) (*Keychain, *fakeSecurity) {
	t.Helper()
	f := newFakeSecurity()
	k := New(Options{IndexPath: indexPath})
	k.run = f.run
	return k, f
}

func TestDarwinRoundTripAndEncoding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k, f := newFakeKeychain(t, "")
	values := []string{
		"simple-token-123",
		"{\n  \"api_key\": \"sk-secret\",\n  \"list\": [1, 2]\n}\n",
		"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n",
		"value with spaces",
		`quote"and\backslash`,
		"unicode-ключ-🔐",
		"withhold-b64:literal-prefix",
		"trailing-space ",
		"line1\nline2\n\nline4",
	}
	for i, value := range values {
		ref := secretstore.Ref{Project: "proj", Profile: "default", Key: fmt.Sprintf("k%d", i)}
		before := len(f.calls)
		if err := k.Set(ctx, ref, value); err != nil {
			t.Fatalf("Set %d: %v", i, err)
		}
		if len(f.calls) != before+1 {
			t.Fatalf("Set %d made %d calls", i, len(f.calls)-before)
		}
		setCall := f.calls[len(f.calls)-1]
		if len(setCall.argv) != 2 || setCall.argv[0] != "/usr/bin/security" || setCall.argv[1] != "-i" {
			t.Fatalf("Set %d argv = %v, want security -i", i, setCall.argv)
		}
		for _, arg := range setCall.argv {
			if strings.Contains(arg, value) {
				t.Fatalf("Set %d placed secret in argv: %q", i, arg)
			}
		}
		if setCall.stdin == nil {
			t.Fatalf("Set %d did not pass secret on stdin", i)
		}
		if !isSafeValue(value) {
			if !strings.Contains(string(setCall.stdin), b64Prefix) {
				t.Fatalf("Set %d did not base64 encode unsafe value on stdin: %q", i, setCall.stdin)
			}
			if strings.Contains(string(setCall.stdin), "\n\n") {
				t.Fatalf("Set %d leaked raw newlines in stdin", i)
			}
		}

		before = len(f.calls)
		got, err := k.Get(ctx, ref)
		if err != nil {
			t.Fatalf("Get %d: %v", i, err)
		}
		if got != value {
			t.Fatalf("Get %d = %q, want %q", i, got, value)
		}
		if len(f.calls) != before+1 {
			t.Fatalf("Get %d made %d calls", i, len(f.calls)-before)
		}
		getCall := f.calls[len(f.calls)-1]
		for _, arg := range getCall.argv {
			if strings.Contains(arg, value) {
				t.Fatalf("Get %d placed secret in argv: %q", i, arg)
			}
		}
	}
	// Multiline values are stored with the prefix so the OS stays single-line.
	f.mu.Lock()
	stored := f.values["withhold:proj\x00default/k1"]
	f.mu.Unlock()
	if !strings.HasPrefix(stored, b64Prefix) {
		t.Fatalf("multiline value not encoded: %q", stored)
	}
	if strings.Contains(stored, "BEGIN PRIVATE KEY") {
		t.Fatalf("multiline value stored raw: %q", stored)
	}
}

func TestDarwinNotFoundAndDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k, f := newFakeKeychain(t, "")
	ref := secretstore.Ref{Project: "proj", Profile: "default", Key: "missing"}
	if _, err := k.Get(ctx, ref); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Get missing error = %v", err)
	}
	if err := k.Delete(ctx, ref); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Delete missing error = %v", err)
	}
	if err := k.Set(ctx, ref, "value"); err != nil {
		t.Fatal(err)
	}
	if err := k.Delete(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Get(ctx, ref); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Get after delete error = %v", err)
	}
	f.mu.Lock()
	_, exists := f.values["withhold:proj\x00default/missing"]
	f.mu.Unlock()
	if exists {
		t.Fatal("secret still present after delete")
	}
}

func TestDarwinUnavailable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ref := secretstore.Ref{Project: "proj", Profile: "default", Key: "k"}

	k, f := newFakeKeychain(t, "")
	f.failErr = errors.New("exec failed")
	if _, err := k.Get(ctx, ref); !errors.Is(err, secretstore.ErrUnavailable) {
		t.Fatalf("Get error = %v, want ErrUnavailable", err)
	}
	if err := k.Set(ctx, ref, "value"); !errors.Is(err, secretstore.ErrUnavailable) {
		t.Fatalf("Set error = %v, want ErrUnavailable", err)
	}
	if err := k.Delete(ctx, ref); !errors.Is(err, secretstore.ErrUnavailable) {
		t.Fatalf("Delete error = %v, want ErrUnavailable", err)
	}

	k2, f2 := newFakeKeychain(t, "")
	f2.forceExit = 1
	if _, err := k2.Get(ctx, ref); !errors.Is(err, secretstore.ErrUnavailable) {
		t.Fatalf("Get exit error = %v, want ErrUnavailable", err)
	}
	if err := k2.Set(ctx, ref, "value"); !errors.Is(err, secretstore.ErrUnavailable) {
		t.Fatalf("Set exit error = %v, want ErrUnavailable", err)
	}
	if err := k2.Delete(ctx, ref); !errors.Is(err, secretstore.ErrUnavailable) {
		t.Fatalf("Delete exit error = %v, want ErrUnavailable", err)
	}
}

func TestDarwinValueDecoding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k, f := newFakeKeychain(t, "")
	ref := secretstore.Ref{Project: "proj", Profile: "default", Key: "k"}
	f.mu.Lock()
	f.values["withhold:proj\x00default/k"] = b64Prefix + "!!!not-base64"
	f.mu.Unlock()
	if _, err := k.Get(ctx, ref); err == nil {
		t.Fatal("corrupt base64 accepted")
	} else if strings.Contains(err.Error(), "not-base64") {
		t.Fatalf("error leaked stored value: %v", err)
	}
}

func TestIndexPersistenceValueFree(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	indexPath := filepath.Join(dir, "keychain-index.json")
	k, f := newFakeKeychain(t, indexPath)

	secrets := map[string]string{
		"alpha": "SUPER-SECRET-VALUE-ALPHA",
		"zeta":  "SUPER-SECRET-VALUE-ZETA",
		"beta":  "SUPER-SECRET-VALUE-BETA",
	}
	refs := map[string]secretstore.Ref{
		"alpha": {Project: "proj", Profile: "default", Key: "alpha"},
		"zeta":  {Project: "proj", Profile: "default", Key: "zeta"},
		"beta":  {Project: "proj", Profile: "other", Key: "beta"},
	}
	for name, ref := range refs {
		if err := k.Set(ctx, ref, secrets[name]); err != nil {
			t.Fatalf("Set %s: %v", name, err)
		}
	}
	// Give the other profile an extra key to check sorting and scoping.
	if err := k.Set(ctx, secretstore.Ref{Project: "proj", Profile: "other", Key: "another"}, "SECRET-ANOTHER"); err != nil {
		t.Fatal(err)
	}

	list, err := k.List(ctx, "proj", "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0] != "alpha" || list[1] != "zeta" {
		t.Fatalf("List default = %v", list)
	}
	otherList, err := k.List(ctx, "proj", "other")
	if err != nil {
		t.Fatal(err)
	}
	if len(otherList) != 2 || otherList[0] != "another" || otherList[1] != "beta" {
		t.Fatalf("List other = %v", otherList)
	}
	empty, err := k.List(ctx, "proj", "none")
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("List none = %v, %v", empty, err)
	}

	raw, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range secrets {
		if strings.Contains(string(raw), value) {
			t.Fatalf("index file leaked secret value %q", value)
		}
	}
	if strings.Contains(string(raw), "SECRET-ANOTHER") {
		t.Fatal("index file leaked secret value")
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("index file invalid JSON: %v", err)
	}
	info, err := os.Stat(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("index permissions = %o, want 0600", perm)
	}

	// A fresh instance loads List state from the value-free index.
	fresh := New(Options{IndexPath: indexPath})
	fresh.run = f.run
	reloaded, err := fresh.List(ctx, "proj", "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded) != 2 || reloaded[0] != "alpha" || reloaded[1] != "zeta" {
		t.Fatalf("reloaded List = %v", reloaded)
	}
	got, err := fresh.Get(ctx, refs["alpha"])
	if err != nil || got != secrets["alpha"] {
		t.Fatalf("fresh Get = %q, %v", got, err)
	}

	if err := fresh.Delete(ctx, refs["alpha"]); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "alpha") {
		t.Fatal("deleted key still recorded in index")
	}
	// Missing delete preserves the rest of the index.
	if err := fresh.Delete(ctx, secretstore.Ref{Project: "proj", Profile: "default", Key: "missing"}); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Delete missing error = %v", err)
	}

	reloaded, err = fresh.List(ctx, "proj", "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded) != 1 || reloaded[0] != "zeta" {
		t.Fatalf("List after delete = %v", reloaded)
	}

	if err := fresh.Delete(ctx, refs["zeta"]); err != nil {
		t.Fatal(err)
	}
	reloaded, err = fresh.List(ctx, "proj", "default")
	if err != nil || reloaded == nil || len(reloaded) != 0 {
		t.Fatalf("List after clearing profile = %v, %v", reloaded, err)
	}
}

func TestIndexEmptyPathTracksInProcessOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k, f := newFakeKeychain(t, "")
	refs := []secretstore.Ref{
		{Project: "proj", Profile: "default", Key: "z"},
		{Project: "proj", Profile: "default", Key: "a"},
	}
	for _, ref := range refs {
		if err := k.Set(ctx, ref, "value"); err != nil {
			t.Fatal(err)
		}
	}
	list, err := k.List(ctx, "proj", "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0] != "a" || list[1] != "z" {
		t.Fatalf("List = %v", list)
	}
	// Keys added in this process still list even with no index file.
	if err := k.Delete(ctx, refs[1]); err != nil {
		t.Fatal(err)
	}
	list, err = k.List(ctx, "proj", "default")
	if err != nil || len(list) != 1 || list[0] != "z" {
		t.Fatalf("List after delete = %v, %v", list, err)
	}

	other := New(Options{})
	other.run = f.run
	empty, err := other.List(ctx, "proj", "default")
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("fresh empty-path List = %v, %v", empty, err)
	}
}

func TestIndexSeparateHandlesMergeWrites(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	indexPath := filepath.Join(t.TempDir(), "keychain-index.json")
	if err := os.WriteFile(indexPath, []byte(`{"version":1,"keys":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	k1, f := newFakeKeychain(t, indexPath)
	k2, _ := newFakeKeychain(t, indexPath)
	k2.run = f.run
	// Load both handles before either mutation so stale in-memory indexes
	// cannot silently overwrite each other.
	if _, err := k1.List(ctx, "proj", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := k2.List(ctx, "proj", "default"); err != nil {
		t.Fatal(err)
	}
	refA := secretstore.Ref{Project: "proj", Profile: "default", Key: "alpha"}
	refB := secretstore.Ref{Project: "proj", Profile: "default", Key: "beta"}
	if err := k1.Set(ctx, refA, "alpha-secret"); err != nil {
		t.Fatal(err)
	}
	if err := k2.Set(ctx, refB, "beta-secret"); err != nil {
		t.Fatal(err)
	}
	fresh := New(Options{IndexPath: indexPath})
	fresh.run = f.run
	keys, err := fresh.List(ctx, "proj", "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0] != "alpha" || keys[1] != "beta" {
		t.Fatalf("merged index keys = %v, want [alpha beta]", keys)
	}
	for _, tc := range []struct {
		ref  secretstore.Ref
		want string
	}{
		{refA, "alpha-secret"},
		{refB, "beta-secret"},
	} {
		got, err := fresh.Get(ctx, tc.ref)
		if err != nil || got != tc.want {
			t.Fatalf("Get %v = %q, %v; want %q", tc.ref, got, err, tc.want)
		}
	}
}

func TestIndexNonPrivateRejected(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	indexPath := filepath.Join(t.TempDir(), "keychain-index.json")
	if err := os.WriteFile(indexPath, []byte(`{"version":1,"keys":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(indexPath, 0644); err != nil {
		t.Fatal(err)
	}
	bad, _ := newFakeKeychain(t, indexPath)
	if _, err := bad.List(ctx, "proj", "default"); !errors.Is(err, ErrIndexPermissions) {
		t.Fatalf("List world-readable keychain index error = %v, want ErrIndexPermissions", err)
	}

	if err := os.Chmod(indexPath, 0600); err != nil {
		t.Fatal(err)
	}
	k, f := newFakeKeychain(t, indexPath)
	if _, err := k.List(ctx, "proj", "default"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(indexPath, 0644); err != nil {
		t.Fatal(err)
	}
	before := len(f.calls)
	if err := k.Set(ctx, secretstore.Ref{Project: "proj", Profile: "default", Key: "k"}, "value"); err == nil {
		t.Fatal("Set accepted a world-readable keychain index on reload")
	}
	if len(f.calls) != before {
		t.Fatal("keychain backend was called after rejecting a non-private index")
	}
}

func TestValidationAndCorruptIndex(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	k, f := newFakeKeychain(t, filepath.Join(dir, "index.json"))

	before := len(f.calls)
	if _, err := k.Get(ctx, secretstore.Ref{Project: "p"}); err == nil {
		t.Fatal("invalid Get ref accepted")
	}
	if err := k.Set(ctx, secretstore.Ref{Profile: "p", Key: "k"}, "v"); err == nil {
		t.Fatal("invalid Set ref accepted")
	}
	if err := k.Delete(ctx, secretstore.Ref{Project: "p", Profile: "p", Key: "a/b"}); err == nil {
		t.Fatal("invalid Delete ref accepted")
	}
	if _, err := k.List(ctx, "p", ""); err == nil {
		t.Fatal("invalid List scope accepted")
	}
	if len(f.calls) != before {
		t.Fatalf("invalid refs reached keychain backend (%d calls)", len(f.calls)-before)
	}

	missing, _ := newFakeKeychain(t, filepath.Join(dir, "missing.json"))
	if _, err := missing.List(ctx, "p", "p"); !errors.Is(err, secretstore.ErrListingUnavailable) {
		t.Fatalf("missing index List error = %v, want ErrListingUnavailable", err)
	}
	if err := missing.Set(ctx, secretstore.Ref{Project: "p", Profile: "p", Key: "k"}, "v"); err != nil {
		t.Fatalf("Set with missing index should create it: %v", err)
	}

	// Corrupt index surfaces an error rather than silently dropping keys.
	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte("not json"), 0600); err != nil {
		t.Fatal(err)
	}
	bad, _ := newFakeKeychain(t, badPath)
	if _, err := bad.List(ctx, "p", "p"); err == nil {
		t.Fatal("corrupt index accepted")
	}

	// A symlinked index is refused by localstate.
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte(`{"version":1,"keys":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err == nil {
		linked, _ := newFakeKeychain(t, link)
		if _, err := linked.List(ctx, "p", "p"); err == nil {
			t.Fatal("symlinked index accepted")
		}
	}
}

func TestHasIndexedKeys(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	indexPath := filepath.Join(dir, "keychain-index.json")

	if HasIndexedKeys("") {
		t.Fatal("empty index path reported keys")
	}
	if HasIndexedKeys(indexPath) {
		t.Fatal("missing index file reported keys")
	}
	if err := os.WriteFile(indexPath, []byte(`{"version":1,"keys":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if HasIndexedKeys(indexPath) {
		t.Fatal("empty keys map reported keys")
	}

	k, _ := newFakeKeychain(t, indexPath)
	ref := secretstore.Ref{Project: "demo", Profile: "dev", Key: "API_KEY"}
	if err := k.Set(ctx, ref, "secret-value"); err != nil {
		t.Fatal(err)
	}
	if !HasIndexedKeys(indexPath) {
		t.Fatal("populated keychain index reported false")
	}

	if err := k.Delete(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if HasIndexedKeys(indexPath) {
		t.Fatal("deleted last key still reported indexed keys")
	}

	// Corrupt JSON and symlinks fail closed to false.
	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if HasIndexedKeys(corrupt) {
		t.Fatal("corrupt index reported true")
	}
	populated := filepath.Join(dir, "populated.json")
	if err := os.WriteFile(populated, []byte(`{"version":1,"keys":{"demo":{"dev":["K"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link-populated.json")
	if err := os.Symlink(populated, link); err == nil && HasIndexedKeys(link) {
		t.Fatal("symlinked index reported true")
	}
}

func TestStoreRejectsOversizedSecurityLine(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	k, fake := newFakeKeychain(t, filepath.Join(t.TempDir(), "keychain-index.json"))
	ref := secretstore.Ref{Project: "demo", Profile: "dev", Key: "BIG_SECRET"}

	// Safe ASCII value pushing the security -i command line past 4095 bytes.
	oversized := strings.Repeat("a", maxSecurityLineBytes)
	err := k.Set(ctx, ref, oversized)
	if err == nil || errors.Is(err, secretstore.ErrUnavailable) || !strings.Contains(err.Error(), "4095") {
		t.Fatalf("oversized ASCII Set err = %v, want non-ErrUnavailable limit error", err)
	}
	if strings.Contains(err.Error(), oversized[:16]) {
		t.Fatalf("error leaked secret value: %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("expected security CLI not to be called, got %d calls", len(fake.calls))
	}

	// Spaces force base64 framing (+33% expansion), crossing the limit around ~3 KB.
	framed := strings.Repeat("a ", 1600)
	err = k.Set(ctx, ref, framed)
	if err == nil || errors.Is(err, secretstore.ErrUnavailable) || !strings.Contains(err.Error(), "4095") {
		t.Fatalf("oversized framed Set err = %v, want non-ErrUnavailable limit error", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("expected security CLI not to be called for framed value, got %d calls", len(fake.calls))
	}
}
