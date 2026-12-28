package onepass

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/cquark7/withhold/internal/secretstore"
)

type callRecord struct {
	argv  []string
	stdin []byte
}

type fakeField struct {
	ID    string `json:"id,omitempty"`
	Label string `json:"label,omitempty"`
	Type  string `json:"type,omitempty"`
	Value string `json:"value,omitempty"`
}

type fakeItem struct {
	ID       string      `json:"id"`
	Title    string      `json:"title"`
	Category string      `json:"category,omitempty"`
	Fields   []fakeField `json:"fields"`
}

type fakeOp struct {
	mu         sync.Mutex
	calls      []callRecord
	items      map[string]*fakeItem
	byTitle    map[string]string
	nextID     int
	locked     bool
	failErr    error
	failExit   int
	failStderr string
}

func newFakeOp() *fakeOp {
	return &fakeOp{
		items:   make(map[string]*fakeItem),
		byTitle: make(map[string]string),
	}
}

func flagValue(args []string, name string) (string, bool) {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == name {
			return args[i+1], true
		}
	}
	return "", false
}

func (f *fakeOp) run(_ context.Context, argv []string, stdin []byte) (secretstore.ExecResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, callRecord{
		argv:  append([]string(nil), argv...),
		stdin: append([]byte(nil), stdin...),
	})
	if f.failErr != nil {
		return secretstore.ExecResult{}, f.failErr
	}
	if f.locked {
		return secretstore.ExecResult{
			Stderr:   []byte("You are not currently signed in. Please sign in."),
			ExitCode: 1,
		}, nil
	}
	if f.failExit != 0 {
		return secretstore.ExecResult{Stderr: []byte(f.failStderr), ExitCode: f.failExit}, nil
	}
	if len(argv) < 2 {
		return secretstore.ExecResult{Stderr: []byte("invalid invocation"), ExitCode: 1}, nil
	}
	switch argv[1] {
	case "item":
		if len(argv) < 4 {
			return secretstore.ExecResult{Stderr: []byte("invalid item command"), ExitCode: 1}, nil
		}
		switch argv[2] {
		case "get":
			return f.itemGet(argv[3]), nil
		case "create":
			return f.itemCreate(stdin), nil
		case "edit":
			return f.itemEdit(argv[3], stdin), nil
		case "delete":
			return f.itemDelete(argv[3]), nil
		default:
			return secretstore.ExecResult{Stderr: []byte("unsupported item command"), ExitCode: 1}, nil
		}
	default:
		return secretstore.ExecResult{Stderr: []byte("unsupported command"), ExitCode: 1}, nil
	}
}

func (f *fakeOp) itemGet(title string) secretstore.ExecResult {
	id, ok := f.byTitle[title]
	if !ok {
		return secretstore.ExecResult{
			Stderr:   []byte("item \"" + title + "\" isn't an item in the vault"),
			ExitCode: 1,
		}
	}
	data, err := json.Marshal(f.items[id])
	if err != nil {
		return secretstore.ExecResult{Stderr: []byte("encode failed"), ExitCode: 1}
	}
	return secretstore.ExecResult{Stdout: data}
}

func (f *fakeOp) itemCreate(stdin []byte) secretstore.ExecResult {
	var in fakeItem
	if err := json.Unmarshal(stdin, &in); err != nil || in.Title == "" {
		return secretstore.ExecResult{Stderr: []byte("invalid item template"), ExitCode: 1}
	}
	f.nextID++
	if in.ID == "" {
		in.ID = fmt.Sprintf("item-%d", f.nextID)
	}
	it := in
	f.items[it.ID] = &it
	f.byTitle[it.Title] = it.ID
	data, err := json.Marshal(&it)
	if err != nil {
		return secretstore.ExecResult{Stderr: []byte("encode failed"), ExitCode: 1}
	}
	return secretstore.ExecResult{Stdout: data}
}

func (f *fakeOp) itemEdit(id string, stdin []byte) secretstore.ExecResult {
	existing, ok := f.items[id]
	if !ok {
		return secretstore.ExecResult{Stderr: []byte("item doesn't exist"), ExitCode: 1}
	}
	var in fakeItem
	if err := json.Unmarshal(stdin, &in); err != nil {
		return secretstore.ExecResult{Stderr: []byte("invalid item template"), ExitCode: 1}
	}
	existing.Fields = in.Fields
	if in.Title != "" {
		delete(f.byTitle, existing.Title)
		existing.Title = in.Title
		f.byTitle[existing.Title] = existing.ID
	}
	if in.Category != "" {
		existing.Category = in.Category
	}
	data, err := json.Marshal(existing)
	if err != nil {
		return secretstore.ExecResult{Stderr: []byte("encode failed"), ExitCode: 1}
	}
	return secretstore.ExecResult{Stdout: data}
}

func (f *fakeOp) itemDelete(id string) secretstore.ExecResult {
	existing, ok := f.items[id]
	if !ok {
		return secretstore.ExecResult{Stderr: []byte("item doesn't exist"), ExitCode: 1}
	}
	delete(f.byTitle, existing.Title)
	delete(f.items, id)
	return secretstore.ExecResult{}
}

func (f *fakeOp) callSnapshot() []callRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]callRecord, len(f.calls))
	for i, c := range f.calls {
		out[i] = callRecord{
			argv:  append([]string(nil), c.argv...),
			stdin: append([]byte(nil), c.stdin...),
		}
	}
	return out
}

func (f *fakeOp) itemCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.items)
}

func newFakeStore(t *testing.T, opts Options) (*Store, *fakeOp) {
	t.Helper()
	f := newFakeOp()
	s := New(opts)
	s.run = f.run
	return s, f
}

func TestLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, f := newFakeStore(t, Options{})

	refA := secretstore.Ref{Project: "proj", Profile: "default", Key: "alpha"}
	refB := secretstore.Ref{Project: "proj", Profile: "default", Key: "zeta"}
	refC := secretstore.Ref{Project: "proj", Profile: "default", Key: "beta"}
	valA := "SECRET-ALPHA-VALUE-111"
	valARotated := "SECRET-ALPHA-ROTATED-222"
	valB := "SECRET-ZETA-VALUE-333"
	valC := "SECRET-BETA-VALUE-444"
	secrets := []string{valA, valARotated, valB, valC}

	if _, err := s.Get(ctx, refA); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Get missing error = %v", err)
	}
	if err := s.Delete(ctx, refA); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Delete missing error = %v", err)
	}
	if list, err := s.List(ctx, "proj", "default"); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("List missing = %v, %v", list, err)
	}

	if err := s.Set(ctx, refA, valA); err != nil {
		t.Fatalf("Set alpha: %v", err)
	}
	if got, err := s.Get(ctx, refA); err != nil || got != valA {
		t.Fatalf("Get alpha = %q, %v", got, err)
	}
	if _, err := s.Get(ctx, secretstore.Ref{Project: "proj", Profile: "default", Key: "missing"}); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Get missing field error = %v", err)
	}
	if err := s.Delete(ctx, secretstore.Ref{Project: "proj", Profile: "default", Key: "missing"}); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Delete missing field error = %v", err)
	}

	if err := s.Set(ctx, refB, valB); err != nil {
		t.Fatalf("Set zeta: %v", err)
	}
	if err := s.Set(ctx, refC, valC); err != nil {
		t.Fatalf("Set beta: %v", err)
	}
	if err := s.Set(ctx, refA, valARotated); err != nil {
		t.Fatalf("Overwrite alpha: %v", err)
	}
	if got, err := s.Get(ctx, refA); err != nil || got != valARotated {
		t.Fatalf("Get rotated alpha = %q, %v", got, err)
	}
	if got, err := s.Get(ctx, refB); err != nil || got != valB {
		t.Fatalf("Get zeta = %q, %v", got, err)
	}
	if got, err := s.Get(ctx, refC); err != nil || got != valC {
		t.Fatalf("Get beta = %q, %v", got, err)
	}

	list, err := s.List(ctx, "proj", "default")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	want := []string{"alpha", "beta", "zeta"}
	if len(list) != len(want) {
		t.Fatalf("List = %v, want %v", list, want)
	}
	for i := range want {
		if list[i] != want[i] {
			t.Fatalf("List = %v, want %v", list, want)
		}
	}

	if err := s.Delete(ctx, refB); err != nil {
		t.Fatalf("Delete zeta: %v", err)
	}
	if _, err := s.Get(ctx, refB); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Get deleted zeta error = %v", err)
	}
	if got, err := s.Get(ctx, refA); err != nil || got != valARotated {
		t.Fatalf("Get alpha after sibling delete = %q, %v", got, err)
	}
	if got, err := s.Get(ctx, refC); err != nil || got != valC {
		t.Fatalf("Get beta after sibling delete = %q, %v", got, err)
	}
	list, err = s.List(ctx, "proj", "default")
	if err != nil || len(list) != 2 || list[0] != "alpha" || list[1] != "beta" {
		t.Fatalf("List after sibling delete = %v, %v", list, err)
	}
	if f.itemCount() != 1 {
		t.Fatalf("item count after sibling delete = %d, want 1", f.itemCount())
	}

	if err := s.Delete(ctx, refA); err != nil {
		t.Fatalf("Delete alpha: %v", err)
	}
	if f.itemCount() != 1 {
		t.Fatalf("item count after first key delete = %d, want 1", f.itemCount())
	}
	if err := s.Delete(ctx, refC); err != nil {
		t.Fatalf("Delete beta: %v", err)
	}
	if f.itemCount() != 0 {
		t.Fatalf("item count after last key delete = %d, want 0", f.itemCount())
	}
	list, err = s.List(ctx, "proj", "default")
	if err != nil || list == nil || len(list) != 0 {
		t.Fatalf("List after clear = %v, %v", list, err)
	}
	if err := s.Delete(ctx, refA); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Delete after item removal error = %v", err)
	}

	calls := f.callSnapshot()
	if len(calls) == 0 {
		t.Fatal("no op calls recorded")
	}
	sawCreate := false
	sawEdit := false
	sawDelete := false
	sawStdinSecret := false
	for _, call := range calls {
		if len(call.argv) == 0 || call.argv[0] != "op" {
			t.Fatalf("unexpected binary argv = %v", call.argv)
		}
		for _, arg := range call.argv {
			for _, secret := range secrets {
				if strings.Contains(arg, secret) {
					t.Fatalf("secret leaked in argv: %q in %v", secret, call.argv)
				}
			}
		}
		if len(call.argv) > 2 && call.argv[1] == "item" {
			if call.argv[2] == "get" && call.argv[3] != "withhold/proj/default" {
				t.Fatalf("unexpected item title %q", call.argv[3])
			}
			if vault, ok := flagValue(call.argv, "--vault"); !ok || vault != "withhold" {
				t.Fatalf("vault flag = %q, %v in %v", vault, ok, call.argv)
			}
		}
		switch {
		case len(call.argv) > 2 && call.argv[1] == "item" && call.argv[2] == "create":
			sawCreate = true
			if call.argv[len(call.argv)-1] != "-" {
				t.Fatalf("create argv = %v, want trailing stdin marker", call.argv)
			}
			if len(call.stdin) == 0 {
				t.Fatal("create did not pass JSON on stdin")
			}
		case len(call.argv) > 2 && call.argv[1] == "item" && call.argv[2] == "edit":
			sawEdit = true
			if len(call.stdin) == 0 {
				t.Fatal("edit did not pass JSON on stdin")
			}
		case len(call.argv) > 2 && call.argv[1] == "item" && call.argv[2] == "delete":
			sawDelete = true
		}
		for _, secret := range secrets {
			if strings.Contains(string(call.stdin), secret) {
				sawStdinSecret = true
			}
		}
	}
	if !sawCreate || !sawEdit || !sawDelete {
		t.Fatalf("missing expected calls: create=%v edit=%v delete=%v", sawCreate, sawEdit, sawDelete)
	}
	if !sawStdinSecret {
		t.Fatal("secret values never appeared on stdin")
	}
}

func TestItemTitleUnambiguous(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, f := newFakeStore(t, Options{})

	refCollisionA := secretstore.Ref{Project: "acme-app", Profile: "dev", Key: "TOKEN"}
	refCollisionB := secretstore.Ref{Project: "acme", Profile: "app-dev", Key: "TOKEN"}
	if itemTitle(refCollisionA) == itemTitle(refCollisionB) {
		t.Fatalf("item titles collide: %q", itemTitle(refCollisionA))
	}

	if err := s.Set(ctx, refCollisionA, "VALUE-ONE"); err != nil {
		t.Fatalf("Set A: %v", err)
	}
	if _, err := s.Get(ctx, refCollisionB); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Get B before set = %v, want ErrNotFound", err)
	}
	if list, err := s.List(ctx, "acme", "app-dev"); err != nil || len(list) != 0 {
		t.Fatalf("List B before set = %v, %v", list, err)
	}
	if err := s.Set(ctx, refCollisionB, "VALUE-TWO"); err != nil {
		t.Fatalf("Set B: %v", err)
	}
	if got, err := s.Get(ctx, refCollisionA); err != nil || got != "VALUE-ONE" {
		t.Fatalf("Get A = %q, %v", got, err)
	}
	if got, err := s.Get(ctx, refCollisionB); err != nil || got != "VALUE-TWO" {
		t.Fatalf("Get B = %q, %v", got, err)
	}
	if f.itemCount() != 2 {
		t.Fatalf("item count = %d, want 2", f.itemCount())
	}
	if list, err := s.List(ctx, "acme-app", "dev"); err != nil || len(list) != 1 || list[0] != "TOKEN" {
		t.Fatalf("List A = %v, %v", list, err)
	}
	if list, err := s.List(ctx, "acme", "app-dev"); err != nil || len(list) != 1 || list[0] != "TOKEN" {
		t.Fatalf("List B = %v, %v", list, err)
	}
}

func TestErrorClassification(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ref := secretstore.Ref{Project: "proj", Profile: "default", Key: "key"}

	s, f := newFakeStore(t, Options{})
	f.failErr = exec.ErrNotFound
	if _, err := s.Get(ctx, ref); !errors.Is(err, secretstore.ErrUnavailable) {
		t.Fatalf("Get missing binary error = %v", err)
	} else if !strings.Contains(err.Error(), "not found") || !strings.Contains(err.Error(), "WITHHOLD_1PASSWORD_BIN") {
		t.Fatalf("Get missing binary message = %v", err)
	}
	if err := s.Set(ctx, ref, "SECRET-VALUE"); !errors.Is(err, secretstore.ErrUnavailable) {
		t.Fatalf("Set missing binary error = %v", err)
	}

	// Explicit nonexistent binary path returns os.ErrNotExist rather than exec.ErrNotFound.
	sPath, fPath := newFakeStore(t, Options{Binary: "/nonexistent/op"})
	fPath.failErr = &os.PathError{Op: "fork/exec", Path: "/nonexistent/op", Err: os.ErrNotExist}
	if _, err := sPath.Get(ctx, ref); !errors.Is(err, secretstore.ErrUnavailable) || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("explicit missing binary error = %v", err)
	}

	s2, f2 := newFakeStore(t, Options{})
	f2.locked = true
	if _, err := s2.Get(ctx, ref); !errors.Is(err, secretstore.ErrLocked) || !strings.Contains(err.Error(), "op signin") {
		t.Fatalf("Get locked error = %v", err)
	}
	if err := s2.Set(ctx, ref, "SECRET-VALUE"); !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("Set locked error = %v", err)
	}
	if err := s2.Delete(ctx, ref); !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("Delete locked error = %v", err)
	}
	if _, err := s2.List(ctx, "proj", "default"); !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("List locked error = %v", err)
	}

	// Missing vault, invalid account, and duplicate items classify into actionable value-free errors.
	for _, tc := range []struct {
		name      string
		opts      Options
		stderr    string
		wantParts []string
	}{
		{
			name:      "missing vault",
			opts:      Options{Vault: "withhold"},
			stderr:    `[ERROR] "withhold" isn't a vault in this account. Specify the vault with its ID or name.`,
			wantParts: []string{`vault "withhold" not found`, "WITHHOLD_1PASSWORD_VAULT"},
		},
		{
			name:      "missing vault with auth keyword in name",
			opts:      Options{Vault: "locked-vault"},
			stderr:    `[ERROR] "locked-vault" isn't a vault in this account.`,
			wantParts: []string{`vault "locked-vault" not found`, "WITHHOLD_1PASSWORD_VAULT"},
		},
		{
			name:      "could not find vault",
			opts:      Options{Vault: "team-vault"},
			stderr:    `[ERROR] could not find vault "team-vault"`,
			wantParts: []string{`vault "team-vault" not found`, "WITHHOLD_1PASSWORD_VAULT"},
		},
		{
			name:      "invalid account",
			opts:      Options{Account: "acme-bad"},
			stderr:    `[ERROR] error initializing client: found no accounts for filter "acme-bad"`,
			wantParts: []string{`account "acme-bad" not found`, "WITHHOLD_1PASSWORD_ACCOUNT"},
		},
		{
			name:      "vault couldn't be found",
			opts:      Options{Vault: "team-vault"},
			stderr:    `[ERROR] vault couldn't be found: "team-vault"`,
			wantParts: []string{`vault "team-vault" not found`, "WITHHOLD_1PASSWORD_VAULT"},
		},
		{
			name:      "no accounts configured",
			opts:      Options{},
			stderr:    `No accounts configured for use with 1Password CLI.`,
			wantParts: []string{"no 1Password account configured", "op account add"},
		},
		{
			name:      "no accounts found matching filter",
			opts:      Options{Account: "acme-bad"},
			stderr:    `[ERROR] no accounts found matching filter "acme-bad"`,
			wantParts: []string{`account "acme-bad" not found`, "WITHHOLD_1PASSWORD_ACCOUNT"},
		},
		{
			name:      "account couldn't be found",
			opts:      Options{Account: "acme-bad"},
			stderr:    `[ERROR] account couldn't be found: "acme-bad"`,
			wantParts: []string{`account "acme-bad" not found`, "WITHHOLD_1PASSWORD_ACCOUNT"},
		},
		{
			name:      "account not found",
			opts:      Options{Account: "acme-bad"},
			stderr:    `[ERROR] account not found`,
			wantParts: []string{`account "acme-bad" not found`, "WITHHOLD_1PASSWORD_ACCOUNT"},
		},
		{
			name:      "duplicate items",
			opts:      Options{Vault: "Employee"},
			stderr:    `[ERROR] More than one item matches "withhold/proj/default". Try again and specify the item by its ID`,
			wantParts: []string{`multiple items match "withhold/proj/default"`, `vault "Employee"`, "remove duplicates"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, fk := newFakeStore(t, tc.opts)
			fk.failExit = 1
			fk.failStderr = tc.stderr
			_, err := st.Get(ctx, ref)
			if !errors.Is(err, secretstore.ErrUnavailable) {
				t.Fatalf("err = %v, want ErrUnavailable", err)
			}
			for _, part := range tc.wantParts {
				if !strings.Contains(err.Error(), part) {
					t.Fatalf("err = %q, want substring %q", err.Error(), part)
				}
			}
		})
	}

	// Missing item whose title contains an auth keyword must still map to ErrNotFound.
	stAuthName, fkAuthName := newFakeStore(t, Options{Vault: "Employee"})
	fkAuthName.failExit = 1
	fkAuthName.failStderr = `[ERROR] "withhold/authorization/dev" isn't an item in the "Employee" vault.`
	if _, err := stAuthName.Get(ctx, secretstore.Ref{Project: "authorization", Profile: "dev", Key: "K"}); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("missing item named authorization err = %v, want ErrNotFound", err)
	}

	// Missing item whose title or vault echoes auth keywords must stay ErrNotFound.
	stItemAuth, fkItemAuth := newFakeStore(t, Options{Vault: "locked"})
	fkItemAuth.failExit = 1
	fkItemAuth.failStderr = `[ERROR] could not find item "withhold/proj/authorization" in vault "locked"`
	if _, err := stItemAuth.Get(ctx, ref); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("could not find item err = %v, want ErrNotFound", err)
	}

	// Service account auth failures map to ErrLocked with an actionable token hint.
	stSA, fkSA := newFakeStore(t, Options{Vault: "Employee"})
	fkSA.failExit = 1
	fkSA.failStderr = `[ERROR] service account token is invalid`
	if _, err := stSA.Get(ctx, ref); !errors.Is(err, secretstore.ErrLocked) || !strings.Contains(err.Error(), "OP_SERVICE_ACCOUNT_TOKEN") {
		t.Fatalf("service account err = %v, want ErrLocked mentioning OP_SERVICE_ACCOUNT_TOKEN", err)
	}

	// Malformed op 2.42.0 service-account token output maps to ErrLocked without echoing stderr.
	stSA2, fkSA2 := newFakeStore(t, Options{Vault: "Employee"})
	fkSA2.failExit = 1
	fkSA2.failStderr = `error initializing client: Validation: (failed to session.DecodeSACredentials), Server: (failed to DecodeSACredentials), failed to parseToken, format is invalid`
	if _, err := stSA2.Get(ctx, ref); !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("malformed service account token err = %v, want ErrLocked", err)
	} else if !strings.Contains(err.Error(), "OP_SERVICE_ACCOUNT_TOKEN") || strings.Contains(err.Error(), "DecodeSACredentials") || strings.Contains(err.Error(), "parseToken") {
		t.Fatalf("malformed service account token error not value-free/actionable: %v", err)
	}

	// Session failures map to ErrLocked rather than falling through to generic not-found.
	for _, stderr := range []string{
		`[ERROR] session not found`,
		`[ERROR] no active session found for account "acme"`,
		`[ERROR] session expired`,
		`[ERROR] Invalid session token`,
	} {
		stSess, fkSess := newFakeStore(t, Options{})
		fkSess.failExit = 1
		fkSess.failStderr = stderr
		if _, err := stSess.Get(ctx, ref); !errors.Is(err, secretstore.ErrLocked) || !strings.Contains(err.Error(), "op signin") {
			t.Fatalf("session error %q err = %v, want ErrLocked", stderr, err)
		}
	}

	s3, f3 := newFakeStore(t, Options{})
	secret := "SUPER-SECRET-STDERR-VALUE"
	f3.failExit = 1
	f3.failStderr = "unexpected failure: " + secret
	if _, err := s3.Get(ctx, ref); !errors.Is(err, secretstore.ErrUnavailable) {
		t.Fatalf("Get failure error = %v", err)
	} else if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked stderr secret: %v", err)
	}
	if err := s3.Set(ctx, ref, secret); err == nil {
		t.Fatal("Set failure accepted")
	} else if strings.Contains(err.Error(), secret) {
		t.Fatalf("Set error leaked secret: %v", err)
	}
}

func TestEmptyFieldTreatedAsMissing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, f := newFakeStore(t, Options{})
	f.items["item-1"] = &fakeItem{
		ID:       "item-1",
		Title:    "withhold/proj/dev",
		Category: "API_CREDENTIAL",
		Fields: []fakeField{
			{ID: "f1", Label: "EMPTY_KEY", Type: "CONCEALED", Value: ""},
			{ID: "f2", Label: "SET_KEY", Type: "CONCEALED", Value: "real-value"},
		},
	}
	f.byTitle["withhold/proj/dev"] = "item-1"

	if _, err := s.Get(ctx, secretstore.Ref{Project: "proj", Profile: "dev", Key: "EMPTY_KEY"}); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Get empty field = %v, want ErrNotFound", err)
	}
	if got, err := s.Get(ctx, secretstore.Ref{Project: "proj", Profile: "dev", Key: "SET_KEY"}); err != nil || got != "real-value" {
		t.Fatalf("Get set field = %q, %v", got, err)
	}
	vals, err := s.GetProfile(ctx, "proj", "dev")
	if err != nil {
		t.Fatalf("GetProfile: %v", err)
	}
	if len(vals) != 1 || vals["SET_KEY"] != "real-value" {
		t.Fatalf("GetProfile = %v, want only SET_KEY", vals)
	}
	list, err := s.List(ctx, "proj", "dev")
	if err != nil || len(list) != 1 || list[0] != "SET_KEY" {
		t.Fatalf("List = %v, %v, want [SET_KEY]", list, err)
	}
	// Deleting the last non-empty field removes the item even when empty template fields remain.
	if err := s.Delete(ctx, secretstore.Ref{Project: "proj", Profile: "dev", Key: "SET_KEY"}); err != nil {
		t.Fatalf("Delete SET_KEY: %v", err)
	}
	if len(f.items) != 0 {
		t.Fatalf("expected item to be deleted when only empty fields remained, got %d item(s)", len(f.items))
	}
}

func TestContextCancellation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ref := secretstore.Ref{Project: "proj", Profile: "default", Key: "key"}
	s, f := newFakeStore(t, Options{})

	if _, err := s.Get(ctx, ref); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get canceled error = %v", err)
	}
	if err := s.Set(ctx, ref, "value"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Set canceled error = %v", err)
	}
	if err := s.Delete(ctx, ref); !errors.Is(err, context.Canceled) {
		t.Fatalf("Delete canceled error = %v", err)
	}
	if _, err := s.List(ctx, "proj", "default"); !errors.Is(err, context.Canceled) {
		t.Fatalf("List canceled error = %v", err)
	}
	if calls := f.callSnapshot(); len(calls) != 0 {
		t.Fatalf("canceled context made %d backend calls", len(calls))
	}
}

func TestAccountAndCustomOptions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, f := newFakeStore(t, Options{
		Vault:   "custom-vault",
		Account: "acct-123",
		Binary:  "/opt/homebrew/bin/op",
	})

	refA := secretstore.Ref{Project: "proj", Profile: "default", Key: "alpha"}
	refB := secretstore.Ref{Project: "proj", Profile: "default", Key: "beta"}
	if err := s.Set(ctx, refA, "VALUE-A"); err != nil {
		t.Fatalf("Set alpha: %v", err)
	}
	if err := s.Set(ctx, refB, "VALUE-B"); err != nil {
		t.Fatalf("Set beta: %v", err)
	}
	if _, err := s.Get(ctx, refA); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if _, err := s.List(ctx, "proj", "default"); err != nil {
		t.Fatalf("List: %v", err)
	}
	if err := s.Delete(ctx, refB); err != nil {
		t.Fatalf("Delete beta: %v", err)
	}
	if err := s.Delete(ctx, refA); err != nil {
		t.Fatalf("Delete alpha: %v", err)
	}

	calls := f.callSnapshot()
	if len(calls) == 0 {
		t.Fatal("no calls recorded")
	}
	for _, call := range calls {
		if len(call.argv) == 0 || call.argv[0] != "/opt/homebrew/bin/op" {
			t.Fatalf("argv[0] = %v, want custom binary", call.argv)
		}
		acct, ok := flagValue(call.argv, "--account")
		if !ok || acct != "acct-123" {
			t.Fatalf("missing --account acct-123 in %v", call.argv)
		}
		if call.argv[1] == "item" {
			vault, ok := flagValue(call.argv, "--vault")
			if !ok || vault != "custom-vault" {
				t.Fatalf("missing --vault custom-vault in %v", call.argv)
			}
		}
	}
}

func TestValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, f := newFakeStore(t, Options{})

	if _, err := s.Get(ctx, secretstore.Ref{Project: "p"}); err == nil {
		t.Fatal("invalid Get ref accepted")
	}
	if err := s.Set(ctx, secretstore.Ref{Profile: "p", Key: "k"}, "v"); err == nil {
		t.Fatal("invalid Set ref accepted")
	}
	if err := s.Delete(ctx, secretstore.Ref{Project: "p", Profile: "p", Key: "a/b"}); err == nil {
		t.Fatal("invalid Delete ref accepted")
	}
	if _, err := s.List(ctx, "p", ""); err == nil {
		t.Fatal("invalid List scope accepted")
	}
	if calls := f.callSnapshot(); len(calls) != 0 {
		t.Fatalf("invalid inputs made %d backend calls", len(calls))
	}
}

func TestConcurrentSetsSameItem(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := newFakeStore(t, Options{})
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ref := secretstore.Ref{
				Project: "proj",
				Profile: "default",
				Key:     fmt.Sprintf("key%02d", i),
			}
			if err := s.Set(ctx, ref, fmt.Sprintf("SECRET-%02d", i)); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Set: %v", err)
	}
	list, err := s.List(ctx, "proj", "default")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != n {
		t.Fatalf("List = %v, want %d keys", list, n)
	}
	for i := 0; i < n; i++ {
		ref := secretstore.Ref{Project: "proj", Profile: "default", Key: fmt.Sprintf("key%02d", i)}
		got, err := s.Get(ctx, ref)
		if err != nil || got != fmt.Sprintf("SECRET-%02d", i) {
			t.Fatalf("Get %s = %q, %v", ref.Key, got, err)
		}
	}
}

func TestReadCacheBatchesProfileGet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, f := newFakeStore(t, Options{})
	for k, v := range map[string]string{
		"KEY_A": "val-a",
		"KEY_B": "val-b",
		"KEY_C": "val-c",
	} {
		if err := s.Set(ctx, secretstore.Ref{Project: "acme", Profile: "dev", Key: k}, v); err != nil {
			t.Fatalf("Set %s: %v", k, err)
		}
	}
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()

	cache := secretstore.NewReadCache(s)
	defer cache.Clear()
	for _, tc := range []struct{ key, want string }{
		{"KEY_A", "val-a"},
		{"KEY_B", "val-b"},
		{"KEY_C", "val-c"},
	} {
		got, err := cache.Get(ctx, secretstore.Ref{Project: "acme", Profile: "dev", Key: tc.key})
		if err != nil || got != tc.want {
			t.Fatalf("Get %s = %q, %v; want %q", tc.key, got, err, tc.want)
		}
	}
	if _, err := cache.Get(ctx, secretstore.Ref{Project: "acme", Profile: "dev", Key: "MISSING"}); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Get MISSING = %v, want ErrNotFound", err)
	}
	f.mu.Lock()
	nCalls := len(f.calls)
	f.mu.Unlock()
	if nCalls != 1 {
		t.Fatalf("expected 1 batched op call for 4 lookups, got %d", nCalls)
	}
}

func TestSetProfileBatchesCreateAndEdit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, f := newFakeStore(t, Options{})

	// Creating a new profile with 5 keys takes 2 op calls (item get + item create).
	initial := map[string]string{
		"KEY_A": "val-a",
		"KEY_B": "val-b",
		"KEY_C": "val-c",
		"KEY_D": "val-d",
		"KEY_E": "val-e",
	}
	if err := s.SetProfile(ctx, "acme", "dev", initial); err != nil {
		t.Fatalf("SetProfile create: %v", err)
	}
	f.mu.Lock()
	createCalls := len(f.calls)
	f.calls = nil
	f.mu.Unlock()
	if createCalls != 2 {
		t.Fatalf("create SetProfile made %d op calls, want 2 (get + create)", createCalls)
	}

	got, err := s.GetProfile(ctx, "acme", "dev")
	if err != nil {
		t.Fatalf("GetProfile after create: %v", err)
	}
	if len(got) != len(initial) {
		t.Fatalf("GetProfile len = %d, want %d (%v)", len(got), len(initial), got)
	}
	for k, want := range initial {
		if got[k] != want {
			t.Fatalf("key %s = %q, want %q", k, got[k], want)
		}
	}

	// Updating existing keys and adding new ones preserves untouched keys in 2 op calls (get + edit).
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	if err := s.SetProfile(ctx, "acme", "dev", map[string]string{
		"KEY_A": "val-a-rotated",
		"KEY_F": "val-f-new",
		"KEY_G": "val-g-new",
	}); err != nil {
		t.Fatalf("SetProfile edit: %v", err)
	}
	f.mu.Lock()
	editCalls := len(f.calls)
	f.calls = nil
	f.mu.Unlock()
	if editCalls != 2 {
		t.Fatalf("edit SetProfile made %d op calls, want 2 (get + edit)", editCalls)
	}

	got, err = s.GetProfile(ctx, "acme", "dev")
	if err != nil {
		t.Fatalf("GetProfile after edit: %v", err)
	}
	wantAll := map[string]string{
		"KEY_A": "val-a-rotated",
		"KEY_B": "val-b",
		"KEY_C": "val-c",
		"KEY_D": "val-d",
		"KEY_E": "val-e",
		"KEY_F": "val-f-new",
		"KEY_G": "val-g-new",
	}
	if len(got) != len(wantAll) {
		t.Fatalf("GetProfile after edit len = %d, want %d (%v)", len(got), len(wantAll), got)
	}
	for k, want := range wantAll {
		if got[k] != want {
			t.Fatalf("after edit key %s = %q, want %q", k, got[k], want)
		}
	}

	// Empty batch and invalid key make 0 op calls.
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	if err := s.SetProfile(ctx, "acme", "dev", map[string]string{}); err != nil {
		t.Fatalf("SetProfile empty: %v", err)
	}
	if err := s.SetProfile(ctx, "acme", "dev", map[string]string{"GOOD": "v", "BAD/KEY": "v"}); err == nil {
		t.Fatal("SetProfile accepted invalid key")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.SetProfile(canceled, "acme", "dev", map[string]string{"GOOD": "v"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("SetProfile canceled err = %v, want context.Canceled", err)
	}
	f.mu.Lock()
	noopCalls := len(f.calls)
	f.mu.Unlock()
	if noopCalls != 0 {
		t.Fatalf("expected 0 op calls for empty/invalid/canceled SetProfile, got %d", noopCalls)
	}

	// Locked error returns ErrLocked without leaking secret values.
	f.mu.Lock()
	f.locked = true
	f.mu.Unlock()
	err = s.SetProfile(ctx, "acme", "dev", map[string]string{"K": "SUPER_SECRET_BATCH_VALUE"})
	if !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("locked SetProfile err = %v, want ErrLocked", err)
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_BATCH_VALUE") {
		t.Fatalf("locked SetProfile leaked secret value: %v", err)
	}
}
