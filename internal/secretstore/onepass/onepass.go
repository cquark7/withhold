// Package onepass stores secrets in 1Password through the `op` CLI.
//
// Security invariants:
//   - Secret values are passed to `op` strictly via stdin JSON templates and
//     never on CLI argv, avoiding process-table exposure.
//   - Error messages classify `op` exit/stderr states without echoing raw
//     secret material or item payloads.
package onepass

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"

	"github.com/cquark7/withhold/internal/secretstore"
)

const (
	defaultVault  = "withhold"
	defaultBinary = "op"
)

// Options configures a 1Password store.
type Options struct {
	// Vault is the target 1Password vault name. It defaults to "withhold".
	Vault string
	// Account is an optional 1Password account shorthand or UUID.
	Account string
	// Binary is the optional path to the `op` executable. It defaults to "op".
	Binary string
}

// Store implements secretstore.Store over 1Password items.
type Store struct {
	mu      sync.Mutex
	vault   string
	account string
	binary  string
	run     secretstore.ExecFunc
}

var (
	_ secretstore.ProfileGetter = (*Store)(nil)
	_ secretstore.ProfileSetter = (*Store)(nil)
)

// New creates a 1Password store.
func New(opts Options) *Store {
	vault := opts.Vault
	if vault == "" {
		vault = defaultVault
	}
	binary := opts.Binary
	if binary == "" {
		binary = defaultBinary
	}
	return &Store{
		vault:   vault,
		account: opts.Account,
		binary:  binary,
		run:     secretstore.RealExec,
	}
}

func (s *Store) Name() string { return "1password" }

func itemTitle(ref secretstore.Ref) string {
	return itemTitleFor(ref.Project, ref.Profile)
}

func itemTitleFor(project, profile string) string {
	return "withhold/" + project + "/" + profile
}

func (s *Store) Get(ctx context.Context, ref secretstore.Ref) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := ref.Validate(); err != nil {
		return "", err
	}
	it, err := s.getItem(ctx, itemTitle(ref))
	if err != nil {
		return "", err
	}
	idx := findFieldIndex(it, ref.Key)
	if idx < 0 {
		return "", secretstore.ErrNotFound
	}
	val := rawString(it.fields[idx], "value")
	if val == "" {
		return "", secretstore.ErrNotFound
	}
	return val, nil
}

// GetProfile fetches every stored key/value pair for a (project, profile) item
// in a single `op item get` invocation.
func (s *Store) GetProfile(ctx context.Context, project, profile string) (map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := secretstore.ValidateScope(project, profile); err != nil {
		return nil, err
	}
	it, err := s.getItem(ctx, itemTitleFor(project, profile))
	if err != nil {
		return nil, err
	}
	vals := make(map[string]string, len(it.fields))
	for _, f := range it.fields {
		label := rawString(f, "label")
		id := rawString(f, "id")
		val := rawString(f, "value")
		if label == "" || val == "" || label == "notesPlain" || id == "notesPlain" {
			continue
		}
		vals[label] = val
	}
	return vals, nil
}

func (s *Store) Set(ctx context.Context, ref secretstore.Ref, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	return s.SetProfile(ctx, ref.Project, ref.Profile, map[string]string{ref.Key: value})
}

// SetProfile writes multiple key/value pairs for a (project, profile) item in a
// single read-modify-write round trip, preserving any other fields on the item.
func (s *Store) SetProfile(ctx context.Context, project, profile string, values map[string]string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := secretstore.ValidateScope(project, profile); err != nil {
		return err
	}
	if len(values) == 0 {
		return nil
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		if err := (secretstore.Ref{Project: project, Profile: profile, Key: k}).Validate(); err != nil {
			return err
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	s.mu.Lock()
	defer s.mu.Unlock()

	title := itemTitleFor(project, profile)
	it, err := s.getItem(ctx, title)
	if err != nil {
		if !errors.Is(err, secretstore.ErrNotFound) {
			return err
		}
		fields := make([]newItemField, 0, len(keys))
		for _, k := range keys {
			fields = append(fields, newItemField{
				ID:    k,
				Label: k,
				Type:  "CONCEALED",
				Value: values[k],
			})
		}
		data, err := createTemplate(title, fields)
		if err != nil {
			return err
		}
		argv := []string{s.binary, "item", "create"}
		argv = s.appendVaultAccount(argv)
		argv = append(argv, "--format", "json", "-")
		_, err = s.exec(ctx, argv, data, title)
		return err
	}

	for _, k := range keys {
		if idx := findFieldIndex(it, k); idx >= 0 {
			it.fields[idx]["value"] = stringRaw(values[k])
		} else {
			it.fields = append(it.fields, newField(k, values[k]))
		}
	}
	data, err := it.marshal()
	if err != nil {
		return err
	}
	if it.id == "" {
		return errors.New("1password: item has no id")
	}
	argv := []string{s.binary, "item", "edit", it.id}
	argv = s.appendVaultAccount(argv)
	argv = append(argv, "--format", "json")
	_, err = s.exec(ctx, argv, data, title)
	return err
}

func (s *Store) Delete(ctx context.Context, ref secretstore.Ref) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	title := itemTitle(ref)
	it, err := s.getItem(ctx, title)
	if err != nil {
		return err
	}
	idx := findFieldIndex(it, ref.Key)
	if idx < 0 {
		return secretstore.ErrNotFound
	}
	it.fields = append(it.fields[:idx], it.fields[idx+1:]...)

	if remainingUserFields(it.fields) == 0 {
		if it.id == "" {
			return errors.New("1password: item has no id")
		}
		argv := []string{s.binary, "item", "delete", it.id}
		argv = s.appendVaultAccount(argv)
		_, err := s.exec(ctx, argv, nil, title)
		return err
	}

	data, err := it.marshal()
	if err != nil {
		return err
	}
	if it.id == "" {
		return errors.New("1password: item has no id")
	}
	argv := []string{s.binary, "item", "edit", it.id}
	argv = s.appendVaultAccount(argv)
	argv = append(argv, "--format", "json")
	_, err = s.exec(ctx, argv, data, title)
	return err
}

func (s *Store) List(ctx context.Context, project, profile string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := secretstore.ValidateScope(project, profile); err != nil {
		return nil, err
	}
	it, err := s.getItem(ctx, itemTitleFor(project, profile))
	if err != nil {
		if errors.Is(err, secretstore.ErrNotFound) {
			return []string{}, nil
		}
		return nil, err
	}
	keys := make([]string, 0, len(it.fields))
	for _, f := range it.fields {
		label := rawString(f, "label")
		id := rawString(f, "id")
		if label == "" || rawString(f, "value") == "" {
			continue
		}
		if label == "notesPlain" || id == "notesPlain" {
			continue
		}
		keys = append(keys, label)
	}
	sort.Strings(keys)
	return keys, nil
}

func (s *Store) appendVaultAccount(argv []string) []string {
	argv = append(argv, "--vault", s.vault)
	if s.account != "" {
		argv = append(argv, "--account", s.account)
	}
	return argv
}

func (s *Store) getItem(ctx context.Context, title string) (*itemDoc, error) {
	argv := []string{s.binary, "item", "get", title}
	argv = s.appendVaultAccount(argv)
	argv = append(argv, "--format", "json")
	res, err := s.exec(ctx, argv, nil, title)
	if err != nil {
		return nil, err
	}
	return parseItem(res.Stdout)
}

func (s *Store) exec(ctx context.Context, argv []string, stdin []byte, title string) (secretstore.ExecResult, error) {
	res, err := s.run(ctx, argv, stdin)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return secretstore.ExecResult{}, fmt.Errorf("1password: op CLI %q not found; install 'op' or check [stores.1password].bin / WITHHOLD_1PASSWORD_BIN: %w", s.binary, secretstore.ErrUnavailable)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return secretstore.ExecResult{}, ctxErr
		}
		return secretstore.ExecResult{}, fmt.Errorf("1password: op CLI failed: %w", secretstore.ErrUnavailable)
	}
	if res.ExitCode != 0 {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return secretstore.ExecResult{}, ctxErr
		}
		return secretstore.ExecResult{}, s.classifyFailure(res, title)
	}
	return res, nil
}

func (s *Store) classifyFailure(res secretstore.ExecResult, title string) error {
	stderr := strings.ToLower(string(res.Stderr))
	// Match structural item, vault, and account messages before broad auth words
	// because `op` echoes item titles and vault names (which may contain words
	// like "authorization" or "locked") in stderr.
	if containsAny(stderr, "more than one item matches") {
		if title != "" {
			return fmt.Errorf("1password: multiple items match %q in vault %q; remove duplicates in 1Password: %w", title, s.vault, secretstore.ErrUnavailable)
		}
		return fmt.Errorf("1password: multiple matching items in vault %q; remove duplicates in 1Password: %w", s.vault, secretstore.ErrUnavailable)
	}
	if containsAny(stderr,
		"isn't a vault",
		"vault not found",
		"could not find vault",
		"vault couldn't be found",
	) {
		return fmt.Errorf("1password: vault %q not found; create it in 1Password or set [stores.1password].vault / WITHHOLD_1PASSWORD_VAULT: %w", s.vault, secretstore.ErrUnavailable)
	}
	if containsAny(stderr,
		"found no accounts",
		"isn't an account",
		"no accounts configured",
		"no accounts found",
		"account couldn't be found",
		"account not found",
	) {
		if s.account != "" {
			return fmt.Errorf("1password: account %q not found; check [stores.1password].account / WITHHOLD_1PASSWORD_ACCOUNT: %w", s.account, secretstore.ErrUnavailable)
		}
		return fmt.Errorf("1password: no 1Password account configured; sign in to the 1Password app or run 'op account add': %w", secretstore.ErrUnavailable)
	}
	if containsAny(stderr, "isn't an item", "could not find item") {
		return fmt.Errorf("1password: item not found: %w", secretstore.ErrNotFound)
	}
	if containsAny(stderr,
		"service account",
		"decodesacredentials",
		"failed to parsetoken",
	) {
		return fmt.Errorf("1password: service account authentication failed; check OP_SERVICE_ACCOUNT_TOKEN or vault access: %w", secretstore.ErrLocked)
	}
	if containsAny(stderr,
		"not currently signed in",
		"sign in",
		"account is not",
		"authorization",
		"locked",
		"biometric",
		"could not find session token",
		"session not found",
		"no active session",
		"session expired",
		"invalid session token",
	) {
		return fmt.Errorf("1password: not signed in or locked; unlock the 1Password app or run 'op signin': %w", secretstore.ErrLocked)
	}
	if containsAny(stderr,
		"not found",
		"doesn't exist",
		"could not find",
	) {
		return fmt.Errorf("1password: item not found: %w", secretstore.ErrNotFound)
	}
	return fmt.Errorf("1password: op command failed: %w", secretstore.ErrUnavailable)
}

func containsAny(s string, patterns ...string) bool {
	for _, p := range patterns {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

type itemDoc struct {
	id     string
	raw    map[string]json.RawMessage
	fields []map[string]json.RawMessage
}

func parseItem(data []byte) (*itemDoc, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, errors.New("1password: invalid item JSON")
	}
	it := &itemDoc{
		id:  rawString(raw, "id"),
		raw: raw,
	}
	if fieldsRaw, ok := raw["fields"]; ok && len(fieldsRaw) > 0 && string(fieldsRaw) != "null" {
		if err := json.Unmarshal(fieldsRaw, &it.fields); err != nil {
			return nil, errors.New("1password: invalid item fields")
		}
	}
	return it, nil
}

func (it *itemDoc) marshal() ([]byte, error) {
	if it.raw == nil {
		it.raw = make(map[string]json.RawMessage)
	}
	if it.fields == nil {
		it.fields = make([]map[string]json.RawMessage, 0)
	}
	fieldsRaw, err := json.Marshal(it.fields)
	if err != nil {
		return nil, errors.New("1password: encode item fields")
	}
	it.raw["fields"] = fieldsRaw
	data, err := json.Marshal(it.raw)
	if err != nil {
		return nil, errors.New("1password: encode item")
	}
	return data, nil
}

func createTemplate(title string, fields []newItemField) ([]byte, error) {
	doc := struct {
		Title    string         `json:"title"`
		Category string         `json:"category"`
		Fields   []newItemField `json:"fields"`
	}{
		Title:    title,
		Category: "API_CREDENTIAL",
		Fields:   fields,
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, errors.New("1password: encode new item")
	}
	return data, nil
}

type newItemField struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

func newField(key, value string) map[string]json.RawMessage {
	return map[string]json.RawMessage{
		"id":    stringRaw(key),
		"label": stringRaw(key),
		"type":  stringRaw("CONCEALED"),
		"value": stringRaw(value),
	}
}

func rawString(m map[string]json.RawMessage, key string) string {
	raw, ok := m[key]
	if !ok {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return s
}

func stringRaw(s string) json.RawMessage {
	b, _ := json.Marshal(s)
	return b
}

func findFieldIndex(it *itemDoc, key string) int {
	for i, f := range it.fields {
		if rawString(f, "id") == key || rawString(f, "label") == key {
			return i
		}
	}
	return -1
}

func remainingUserFields(fields []map[string]json.RawMessage) int {
	n := 0
	for _, f := range fields {
		id := rawString(f, "id")
		label := rawString(f, "label")
		if id == "notesPlain" || label == "notesPlain" {
			continue
		}
		if rawString(f, "value") == "" {
			continue
		}
		n++
	}
	return n
}
