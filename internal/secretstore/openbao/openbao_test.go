package openbao

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cquark7/withhold/internal/secretstore"
)

type mockItem struct {
	data    map[string]any
	version int
	// Optional overrides for response metadata.
	destroyed    bool
	deletionTime string
}

type mockServer struct {
	t *testing.T

	mu               sync.Mutex
	items            map[string]*mockItem
	lastToken        string
	lastNamespace    string
	seenPaths        []string
	dataDeletes      int
	metadataDeletes  int
	requireToken     string
	requireNamespace string
	statusOverride   int
	bodyOverride     string
}

func newMockServer(t *testing.T) *mockServer {
	t.Helper()
	return &mockServer{t: t, items: make(map[string]*mockItem)}
}

func (m *mockServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.lastToken = r.Header.Get("X-Vault-Token")
		m.lastNamespace = r.Header.Get("X-Vault-Namespace")
		m.seenPaths = append(m.seenPaths, r.Method+" "+r.URL.Path)

		if m.statusOverride != 0 {
			w.WriteHeader(m.statusOverride)
			_, _ = w.Write([]byte(m.bodyOverride))
			return
		}
		if m.requireToken != "" && r.Header.Get("X-Vault-Token") != m.requireToken {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if m.requireNamespace != "" && r.Header.Get("X-Vault-Namespace") != m.requireNamespace {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		path := r.URL.Path
		idx := strings.Index(path, "/data/")
		metaIdx := strings.Index(path, "/metadata/")
		switch {
		case metaIdx >= 0 && r.Method == http.MethodDelete:
			key := path[metaIdx+len("/metadata/"):]
			if _, ok := m.items[key]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(m.items, key)
			m.metadataDeletes++
			w.WriteHeader(http.StatusNoContent)
			return
		case idx >= 0:
			key := path[idx+len("/data/"):]
			switch r.Method {
			case http.MethodGet:
				item, ok := m.items[key]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				var dataField any = item.data
				status := http.StatusOK
				if item.destroyed || item.deletionTime != "" {
					// Real OpenBao/Vault KV v2 returns HTTP 404 with data=null
					// and metadata.version intact for soft-deleted/destroyed items.
					dataField = nil
					status = http.StatusNotFound
				}
				resp := map[string]any{
					"data": map[string]any{
						"data": dataField,
						"metadata": map[string]any{
							"version":       item.version,
							"deletion_time": item.deletionTime,
							"destroyed":     item.destroyed,
						},
					},
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(resp)
			case http.MethodPost:
				var body struct {
					Options *struct {
						CAS *int `json:"cas"`
					} `json:"options"`
					Data map[string]any `json:"data"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				item, ok := m.items[key]
				currentVersion := 0
				if ok {
					currentVersion = item.version
				}
				if body.Options != nil && body.Options.CAS != nil && *body.Options.CAS != currentVersion {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"errors":["check-and-set parameter did not match the current version"]}`))
					return
				}
				if !ok {
					item = &mockItem{data: make(map[string]any)}
					m.items[key] = item
				}
				item.data = body.Data
				item.version++
				item.destroyed = false
				item.deletionTime = ""
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{"version": item.version},
				})
			case http.MethodDelete:
				if item, ok := m.items[key]; ok {
					item.deletionTime = "2026-01-01T00:00:00Z"
				}
				m.dataDeletes++
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func newTestStore(t *testing.T, srv *httptest.Server, opts Options) *Store {
	t.Helper()
	opts.Addr = srv.URL
	if opts.Token == "" {
		opts.Token = "test-token"
	}
	store, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return store
}

func TestLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mock := newMockServer(t)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	store := newTestStore(t, srv, Options{Token: "tok", Namespace: "team-a", HTTPClient: srv.Client()})
	if store.Name() != "openbao" {
		t.Fatalf("Name() = %q", store.Name())
	}

	ref1 := secretstore.Ref{Project: "proj", Profile: "default", Key: "k1"}
	ref2 := secretstore.Ref{Project: "proj", Profile: "default", Key: "k2"}

	if err := store.Set(ctx, ref1, "secret-one"); err != nil {
		t.Fatalf("Set k1: %v", err)
	}
	if err := store.Set(ctx, ref2, "secret-two"); err != nil {
		t.Fatalf("Set k2: %v", err)
	}
	if got, err := store.Get(ctx, ref1); err != nil || got != "secret-one" {
		t.Fatalf("Get k1 = %q, %v", got, err)
	}
	if got, err := store.Get(ctx, ref2); err != nil || got != "secret-two" {
		t.Fatalf("Get k2 = %q, %v", got, err)
	}

	keys, err := store.List(ctx, "proj", "default")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(keys) != 2 || keys[0] != "k1" || keys[1] != "k2" {
		t.Fatalf("List = %v", keys)
	}

	if err := store.Set(ctx, ref1, "secret-one-updated"); err != nil {
		t.Fatalf("overwrite k1: %v", err)
	}
	if got, err := store.Get(ctx, ref1); err != nil || got != "secret-one-updated" {
		t.Fatalf("Get k1 after overwrite = %q, %v", got, err)
	}
	if got, err := store.Get(ctx, ref2); err != nil || got != "secret-two" {
		t.Fatalf("Get k2 after overwrite = %q, %v", got, err)
	}

	if err := store.Delete(ctx, ref1); err != nil {
		t.Fatalf("Delete k1: %v", err)
	}
	if _, err := store.Get(ctx, ref1); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Get deleted k1 err = %v", err)
	}
	if got, err := store.Get(ctx, ref2); err != nil || got != "secret-two" {
		t.Fatalf("Get k2 after delete = %q, %v", got, err)
	}
	mock.mu.Lock()
	deletesAfterOne := mock.dataDeletes + mock.metadataDeletes
	mock.mu.Unlock()
	if deletesAfterOne != 0 {
		t.Fatalf("item deleted prematurely: %d", deletesAfterOne)
	}

	if err := store.Delete(ctx, ref2); err != nil {
		t.Fatalf("Delete k2: %v", err)
	}
	mock.mu.Lock()
	dataDeletes := mock.dataDeletes
	metaDeletes := mock.metadataDeletes
	mock.mu.Unlock()
	if dataDeletes != 1 || metaDeletes != 0 {
		t.Fatalf("deletes = (data:%d, metadata:%d), want (1, 0)", dataDeletes, metaDeletes)
	}
	keys, err = store.List(ctx, "proj", "default")
	if err != nil || keys == nil || len(keys) != 0 {
		t.Fatalf("List after deletes = %v, %v", keys, err)
	}
	if _, err := store.Get(ctx, ref2); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Get missing err = %v", err)
	}
	if err := store.Delete(ctx, ref2); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("Delete missing err = %v", err)
	}
	// Re-setting after soft-deleting the last key must pass the preserved CAS version.
	if err := store.Set(ctx, ref1, "revived-after-delete"); err != nil {
		t.Fatalf("Set after soft-delete: %v", err)
	}
	if got, err := store.Get(ctx, ref1); err != nil || got != "revived-after-delete" {
		t.Fatalf("Get after revive = %q, %v", got, err)
	}
}

func TestHeaders(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mock := newMockServer(t)
	mock.requireToken = "expected-token"
	mock.requireNamespace = "ns-x"
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	store := newTestStore(t, srv, Options{Token: "expected-token", Namespace: "ns-x", HTTPClient: srv.Client()})
	ref := secretstore.Ref{Project: "p", Profile: "d", Key: "k"}
	if err := store.Set(ctx, ref, "v"); err != nil {
		t.Fatalf("Set with headers: %v", err)
	}
	if got, err := store.Get(ctx, ref); err != nil || got != "v" {
		t.Fatalf("Get with headers = %q, %v", got, err)
	}
}

func TestTLSServer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mock := newMockServer(t)
	srv := httptest.NewTLSServer(mock.handler())
	defer srv.Close()

	store := newTestStore(t, srv, Options{Token: "tls-token", HTTPClient: srv.Client()})
	ref := secretstore.Ref{Project: "p", Profile: "d", Key: "k"}
	if err := store.Set(ctx, ref, "tls-value"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if got, err := store.Get(ctx, ref); err != nil || got != "tls-value" {
		t.Fatalf("Get = %q, %v", got, err)
	}
}

func TestRedirectsRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if r.Header.Get("X-Vault-Token") != "" {
			t.Errorf("redirect target received token header")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target.URL+"/stolen")
		w.WriteHeader(http.StatusFound)
	}))
	defer origin.Close()

	caller := &http.Client{Timeout: 5 * time.Second}
	store, err := New(Options{Addr: origin.URL, Token: "super-secret-token", HTTPClient: caller})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if caller.CheckRedirect != nil {
		t.Fatal("New mutated caller HTTPClient")
	}
	_, err = store.Get(ctx, secretstore.Ref{Project: "p", Profile: "d", Key: "k"})
	if err == nil {
		t.Fatal("Get followed redirect, want error")
	}
	assertValueFree(t, err, "super-secret-token")
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target received %d requests", targetHits.Load())
	}
}

func TestAddressValidation(t *testing.T) {
	t.Parallel()
	accept := []string{
		"https://vault.example.com:8200",
		"https://127.0.0.1:8200",
		"http://127.0.0.1:8200",
		"http://localhost:8200",
		"http://[::1]:8200",
	}
	for _, addr := range accept {
		if _, err := New(Options{Addr: addr, Token: "tok"}); err != nil {
			t.Errorf("New(%q) unexpected error: %v", addr, err)
		}
	}
	reject := []string{
		"",
		"http://vault.example.com:8200",
		"http://10.0.0.5:8200",
		"ftp://127.0.0.1:8200",
		"://bad",
	}
	for _, addr := range reject {
		if _, err := New(Options{Addr: addr, Token: "tok"}); err == nil {
			t.Errorf("New(%q) succeeded, want error", addr)
		}
	}
}

func TestEmptyTokenLocked(t *testing.T) {
	t.Parallel()
	_, err := New(Options{Addr: "https://vault.example.com:8200"})
	if !errors.Is(err, secretstore.ErrLocked) {
		t.Fatalf("empty token err = %v, want ErrLocked", err)
	}
}

func TestStatusErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		mock := newMockServer(t)
		mock.statusOverride = status
		mock.bodyOverride = "token=super-secret-token value=super-secret-value"
		srv := httptest.NewServer(mock.handler())
		store := newTestStore(t, srv, Options{Token: "super-secret-token", HTTPClient: srv.Client()})
		_, err := store.Get(ctx, secretstore.Ref{Project: "p", Profile: "d", Key: "k"})
		srv.Close()
		if !errors.Is(err, secretstore.ErrLocked) {
			t.Fatalf("status %d err = %v, want ErrLocked", status, err)
		}
		assertValueFree(t, err, "super-secret-token", "super-secret-value")
	}

	mock := newMockServer(t)
	mock.statusOverride = http.StatusInternalServerError
	mock.bodyOverride = "super-secret-token super-secret-value"
	srv := httptest.NewServer(mock.handler())
	store := newTestStore(t, srv, Options{Token: "super-secret-token", HTTPClient: srv.Client()})
	err := store.Set(ctx, secretstore.Ref{Project: "p", Profile: "d", Key: "k"}, "super-secret-value")
	srv.Close()
	if err == nil {
		t.Fatalf("500 err = %v", err)
	}
	assertValueFree(t, err, "super-secret-token", "super-secret-value")
}

func TestSealedServiceUnavailable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"errors":["Vault is sealed"]}`))
	}))
	defer srv.Close()

	store := newTestStore(t, srv, Options{Token: "tok", HTTPClient: srv.Client()})
	_, err := store.Get(ctx, secretstore.Ref{Project: "p", Profile: "d", Key: "k"})
	if !errors.Is(err, secretstore.ErrUnavailable) {
		t.Fatalf("HTTP 503 err = %v, want ErrUnavailable", err)
	}
}

func TestUnavailableAndCancellation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	store, err := New(Options{Addr: "http://" + addr, Token: "tok", HTTPClient: &http.Client{Timeout: 2 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Get(ctx, secretstore.Ref{Project: "p", Profile: "d", Key: "k"})
	if !errors.Is(err, secretstore.ErrUnavailable) {
		t.Fatalf("connection refused err = %v, want ErrUnavailable", err)
	}
	assertValueFree(t, err, "tok")

	mock := newMockServer(t)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()
	store = newTestStore(t, srv, Options{Token: "tok", HTTPClient: srv.Client()})
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = store.Get(canceled, secretstore.Ref{Project: "p", Profile: "d", Key: "k"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx err = %v, want context.Canceled", err)
	}
}

func TestCustomMountAndPrefix(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mock := newMockServer(t)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	store := newTestStore(t, srv, Options{
		Token:      "tok",
		Mount:      "/kv/team/",
		Prefix:     "/app/withhold/",
		HTTPClient: srv.Client(),
	})
	ref := secretstore.Ref{Project: "proj", Profile: "prof", Key: "key"}
	if err := store.Set(ctx, ref, "v"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if got, err := store.Get(ctx, ref); err != nil || got != "v" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	mock.mu.Lock()
	paths := append([]string(nil), mock.seenPaths...)
	mock.mu.Unlock()
	wantPath := "/v1/kv/team/data/app/withhold/proj/prof"
	found := false
	for _, entry := range paths {
		if strings.HasSuffix(entry, wantPath) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("want request path %q, saw %v", wantPath, paths)
	}
}

func TestRejectTraversal(t *testing.T) {
	t.Parallel()
	base := Options{Addr: "https://vault.example.com:8200", Token: "tok"}
	for _, mount := range []string{"../secret", ".."} {
		opts := base
		opts.Mount = mount
		if _, err := New(opts); err == nil {
			t.Errorf("Mount %q accepted, want error", mount)
		}
	}
	for _, prefix := range []string{"../x", ".."} {
		opts := base
		opts.Prefix = prefix
		if _, err := New(opts); err == nil {
			t.Errorf("Prefix %q accepted, want error", prefix)
		}
	}
}

func TestDestroyedAndNonStringValues(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mock := newMockServer(t)
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	store := newTestStore(t, srv, Options{Token: "tok", HTTPClient: srv.Client()})
	ref := secretstore.Ref{Project: "p", Profile: "d", Key: "k"}
	if err := store.Set(ctx, ref, "v"); err != nil {
		t.Fatal(err)
	}

	mock.mu.Lock()
	mock.items["withhold/p/d"].destroyed = true
	mock.mu.Unlock()
	if _, err := store.Get(ctx, ref); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("destroyed Get err = %v", err)
	}
	if keys, err := store.List(ctx, "p", "d"); err != nil || len(keys) != 0 {
		t.Fatalf("destroyed List = %v, %v", keys, err)
	}

	// Writing over a soft-deleted or destroyed item must preserve its metadata
	// version for CAS rather than sending cas=0 (which OpenBao rejects).
	if err := store.Set(ctx, ref, "v-after-destroy"); err != nil {
		t.Fatalf("Set after destroy failed: %v", err)
	}
	if got, err := store.Get(ctx, ref); err != nil || got != "v-after-destroy" {
		t.Fatalf("Get after destroy rewrite = (%q, %v)", got, err)
	}

	mock.mu.Lock()
	item := mock.items["withhold/p/d"]
	item.destroyed = false
	item.data["k"] = map[string]any{"nested": "super-secret-value"}
	mock.mu.Unlock()
	_, err := store.Get(ctx, ref)
	if err == nil {
		t.Fatal("Get non-string value succeeded, want error")
	}
	assertValueFree(t, err, "super-secret-value")

	// Non-string sibling fields (numbers, booleans, objects, null) are skipped
	// consistently by GetProfile and List without breaking valid string keys,
	// while direct Get on a non-string key still reports an error.
	mock.mu.Lock()
	item.data["k"] = ""
	item.data["present"] = "real-val"
	item.data["num"] = 42
	item.data["flag"] = true
	item.data["null_field"] = nil
	item.data["nested"] = map[string]any{"inner": "super-secret-value"}
	mock.mu.Unlock()
	if _, err := store.Get(ctx, ref); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatalf("empty value Get err = %v, want ErrNotFound", err)
	}
	if vals, err := store.GetProfile(ctx, "p", "d"); err != nil || len(vals) != 1 || vals["present"] != "real-val" {
		t.Fatalf("mixed-type GetProfile = %v, %v", vals, err)
	}
	if keys, err := store.List(ctx, "p", "d"); err != nil || len(keys) != 1 || keys[0] != "present" {
		t.Fatalf("mixed-type List = %v, %v", keys, err)
	}

	// Embedded URL credentials in addr must be rejected without echoing credentials.
	if _, err := New(Options{Addr: "https://user:super-secret-pass@bao.example.com", Token: "tok"}); err == nil {
		t.Fatal("addr with userinfo accepted")
	} else {
		assertValueFree(t, err, "super-secret-pass")
	}
	for _, badAddr := range []string{
		"https://bao.example.com?token=secret",
		"https://bao.example.com?",
		"https://bao.example.com#frag",
		"https://bao.example.com#",
	} {
		if _, err := New(Options{Addr: badAddr, Token: "tok"}); err == nil {
			t.Fatalf("addr %q with query or fragment accepted", badAddr)
		}
	}
}

func assertValueFree(t *testing.T, err error, forbidden ...string) {
	t.Helper()
	msg := err.Error()
	for _, f := range forbidden {
		if f != "" && strings.Contains(msg, f) {
			t.Fatalf("error %q leaks forbidden value", msg)
		}
	}
}

func TestReadCacheBatchesProfileGet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mock := newMockServer(t)
	var getCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			getCount++
		}
		mock.handler().ServeHTTP(w, r)
	}))
	defer srv.Close()

	store := newTestStore(t, srv, Options{Token: "tok", HTTPClient: srv.Client()})
	for k, v := range map[string]string{
		"KEY_A": "val-a",
		"KEY_B": "val-b",
		"KEY_C": "val-c",
	} {
		if err := store.Set(ctx, secretstore.Ref{Project: "acme", Profile: "dev", Key: k}, v); err != nil {
			t.Fatalf("Set %s: %v", k, err)
		}
	}
	getCount = 0

	cache := secretstore.NewReadCache(store)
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
	if getCount != 1 {
		t.Fatalf("expected 1 batched HTTP GET for 4 lookups, got %d", getCount)
	}
}

func TestSetProfileBatchesCreateAndUpdate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mock := newMockServer(t)
	var getCount, postCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getCount++
		case http.MethodPost:
			postCount++
		}
		mock.handler().ServeHTTP(w, r)
	}))
	defer srv.Close()

	store := newTestStore(t, srv, Options{Token: "tok", HTTPClient: srv.Client()})

	// Creating 4 keys in one batch takes 1 GET + 1 POST (version 1).
	if err := store.SetProfile(ctx, "acme", "dev", map[string]string{
		"KEY_A": "val-a",
		"KEY_B": "val-b",
		"KEY_C": "val-c",
		"KEY_D": "val-d",
	}); err != nil {
		t.Fatalf("SetProfile create: %v", err)
	}
	if getCount != 1 || postCount != 1 {
		t.Fatalf("create SetProfile HTTP calls: GET=%d POST=%d, want 1 and 1", getCount, postCount)
	}

	// Updating 1 key and adding 2 keys preserves untouched keys in 1 GET + 1 POST (version 2).
	getCount, postCount = 0, 0
	if err := store.SetProfile(ctx, "acme", "dev", map[string]string{
		"KEY_A": "val-a-v2",
		"KEY_E": "val-e",
		"KEY_F": "val-f",
	}); err != nil {
		t.Fatalf("SetProfile update: %v", err)
	}
	if getCount != 1 || postCount != 1 {
		t.Fatalf("update SetProfile HTTP calls: GET=%d POST=%d, want 1 and 1", getCount, postCount)
	}

	got, err := store.GetProfile(ctx, "acme", "dev")
	if err != nil {
		t.Fatalf("GetProfile: %v", err)
	}
	want := map[string]string{
		"KEY_A": "val-a-v2",
		"KEY_B": "val-b",
		"KEY_C": "val-c",
		"KEY_D": "val-d",
		"KEY_E": "val-e",
		"KEY_F": "val-f",
	}
	if len(got) != len(want) {
		t.Fatalf("GetProfile len = %d, want %d (%v)", len(got), len(want), got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("key %s = %q, want %q", k, got[k], v)
		}
	}

	mock.mu.Lock()
	ver := mock.items["withhold/acme/dev"].version
	mock.mu.Unlock()
	if ver != 2 {
		t.Fatalf("KV v2 version = %d, want 2 (one version per batch)", ver)
	}

	// Empty map and invalid key make 0 HTTP calls.
	getCount, postCount = 0, 0
	if err := store.SetProfile(ctx, "acme", "dev", map[string]string{}); err != nil {
		t.Fatalf("SetProfile empty: %v", err)
	}
	if err := store.SetProfile(ctx, "acme", "dev", map[string]string{"GOOD": "v", "BAD/KEY": "v"}); err == nil {
		t.Fatal("SetProfile accepted invalid key")
	}
	if getCount != 0 || postCount != 0 {
		t.Fatalf("empty/invalid SetProfile made HTTP calls: GET=%d POST=%d", getCount, postCount)
	}
}

func TestKVv1MountRejected(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var mu sync.Mutex
	kv1Items := make(map[string]map[string]any)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			data, ok := kv1Items[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
		case http.MethodPost:
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			kv1Items[r.URL.Path] = body
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			delete(kv1Items, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	store := newTestStore(t, srv, Options{Token: "tok", Mount: "legacy-v1", HTTPClient: srv.Client()})
	ref := secretstore.Ref{Project: "p", Profile: "d", Key: "KEY_A"}

	err := store.Set(ctx, ref, "super-secret-value")
	if !errors.Is(err, secretstore.ErrUnavailable) || !strings.Contains(err.Error(), "KV v2") {
		t.Fatalf("KV v1 Set err = %v, want ErrUnavailable mentioning KV v2", err)
	}
	assertValueFree(t, err, "super-secret-value", "tok")
	mu.Lock()
	leftover := len(kv1Items)
	mu.Unlock()
	if leftover != 0 {
		t.Fatalf("KV v1 failed Set left %d items behind", leftover)
	}

	// Pre-existing normal KV v1 payload ({"data": {"KEY_A": "..."}} without nested
	// data/metadata) must be rejected on both Get and Set without overwriting or deleting it.
	mu.Lock()
	kv1Items["/v1/legacy-v1/data/withhold/p/d"] = map[string]any{"KEY_A": "preexisting-kv1-secret"}
	mu.Unlock()
	_, err = store.Get(ctx, ref)
	if !errors.Is(err, secretstore.ErrUnavailable) || !strings.Contains(err.Error(), "KV v2") {
		t.Fatalf("normal KV v1 Get err = %v, want ErrUnavailable mentioning KV v2", err)
	}
	assertValueFree(t, err, "preexisting-kv1-secret", "tok")
	err = store.Set(ctx, ref, "new-secret-value")
	if !errors.Is(err, secretstore.ErrUnavailable) || !strings.Contains(err.Error(), "KV v2") {
		t.Fatalf("normal KV v1 Set err = %v, want ErrUnavailable mentioning KV v2", err)
	}
	mu.Lock()
	preserved := kv1Items["/v1/legacy-v1/data/withhold/p/d"]["KEY_A"]
	mu.Unlock()
	if preserved != "preexisting-kv1-secret" {
		t.Fatalf("KV v1 Set modified or deleted pre-existing KV v1 secret: got %v", preserved)
	}

	// Pre-existing nested KV v1 payload mimicking envelope shape without metadata.version is also rejected.
	mu.Lock()
	kv1Items["/v1/legacy-v1/data/withhold/p/d"] = map[string]any{
		"data": map[string]any{"KEY_A": "super-secret-value"},
	}
	mu.Unlock()
	_, err = store.Get(ctx, ref)
	if !errors.Is(err, secretstore.ErrUnavailable) || !strings.Contains(err.Error(), "KV v2") {
		t.Fatalf("KV v1 Get err = %v, want ErrUnavailable mentioning KV v2", err)
	}
	assertValueFree(t, err, "super-secret-value", "tok")
}

func TestCASConflictAndTransportErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// HTTP 400 check-and-set mismatch gets a clear value-free diagnostic.
	casSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"errors":["check-and-set parameter did not match the current version: super-secret-value"]}`))
	}))
	defer casSrv.Close()
	casStore := newTestStore(t, casSrv, Options{Token: "tok", HTTPClient: casSrv.Client()})
	err := casStore.Set(ctx, secretstore.Ref{Project: "p", Profile: "d", Key: "K"}, "super-secret-value")
	if err == nil || !strings.Contains(err.Error(), "concurrent write conflict") {
		t.Fatalf("CAS conflict err = %v, want concurrent write conflict", err)
	}
	assertValueFree(t, err, "super-secret-value", "tok")

	// Untrusted TLS server classifies as a TLS certificate failure without leaking token.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	tlsStore, err := New(Options{Addr: tlsSrv.URL, Token: "tls-secret-token"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = tlsStore.Get(ctx, secretstore.Ref{Project: "p", Profile: "d", Key: "K"})
	if !errors.Is(err, secretstore.ErrUnavailable) || !strings.Contains(err.Error(), "TLS certificate verification failed") {
		t.Fatalf("TLS untrusted err = %v, want TLS certificate verification failed", err)
	}
	assertValueFree(t, err, "tls-secret-token")

	// http.Client.Timeout classifies as ErrUnavailable without echoing URL or token.
	unblock := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-unblock:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(unblock)
		slowSrv.Close()
	}()
	slowStore, err := New(Options{
		Addr:       slowSrv.URL,
		Token:      "timeout-secret-token",
		HTTPClient: &http.Client{Timeout: 40 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = slowStore.Get(ctx, secretstore.Ref{Project: "p", Profile: "d", Key: "K"})
	if !errors.Is(err, secretstore.ErrUnavailable) || !strings.Contains(err.Error(), "request timed out") {
		t.Fatalf("client timeout err = %v, want ErrUnavailable request timed out", err)
	}
	assertValueFree(t, err, "timeout-secret-token", slowSrv.URL)
}
