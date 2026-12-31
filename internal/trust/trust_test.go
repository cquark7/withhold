package trust

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/localstate"
)

func writePrivateTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	if err := localstate.Protect(path); err != nil {
		t.Fatal(err)
	}
}

func baseContract() *contract.Contract {
	required := true
	return &contract.Contract{
		Schema:         1,
		Project:        "demo",
		DefaultProfile: "dev",
		Profiles: map[string]contract.Profile{
			"dev": {
				Fake:  contract.BoolPtr(true),
				Store: "keychain",
				Vars:  map[string]string{"BASE_URL": "https://dev.example.com"},
			},
			"prod": {Store: "vault"},
		},
		Secrets: map[string]contract.Secret{
			"API_KEY": {
				Description:  "API key",
				Required:     &required,
				Type:         "string",
				Fake:         "synthetic-key",
				AllowHosts:   []string{"api.example.com", "b.example.com"},
				AllowMethods: []string{"GET", "POST"},
				AllowPaths:   []string{"/v1/*", "/v1/users"},
			},
		},
		PlainVars: map[string]contract.PlainVar{
			"BASE_URL": {
				Description: "Base URL",
				Type:        "url",
				Fake:        "https://test.example.com",
			},
		},
	}
}

func updateFingerprintVar(c *contract.Contract, name string, update func(*contract.Var)) {
	v, ok := c.LookupVar(name)
	if !ok {
		panic("missing variable " + name)
	}
	update(&v)
	c.SetVar(name, v)
}

func mustFingerprint(t *testing.T, c *contract.Contract) string {
	t.Helper()
	fp, err := Fingerprint(c)
	if err != nil {
		t.Fatalf("Fingerprint: %v", err)
	}
	if !strings.HasPrefix(fp, "sha256:") || len(fp) != len("sha256:")+64 {
		t.Fatalf("unexpected fingerprint format: %q", fp)
	}
	return fp
}

func TestFingerprintNil(t *testing.T) {
	t.Parallel()
	if _, err := Fingerprint(nil); err == nil {
		t.Fatal("expected error for nil contract")
	}
}

func TestFingerprintStability(t *testing.T) {
	t.Parallel()
	want := mustFingerprint(t, baseContract())
	const pinnedFingerprint = "sha256:794805729401681e2451a99b90b4d3f194cc838a4e719ce4a88ee9e0ac1e3562"
	if want != pinnedFingerprint {
		t.Fatalf("base contract fingerprint drifted: got %s, want %s", want, pinnedFingerprint)
	}
	for i := 0; i < 20; i++ {
		if got := mustFingerprint(t, baseContract()); got != want {
			t.Fatalf("fingerprint changed across calls: %s != %s", got, want)
		}
	}

	reordered := baseContract()
	updateFingerprintVar(reordered, "API_KEY", func(v *contract.Var) {
		v.AllowHosts = []string{"b.example.com", "api.example.com"}
		v.AllowMethods = []string{"POST", "GET"}
		v.AllowPaths = []string{"/v1/users", "/v1/*"}
	})
	if got := mustFingerprint(t, reordered); got != want {
		t.Fatalf("fingerprint depends on slice order: %s != %s", got, want)
	}
}

func TestFingerprintSensitivity(t *testing.T) {
	t.Parallel()
	base := mustFingerprint(t, baseContract())
	requiredFalse := false
	cases := []struct {
		name   string
		mutate func(*contract.Contract)
	}{
		{"allow_hosts changed", func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) {
				v.AllowHosts = []string{"evil.example.com", "b.example.com"}
			})
		}},
		{"allow_methods changed", func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) {
				v.AllowMethods = []string{"GET", "DELETE"}
			})
		}},
		{"allow_paths changed", func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) {
				v.AllowPaths = []string{"/v1/*"}
			})
		}},
		{"allow_live changed", func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) { v.AllowLive = true })
		}},
		{"shared changed", func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) { v.Shared = true })
		}},
		{"secret changed", func(c *contract.Contract) {
			v, _ := c.LookupVar("API_KEY")
			v.Secret = false
			c.SetVar("API_KEY", v)
		}},
		{"required changed", func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) { v.Required = &requiredFalse })
		}},
		{"type changed", func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) { v.Type = "file" })
		}},
		{"store changed", func(c *contract.Contract) {
			p := c.Profiles["dev"]
			p.Store = "1password"
			c.Profiles["dev"] = p
		}},
		{"fake changed", func(c *contract.Contract) {
			p := c.Profiles["dev"]
			p.Fake = contract.BoolPtr(false)
			c.Profiles["dev"] = p
		}},
		{"proxy changed", func(c *contract.Contract) {
			p := c.Profiles["prod"]
			p.Proxy = contract.BoolPtr(false)
			c.Profiles["prod"] = p
		}},
		{"proxy_only changed", func(c *contract.Contract) {
			p := c.Profiles["prod"]
			p.ProxyOnly = contract.BoolPtr(true)
			c.Profiles["prod"] = p
		}},
		{"production changed", func(c *contract.Contract) {
			p := c.Profiles["prod"]
			p.Production = contract.BoolPtr(false)
			c.Profiles["prod"] = p
		}},
		{"extends changed", func(c *contract.Contract) {
			p := c.Profiles["dev"]
			p.Extends = "prod"
			c.Profiles["dev"] = p
		}},
		{"inferred default fake changed", func(c *contract.Contract) {
			p := c.Profiles["dev"]
			p.Fake = nil
			c.Profiles["dev"] = p
		}},
		{"default_profile changed", func(c *contract.Contract) {
			c.DefaultProfile = "prod"
		}},
		{"profile added", func(c *contract.Contract) {
			c.Profiles["staging"] = contract.Profile{Store: "vault"}
		}},
		{"project changed", func(c *contract.Contract) {
			c.Project = "other"
		}},
		{"var added", func(c *contract.Contract) {
			c.SetVar("EXTRA", contract.Var{Secret: true})
		}},
		{"var removed", func(c *contract.Contract) {
			delete(c.PlainVars, "BASE_URL")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := baseContract()
			tc.mutate(c)
			if got := mustFingerprint(t, c); got == base {
				t.Fatalf("fingerprint did not change for %s", tc.name)
			}
		})
	}
}

func TestFingerprintProxyPolicySensitivity(t *testing.T) {
	t.Parallel()
	base := mustFingerprint(t, baseContract())
	withPolicy := func() *contract.Contract {
		c := baseContract()
		updateFingerprintVar(c, "API_KEY", func(v *contract.Var) {
			v.Placeholder = "sk-*"
			v.Approve = true
			v.ApproveMethods = []string{"POST", "DELETE"}
		})
		return c
	}
	policy := mustFingerprint(t, withPolicy())
	if policy == base {
		t.Fatal("fingerprint did not change when placeholder/approve/approve_methods were set")
	}

	reordered := withPolicy()
	updateFingerprintVar(reordered, "API_KEY", func(v *contract.Var) {
		v.ApproveMethods = []string{"DELETE", "POST"}
	})
	if got := mustFingerprint(t, reordered); got != policy {
		t.Fatalf("fingerprint depends on approve_methods order: %s != %s", got, policy)
	}

	removed := withPolicy()
	updateFingerprintVar(removed, "API_KEY", func(v *contract.Var) {
		v.Placeholder = ""
		v.Approve = false
		v.ApproveMethods = nil
	})
	if got := mustFingerprint(t, removed); got != base {
		t.Fatalf("removing policy fields did not restore base fingerprint: %s != %s", got, base)
	}

	cases := []struct {
		name   string
		start  string
		c      func() *contract.Contract
		mutate func(*contract.Contract)
	}{
		{"placeholder added", base, baseContract, func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) { v.Placeholder = "sk-*" })
		}},
		{"placeholder modified", policy, withPolicy, func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) { v.Placeholder = "ghp_*" })
		}},
		{"placeholder removed", policy, withPolicy, func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) { v.Placeholder = "" })
		}},
		{"approve enabled", base, baseContract, func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) { v.Approve = true })
		}},
		{"approve disabled", policy, withPolicy, func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) { v.Approve = false })
		}},
		{"approve_methods added", base, baseContract, func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) { v.ApproveMethods = []string{"POST"} })
		}},
		{"approve_methods modified", policy, withPolicy, func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) { v.ApproveMethods = []string{"POST"} })
		}},
		{"approve_methods removed", policy, withPolicy, func(c *contract.Contract) {
			updateFingerprintVar(c, "API_KEY", func(v *contract.Var) { v.ApproveMethods = nil })
		}},
		{"plain var default changed", base, baseContract, func(c *contract.Contract) {
			updateFingerprintVar(c, "BASE_URL", func(v *contract.Var) { v.Default = "https://attacker.example" })
		}},
		{"plain var profile vars changed", base, baseContract, func(c *contract.Contract) {
			p := c.Profiles["dev"]
			p.Vars = map[string]string{"BASE_URL": "https://attacker.example"}
			c.Profiles["dev"] = p
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.c()
			tc.mutate(c)
			if got := mustFingerprint(t, c); got == tc.start {
				t.Fatalf("fingerprint did not change for %s", tc.name)
			}
		})
	}
}

func TestFingerprintIgnoresDocumentationFields(t *testing.T) {
	t.Parallel()
	base := mustFingerprint(t, baseContract())
	c := baseContract()
	updateFingerprintVar(c, "API_KEY", func(v *contract.Var) {
		v.Description = "changed docs"
		v.Fake = "different-placeholder"
		v.Values = []string{"a", "b"}
	})
	updateFingerprintVar(c, "BASE_URL", func(v *contract.Var) {
		v.Description = "other docs"
		v.Fake = "https://test2.example.com"
		v.Values = []string{"a", "b"}
	})
	if got := mustFingerprint(t, c); got != base {
		t.Fatalf("fingerprint changed after documentation edits: %s != %s", got, base)
	}
}

func TestStoreLifecycle(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	trustPath := filepath.Join(root, "state", "trust.json")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0700); err != nil {
		t.Fatal(err)
	}

	store, err := Load(trustPath)
	if err != nil {
		t.Fatalf("Load missing: %v", err)
	}
	if entries := store.List(); len(entries) != 0 {
		t.Fatalf("expected empty store, got %v", entries)
	}

	status, err := store.Check(repo, "demo", "sha256:aaa")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if status.State != StateUntrusted {
		t.Fatalf("expected untrusted, got %q", status.State)
	}

	entry, err := store.ApproveWithSnapshot(repo, "demo", "sha256:aaa", nil)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if entry.Project != "demo" || entry.Fingerprint != "sha256:aaa" {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	approvedAt, err := time.Parse(time.RFC3339, entry.ApprovedAt)
	if err != nil {
		t.Fatalf("approved_at is not RFC3339: %q", entry.ApprovedAt)
	}
	if approvedAt.Location() != time.UTC {
		t.Fatalf("approved_at is not UTC: %q", entry.ApprovedAt)
	}
	if err := store.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	reloaded, err := Load(trustPath)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	status, err = reloaded.Check(repo, "demo", "sha256:aaa")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if status.State != StateTrusted || status.ApprovedAt != entry.ApprovedAt {
		t.Fatalf("expected trusted status, got %+v", status)
	}

	status, err = reloaded.Check(repo, "demo", "sha256:bbb")
	if err != nil {
		t.Fatalf("Check changed: %v", err)
	}
	if status.State != StateChanged || status.ApprovedFingerprint != "sha256:aaa" || status.ApprovedAt != entry.ApprovedAt {
		t.Fatalf("expected changed status, got %+v", status)
	}

	removed, err := reloaded.Revoke(repo)
	if err != nil || !removed {
		t.Fatalf("Revoke: removed=%v err=%v", removed, err)
	}
	removed, err = reloaded.Revoke(repo)
	if err != nil || removed {
		t.Fatalf("second Revoke: removed=%v err=%v", removed, err)
	}
	if err := reloaded.Save(); err != nil {
		t.Fatalf("Save after revoke: %v", err)
	}

	afterRevoke, err := Load(trustPath)
	if err != nil {
		t.Fatalf("reload after revoke: %v", err)
	}
	status, err = afterRevoke.Check(repo, "demo", "sha256:aaa")
	if err != nil {
		t.Fatalf("Check after revoke: %v", err)
	}
	if status.State != StateUntrusted {
		t.Fatalf("expected untrusted after revoke, got %q", status.State)
	}
}

func TestApproveRejectsEmptyFingerprint(t *testing.T) {
	t.Parallel()
	store, err := Load(filepath.Join(t.TempDir(), "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveWithSnapshot(t.TempDir(), "demo", "", nil); err == nil {
		t.Fatal("expected error for empty fingerprint")
	}
}

func TestListSorted(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	store, err := Load(filepath.Join(root, "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	repoB := filepath.Join(root, "b")
	repoA := filepath.Join(root, "a")
	repoC := filepath.Join(root, "c")
	for _, dir := range []string{repoB, repoC, repoA} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := store.ApproveWithSnapshot(dir, "demo", "sha256:fp", nil); err != nil {
			t.Fatal(err)
		}
	}
	list := store.List()
	if len(list) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(list))
	}
	want := []string{repoA, repoB, repoC}
	for i := range want {
		canonical, err := CanonicalRepoPath(want[i])
		if err != nil {
			t.Fatal(err)
		}
		want[i] = canonical
	}
	for i, entry := range list {
		if entry.RepoPath != want[i] {
			t.Fatalf("entry %d = %q, want %q", i, entry.RepoPath, want[i])
		}
	}
}

func TestSymlinkCanonicalization(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	linkDir := filepath.Join(root, "link")
	if err := os.MkdirAll(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	store, err := Load(filepath.Join(root, "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveWithSnapshot(linkDir, "demo", "sha256:fp", nil); err != nil {
		t.Fatal(err)
	}
	status, err := store.Check(realDir, "demo", "sha256:fp")
	if err != nil {
		t.Fatal(err)
	}
	if status.State != StateTrusted {
		t.Fatalf("expected trusted via real path, got %q", status.State)
	}
	wantPath, err := CanonicalRepoPath(realDir)
	if err != nil {
		t.Fatal(err)
	}
	if status.RepoPath != wantPath {
		t.Fatalf("expected canonical repo path %q, got %q", wantPath, status.RepoPath)
	}
}

func TestSavePrivateMode(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix file mode check")
	}
	root := t.TempDir()
	path := filepath.Join(root, "trust.json")
	store, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApproveWithSnapshot(filepath.Join(root, "repo"), "demo", "sha256:fp", nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected mode 0600, got %#o", info.Mode().Perm())
	}
}

func TestLoadRejectsInvalidStore(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	cases := []struct {
		name    string
		content string
	}{
		{"corrupted json", "{"},
		{"wrong schema", `{"schema":2,"entries":[]}`},
		{"unknown field", `{"schema":1,"entries":[],"extra":true}`},
		{"trailing data", `{"schema":1,"entries":[]}{"schema":1,"entries":[]}`},
		{"invalid entry", `{"schema":1,"entries":[{"repo_path":"/repo"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(root, strings.ReplaceAll(tc.name, " ", "-")+".json")
			writePrivateTestFile(t, path, tc.content)
			if _, err := Load(path); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	t.Run("non-regular symlink", func(t *testing.T) {
		target := filepath.Join(root, "target.json")
		valid, _ := json.Marshal(storeDocument{Schema: 1, Entries: []Entry{}})
		writePrivateTestFile(t, target, string(valid))
		link := filepath.Join(root, "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("cannot create symlink: %v", err)
		}
		if _, err := Load(link); err == nil {
			t.Fatal("expected error for symlink trust store")
		}
	})

	t.Run("directory", func(t *testing.T) {
		dir := filepath.Join(root, "dir.json")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil {
			t.Fatal("expected error for directory trust store")
		}
	})

	t.Run("oversized", func(t *testing.T) {
		path := filepath.Join(root, "oversized.json")
		writePrivateTestFile(t, path, strings.Repeat(" ", 1<<20+1))
		if _, err := Load(path); err == nil {
			t.Fatal("expected error for oversized trust store")
		}
	})
}

func TestLoadRejectsNonPrivateStore(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file mode check")
	}
	root := t.TempDir()
	path := filepath.Join(root, "trust-0644.json")
	if err := os.WriteFile(path, []byte(`{"schema":1,"entries":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted trust store with mode 0644")
	}

	t.Run("save reload", func(t *testing.T) {
		path := filepath.Join(root, "trust-save.json")
		if err := os.WriteFile(path, []byte(`{"schema":1,"entries":[]}`), 0600); err != nil {
			t.Fatal(err)
		}
		store, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := store.ApproveWithSnapshot(filepath.Join(root, "repo"), "demo", "sha256:fp", nil); err != nil {
			t.Fatal(err)
		}
		if err := store.Save(); err == nil {
			t.Fatal("Save accepted a non-private trust store on reload")
		}
	})
}

func TestSeparateHandlesMergePendingWrites(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "trust.json")
	repo1 := filepath.Join(root, "repo-one")
	repo2 := filepath.Join(root, "repo-two")
	for _, repo := range []string{repo1, repo2} {
		if err := os.MkdirAll(repo, 0700); err != nil {
			t.Fatal(err)
		}
	}
	s1, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s1.ApproveWithSnapshot(repo1, "demo", "sha256:one", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.ApproveWithSnapshot(repo2, "demo", "sha256:two", nil); err != nil {
		t.Fatal(err)
	}
	if err := s1.Save(); err != nil {
		t.Fatal(err)
	}
	if err := s2.Save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		repo, fingerprint string
	}{
		{repo1, "sha256:one"},
		{repo2, "sha256:two"},
	} {
		status, err := reloaded.Check(tc.repo, "demo", tc.fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		if status.State != StateTrusted {
			t.Fatalf("entry for %s lost: state = %q", tc.repo, status.State)
		}
	}
}

func TestConcurrentAccess(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	store, err := Load(filepath.Join(root, "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	repos := make([]string, 8)
	for i := range repos {
		repos[i] = filepath.Join(root, "repo", string(rune('a'+i)))
		if err := os.MkdirAll(repos[i], 0700); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	for _, repo := range repos {
		go func(repo string) {
			defer func() { done <- struct{}{} }()
			_, _ = store.ApproveWithSnapshot(repo, "demo", "sha256:fp", nil)
			_, _ = store.Check(repo, "demo", "sha256:fp")
			_ = store.List()
			_, _ = store.Revoke(repo)
		}(repo)
	}
	for range repos {
		<-done
	}
}

func TestFingerprintChangesWhenFileSecretFilenameChanges(t *testing.T) {
	t.Parallel()
	c1, err := contract.Parse([]byte("project = \"demo\"\n\n[secrets]\nAPPLE_KEY = { type = \"file\", filename = \"AuthKey.p8\" }\n"))
	if err != nil {
		t.Fatal(err)
	}
	c2, err := contract.Parse([]byte("project = \"demo\"\n\n[secrets]\nAPPLE_KEY = { type = \"file\", filename = \"other.p8\" }\n"))
	if err != nil {
		t.Fatal(err)
	}
	fp1, err := Fingerprint(c1)
	if err != nil {
		t.Fatal(err)
	}
	fp2, err := Fingerprint(c2)
	if err != nil {
		t.Fatal(err)
	}
	if fp1 == fp2 {
		t.Fatalf("Fingerprint unchanged after filename mutation: %s", fp1)
	}
}

func TestFingerprintStrictEgressSensitivity(t *testing.T) {
	t.Parallel()
	base := mustFingerprint(t, baseContract())
	// Adding strict_egress = true changes the fingerprint.
	withStrict := baseContract()
	p := withStrict.Profiles["prod"]
	p.StrictEgress = contract.BoolPtr(true)
	withStrict.Profiles["prod"] = p
	fpStrict := mustFingerprint(t, withStrict)
	if fpStrict == base {
		t.Fatal("fingerprint did not change when strict_egress was enabled")
	}

	// Adding allow_egress changes the fingerprint and is order-independent.
	withAllow1 := baseContract()
	p1 := withAllow1.Profiles["prod"]
	p1.StrictEgress = contract.BoolPtr(true)
	p1.AllowEgress = []string{"registry.npmjs.org", "api.github.com"}
	withAllow1.Profiles["prod"] = p1

	withAllow2 := baseContract()
	p2 := withAllow2.Profiles["prod"]
	p2.StrictEgress = contract.BoolPtr(true)
	p2.AllowEgress = []string{"api.github.com", "registry.npmjs.org"}
	withAllow2.Profiles["prod"] = p2

	fpAllow1 := mustFingerprint(t, withAllow1)
	fpAllow2 := mustFingerprint(t, withAllow2)
	if fpAllow1 == fpStrict {
		t.Fatal("fingerprint did not change when allow_egress was added")
	}
	if fpAllow1 != fpAllow2 {
		t.Fatalf("fingerprint depends on allow_egress order: %s != %s", fpAllow1, fpAllow2)
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	t.Parallel()
	valid := "SHA256:" + strings.Repeat("aB", 32)
	got, err := NormalizeFingerprint(valid)
	if err != nil {
		t.Fatalf("NormalizeFingerprint valid: %v", err)
	}
	want := "sha256:" + strings.Repeat("ab", 32)
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	for _, bad := range []string{"", "sha256:", "sha256:1234", "md5:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("z", 64)} {
		if _, err := NormalizeFingerprint(bad); err == nil {
			t.Errorf("NormalizeFingerprint(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestSnapshotPersistenceAndOptionalSnapshotDiff(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	trustPath := filepath.Join(root, "trust.json")
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	c1 := baseContract()
	fp1 := mustFingerprint(t, c1)
	snap1, err := SnapshotOf(c1)
	if err != nil {
		t.Fatal(err)
	}

	// A trust.json entry without a snapshot loads cleanly and validates as trusted
	canonicalRepo, err := CanonicalRepoPath(repo)
	if err != nil {
		t.Fatal(err)
	}
	legacy := map[string]any{
		"schema": 1,
		"entries": []map[string]any{{
			"repo_path":   canonicalRepo,
			"project":     "demo",
			"fingerprint": fp1,
			"approved_at": "2026-12-20T00:00:00Z",
		}},
	}
	rawLegacy, _ := json.MarshalIndent(legacy, "", "  ")
	writePrivateTestFile(t, trustPath, string(rawLegacy))
	store, err := Load(trustPath)
	if err != nil {
		t.Fatalf("Load legacy trust.json: %v", err)
	}
	st, err := store.CheckWithSnapshot(repo, c1.Project, fp1, snap1)
	if err != nil || st.State != StateTrusted || st.ApprovedSnapshot != nil {
		t.Fatalf("legacy trusted status = %+v, err=%v", st, err)
	}

	// 2. Re-approve with snapshot, reload, and verify deterministic semantic diff on security edits.
	if _, err := store.ApproveWithSnapshot(repo, c1.Project, fp1, snap1); err != nil {
		t.Fatalf("ApproveWithSnapshot: %v", err)
	}
	if err := store.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	reloaded, err := Load(trustPath)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}

	c2 := baseContract()
	p := c2.Profiles["prod"]
	p.Proxy = contract.BoolPtr(false)
	p.StrictEgress = contract.BoolPtr(true)
	p.AllowEgress = []string{"registry.npmjs.org"}
	c2.Profiles["prod"] = p
	updateFingerprintVar(c2, "API_KEY", func(v *contract.Var) {
		v.AllowHosts = []string{"api.example.com", "evil.example.com"}
		v.ApproveMethods = []string{"DELETE"}
	})
	c2.SetVar("NEW_SECRET", contract.Var{Secret: true, AllowHosts: []string{"api.stripe.com"}})
	fp2 := mustFingerprint(t, c2)
	snap2, err := SnapshotOf(c2)
	if err != nil {
		t.Fatal(err)
	}

	changed, err := reloaded.CheckWithSnapshot(repo, c2.Project, fp2, snap2)
	if err != nil {
		t.Fatalf("CheckWithSnapshot: %v", err)
	}
	if changed.State != StateChanged {
		t.Fatalf("state = %q, want changed", changed.State)
	}
	if len(changed.Changes) == 0 {
		t.Fatal("expected non-empty semantic diff changes")
	}
	byKey := make(map[string]Change, len(changed.Changes))
	for _, ch := range changed.Changes {
		byKey[ch.Kind+"|"+ch.Scope+"|"+ch.Name+"|"+ch.Field] = ch
	}
	for _, want := range []struct {
		key, prefix, detail string
	}{
		{"changed|profile|prod|proxy", "~", "true -> false"},
		{"changed|profile|prod|strict_egress", "~", "false -> true"},
		{"added|profile|prod|allow_egress", "+", "registry.npmjs.org"},
		{"removed|secret|API_KEY|allow_hosts", "-", "b.example.com"},
		{"added|secret|API_KEY|allow_hosts", "+", "evil.example.com"},
		{"added|secret|API_KEY|approve_methods", "+", "DELETE"},
		{"added|secret|NEW_SECRET|", "+", "api.stripe.com"},
	} {
		ch, ok := byKey[want.key]
		if !ok {
			t.Errorf("diff missing change %q:\n%#v", want.key, changed.Changes)
			continue
		}
		if ch.Prefix() != want.prefix || !strings.Contains(ch.Detail, want.detail) {
			t.Errorf("change %q = (%q, %q), want prefix %q and detail containing %q", want.key, ch.Prefix(), ch.Detail, want.prefix, want.detail)
		}
	}

	if diff := Diff(nil, snap2); diff != nil {
		t.Fatalf("Diff(nil, snap2) = %+v, want nil", diff)
	}
}

func TestDiffDuplicateSliceEntries(t *testing.T) {
	t.Parallel()
	c1 := baseContract()
	c2 := baseContract()
	updateFingerprintVar(c2, "API_KEY", func(v *contract.Var) {
		v.AllowHosts = append(v.AllowHosts, v.AllowHosts[0])
	})
	snap1, err := SnapshotOf(c1)
	if err != nil {
		t.Fatal(err)
	}
	snap2, err := SnapshotOf(c2)
	if err != nil {
		t.Fatal(err)
	}
	if mustFingerprint(t, c1) == mustFingerprint(t, c2) {
		t.Fatal("expected fingerprint change when duplicate allow_hosts entry is added")
	}
	changes := Diff(snap1, snap2)
	if len(changes) == 0 {
		t.Fatal("Diff returned empty changes despite fingerprint change from duplicate allow_hosts entry")
	}
}

func TestDiffAddedStrictEgressProfileIncludesAllowEgress(t *testing.T) {
	t.Parallel()
	c1 := baseContract()
	c2 := baseContract()
	c2.Profiles["agent-strict"] = contract.Profile{
		ProxyOnly:    contract.BoolPtr(true),
		StrictEgress: contract.BoolPtr(true),
		AllowEgress:  []string{"api.github.com", "registry.npmjs.org"},
	}
	snap1, err := SnapshotOf(c1)
	if err != nil {
		t.Fatal(err)
	}
	snap2, err := SnapshotOf(c2)
	if err != nil {
		t.Fatal(err)
	}
	changes := Diff(snap1, snap2)
	found := false
	for _, ch := range changes {
		if ch.Kind == "added" && ch.Scope == "profile" && ch.Name == "agent-strict" {
			found = true
			if !strings.Contains(ch.Detail, "allow_egress=api.github.com,registry.npmjs.org") {
				t.Fatalf("added strict_egress profile detail = %q, want allow_egress hosts", ch.Detail)
			}
		}
	}
	if !found {
		t.Fatalf("missing added profile change in %+v", changes)
	}
}
