package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/secretstore/localvault"
)

func TestStatusShowsOrphanedProjectKeysOnlyOnline(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	state := t.TempDir()
	env := vaultTestEnv(nil)
	writeContract(t, repo, `project = "orphan-demo"

[profiles.dev]
store = "vault"

[secrets]
DECLARED_TOKEN = {}
`)
	v, err := localvault.Open(localvault.Options{
		Path:       filepath.Join(state, "vault.enc"),
		Passphrase: []byte(vaultTestPassphrase),
		KDF:        vaultKDF,
	})
	if err != nil {
		t.Fatalf("open vault: %v", err)
	}
	for _, key := range []string{"DECLARED_TOKEN", "ORPHAN_TOKEN", "REMOVED_TOKEN"} {
		if err := v.Set(context.Background(), secretstore.Ref{Project: "orphan-demo", Profile: "dev", Key: key}, "synthetic-"+key); err != nil {
			t.Fatalf("seed %s: %v", key, err)
		}
	}
	_ = v.Close()

	offlineOut, stderr, code := runBinaryInDir(t, repo, env, "", "status", "--json", "--dir", state)
	if code != 0 {
		t.Fatalf("offline status: code=%d stderr=%q", code, stderr)
	}
	var offline envStatusReport
	if err := json.Unmarshal([]byte(offlineOut), &offline); err != nil {
		t.Fatal(err)
	}
	if offline.Store != "" || len(offline.OrphanedKeys) != 0 || offline.OrphanedKeysNote != "" {
		t.Fatalf("offline status touched store or reported orphans: %+v", offline)
	}

	onlineOut, stderr, code := runBinaryInDir(t, repo, env, "", "status", "-p", "dev", "--dir", state, "--json")
	if code != 0 {
		t.Fatalf("online status: code=%d stderr=%q", code, stderr)
	}
	var online envStatusReport
	if err := json.Unmarshal([]byte(onlineOut), &online); err != nil {
		t.Fatal(err)
	}
	if len(online.OrphanedKeys) != 2 || online.OrphanedKeys[0].Key != "ORPHAN_TOKEN" || online.OrphanedKeys[1].Key != "REMOVED_TOKEN" {
		t.Fatalf("orphaned keys = %+v", online.OrphanedKeys)
	}
	for _, item := range online.OrphanedKeys {
		if item.Profile != "dev" {
			t.Fatalf("orphaned key profile = %+v", item)
		}
	}

	humanOut, stderr, code := runBinaryInDir(t, repo, env, "", "status", "-p", "dev", "--dir", state)
	if code != 0 || !strings.Contains(humanOut, "Orphaned stored keys: ORPHAN_TOKEN (dev), REMOVED_TOKEN (dev)") {
		t.Fatalf("human orphan output: code=%d stderr=%q out=%q", code, stderr, humanOut)
	}
}
