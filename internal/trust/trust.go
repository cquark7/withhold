// Package trust manages user-owned repository trust approvals and contract
// fingerprints. Approvals live in a private, user-owned trust.json file so a
// malicious repository update cannot silently change security-sensitive
// contract fields without explicit re-approval.
//
// Security invariants:
//   - Fingerprints are canonical SHA-256 digests over security-sensitive
//     contract fields only (profiles, inheritance, execution/proxy flags, and
//     variable rules); documentation, fake values, and enum values are excluded
//     so harmless edits do not invalidate trust.
//   - trust.json is a regular, private user-owned file (0600 on POSIX or a
//     current-user DACL on Windows), written atomically under a sidecar lock
//     and rejected when symlinked or not private.
//   - A trust.json entry without a snapshot loads cleanly; snapshots are
//     optional value-free diffs and are never required for validation.
//   - Pinned --fingerprint approval matches an exact digest and has no
//     environment-variable override.
package trust

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/localstate"
)

const (
	schemaVersion = 1
	maxStoreBytes = 1 << 20
)

// Entry records one approved repository contract.
type Entry struct {
	RepoPath    string    `json:"repo_path"`
	Project     string    `json:"project"`
	Fingerprint string    `json:"fingerprint"`
	ApprovedAt  string    `json:"approved_at"`
	Snapshot    *Snapshot `json:"snapshot,omitempty"`
}

// State describes the trust relationship between a repository contract and
// its recorded approval.
type State string

const (
	StateTrusted   State = "trusted"
	StateUntrusted State = "untrusted"
	StateChanged   State = "changed"
)

// Status is the result of checking a repository contract against the store.
type Status struct {
	State               State     `json:"state"`
	RepoPath            string    `json:"repo_path"`
	Project             string    `json:"project,omitempty"`
	Fingerprint         string    `json:"fingerprint,omitempty"`
	ApprovedFingerprint string    `json:"approved_fingerprint,omitempty"`
	ApprovedAt          string    `json:"approved_at,omitempty"`
	Changes             []Change  `json:"changes,omitempty"`
	ApprovedSnapshot    *Snapshot `json:"-"`
}

// ProfileSnapshot captures the security-sensitive fields of one profile for
// fingerprinting and change diffs.
type ProfileSnapshot struct {
	Name                  string            `json:"name"`
	Extends               string            `json:"extends,omitempty"`
	Store                 string            `json:"store"`
	Vars                  map[string]string `json:"vars,omitempty"`
	Fake                  *bool             `json:"fake,omitempty"`
	Proxy                 *bool             `json:"proxy,omitempty"`
	ProxyOnly             *bool             `json:"proxy_only,omitempty"`
	Production            *bool             `json:"production,omitempty"`
	EffectiveStore        string            `json:"effective_store"`
	EffectiveFake         bool              `json:"effective_fake"`
	EffectiveProxy        bool              `json:"effective_proxy"`
	EffectiveProxyOnly    bool              `json:"effective_proxy_only"`
	EffectiveProduction   bool              `json:"effective_production"`
	StrictEgress          *bool             `json:"strict_egress,omitempty"`
	AllowEgress           []string          `json:"allow_egress,omitempty"`
	EffectiveStrictEgress bool              `json:"effective_strict_egress,omitempty"`
	EffectiveAllowEgress  []string          `json:"effective_allow_egress,omitempty"`
}

// VarSnapshot captures the security-sensitive fields of one variable
// declaration for fingerprinting and change diffs. Secret values are never
// stored.
type VarSnapshot struct {
	Name           string   `json:"name"`
	Secret         bool     `json:"secret"`
	Shared         bool     `json:"shared,omitempty"`
	AllowLive      bool     `json:"allow_live,omitempty"`
	Required       bool     `json:"required"`
	Type           string   `json:"type"`
	Filename       string   `json:"filename,omitempty"`
	Default        string   `json:"default,omitempty"`
	AllowHosts     []string `json:"allow_hosts"`
	AllowMethods   []string `json:"allow_methods"`
	AllowPaths     []string `json:"allow_paths"`
	Placeholder    string   `json:"placeholder,omitempty"`
	Approve        bool     `json:"approve,omitempty"`
	ApproveMethods []string `json:"approve_methods,omitempty"`
}

// Snapshot is the canonical, value-free security summary hashed by Fingerprint
// and optionally persisted alongside trust approvals to explain changes.
type Snapshot struct {
	Schema         int               `json:"schema"`
	Project        string            `json:"project"`
	DefaultProfile string            `json:"default_profile"`
	Profiles       []ProfileSnapshot `json:"profiles"`
	Vars           []VarSnapshot     `json:"vars"`
}

// SnapshotOf builds the canonical value-free security snapshot for c.
func SnapshotOf(c *contract.Contract) (*Snapshot, error) {
	if c == nil {
		return nil, errors.New("trust: nil contract")
	}
	profiles := make([]ProfileSnapshot, 0, len(c.Profiles))
	for _, name := range slices.Sorted(maps.Keys(c.Profiles)) {
		p := c.Profiles[name]
		effective := p
		if resolved, err := c.EffectiveProfile(name); err == nil {
			effective = resolved
		}
		var profileVars map[string]string
		if len(p.Vars) > 0 {
			profileVars = make(map[string]string, len(p.Vars))
			for k, val := range p.Vars {
				profileVars[k] = val
			}
		}
		var allowEgress []string
		if len(p.AllowEgress) > 0 {
			allowEgress = sortedCopy(p.AllowEgress)
		}
		var effectiveAllowEgress []string
		if len(effective.AllowEgress) > 0 {
			effectiveAllowEgress = sortedCopy(effective.AllowEgress)
		}
		profiles = append(profiles, ProfileSnapshot{
			Name:                  name,
			Extends:               p.Extends,
			Store:                 p.Store,
			Vars:                  profileVars,
			Fake:                  cloneBoolPtr(p.Fake),
			Proxy:                 cloneBoolPtr(p.Proxy),
			ProxyOnly:             cloneBoolPtr(p.ProxyOnly),
			Production:            cloneBoolPtr(p.Production),
			EffectiveStore:        effective.Store,
			EffectiveFake:         effective.IsFake(),
			EffectiveProxy:        effective.IsProxyEnabled(),
			EffectiveProxyOnly:    effective.IsProxyOnly(),
			EffectiveProduction:   effective.IsProduction(),
			StrictEgress:          cloneBoolPtr(p.StrictEgress),
			AllowEgress:           allowEgress,
			EffectiveStrictEgress: effective.IsStrictEgress(),
			EffectiveAllowEgress:  effectiveAllowEgress,
		})
	}
	allVars := c.AllVars()
	names := c.SortedVarNames()
	vars := make([]VarSnapshot, 0, len(names))
	for _, name := range names {
		v := allVars[name]
		var approveMethods []string
		if len(v.ApproveMethods) > 0 {
			approveMethods = sortedCopy(v.ApproveMethods)
		}
		plainDefault := ""
		if !v.Secret {
			plainDefault = v.Default
		}
		vars = append(vars, VarSnapshot{
			Name:           name,
			Secret:         v.Secret,
			Shared:         v.Shared,
			AllowLive:      v.AllowLive,
			Required:       v.IsRequired(),
			Type:           v.Type,
			Filename:       v.Filename,
			Default:        plainDefault,
			AllowHosts:     sortedCopy(v.AllowHosts),
			AllowMethods:   sortedCopy(v.AllowMethods),
			AllowPaths:     sortedCopy(v.AllowPaths),
			Placeholder:    v.Placeholder,
			Approve:        v.Approve,
			ApproveMethods: approveMethods,
		})
	}
	return &Snapshot{
		Schema:         c.Schema,
		Project:        c.Project,
		DefaultProfile: c.EffectiveDefaultProfile(),
		Profiles:       profiles,
		Vars:           vars,
	}, nil
}

// Fingerprint returns a deterministic digest over the security-sensitive fields
// of a contract, including declared and effective profile settings,
// default_profile, table classification, plain-var runtime defaults, and
// per-secret proxy capabilities. Documentation, enum value lists, and test
// fake placeholders are excluded so harmless edits do not require re-approval.
func Fingerprint(c *contract.Contract) (string, error) {
	doc, err := SnapshotOf(c)
	if err != nil {
		return "", err
	}
	return FingerprintSnapshot(doc)
}

// FingerprintSnapshot hashes a canonical Snapshot into a sha256:<hex> digest.
func FingerprintSnapshot(doc *Snapshot) (string, error) {
	if doc == nil {
		return "", errors.New("trust: nil snapshot")
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("trust: cannot encode fingerprint: %w", err)
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// NormalizeFingerprint validates and normalizes a sha256:<64-hex> fingerprint.
func NormalizeFingerprint(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if !strings.HasPrefix(trimmed, "sha256:") {
		return "", errors.New("fingerprint must have format sha256:<64-hex-characters>")
	}
	digest := strings.TrimPrefix(trimmed, "sha256:")
	if len(digest) != 64 {
		return "", errors.New("fingerprint must have format sha256:<64-hex-characters>")
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return "", errors.New("fingerprint must have format sha256:<64-hex-characters>")
	}
	return "sha256:" + digest, nil
}

type storeDocument struct {
	Schema  int     `json:"schema"`
	Entries []Entry `json:"entries"`
}

// Store holds repository trust approvals. All methods are safe for concurrent
// use.
type Store struct {
	mu             sync.RWMutex
	path           string
	entries        map[string]Entry
	pendingUpserts map[string]Entry
	pendingDeletes map[string]struct{}
}

// Load reads the trust store at path. A missing file loads as an empty store.
// Existing files must be regular private files containing schema 1.
func Load(path string) (*Store, error) {
	entries, err := readEntries(path)
	if err != nil {
		return nil, err
	}
	return &Store{
		path:           path,
		entries:        entries,
		pendingUpserts: make(map[string]Entry),
		pendingDeletes: make(map[string]struct{}),
	}, nil
}

func readEntries(path string) (map[string]Entry, error) {
	entries := make(map[string]Entry)
	if err := localstate.Regular(path); err != nil {
		return nil, fmt.Errorf("trust: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return entries, nil
		}
		return nil, fmt.Errorf("trust: cannot read trust store: %w", err)
	}
	defer f.Close()
	if err := localstate.CheckPrivate(path); err != nil {
		return nil, fmt.Errorf("trust: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxStoreBytes+1))
	if err != nil {
		return nil, errors.New("trust: cannot read trust store")
	}
	if len(data) > maxStoreBytes {
		return nil, fmt.Errorf("trust: trust store exceeds %d bytes", maxStoreBytes)
	}
	var doc storeDocument
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		return nil, errors.New("trust: invalid trust store")
	}
	if token, err := decoder.Token(); err != io.EOF {
		_ = token
		return nil, errors.New("trust: trust store must contain one object")
	}
	if doc.Schema != schemaVersion {
		return nil, fmt.Errorf("trust: trust store schema must be %d", schemaVersion)
	}
	for _, entry := range doc.Entries {
		if entry.RepoPath == "" || entry.Fingerprint == "" {
			return nil, errors.New("trust: trust store contains an invalid entry")
		}
		entries[entry.RepoPath] = entry
	}
	return entries, nil
}

// Save atomically writes the trust store with private permissions. Entries are
// emitted sorted by repository path. Pending in-memory approvals and revocations
// are merged onto the latest on-disk state before writing.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var merged map[string]Entry
	err := localstate.WithLock(s.path+".lock", func() error {
		entries, err := readEntries(s.path)
		if err != nil {
			return err
		}
		for repo := range s.pendingDeletes {
			delete(entries, repo)
		}
		for repo, entry := range s.pendingUpserts {
			entries[repo] = entry
		}
		doc := storeDocument{Schema: schemaVersion, Entries: entriesOf(entries)}
		data, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return fmt.Errorf("trust: cannot encode trust store: %w", err)
		}
		data = append(data, '\n')
		if err := localstate.Write(s.path, data, false); err != nil {
			return fmt.Errorf("trust: cannot write trust store: %w", err)
		}
		merged = entries
		return nil
	})
	if err != nil {
		return err
	}
	s.entries = merged
	s.pendingUpserts = make(map[string]Entry)
	s.pendingDeletes = make(map[string]struct{})
	return nil
}

func entriesOf(entries map[string]Entry) []Entry {
	out := make([]Entry, 0, len(entries))
	for _, entry := range entries {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RepoPath < out[j].RepoPath
	})
	return out
}

// ApproveWithSnapshot records or replaces the approval for repoDir in memory
// along with an optional value-free security snapshot used to compute future
// change diffs. Call Save to persist the change.
func (s *Store) ApproveWithSnapshot(repoDir, project, fingerprint string, snapshot *Snapshot) (Entry, error) {
	if strings.TrimSpace(fingerprint) == "" {
		return Entry{}, errors.New("trust: fingerprint is required")
	}
	canonical, err := CanonicalRepoPath(repoDir)
	if err != nil {
		return Entry{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := Entry{
		RepoPath:    canonical,
		Project:     project,
		Fingerprint: fingerprint,
		ApprovedAt:  time.Now().UTC().Format(time.RFC3339),
		Snapshot:    cloneSnapshot(snapshot),
	}
	if s.entries == nil {
		s.entries = make(map[string]Entry)
	}
	if s.pendingUpserts == nil {
		s.pendingUpserts = make(map[string]Entry)
	}
	if s.pendingDeletes == nil {
		s.pendingDeletes = make(map[string]struct{})
	}
	s.entries[canonical] = entry
	s.pendingUpserts[canonical] = entry
	delete(s.pendingDeletes, canonical)
	return entry, nil
}

// Revoke removes the approval for repoDir in memory and reports whether an
// entry was removed. Call Save to persist the change.
func (s *Store) Revoke(repoDir string) (bool, error) {
	canonical, err := CanonicalRepoPath(repoDir)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, existed := s.entries[canonical]
	delete(s.entries, canonical)
	if s.pendingDeletes == nil {
		s.pendingDeletes = make(map[string]struct{})
	}
	delete(s.pendingUpserts, canonical)
	s.pendingDeletes[canonical] = struct{}{}
	return existed, nil
}

// Check compares the contract fingerprint for repoDir against the stored
// approval.
func (s *Store) Check(repoDir, project, fingerprint string) (Status, error) {
	canonical, err := CanonicalRepoPath(repoDir)
	if err != nil {
		return Status{}, err
	}
	status := Status{
		State:       StateUntrusted,
		RepoPath:    canonical,
		Project:     project,
		Fingerprint: fingerprint,
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.entries[canonical]
	if !ok {
		return status, nil
	}
	if entry.Fingerprint == fingerprint {
		status.State = StateTrusted
		status.ApprovedAt = entry.ApprovedAt
		status.ApprovedSnapshot = cloneSnapshot(entry.Snapshot)
		return status, nil
	}
	status.State = StateChanged
	status.ApprovedFingerprint = entry.Fingerprint
	status.ApprovedAt = entry.ApprovedAt
	status.ApprovedSnapshot = cloneSnapshot(entry.Snapshot)
	return status, nil
}

// CheckWithSnapshot compares repoDir against the stored approval and, when
// security-sensitive fields changed and a prior snapshot was recorded,
// populates Status.Changes with a deterministic value-free diff.
func (s *Store) CheckWithSnapshot(repoDir, project, fingerprint string, curr *Snapshot) (Status, error) {
	status, err := s.Check(repoDir, project, fingerprint)
	if err != nil {
		return Status{}, err
	}
	if status.State == StateChanged && status.ApprovedSnapshot != nil && curr != nil {
		status.Changes = Diff(status.ApprovedSnapshot, curr)
	}
	return status, nil
}

// List returns a copy of all entries sorted by repository path.
func (s *Store) List() []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return entriesOf(s.entries)
}

// CanonicalRepoPath resolves a repository directory to an absolute, symlink-free
// path when the directory exists.
func CanonicalRepoPath(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("trust: cannot resolve repository path: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err == nil {
		abs = resolved
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("trust: cannot resolve repository path: %w", err)
	}
	return filepath.Clean(abs), nil
}

func sortedCopy(values []string) []string {
	out := append([]string{}, values...)
	sort.Strings(out)
	return out
}

func cloneBoolPtr(v *bool) *bool {
	if v == nil {
		return nil
	}
	copied := *v
	return &copied
}

func cloneSnapshot(s *Snapshot) *Snapshot {
	if s == nil {
		return nil
	}
	out := &Snapshot{
		Schema:         s.Schema,
		Project:        s.Project,
		DefaultProfile: s.DefaultProfile,
		Profiles:       make([]ProfileSnapshot, len(s.Profiles)),
		Vars:           make([]VarSnapshot, len(s.Vars)),
	}
	for i, p := range s.Profiles {
		cp := p
		cp.Fake = cloneBoolPtr(p.Fake)
		cp.Proxy = cloneBoolPtr(p.Proxy)
		cp.ProxyOnly = cloneBoolPtr(p.ProxyOnly)
		cp.Production = cloneBoolPtr(p.Production)
		cp.StrictEgress = cloneBoolPtr(p.StrictEgress)
		if p.AllowEgress != nil {
			cp.AllowEgress = append([]string{}, p.AllowEgress...)
		}
		if p.EffectiveAllowEgress != nil {
			cp.EffectiveAllowEgress = append([]string{}, p.EffectiveAllowEgress...)
		}
		if len(p.Vars) > 0 {
			cp.Vars = make(map[string]string, len(p.Vars))
			for k, v := range p.Vars {
				cp.Vars[k] = v
			}
		}
		out.Profiles[i] = cp
	}
	for i, v := range s.Vars {
		cv := v
		if v.AllowHosts != nil {
			cv.AllowHosts = append([]string{}, v.AllowHosts...)
		}
		if v.AllowMethods != nil {
			cv.AllowMethods = append([]string{}, v.AllowMethods...)
		}
		if v.AllowPaths != nil {
			cv.AllowPaths = append([]string{}, v.AllowPaths...)
		}
		if v.ApproveMethods != nil {
			cv.ApproveMethods = append([]string{}, v.ApproveMethods...)
		}
		out.Vars[i] = cv
	}
	return out
}
