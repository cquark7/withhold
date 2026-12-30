package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/trust"
)

type trustOptions struct {
	dir, configPath string
	fingerprint     string
	json            bool
}

func newTrustFlagSet(o *trustOptions) *flag.FlagSet {
	f := flag.NewFlagSet("trust", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.dir, "dir", "", "directory containing config.toml and local state")
	f.StringVar(&o.configPath, "config", "", "TOML user configuration (default WITHHOLD_CONFIG or DIR/config.toml)")
	f.StringVar(&o.fingerprint, "fingerprint", "", "require exact sha256:<hex> withhold.toml fingerprint before approving")
	f.BoolVar(&o.json, "json", false, "emit an indented JSON report")
	return f
}

func writeTrustChanges(w io.Writer, s styler, approvedAt string, changes []trust.Change) {
	if len(changes) == 0 {
		return
	}
	if approvedAt != "" {
		fmt.Fprintf(w, "%s (%s):\n", s.bold("Security changes since approval"), s.dim(approvedAt))
	} else {
		fmt.Fprintf(w, "%s:\n", s.bold("Security changes since approval"))
	}
	for _, ch := range changes {
		prefix := ch.Prefix()
		line := prefix + " " + ch.Detail
		switch prefix {
		case "+":
			line = s.wrap("32", line)
		case "-":
			line = s.wrap("31", line)
		case "~":
			line = s.wrap("33", line)
		}
		fmt.Fprintf(w, "  %s\n", line)
	}
}

func encodeJSON(out, diagnostics io.Writer, value any) int {
	return encodeJSONWith(out, diagnostics, value, false, "withhold: cannot write JSON output", 1)
}

func encodeJSONWith(out, diagnostics io.Writer, value any, escapeHTML bool, writeError string, writeErrorCode int) int {
	encoder := json.NewEncoder(out)
	if !escapeHTML {
		encoder.SetEscapeHTML(false)
	}
	encoder.SetIndent("", "  ")
	if encoder.Encode(value) != nil {
		fmt.Fprintln(diagnostics, writeError)
		return writeErrorCode
	}
	return 0
}

func snapshotAndFingerprint(c *contract.Contract) (*trust.Snapshot, string, error) {
	snap, err := trust.SnapshotOf(c)
	if err != nil {
		return nil, "", err
	}
	fp, err := trust.FingerprintSnapshot(snap)
	if err != nil {
		return nil, "", err
	}
	return snap, fp, nil
}

func loadTrustStore(stateDir string, diagnostics io.Writer, failureCode int) (*trust.Store, int) {
	store, err := trust.Load(filepath.Join(stateDir, "trust.json"))
	if err != nil {
		writeError(diagnostics, err)
		return nil, failureCode
	}
	return store, 0
}

func checkTrustSnapshot(store *trust.Store, repoDir, project, fingerprint string, snap *trust.Snapshot, diagnostics io.Writer) (trust.Status, int) {
	status, err := store.CheckWithSnapshot(repoDir, project, fingerprint, snap)
	if err != nil {
		writeError(diagnostics, err)
		return trust.Status{}, 1
	}
	return status, 0
}

// refuseExplicitTrustIfChanged checks whether an existing withhold.toml is
// already in StateChanged and, if so, writes the security diff and returns exit
// code 2 so callers fail closed before mutating files or secret stores.
func refuseExplicitTrustIfChanged(contractPath, stateDir string, diagnostics io.Writer, getenv func(string) string) int {
	existing, err := contract.Load(contractPath)
	if err != nil {
		return 0
	}
	return refuseContractExplicitTrustIfChanged(contractPath, existing, stateDir, diagnostics, getenv)
}

func refuseContractExplicitTrustIfChanged(contractPath string, existing *contract.Contract, stateDir string, diagnostics io.Writer, getenv func(string) string) int {
	if existing == nil {
		return 0
	}
	snap, fp, err := snapshotAndFingerprint(existing)
	if err != nil {
		writeError(diagnostics, err)
		return 1
	}
	trustStore, code := loadTrustStore(stateDir, diagnostics, 1)
	if code != 0 {
		return code
	}
	status, code := checkTrustSnapshot(trustStore, filepath.Dir(contractPath), existing.Project, fp, snap, diagnostics)
	if code != 0 {
		return code
	}
	if status.State != trust.StateChanged {
		return 0
	}
	if len(status.Changes) > 0 {
		writeTrustChanges(diagnostics, styleFor(diagnostics, getenv), status.ApprovedAt, status.Changes)
	}
	fmt.Fprintln(diagnostics, "withhold: refused --trust because withhold.toml already has unapproved changes; review with 'withhold trust status' and run 'withhold trust' to approve")
	return 2
}

func collidingApprovedRepos(store *trust.Store, repoDir, project string) []string {
	current, err := trust.CanonicalRepoPath(repoDir)
	if err != nil {
		return nil
	}
	var repos []string
	for _, existing := range store.List() {
		if existing.RepoPath == current || existing.Project != project {
			continue
		}
		repos = append(repos, existing.RepoPath)
	}
	slices.Sort(repos)
	return repos
}

func collidingApprovedReposInState(stateDir, repoDir, project string) []string {
	store, err := trust.Load(filepath.Join(stateDir, "trust.json"))
	if err != nil {
		return nil
	}
	return collidingApprovedRepos(store, repoDir, project)
}

func formatShellToken(tok string) string {
	if tok == "" {
		return `""`
	}
	for _, r := range tok {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' || r == '/' || r == ':' || r == '@' || r == '=' || r == '+' {
			continue
		}
		return fmt.Sprintf("%q", tok)
	}
	return tok
}

func formatProjectCollisionWarning(project, repoPath string, fromInit bool) string {
	if _, err := os.Stat(repoPath); errors.Is(err, os.ErrNotExist) {
		return fmt.Sprintf("project %q is also approved for %s (path no longer exists — clean up with 'withhold trust revoke %s')", project, repoPath, formatShellToken(repoPath))
	}
	if fromInit {
		return fmt.Sprintf("project %q is already approved for %s; both repositories share the same stored secrets (pass --project <name> to isolate)", project, repoPath)
	}
	return fmt.Sprintf("project %q is also approved for repository %s; both repositories share the same stored secrets", project, repoPath)
}

func approveTrustSnapshot(store *trust.Store, repoDir, project, fingerprint string, snap *trust.Snapshot, diagnostics io.Writer) (trust.Entry, int) {
	entry, err := store.ApproveWithSnapshot(repoDir, project, fingerprint, snap)
	if err != nil {
		writeError(diagnostics, err)
		return trust.Entry{}, 1
	}
	if err := store.Save(); err != nil {
		writeError(diagnostics, err)
		return trust.Entry{}, 1
	}
	for _, repoPath := range collidingApprovedRepos(store, repoDir, project) {
		fmt.Fprintf(diagnostics, "withhold: warning: %s\n", formatProjectCollisionWarning(project, repoPath, false))
	}
	return entry, 0
}

func trustStateDir(o trustOptions, configSet bool, diagnostics io.Writer, getenv func(string) string) (string, int) {
	cfgPath, explicit, err := resolveConfigPath(o.dir, o.configPath, configSet, getenv)
	if err != nil {
		return "", commandUsageError(diagnostics, "trust", err.Error())
	}
	if explicit {
		if _, code := loadValidatedConfig(cfgPath, true, diagnostics, getenv); code != 0 {
			return "", code
		}
	}
	dir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return "", 2
	}
	return dir, 0
}

func loadTrustContract(positional []string, diagnostics io.Writer) (string, *contract.Contract, int) {
	if len(positional) > 1 {
		return "", nil, commandUsageError(diagnostics, "trust", fmt.Sprintf("unexpected argument %q", positional[1]))
	}
	if len(positional) == 1 {
		path := filepath.Join(positional[0], contract.Filename)
		c, err := contract.Load(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(diagnostics, "withhold: no withhold.toml found in %s; run 'withhold init' to create one\n", positional[0])
				return "", nil, 2
			}
			writeError(diagnostics, err)
			return "", nil, 2
		}
		return path, c, 0
	}
	return findContract(diagnostics, false)
}

func trustCommand(out, diagnostics io.Writer, args []string, getenv func(string) string) int {
	var o trustOptions
	f := newTrustFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return help(out, "trust", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "trust", err.Error())
	}
	subcommand := "approve"
	if len(positional) > 0 {
		switch positional[0] {
		case "approve", "status", "revoke", "list":
			subcommand = positional[0]
			positional = positional[1:]
		}
	}
	configSet := flagSet(f, "config")
	fingerprintSet := flagSet(f, "fingerprint")
	if fingerprintSet && subcommand != "approve" {
		return commandUsageError(diagnostics, "trust", "--fingerprint is only supported with 'trust approve'")
	}
	switch subcommand {
	case "status":
		return trustStatusCommand(out, diagnostics, o, configSet, positional, getenv)
	case "revoke":
		return trustRevokeCommand(out, diagnostics, o, configSet, positional, getenv)
	case "list":
		return trustListCommand(out, diagnostics, o, configSet, positional, getenv)
	default:
		return trustApproveCommand(out, diagnostics, o, configSet, fingerprintSet, positional, getenv)
	}
}

func trustApproveCommand(out, diagnostics io.Writer, o trustOptions, configSet, fingerprintSet bool, positional []string, getenv func(string) string) int {
	if len(positional) > 1 {
		return commandUsageError(diagnostics, "trust", fmt.Sprintf("unexpected argument %q", positional[1]))
	}
	var expectedFP string
	if fingerprintSet {
		normalized, err := trust.NormalizeFingerprint(o.fingerprint)
		if err != nil {
			return commandUsageError(diagnostics, "trust", fmt.Sprintf("invalid --fingerprint: %v", err))
		}
		expectedFP = normalized
	}
	stateDir, code := trustStateDir(o, configSet, diagnostics, getenv)
	if code != 0 {
		return code
	}
	path, c, code := loadTrustContract(positional, diagnostics)
	if code != 0 {
		return code
	}
	snap, fp, err := snapshotAndFingerprint(c)
	if err != nil {
		writeError(diagnostics, err)
		return 1
	}
	store, code := loadTrustStore(stateDir, diagnostics, 1)
	if code != 0 {
		return code
	}
	repoDir := filepath.Dir(path)
	prevStatus, code := checkTrustSnapshot(store, repoDir, c.Project, fp, snap, diagnostics)
	if code != 0 {
		return code
	}
	if expectedFP != "" && fp != expectedFP {
		fmt.Fprintf(diagnostics, "withhold: withhold.toml fingerprint does not match --fingerprint\n  expected: %s\n  actual:   %s\n", expectedFP, fp)
		if prevStatus.State == trust.StateChanged && len(prevStatus.Changes) > 0 {
			writeTrustChanges(diagnostics, styleFor(diagnostics, getenv), prevStatus.ApprovedAt, prevStatus.Changes)
		}
		fmt.Fprintln(diagnostics, "Refused to update trust.json; inspect withhold.toml and pass the verified fingerprint.")
		return 2
	}
	entry, code := approveTrustSnapshot(store, repoDir, c.Project, fp, snap, diagnostics)
	if code != 0 {
		return code
	}
	if o.json {
		return encodeJSON(out, diagnostics, struct {
			Schema  int            `json:"schema"`
			Action  string         `json:"action"`
			Entry   trust.Entry    `json:"entry"`
			Changes []trust.Change `json:"changes,omitempty"`
		}{Schema: 1, Action: "approve", Entry: entry, Changes: prevStatus.Changes})
	}

	s := styleFor(out, getenv)
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", s.ok("Approved repository:"), entry.RepoPath)
	fmt.Fprintf(&b, "%s %s\n", s.bold("Project:"), c.Project)
	fmt.Fprintf(&b, "%s %s\n", s.bold("Fingerprint:"), s.dim(fp))
	if prevStatus.State == trust.StateChanged {
		if len(prevStatus.Changes) > 0 {
			writeTrustChanges(&b, s, prevStatus.ApprovedAt, prevStatus.Changes)
		} else if prevStatus.ApprovedSnapshot == nil {
			b.WriteString("Note: previous approval predates snapshots; future security changes will show exact diffs.\n")
		}
	}
	fmt.Fprintf(&b, "%s\n", s.header("Profiles:"))
	strictEgressLines := make([]string, 0)
	for _, name := range availableProfiles(c) {
		profile := c.Profiles[name]
		eff, err := c.EffectiveProfile(name)
		if err != nil {
			eff = profile
		}
		storeName := eff.Store
		if storeName == "" && !eff.IsFake() {
			storeName = "default"
		}
		fmt.Fprintf(&b, "  %s: %s\n", s.cmd(name), formatProfileSummaryMeta(eff, storeName))
		if eff.IsStrictEgress() {
			if len(eff.AllowEgress) > 0 {
				strictEgressLines = append(strictEgressLines, fmt.Sprintf("  %s: allow_egress=%s", s.cmd(name), strings.Join(eff.AllowEgress, ", ")))
			} else {
				strictEgressLines = append(strictEgressLines, fmt.Sprintf("  %s: secret allow_hosts only", s.cmd(name)))
			}
		}
	}
	secretNames := make([]string, 0)
	sharedSecrets := make([]string, 0)
	allowLive := make([]string, 0)
	allowHosts := make([]string, 0)
	allowMethods := make([]string, 0)
	allowPaths := make([]string, 0)
	approvalRules := make([]string, 0)
	allVars := c.AllVars()
	for _, name := range c.SortedVarNames() {
		v := allVars[name]
		if v.Secret {
			secretNames = append(secretNames, name)
			if v.Shared {
				sharedSecrets = append(sharedSecrets, name)
			}
			if v.AllowLive {
				allowLive = append(allowLive, name)
			}
		}
		if len(v.AllowHosts) > 0 {
			allowHosts = append(allowHosts, fmt.Sprintf("  %s: %s", s.arg(name), strings.Join(v.AllowHosts, ", ")))
		}
		if len(v.AllowMethods) > 0 {
			allowMethods = append(allowMethods, fmt.Sprintf("  %s: %s", s.arg(name), strings.Join(v.AllowMethods, ", ")))
		}
		if len(v.AllowPaths) > 0 {
			allowPaths = append(allowPaths, fmt.Sprintf("  %s: %s", s.arg(name), strings.Join(v.AllowPaths, ", ")))
		}
		if v.Approve {
			approvalRules = append(approvalRules, fmt.Sprintf("  %s: all requests", s.arg(name)))
		} else if len(v.ApproveMethods) > 0 {
			approvalRules = append(approvalRules, fmt.Sprintf("  %s: %s", s.arg(name), strings.Join(v.ApproveMethods, ", ")))
		}
	}
	if def := c.EffectiveDefaultProfile(); def != "" {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Default profile:"), def)
	}
	if len(secretNames) == 0 {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Secret variables:"), s.dim("(none)"))
	} else {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Secret variables:"), strings.Join(secretNames, ", "))
	}
	if len(sharedSecrets) > 0 {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Shared secrets:"), strings.Join(sharedSecrets, ", "))
	}
	if len(allowLive) > 0 {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Allow live:"), strings.Join(allowLive, ", "))
	}
	if len(allowHosts) > 0 {
		fmt.Fprintf(&b, "%s\n", s.header("Allow hosts:"))
		for _, line := range allowHosts {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	if len(allowMethods) > 0 {
		fmt.Fprintf(&b, "%s\n", s.header("Allow methods:"))
		for _, line := range allowMethods {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	if len(allowPaths) > 0 {
		fmt.Fprintf(&b, "%s\n", s.header("Allow paths:"))
		for _, line := range allowPaths {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	if len(approvalRules) > 0 {
		fmt.Fprintf(&b, "%s\n", s.header("Approval required:"))
		for _, line := range approvalRules {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	if len(strictEgressLines) > 0 {
		fmt.Fprintf(&b, "%s\n", s.header("Strict egress:"))
		for _, line := range strictEgressLines {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return 1
	}
	return 0
}

func trustStatusCommand(out, diagnostics io.Writer, o trustOptions, configSet bool, positional []string, getenv func(string) string) int {
	if len(positional) > 1 {
		return commandUsageError(diagnostics, "trust", fmt.Sprintf("unexpected argument %q", positional[1]))
	}
	stateDir, code := trustStateDir(o, configSet, diagnostics, getenv)
	if code != 0 {
		return code
	}
	path, c, code := loadTrustContract(positional, diagnostics)
	if code != 0 {
		return code
	}
	snap, fp, err := snapshotAndFingerprint(c)
	if err != nil {
		writeError(diagnostics, err)
		return 1
	}
	store, code := loadTrustStore(stateDir, diagnostics, 1)
	if code != 0 {
		return code
	}
	status, code := checkTrustSnapshot(store, filepath.Dir(path), c.Project, fp, snap, diagnostics)
	if code != 0 {
		return code
	}
	if o.json {
		if code := encodeJSON(out, diagnostics, struct {
			Schema int          `json:"schema"`
			Status trust.Status `json:"status"`
		}{Schema: 1, Status: status}); code != 0 {
			return code
		}
	} else {
		s := styleFor(out, getenv)
		var b strings.Builder
		fmt.Fprintf(&b, "%s %s\n", s.bold("Repository:"), status.RepoPath)
		fmt.Fprintf(&b, "%s %s\n", s.bold("Project:"), status.Project)
		stateLabel := strings.ToUpper(string(status.State))
		switch status.State {
		case trust.StateTrusted:
			stateLabel = s.ok(stateLabel)
		default:
			stateLabel = s.warn(stateLabel)
		}
		fmt.Fprintf(&b, "%s %s\n", s.bold("Status:"), stateLabel)
		if status.Fingerprint != "" {
			fmt.Fprintf(&b, "%s %s\n", s.bold("Fingerprint:"), s.dim(status.Fingerprint))
		}
		if status.ApprovedFingerprint != "" {
			fmt.Fprintf(&b, "%s %s\n", s.bold("Approved fingerprint:"), s.dim(status.ApprovedFingerprint))
		}
		if status.ApprovedAt != "" {
			fmt.Fprintf(&b, "%s %s\n", s.bold("Approved at:"), s.dim(status.ApprovedAt))
		}
		switch status.State {
		case trust.StateTrusted:
			b.WriteString("Repository trust is valid.\n")
		case trust.StateChanged:
			if len(status.Changes) > 0 {
				writeTrustChanges(&b, s, status.ApprovedAt, status.Changes)
			} else if status.ApprovedSnapshot == nil {
				b.WriteString("Security-sensitive fields changed since approval (approved before snapshots were recorded; re-approve to enable future diffs).\n")
			} else {
				b.WriteString("Security-sensitive fields changed since approval.\n")
			}
			b.WriteString("Run 'withhold trust' to approve.\n")
		default:
			b.WriteString("Run 'withhold trust' to approve.\n")
		}
		if _, err := io.WriteString(out, b.String()); err != nil {
			return 1
		}
	}
	if status.State == trust.StateTrusted {
		return 0
	}
	return 1
}

func trustRevokeCommand(out, diagnostics io.Writer, o trustOptions, configSet bool, positional []string, getenv func(string) string) int {
	if len(positional) > 1 {
		return commandUsageError(diagnostics, "trust", fmt.Sprintf("unexpected argument %q", positional[1]))
	}
	stateDir, code := trustStateDir(o, configSet, diagnostics, getenv)
	if code != 0 {
		return code
	}
	repoDir := "."
	if len(positional) == 1 {
		repoDir = positional[0]
	} else if path, err := contract.Find("."); err == nil {
		repoDir = filepath.Dir(path)
	}
	canonical, err := trust.CanonicalRepoPath(repoDir)
	if err != nil {
		writeError(diagnostics, err)
		return 1
	}
	store, code := loadTrustStore(stateDir, diagnostics, 1)
	if code != 0 {
		return code
	}
	revoked, err := store.Revoke(canonical)
	if err != nil {
		writeError(diagnostics, err)
		return 1
	}
	if revoked {
		if err := store.Save(); err != nil {
			writeError(diagnostics, err)
			return 1
		}
	}
	if o.json {
		return encodeJSON(out, diagnostics, struct {
			Schema   int    `json:"schema"`
			Action   string `json:"action"`
			RepoPath string `json:"repo_path"`
			Revoked  bool   `json:"revoked"`
		}{Schema: 1, Action: "revoke", RepoPath: canonical, Revoked: revoked})
	}
	if revoked {
		fmt.Fprintf(out, "Revoked trust for %s\n", canonical)
	} else {
		fmt.Fprintf(out, "No trust approval recorded for %s\n", canonical)
	}
	return 0
}

func trustListCommand(out, diagnostics io.Writer, o trustOptions, configSet bool, positional []string, getenv func(string) string) int {
	if len(positional) != 0 {
		return commandUsageError(diagnostics, "trust", fmt.Sprintf("unexpected argument %q", positional[0]))
	}
	stateDir, code := trustStateDir(o, configSet, diagnostics, getenv)
	if code != 0 {
		return code
	}
	store, code := loadTrustStore(stateDir, diagnostics, 1)
	if code != 0 {
		return code
	}
	entries := store.List()
	if o.json {
		return encodeJSON(out, diagnostics, struct {
			Schema  int           `json:"schema"`
			Entries []trust.Entry `json:"entries"`
		}{Schema: 1, Entries: entries})
	}
	if len(entries) == 0 {
		fmt.Fprintln(out, "No approved repositories.")
		return 0
	}
	s := styleFor(out, getenv)
	for _, entry := range entries {
		fmt.Fprintf(out, "%s  %s  %s  %s\n", entry.RepoPath, s.bold(entry.Project), s.dim(entry.Fingerprint), s.dim(entry.ApprovedAt))
	}
	return 0
}
