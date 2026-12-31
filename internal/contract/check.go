package contract

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"strings"

	"github.com/cquark7/withhold/internal/detector"
)

// CheckIssue is one value-free observation about a contract or workspace.
type CheckIssue struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Target   string `json:"target,omitempty"`
	Message  string `json:"message"`
}

// CheckReport summarizes contract validation and workspace checks.
type CheckReport struct {
	Schema  int          `json:"schema"`
	OK      bool         `json:"ok"`
	Project string       `json:"project"`
	Issues  []CheckIssue `json:"issues"`
}

// Check validates c and inspects the workspace for stray dotenv files, public
// prefix secrets, live keys, and real secrets in the contract. Issues and
// errors never include contract values.
func Check(ctx context.Context, dir string, c *Contract, det *detector.Detector) (CheckReport, error) {
	if c == nil {
		return CheckReport{}, errors.New("contract: nil contract")
	}
	if err := c.Validate(); err != nil {
		return CheckReport{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	report := CheckReport{Schema: 1, Project: c.Project, Issues: make([]CheckIssue, 0)}
	stray, err := FindWorkspaceStrayDotEnvFiles(dir)
	if err != nil {
		return CheckReport{}, err
	}
	for _, name := range stray {
		report.Issues = append(report.Issues, CheckIssue{
			Severity: "warning",
			Code:     "stray-dotenv",
			Target:   name,
			Message:  formatStrayDotEnvMessage(dir, c, name),
		})
	}
	checkValue := func(name, location, value string, fakeValue bool) error {
		if value == "" {
			return nil
		}
		if LooksLikeLiveKey(value) {
			report.Issues = append(report.Issues, CheckIssue{
				Severity: "error",
				Code:     "live-key-in-contract",
				Target:   name,
				Message:  fmt.Sprintf("%s for %q looks like a live credential; use a fake placeholder", location, name),
			})
		}
		if URLHasCredentials(value) && !(fakeValue && isLocalOrNonResolvableURL(value)) {
			report.Issues = append(report.Issues, CheckIssue{
				Severity: "error",
				Code:     "real-secret-in-contract",
				Target:   name,
				Message:  fmt.Sprintf("%s for %q contains URL credentials; replace it with a fake placeholder or store it as a secret", location, name),
			})
			return nil
		}
		if det == nil {
			return nil
		}
		findings, err := det.Inspect(ctx, name+"="+value)
		if err != nil {
			return fmt.Errorf("withhold.toml: cannot inspect %s: %w", name, err)
		}
		if fakeValue && hasFakeMarker(value) {
			return nil
		}
		for _, finding := range findings {
			if finding.Kind != "secret" {
				continue
			}
			if fakeValue && isLocalOrNonResolvableURL(value) && finding.RuleID == "generic-credential-uri" {
				continue
			}
			report.Issues = append(report.Issues, CheckIssue{
				Severity: "error",
				Code:     "real-secret-in-contract",
				Target:   name,
				Message:  fmt.Sprintf("%s for %q looks like a real secret; replace it with a fake placeholder", location, name),
			})
			break
		}
		return nil
	}
	allVars := c.AllVars()
	for _, name := range c.SortedVarNames() {
		v := allVars[name]
		if v.Secret && IsPublicPrefix(name) {
			report.Issues = append(report.Issues, CheckIssue{
				Severity: "error",
				Code:     "public-prefix-secret",
				Target:   name,
				Message:  fmt.Sprintf("secret variable %q uses a public client prefix and may be exposed in browser bundles; rename it without the public prefix or move it to [vars] if non-secret", name),
			})
		}
		if err := checkValue(name, "fake value", v.Fake, true); err != nil {
			return CheckReport{}, err
		}
		if err := checkValue(name, "default value", v.Default, false); err != nil {
			return CheckReport{}, err
		}
		for _, val := range v.Values {
			if err := checkValue(name, "enum value", val, false); err != nil {
				return CheckReport{}, err
			}
		}
		if v.Secret && len(v.AllowHosts) > 0 && strings.HasSuffix(name, "_SECRET_ACCESS_KEY") {
			prefix := strings.TrimSuffix(name, "_SECRET_ACCESS_KEY")
			if prefix != "" {
				akName := prefix + "_ACCESS_KEY_ID"
				akVar, ok := allVars[akName]
				if !ok || !akVar.Secret || len(akVar.AllowHosts) == 0 {
					report.Issues = append(report.Issues, CheckIssue{
						Severity: "warning",
						Code:     "sigv4-incomplete-pair",
						Target:   name,
						Message:  fmt.Sprintf("secret %q has allow_hosts, but %q is not a proxied secret; add allow_hosts to both for transparent AWS SigV4 re-signing", name, akName),
					})
				}
			}
		}
		if v.Secret && len(v.AllowHosts) > 0 && strings.HasSuffix(name, "_ACCESS_KEY_ID") {
			prefix := strings.TrimSuffix(name, "_ACCESS_KEY_ID")
			if prefix != "" {
				skName := prefix + "_SECRET_ACCESS_KEY"
				if skVar, ok := allVars[skName]; ok && skVar.Secret && len(skVar.AllowHosts) == 0 {
					report.Issues = append(report.Issues, CheckIssue{
						Severity: "warning",
						Code:     "sigv4-incomplete-pair",
						Target:   name,
						Message:  fmt.Sprintf("secret %q has allow_hosts, but %q has no allow_hosts; add allow_hosts to both for transparent AWS SigV4 re-signing", name, skName),
					})
				}
			}
		}
	}
	for _, profileName := range sortedMapKeys(c.Profiles) {
		profile := c.Profiles[profileName]
		for _, varName := range sortedMapKeys(profile.Vars) {
			if err := checkValue(varName, fmt.Sprintf("default value for profile %q", profileName), profile.Vars[varName], false); err != nil {
				return CheckReport{}, err
			}
		}
	}
	report.OK = true
	for _, issue := range report.Issues {
		if issue.Severity == "error" {
			report.OK = false
			break
		}
	}
	return report, nil
}

func hasFakeMarker(value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range []string{"wh_fake", "withhold_synthetic", "example", "placeholder", "dummy", "fake"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// isLocalOrNonResolvableURL reports whether raw is a URL targeting a loopback
// address or an RFC 2606 / RFC 6761 non-delegated TLD (.localhost, .test,
// .invalid) that cannot resolve to a public internet host.
func isLocalOrNonResolvableURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "test" || strings.HasSuffix(host, ".test") ||
		host == "invalid" || strings.HasSuffix(host, ".invalid") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// VarStatus is a value-free description of one withhold.toml variable.
type VarStatus struct {
	Name        string   `json:"name"`
	Secret      bool     `json:"secret"`
	Shared      bool     `json:"shared,omitempty"`
	AllowHosts  []string `json:"allow_hosts,omitempty"`
	Required    bool     `json:"required"`
	Type        string   `json:"type,omitempty"`
	HasFake     bool     `json:"has_fake"`
	Description string   `json:"description,omitempty"`
}

// StatusReport is a deterministic, value-free overview of a contract and
// workspace.
type StatusReport struct {
	Project     string      `json:"project"`
	Profile     string      `json:"profile,omitempty"`
	Profiles    []string    `json:"profiles"`
	Vars        []VarStatus `json:"vars"`
	StrayDotEnv []string    `json:"stray_dotenv"`
}

// BuildStatus summarizes the contract without exposing any variable values.
func BuildStatus(dir string, c *Contract, profile string) StatusReport {
	report := StatusReport{
		Profile:     profile,
		Profiles:    make([]string, 0),
		Vars:        make([]VarStatus, 0),
		StrayDotEnv: make([]string, 0),
	}
	if c == nil {
		return report
	}
	report.Project = c.Project
	report.Profiles = sortedMapKeys(c.Profiles)
	allVars := c.AllVars()
	for _, name := range c.SortedVarNames() {
		v := allVars[name]
		report.Vars = append(report.Vars, VarStatus{
			Name:        name,
			Secret:      v.Secret,
			Shared:      v.Shared,
			AllowHosts:  cloneStrings(v.AllowHosts),
			Required:    v.IsRequired(),
			Type:        v.Type,
			HasFake:     v.Fake != "" || (v.Secret && v.IsRequired()),
			Description: v.Description,
		})
	}
	if dir != "" {
		if stray, err := FindWorkspaceStrayDotEnvFiles(dir); err == nil {
			report.StrayDotEnv = stray
		}
	}
	return report
}

func formatStrayDotEnvMessage(dir string, c *Contract, relPath string) string {
	base := path.Base(relPath)
	subdir := path.Dir(relPath)
	prof := InferDotEnvProfile(base)

	if isFakeProfileForDotEnv(dir, c, subdir, prof) {
		return fmt.Sprintf("stray dotenv file %q may contain plaintext secrets; profile %q uses fake values (fake = true) and never reads stored secrets; remove it if no longer needed", relPath, prof)
	}

	var initCmd string
	if prof == "dev" {
		initCmd = fmt.Sprintf("withhold init %s --dry-run", formatCheckShellToken(base))
	} else {
		initCmd = fmt.Sprintf("withhold init -p %s %s --dry-run", prof, formatCheckShellToken(base))
	}
	if subdir != "." {
		initCmd = fmt.Sprintf("cd %s && %s", formatCheckShellToken(subdir), initCmd)
	}
	if strings.ContainsRune(initCmd, '\'') {
		return fmt.Sprintf("stray dotenv file %q may contain plaintext secrets; run %s to import its values, then remove it", relPath, initCmd)
	}
	return fmt.Sprintf("stray dotenv file %q may contain plaintext secrets; run '%s' to import its values, then remove it", relPath, initCmd)
}

func isFakeProfileForDotEnv(dir string, root *Contract, subdir, prof string) bool {
	target := root
	if subdir != "." {
		target = nil
		if dir != "" {
			subPath := filepath.Join(dir, filepath.FromSlash(subdir), Filename)
			if subContract, err := Load(subPath); err == nil {
				target = subContract
			}
		}
	}
	if target == nil {
		return prof == "test"
	}
	if _, ok := target.Profiles[prof]; !ok {
		return prof == "test"
	}
	eff, err := target.EffectiveProfile(prof)
	return err == nil && eff.IsFake()
}

func formatCheckShellToken(tok string) string {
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
