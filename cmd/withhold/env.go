package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/inspect"
	"github.com/cquark7/withhold/internal/migrate"
	"github.com/cquark7/withhold/internal/policy"
	"github.com/cquark7/withhold/internal/trust"
)

var (
	setupIsTerminal   = inspect.IsTerminal
	setupReadPassword = readPasswordFromTerminal
	envIsTerminal     = inspect.IsTerminal
)

// extendedProfiles returns profile names that at least one explicit profile
// inherits from via extends.
func extendedProfiles(c *contract.Contract) map[string]bool {
	extended := make(map[string]bool)
	for _, name := range availableProfiles(c) {
		if c.IsImplicitProfile(name) {
			continue
		}
		if chain, err := c.ProfileChain(name); err == nil {
			for _, anc := range chain[1:] {
				extended[anc] = true
			}
		}
	}
	return extended
}

// defaultLiveProfile resolves the default non-production live profile when
// --profile is omitted:
//  1. default_profile from withhold.toml when set (failing closed if it is
//     fake or production)
//  2. built-in "dev" when present and live/non-production
//  3. sole non-prod live profile (excluding proxy_only children extending a
//     non-prod live profile without their own store), otherwise fail closed.
func defaultLiveProfile(c *contract.Contract) (string, error) {
	if c.DefaultProfile != "" {
		eff, err := c.EffectiveProfile(c.DefaultProfile)
		if err != nil {
			return "", err
		}
		if !eff.IsFake() && !eff.IsProduction() {
			return c.DefaultProfile, nil
		}
		return "", fmt.Errorf("default_profile %q is not a non-production live profile; pass --profile NAME", c.DefaultProfile)
	}
	if _, ok := c.Profiles["dev"]; ok {
		if eff, err := c.EffectiveProfile("dev"); err == nil && !eff.IsFake() && !eff.IsProduction() {
			return "dev", nil
		}
	}

	live := make([]string, 0)
	nonProdLive := make([]string, 0)
	for _, name := range availableProfiles(c) {
		eff, err := c.EffectiveProfile(name)
		if err != nil || eff.IsFake() {
			continue
		}
		live = append(live, name)
		if eff.IsProduction() {
			continue
		}
		// A proxy_only child profile (e.g. agent extends = "dev") without its
		// own store inherits secrets from its parent and shouldn't compete with
		// or hijack writes meant for the parent profile.
		if raw, ok := c.Profiles[name]; ok && eff.IsProxyOnly() && raw.Extends != "" && raw.Store == "" {
			if parentEff, pErr := c.EffectiveProfile(raw.Extends); pErr == nil && !parentEff.IsFake() && !parentEff.IsProduction() {
				continue
			}
		}
		nonProdLive = append(nonProdLive, name)
	}
	if len(nonProdLive) == 1 {
		return nonProdLive[0], nil
	}
	if len(live) == 0 {
		return "", errors.New("no live profiles defined in withhold.toml")
	}
	return "", fmt.Errorf("choose --profile NAME (available live profiles: %s)", strings.Join(live, ", "))
}

func newUndeclaredSecret(key string) contract.Secret {
	hosts := contract.InferAllowHosts(nil, key)
	placeholder := ""
	if len(hosts) > 0 {
		placeholder = contract.InferPlaceholder(nil, key)
	}
	return contract.Secret{
		AllowHosts:  hosts,
		Placeholder: placeholder,
	}
}

func quoteHosts(hosts []string) string {
	quoted := make([]string, len(hosts))
	for i, host := range hosts {
		quoted[i] = fmt.Sprintf("%q", host)
	}
	return strings.Join(quoted, ", ")
}

func formatUndeclaredVarSnippet(key, profileName, flagStore string, secret contract.Secret, allowHosts []string, secretType, fromFile string) string {
	block := contract.FormatSecretBlock(key, secret)
	var b strings.Builder
	b.WriteString("\nAdd it to withhold.toml first:\n\n")
	for _, line := range strings.Split(strings.TrimSuffix(block, "\n"), "\n") {
		b.WriteString("  ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	profileSuffix := ""
	if profileName != "" {
		profileSuffix = " -p " + profileName
	}
	fmt.Fprintf(&b, "Or run: withhold set %s%s%s --add", key, profileSuffix, storeFlagSuffix(flagStore))
	for _, host := range allowHosts {
		fmt.Fprintf(&b, " --allow-host %s", host)
	}
	if secretType != "" {
		fmt.Fprintf(&b, " --type %s", secretType)
	}
	if fromFile != "" {
		if strings.ContainsAny(fromFile, " \t\n") {
			fmt.Fprintf(&b, " --from-file %q", fromFile)
		} else {
			fmt.Fprintf(&b, " --from-file %s", fromFile)
		}
	}
	b.WriteByte('\n')
	return b.String()
}

func appendSecretDeclaration(contractPath, key string, newSecret contract.Secret, explicitTrust, isTTY bool, out, diagnostics io.Writer, stateDir string, getenv func(string) string) (contract.Var, bool, int) {
	current, err := contract.Load(contractPath)
	if err != nil {
		writeError(diagnostics, err)
		return contract.Var{}, false, 2
	}
	if explicitTrust {
		if code := refuseContractExplicitTrustIfChanged(contractPath, current, stateDir, diagnostics, getenv); code != 0 {
			return contract.Var{}, false, code
		}
	}
	var (
		trustStore *trust.Store
		priorState trust.State
		wantTrust  = explicitTrust || isTTY
		skipReason string
	)
	if wantTrust {
		var code int
		trustStore, code = loadTrustStore(stateDir, diagnostics, 1)
		if code != 0 {
			return contract.Var{}, false, code
		}
		beforeFP, err := trust.Fingerprint(current)
		if err != nil {
			writeError(diagnostics, err)
			return contract.Var{}, false, 1
		}
		beforeStatus, err := trustStore.Check(filepath.Dir(contractPath), current.Project, beforeFP)
		if err != nil {
			writeError(diagnostics, err)
			return contract.Var{}, false, 1
		}
		priorState = beforeStatus.State
		if priorState == trust.StateChanged {
			skipReason = "changed"
		} else if !explicitTrust && priorState != trust.StateTrusted {
			skipReason = "untrusted"
		}
	}
	if err := contract.AppendSecret(contractPath, key, newSecret); err != nil {
		writeError(diagnostics, err)
		return contract.Var{}, false, 2
	}
	loaded, err := contract.Load(contractPath)
	if err != nil {
		writeError(diagnostics, err)
		return contract.Var{}, true, 2
	}
	switch {
	case wantTrust && skipReason == "changed":
		fmt.Fprintf(out, "Added [secrets.%s] to withhold.toml.\n", key)
		fmt.Fprintln(diagnostics, "withhold: skipped trust update because withhold.toml already had unapproved changes; review with 'withhold trust status' and run 'withhold trust' to approve")
	case wantTrust && skipReason == "untrusted":
		fmt.Fprintf(out, "Added [secrets.%s] to withhold.toml.\n", key)
		fmt.Fprintln(diagnostics, "withhold: skipped auto-trust because withhold.toml is not yet trusted; review withhold.toml and run 'withhold trust' to approve")
	case wantTrust:
		snap, fp, err := snapshotAndFingerprint(loaded)
		if err != nil {
			writeError(diagnostics, err)
			return contract.Var{}, true, 1
		}
		if _, code := approveTrustSnapshot(trustStore, filepath.Dir(contractPath), loaded.Project, fp, snap, diagnostics); code != 0 {
			return contract.Var{}, true, code
		}
		fmt.Fprintf(out, "Added [secrets.%s] to withhold.toml and updated trust approval.\n", key)
	default:
		fmt.Fprintf(out, "Added [secrets.%s] to withhold.toml (run 'withhold trust' before live runs).\n", key)
	}
	v, ok := loaded.LookupVar(key)
	if !ok {
		fmt.Fprintf(diagnostics, "withhold: added variable %q could not be reloaded\n", key)
		return contract.Var{}, true, 2
	}
	return v, true, 0
}

func validateVarNameArg(key string, diagnostics io.Writer) bool {
	if !contract.ValidVarName(key) {
		fmt.Fprintln(diagnostics, "withhold: invalid variable name; pass an uppercase environment variable name (e.g. OPENAI_API_KEY), never a secret value — withhold prompts for the value separately")
		return false
	}
	if contract.LooksLikeLiveKey(key) {
		fmt.Fprintln(diagnostics, "withhold: argument looks like a credential value, not an environment variable name; pass a variable name (e.g. AWS_ACCESS_KEY_ID) — withhold prompts for the value separately")
		return false
	}
	return true
}

type envSecretTargetInfo struct {
	project      string
	profileName  string
	profile      contract.Profile
	storeName    string
	stateDir     string
	configPath   string
	cfg          config.Config
	varType      string
	varDecl      contract.Var
	contractPath string
	contract     *contract.Contract
}

func envSecretTarget(action, key string, o *envSecretOptions, f *flag.FlagSet, diagnostics io.Writer, getenv func(string) string, requireDeclared bool) (envSecretTargetInfo, int) {
	if o.shared && o.profile != "" {
		return envSecretTargetInfo{}, commandUsageError(diagnostics, action, "--shared and --profile cannot be combined")
	}
	if !validateVarNameArg(key, diagnostics) {
		return envSecretTargetInfo{}, 2
	}
	cfgPath, explicit, err := resolveConfigPath(o.dir, o.configPath, flagSet(f, "config"), getenv)
	if err != nil {
		return envSecretTargetInfo{}, commandUsageError(diagnostics, action, err.Error())
	}
	cfg, code := loadValidatedConfig(cfgPath, explicit, diagnostics, getenv)
	if code != 0 {
		return envSecretTargetInfo{}, code
	}
	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return envSecretTargetInfo{}, 2
	}
	if o.shared {
		storeName := resolveStoreName(o.store, "", cfg)
		if code := validateSecretStoreName(storeName, diagnostics); code != 0 {
			return envSecretTargetInfo{}, code
		}
		return envSecretTargetInfo{
			project:     sharedSecretProject,
			profileName: sharedSecretProfile,
			storeName:   storeName,
			stateDir:    stateDir,
			configPath:  cfgPath,
			cfg:         cfg,
		}, 0
	}

	contractPath, c, code := findContract(diagnostics)
	if code != 0 {
		return envSecretTargetInfo{}, code
	}
	selectedProfile := o.profile
	if selectedProfile == "" {
		inferred, inferErr := defaultLiveProfile(c)
		if inferErr != nil {
			return envSecretTargetInfo{}, commandUsageError(diagnostics, action, fmt.Sprintf("%v (or pass --shared)", inferErr))
		}
		selectedProfile = inferred
		fmt.Fprintf(diagnostics, "Using profile %q.\n", selectedProfile)
	}
	profile, code := resolveEffectiveProfile(c, selectedProfile, diagnostics)
	if code != 0 {
		return envSecretTargetInfo{}, code
	}
	info := envSecretTargetInfo{
		project:      c.Project,
		profileName:  selectedProfile,
		profile:      profile,
		stateDir:     stateDir,
		configPath:   cfgPath,
		cfg:          cfg,
		contractPath: contractPath,
		contract:     c,
	}
	if requireDeclared {
		v, ok := c.LookupVar(key)
		if !ok {
			fmt.Fprintf(diagnostics, "withhold: variable %q is not declared in withhold.toml%s", key, formatUndeclaredVarSnippet(key, o.profile, o.store, newUndeclaredSecret(key), nil, "", ""))
			return envSecretTargetInfo{}, 2
		}
		if !v.Secret {
			fmt.Fprintf(diagnostics, "withhold: variable %q is not declared secret; non-secret variables belong in withhold.toml [vars]\n", key)
			return envSecretTargetInfo{}, 2
		}
		if v.Shared {
			fmt.Fprintf(diagnostics, "withhold: variable %q uses shared = true; set it with 'withhold set %s --shared%s'\n", key, key, storeFlagSuffix(o.store))
			return envSecretTargetInfo{}, 2
		}
		info.varType = v.Type
		info.varDecl = v
	}
	info.storeName = resolveStoreName(o.store, profile.Store, cfg)
	if code := validateSecretStoreName(info.storeName, diagnostics); code != 0 {
		return envSecretTargetInfo{}, code
	}
	return info, 0
}
func checkLiveKeyForProfile(diagnostics io.Writer, key, profileName string, profile contract.Profile, v contract.Var, value string) error {
	if profile.IsProduction() || v.AllowLive {
		return nil
	}
	if contract.LooksLikeLivePrefix(value) {
		return fmt.Errorf("secret %q looks like a live production credential, which is disallowed in non-production profile %q (set production = true on the profile or allow_live = true on the secret if intentional)", key, profileName)
	}
	if contract.LooksLikeAWSAccessKey(value) {
		fmt.Fprintf(diagnostics, "withhold: warning: secret %q looks like an AWS access key (AKIA...) in non-production profile %q; verify this is a non-production account (set allow_live = true on this secret to silence)\n", key, profileName)
	}
	return nil
}

func validateEnvSetSecretValue(diagnostics io.Writer, key, profileName string, profile contract.Profile, v contract.Var, value string) error {
	if err := checkLiveKeyForProfile(diagnostics, key, profileName, profile, v, value); err != nil {
		return fmt.Errorf("%v; refusing to store it", err)
	}
	if err := validateNoNULSecretValue(v, value); err != nil {
		return fmt.Errorf("secret %q for profile %q %v; refusing to store it", key, profileName, err)
	}
	if err := validateInjectValue(v, value); err != nil {
		return fmt.Errorf("secret %q for profile %q %v; refusing to store it", key, profileName, err)
	}
	return nil
}
func findContract(diagnostics io.Writer, hintStray ...bool) (string, *contract.Contract, int) {
	showStrayHint := len(hintStray) == 0 || hintStray[0]
	path, err := contract.Find(".")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if showStrayHint {
				if stray, strayErr := contract.FindStrayDotEnvFiles("."); strayErr == nil && len(stray) > 0 {
					preview := "withhold init --dry-run"
					if migrate.HasMultipleDotEnvProfiles(".", stray) {
						preview = "withhold init --dry-run --all-profiles"
					}
					fmt.Fprintf(diagnostics, "withhold: withhold.toml not found (found .env* files: %s); run '%s' to preview moving secrets off disk, or 'withhold init --no-import' to start from scratch\n", strings.Join(stray, ", "), preview)
					return "", nil, 2
				}
			}
			fmt.Fprintln(diagnostics, "withhold: no withhold.toml found; run 'withhold init' to create one")
		} else {
			writeError(diagnostics, err)
		}
		return "", nil, 2
	}
	c, err := contract.Load(path)
	if err != nil {
		writeError(diagnostics, err)
		return "", nil, 2
	}
	return path, c, 0
}

func availableProfiles(c *contract.Contract) []string {
	names := make([]string, 0, len(c.Profiles))
	for name := range c.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func resolveEffectiveProfile(c *contract.Contract, name string, diagnostics io.Writer) (contract.Profile, int) {
	profile, err := c.EffectiveProfile(name)
	if err != nil {
		if _, ok := c.Profiles[name]; !ok {
			fmt.Fprintf(diagnostics, "withhold: profile %q is not defined; available profiles: %s\n", name, strings.Join(availableProfiles(c), ", "))
		} else {
			writeError(diagnostics, err)
		}
		return contract.Profile{}, 2
	}
	return profile, 0
}

func resolveSharedPolicy(cfg config.Config, key string) (config.SharedSecret, []string, string) {
	sharedCfg, configured := cfg.Shared[key]
	allowHosts := sharedCfg.AllowHosts
	placeholder := sharedCfg.Placeholder
	if !configured {
		allowHosts = contract.InferAllowHosts(nil, key)
		if len(allowHosts) > 0 {
			placeholder = contract.InferPlaceholder(nil, key)
		}
	} else if len(allowHosts) > 0 && placeholder == "" {
		placeholder = policy.InferVarPlaceholder(key)
	}
	return sharedCfg, allowHosts, placeholder
}
func formatDeliveryCell(allowHosts []string, profile *contract.Profile) string {
	if profile != nil {
		if profile.IsFake() {
			return "fake"
		}
		if !profile.IsProxyEnabled() {
			return "injected"
		}
		if profile.IsProxyOnly() && len(allowHosts) == 0 {
			return "fake"
		}
	}
	if len(allowHosts) > 0 {
		return fmt.Sprintf("proxied: %s", strings.Join(allowHosts, ", "))
	}
	return "injected"
}
func defaultSetupProfile(c *contract.Contract) (string, error) {
	return defaultLiveProfile(c)
}
func readLineUnbuffered(f *os.File) (string, error) {
	return readLineFromFile(f)
}
