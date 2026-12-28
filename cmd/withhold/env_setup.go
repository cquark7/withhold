package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/hooks"
	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/migrate"
	"github.com/cquark7/withhold/internal/policy"
	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/trust"
)

type envSetupOptions struct {
	profile, store, dir, configPath string
	from                            string
	fromStore                       string
	wipe                            bool
	all                             bool
	allProfiles                     bool
	shared                          bool
	trust                           bool
}

func newEnvSetupFlagSet(o *envSetupOptions) *flag.FlagSet {
	f := flag.NewFlagSet("setup", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.profile, "profile", "", "live profile name to configure secrets for")
	f.StringVar(&o.profile, "p", "", "shorthand for --profile")
	f.StringVar(&o.from, "from", "", "import declared secrets from a one-time .env file or - (stdin)")
	f.StringVar(&o.fromStore, "from-store", "", "copy secrets from another store: keychain/vault/1password/openbao")
	f.BoolVar(&o.allProfiles, "all-profiles", false, "with --from-store, copy all live profiles (plus shared = true keys)")
	f.BoolVar(&o.shared, "shared", false, "with --from-store, copy user-level shared secrets; no withhold.toml")
	f.BoolVar(&o.wipe, "wipe", false, "with --from, delete the file only after every value is stored or already present")
	f.StringVar(&o.store, "store", "", "secret store override: keychain, vault, 1password, or openbao")
	f.BoolVar(&o.all, "all", false, "include optional secrets; overwrite keys with --from-store or --shared")
	f.BoolVar(&o.trust, "trust", false, "approve withhold.toml for live runs after setup")
	f.StringVar(&o.dir, "dir", "", "directory containing config.toml and local state")
	f.StringVar(&o.configPath, "config", "", "TOML user configuration (default WITHHOLD_CONFIG or DIR/config.toml)")
	return f
}
func envSetupCommand(out, diagnostics io.Writer, stdin *os.File, args []string, getenv func(string) string) int {
	var o envSetupOptions
	f := newEnvSetupFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return help(out, "setup", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "setup", err.Error())
	}
	if len(positional) != 0 {
		return commandUsageError(diagnostics, "setup", fmt.Sprintf("unexpected argument %q", positional[0]))
	}
	if flagSet(f, "from") && strings.TrimSpace(o.from) == "" {
		return commandUsageError(diagnostics, "setup", "--from requires a file path or '-' for stdin")
	}
	o.fromStore = strings.TrimSpace(o.fromStore)
	if flagSet(f, "from-store") && o.fromStore == "" {
		return commandUsageError(diagnostics, "setup", "--from-store requires a store name: keychain, vault, 1password, or openbao")
	}
	if o.fromStore != "" && o.from != "" {
		return commandUsageError(diagnostics, "setup", "--from-store cannot be combined with --from")
	}
	if o.fromStore != "" && o.wipe {
		return commandUsageError(diagnostics, "setup", "--from-store cannot be combined with --wipe")
	}
	if o.allProfiles && o.fromStore == "" {
		return commandUsageError(diagnostics, "setup", "--all-profiles requires --from-store")
	}
	if o.shared && o.fromStore == "" {
		return commandUsageError(diagnostics, "setup", "--shared requires --from-store")
	}
	if o.allProfiles && o.shared {
		return commandUsageError(diagnostics, "setup", "--all-profiles and --shared cannot be combined")
	}
	if o.allProfiles && o.profile != "" {
		return commandUsageError(diagnostics, "setup", "--all-profiles and --profile cannot be combined")
	}
	if o.shared && o.profile != "" {
		return commandUsageError(diagnostics, "setup", "--shared and --profile cannot be combined")
	}
	if o.shared && o.trust {
		return commandUsageError(diagnostics, "setup", "--trust cannot be used with --shared")
	}
	if o.wipe && o.from == "" {
		return commandUsageError(diagnostics, "setup", "--wipe requires --from <file>")
	}
	if o.wipe && o.from == "-" {
		return commandUsageError(diagnostics, "setup", "--wipe cannot be used with --from -")
	}
	if o.fromStore != "" {
		return envSetupFromStore(out, diagnostics, stdin, o, f, getenv)
	}
	contractPath, c, code := findContract(diagnostics)
	if code != 0 {
		return code
	}
	if o.profile == "" {
		inferred, inferErr := defaultSetupProfile(c)
		if inferErr != nil {
			return commandUsageError(diagnostics, "setup", inferErr.Error())
		}
		o.profile = inferred
		fmt.Fprintf(diagnostics, "Using profile %q.\n", o.profile)
	}
	profile, code := resolveEffectiveProfile(c, o.profile, diagnostics)
	if code != 0 {
		return code
	}
	profileChain, err := c.ProfileChain(o.profile)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	if profile.IsFake() {
		fmt.Fprintf(diagnostics, "withhold: profile %q uses fake values and does not require stored secrets\n", o.profile)
		return 2
	}
	cfg, code := resolveValidatedConfig(o.dir, o.configPath, flagSet(f, "config"), "setup", diagnostics, getenv)
	if code != 0 {
		return code
	}
	storeName := resolveStoreName(o.store, profile.Store, cfg)
	if code := validateSecretStoreName(storeName, diagnostics); code != 0 {
		return code
	}
	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	if o.trust {
		if code := refuseContractExplicitTrustIfChanged(contractPath, c, stateDir, diagnostics, getenv); code != 0 {
			return code
		}
	}
	if o.from != "" {
		return envSetupFromFile(out, diagnostics, stdin, contractPath, c, o, profile, profileChain, storeName, stateDir, cfg.Stores, getenv)
	}
	if stdin == nil || !setupIsTerminal(stdin) {
		fmt.Fprintf(diagnostics, "withhold: setup requires an interactive terminal; pass --from <file|-> or use 'withhold set <VAR_NAME> --profile %s' with stdin\n", o.profile)
		return 2
	}

	allVars := c.AllVars()
	targetNames := make([]string, 0)
	projectTargets := make([]string, 0)
	sharedTargets := make([]string, 0)
	optionalSkipped := 0
	for _, name := range c.SortedVarNames() {
		v := allVars[name]
		if !v.Secret {
			continue
		}
		if profile.IsProxyOnly() && len(v.AllowHosts) == 0 {
			continue
		}
		if !o.all && !v.IsRequired() {
			optionalSkipped++
			continue
		}
		targetNames = append(targetNames, name)
		if v.Shared {
			sharedTargets = append(sharedTargets, name)
		} else {
			projectTargets = append(projectTargets, name)
		}
	}
	if len(targetNames) == 0 {
		if optionalSkipped > 0 {
			fmt.Fprintf(out, "No secret variables to configure for %s/%s (%d optional secret(s) skipped — pass --all to configure them).\n", c.Project, o.profile, optionalSkipped)
		} else {
			fmt.Fprintf(out, "No secret variables to configure for %s/%s.\n", c.Project, o.profile)
		}
		if o.trust {
			if _, trustCode := approveSetupTrust(contractPath, c, stateDir, stdin, true, out, diagnostics, getenv); trustCode != 0 {
				return trustCode
			}
		}
		return 0
	}

	store, code := openSecretStore(storeName, stateDir, cfg.Stores, stdin, diagnostics, getenv, true)
	if code != 0 {
		return code
	}
	defer closeSecretStore(store)
	ctx := context.Background()
	existingProject := make(map[string]bool)
	if len(projectTargets) > 0 {
		for _, prof := range profileChain {
			found, listErr := keysPresent(ctx, store, c.Project, prof, projectTargets)
			if listErr != nil {
				fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), stateDir, "list secrets", listErr))
				return storeErrExitCode(listErr)
			}
			for name := range found {
				existingProject[name] = true
			}
		}
	}
	existingShared := make(map[string]bool)
	if len(sharedTargets) > 0 {
		found, err := keysPresent(ctx, store, sharedSecretProject, sharedSecretProfile, sharedTargets)
		if err != nil {
			fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), stateDir, "list shared secrets", err))
			return storeErrExitCode(err)
		}
		existingShared = found
	}

	missing := make([]string, 0, len(targetNames))
	alreadySet := 0
	for _, name := range targetNames {
		v := allVars[name]
		present := existingProject[name]
		if v.Shared {
			present = existingShared[name]
		}
		if present {
			alreadySet++
			continue
		}
		missing = append(missing, name)
	}
	if len(missing) == 0 {
		if optionalSkipped > 0 {
			fmt.Fprintf(out, "All required secrets for %s/%s are already stored in %s (%d configured; %d optional skipped — pass --all to configure them).\n", c.Project, o.profile, store.Name(), alreadySet, optionalSkipped)
		} else {
			fmt.Fprintf(out, "All secrets for %s/%s are already stored in %s (%d configured).\n", c.Project, o.profile, store.Name(), alreadySet)
		}
		trusted, trustCode := approveSetupTrust(contractPath, c, stateDir, stdin, o.trust, out, diagnostics, getenv)
		if trustCode != 0 {
			return trustCode
		}
		printSetupNextSteps(out, contractPath, c, o.profile, trusted, 0)
		return 0
	}

	storedCount := 0
	skippedCount := 0
	markSkipped := func() {
		skippedCount++
	}
	for _, name := range missing {
		v := allVars[name]
		tags := make([]string, 0, 3)
		if v.Shared {
			tags = append(tags, "shared")
		}
		if v.IsRequired() {
			tags = append(tags, "required")
		} else {
			tags = append(tags, "optional")
		}
		if v.Type != "" && v.Type != "string" {
			tags = append(tags, v.Type)
		}
		if v.Description != "" {
			fmt.Fprintf(diagnostics, "\n%s (%s): %s\n", name, strings.Join(tags, ", "), v.Description)
		} else {
			fmt.Fprintf(diagnostics, "\n%s (%s)\n", name, strings.Join(tags, ", "))
		}

		var value string
		for {
			hitEOF := false
			if v.Type == "file" {
				if v.Filename != "" {
					fmt.Fprintf(diagnostics, "File path for %s (%s, leave blank to skip): ", name, v.Filename)
				} else {
					fmt.Fprintf(diagnostics, "File path for %s (leave blank to skip): ", name)
				}
				line, readErr := readLineUnbuffered(stdin)
				if readErr != nil {
					if errors.Is(readErr, io.EOF) {
						hitEOF = true
					} else {
						if errors.Is(readErr, errTerminalInterrupted) {
							return 130
						}
						fmt.Fprintf(diagnostics, "withhold: cannot read file path for %s\n", name)
						return 1
					}
				}
				filePath := cleanInteractiveFilePath(line, getenv)
				if filePath == "" {
					markSkipped()
					break
				}
				rawBytes, fileErr := readSecretBytesFromFile(filePath)
				if fileErr != nil {
					if hitEOF {
						fmt.Fprintf(diagnostics, "withhold: %v; skipped %s\n", fileErr, name)
						markSkipped()
						break
					}
					fmt.Fprintf(diagnostics, "withhold: %v; try again (or leave blank to skip)\n", fileErr)
					continue
				}
				value = encodeFileSecret(rawBytes)
				zeroBytes(rawBytes)
			} else {
				fmt.Fprintf(diagnostics, "Secret value for %s (hidden, leave blank to skip): ", name)
				raw, readErr := setupReadPassword(stdin)
				fmt.Fprintln(diagnostics)
				if readErr != nil {
					zeroBytes(raw)
					if errors.Is(readErr, io.EOF) {
						markSkipped()
						break
					}
					if errors.Is(readErr, errTerminalInterrupted) {
						return 130
					}
					fmt.Fprintf(diagnostics, "withhold: cannot read secret value for %s\n", name)
					return 1
				}
				val := string(raw)
				zeroBytes(raw)
				val = strings.TrimRight(val, "\r\n")
				if val == "" {
					markSkipped()
					break
				}
				value = val
			}

			var valErr error
			if err := checkLiveKeyForProfile(diagnostics, name, o.profile, profile, v, value); err != nil {
				valErr = err
			} else if err := validateNoNULSecretValue(v, value); err != nil {
				valErr = fmt.Errorf("secret %q %v", name, err)
			} else if err := validateInjectValue(v, value); err != nil {
				valErr = fmt.Errorf("secret %q %v", name, err)
			}
			if valErr != nil {
				if hitEOF {
					fmt.Fprintf(diagnostics, "withhold: %v; skipped\n", valErr)
					markSkipped()
					break
				}
				fmt.Fprintf(diagnostics, "withhold: %v; try again (or leave blank to skip)\n", valErr)
				continue
			}

			ref := secretRefForVar(c.Project, o.profile, name, v)
			if err := store.Set(ctx, ref, value); err != nil {
				fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), stateDir, fmt.Sprintf("store secret %q", name), err))
				return storeErrExitCode(err)
			}
			hygiene := inspectSecretValue(name, v.Type, value)
			if hygiene.DBURLShape != "" {
				fmt.Fprintf(diagnostics, "Shape (%s): %s\n", name, hygiene.DBURLShape)
			}
			writeSecretHygieneWarnings(diagnostics, name, hygiene.Warnings)
			storedCount++
			break
		}
	}

	fmt.Fprintf(out, "Configured %d secret(s) for %s/%s in %s (%d already set, %d skipped).\n", storedCount, c.Project, o.profile, store.Name(), alreadySet, skippedCount)
	missingRequired, missErr := missingRequiredSetupSecrets(ctx, store, c, allVars, o.profile, profile, profileChain, nil)
	if missErr != nil {
		fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), stateDir, "check required secrets", missErr))
		return storeErrExitCode(missErr)
	}
	trusted := false
	if len(missingRequired) > 0 && !o.trust {
		trusted, _ = approveSetupTrust(contractPath, c, stateDir, nil, false, out, diagnostics, getenv)
	} else if o.trust || storedCount > 0 || alreadySet > 0 {
		var trustCode int
		trusted, trustCode = approveSetupTrust(contractPath, c, stateDir, stdin, o.trust, out, diagnostics, getenv)
		if trustCode != 0 {
			return trustCode
		}
	} else {
		trusted, _ = approveSetupTrust(contractPath, c, stateDir, nil, false, out, diagnostics, getenv)
	}
	if len(missingRequired) > 0 {
		reportMissingRequiredSecrets(diagnostics, missingRequired, "are still missing")
	}
	printSetupNextSteps(out, contractPath, c, o.profile, trusted, len(missingRequired))
	if len(missingRequired) > 0 {
		return 1
	}
	return 0
}
func cleanInteractiveFilePath(raw string, getenv func(string) string) string {
	return cleanInteractiveFilePathForOS(raw, getenv, runtime.GOOS)
}

func cleanInteractiveFilePathForOS(raw string, getenv func(string) string, goos string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		s = s[1 : len(s)-1]
	} else if goos != "windows" && strings.ContainsRune(s, '\\') {
		var b strings.Builder
		b.Grow(len(s))
		for i := 0; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
			}
			b.WriteByte(s[i])
		}
		s = b.String()
	}
	if s == "~" || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		home := ""
		if getenv != nil {
			home = getenv("HOME")
		}
		if home == "" {
			home, _ = os.UserHomeDir()
		}
		if home != "" {
			if s == "~" {
				return home
			}
			return filepath.Join(home, s[2:])
		}
	}
	return s
}

func printSetupNextSteps(out io.Writer, contractPath string, c *contract.Contract, profileName string, trusted bool, requiredSkipped int) {
	if requiredSkipped > 0 {
		fmt.Fprintf(out, "Next step: Run the 'withhold set' commands above to finish required secret(s), or rerun 'withhold setup -p %s'.\n", profileName)
	} else if trusted {
		fmt.Fprintf(out, "Next step: Run 'withhold run -p %s <command>'.\n", profileName)
	} else {
		fmt.Fprintf(out, "Next step: Run 'withhold trust', then 'withhold run -p %s <command>'.\n", profileName)
	}
	hasExplicitLive := c.HasExplicitLiveProfiles()
	extended := extendedProfiles(c)
	defaultProfile := c.EffectiveDefaultProfile()
	others := make([]string, 0)
	for _, name := range availableProfiles(c) {
		if name == profileName {
			continue
		}
		if hasExplicitLive && c.IsImplicitProfile(name) && !extended[name] && name != defaultProfile {
			continue
		}
		eff, err := c.EffectiveProfile(name)
		if err != nil || eff.IsFake() {
			continue
		}
		// Skip proxy_only child profiles without their own store (they inherit parent secrets).
		if raw, ok := c.Profiles[name]; ok && eff.IsProxyOnly() && raw.Extends != "" && raw.Store == "" {
			continue
		}
		others = append(others, name)
	}
	if len(others) > 0 {
		sort.Strings(others)
		fmt.Fprintf(out, "Other live profiles: %s (run 'withhold setup -p <profile>' to configure them).\n", strings.Join(others, ", "))
	}
	if status, err := hooks.StatusGitPreCommit(context.Background(), filepath.Dir(contractPath)); err == nil && !status.Installed {
		fmt.Fprintln(out, "Tip: Run 'withhold hook install' to block accidental secret commits.")
	}
}

func envSetupFromFile(out, diagnostics io.Writer, stdin *os.File, contractPath string, c *contract.Contract, o envSetupOptions, profile contract.Profile, profileChain []string, storeName, stateDir string, stores config.Stores, getenv func(string) string) int {
	fromStdin := o.from == "-"
	sourceLabel := o.from
	var parseResult migrate.DotEnvParseResult
	if fromStdin {
		sourceLabel = "stdin"
		if stdin == nil {
			fmt.Fprintln(diagnostics, "withhold: --from - requires dotenv input on stdin")
			return 2
		}
		raw, readErr := io.ReadAll(io.LimitReader(stdin, maxSecretInputBytes+1))
		if readErr != nil {
			zeroBytes(raw)
			fmt.Fprintln(diagnostics, "withhold: cannot read dotenv payload from stdin")
			return 2
		}
		if len(raw) > maxSecretInputBytes {
			zeroBytes(raw)
			fmt.Fprintln(diagnostics, "withhold: stdin dotenv payload exceeds 1 MiB")
			return 2
		}
		var parseErr error
		parseResult, parseErr = migrate.ParseDotEnvStrict(bytes.NewReader(raw))
		zeroBytes(raw)
		if parseErr != nil {
			fmt.Fprintf(diagnostics, "withhold: cannot parse stdin: %v; pipe KEY=VALUE dotenv lines into 'withhold setup -p %s --from -'\n", parseErr, o.profile)
			return 2
		}
		if parseResult.Assignments == 0 {
			fmt.Fprintf(diagnostics, "withhold: stdin contained no KEY=VALUE dotenv assignments; pipe KEY=VALUE lines into 'withhold setup -p %s --from -'\n", o.profile)
			return 2
		}
	} else {
		if err := localstate.Regular(o.from); err != nil {
			fmt.Fprintf(diagnostics, "withhold: cannot read input file %q: %v\n", o.from, err)
			return 2
		}
		f, err := os.Open(o.from)
		if err != nil {
			fmt.Fprintf(diagnostics, "withhold: cannot read input file %q: %v\n", o.from, err)
			return 2
		}
		var parseErr error
		parseResult, parseErr = migrate.ParseDotEnv(f)
		closeErr := f.Close()
		if parseErr != nil {
			fmt.Fprintf(diagnostics, "withhold: cannot parse %q: %v\n", o.from, parseErr)
			return 2
		}
		if closeErr != nil {
			fmt.Fprintf(diagnostics, "withhold: cannot read input file %q: %v\n", o.from, closeErr)
			return 1
		}
		if parseResult.Assignments == 0 {
			fmt.Fprintf(diagnostics, "withhold: input file %q contained no KEY=VALUE lines; add KEY=VALUE lines or use 'withhold set <VAR_NAME> -p %s --from-file <path>'\n", o.from, o.profile)
			return 2
		}
	}
	for _, w := range parseResult.Warnings {
		fmt.Fprintf(diagnostics, "withhold: warning: %s: %s\n", sourceLabel, w)
	}
	entries := parseResult.Entries

	sort.Slice(entries, func(i, j int) bool { return entries[i].Key < entries[j].Key })

	allVars := c.AllVars()
	sharedCandidates := make([]string, 0)
	for _, entry := range entries {
		if v, ok := allVars[entry.Key]; ok && v.Secret && v.Shared {
			sharedCandidates = append(sharedCandidates, entry.Key)
		}
	}

	storeStdin := stdin
	if fromStdin {
		storeStdin = nil
	}
	store, code := openSecretStore(storeName, stateDir, stores, storeStdin, diagnostics, getenv, true)
	if code != 0 {
		return code
	}
	defer closeSecretStore(store)
	ctx := context.Background()
	existingShared := make(map[string]bool)
	if len(sharedCandidates) > 0 {
		found, listErr := keysPresent(ctx, store, sharedSecretProject, sharedSecretProfile, sharedCandidates)
		if listErr != nil {
			fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), stateDir, "list shared secrets", listErr))
			return storeErrExitCode(listErr)
		}
		existingShared = found
	}

	type pendingSetupWrite struct {
		key     string
		varType string
		value   string
	}
	var profilePending []pendingSetupWrite
	var sharedPending []pendingSetupWrite

	storedCount := 0
	skippedCount := 0
	preservedSharedCount := 0
	satisfied := make(map[string]bool)
	validationFailed := 0
	storeFailed := 0
	storeUnavailableFailed := 0

	for _, entry := range entries {
		v, ok := allVars[entry.Key]
		if !ok || !v.Secret {
			if policy.IsRestrictedEnvVar(entry.Key) {
				fmt.Fprintf(diagnostics, "withhold: warning: skipped restricted system/runtime variable %q from %s\n", entry.Key, sourceLabel)
			} else {
				fmt.Fprintf(diagnostics, "withhold: warning: skipped undeclared or non-secret key %q from %s\n", entry.Key, sourceLabel)
			}
			skippedCount++
			continue
		}
		if profile.IsProxyOnly() && len(v.AllowHosts) == 0 {
			skippedCount++
			continue
		}
		if !o.all && !v.IsRequired() {
			skippedCount++
			continue
		}
		if v.Type == "file" {
			fmt.Fprintf(diagnostics, "withhold: warning: skipped file-backed secret %q from %s; set it with 'withhold set %s -p %s --from-file <path>'\n", entry.Key, sourceLabel, entry.Key, o.profile)
			skippedCount++
			continue
		}
		if v.Shared && existingShared[entry.Key] && !o.all {
			fmt.Fprintf(diagnostics, "withhold: preserved existing shared secret %q (pass --all to overwrite)\n", entry.Key)
			preservedSharedCount++
			satisfied[entry.Key] = true
			continue
		}
		if entry.Value == "" {
			fmt.Fprintf(diagnostics, "withhold: warning: skipped empty secret %q from %s\n", entry.Key, sourceLabel)
			skippedCount++
			continue
		}
		if err := validateEnvSetSecretValue(diagnostics, entry.Key, o.profile, profile, v, entry.Value); err != nil {
			writeError(diagnostics, err)
			validationFailed++
			continue
		}
		item := pendingSetupWrite{key: entry.Key, varType: v.Type, value: entry.Value}
		if v.Shared {
			sharedPending = append(sharedPending, item)
		} else {
			profilePending = append(profilePending, item)
		}
	}

	storeFatal := false
	flushBatch := func(project, profileName, action string, pending []pendingSetupWrite) {
		if len(pending) == 0 {
			return
		}
		if storeFatal {
			storeUnavailableFailed += len(pending)
			return
		}
		batch := make(map[string]string, len(pending))
		for _, p := range pending {
			batch[p.key] = p.value
		}
		if err := secretstore.SetProfile(ctx, store, project, profileName, batch); err != nil {
			fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), stateDir, action, err))
			if storeErrExitCode(err) == 2 {
				storeUnavailableFailed += len(pending)
				storeFatal = true
			} else {
				storeFailed += len(pending)
			}
			return
		}
		for _, p := range pending {
			hygiene := inspectSecretValue(p.key, p.varType, p.value)
			writeSecretHygieneWarnings(diagnostics, p.key, hygiene.Warnings)
			satisfied[p.key] = true
		}
		storedCount += len(pending)
	}
	if validationFailed > 0 {
		if o.wipe {
			fmt.Fprintf(diagnostics, "withhold: kept %s because %d secret(s) failed validation\n", sourceLabel, validationFailed)
		}
		return 2
	}
	flushBatch(c.Project, o.profile, fmt.Sprintf("store secrets for %s/%s", c.Project, o.profile), profilePending)
	flushBatch(sharedSecretProject, sharedSecretProfile, "store shared secrets", sharedPending)

	failedCount := validationFailed + storeFailed + storeUnavailableFailed
	if failedCount > 0 {
		if o.wipe {
			fmt.Fprintf(diagnostics, "withhold: kept %s because %d secret(s) failed validation or storage\n", sourceLabel, failedCount)
		}
		if storeUnavailableFailed > 0 {
			return 2
		}
		if storeFailed > 0 {
			return 1
		}
		return 2
	}

	wiped := false
	if o.wipe {
		if reason := migrate.WipeBlockReason(parseResult, storedCount+preservedSharedCount); reason != "" {
			fmt.Fprintf(diagnostics, "withhold: kept %s: %s; inspect and remove it manually\n", o.from, reason)
		} else if err := migrate.ZeroAndRemove(o.from); err != nil {
			fmt.Fprintf(diagnostics, "withhold: imported secrets, but failed to wipe %s: %v\n", o.from, err)
			return 1
		} else {
			wiped = true
		}
	}

	if preservedSharedCount > 0 {
		fmt.Fprintf(out, "Configured %d secret(s) for %s/%s in %s from %s (%d shared preserved, %d skipped).\n", storedCount, c.Project, o.profile, store.Name(), sourceLabel, preservedSharedCount, skippedCount)
	} else {
		fmt.Fprintf(out, "Configured %d secret(s) for %s/%s in %s from %s (%d skipped).\n", storedCount, c.Project, o.profile, store.Name(), sourceLabel, skippedCount)
	}
	if wiped {
		if warning := migrate.GitIndexedFileWarning(context.Background(), o.from); warning != "" {
			fmt.Fprintf(diagnostics, "withhold: warning: %s\n", warning)
		}
		fmt.Fprintf(out, "Wiped %s.\n", o.from)
	}

	trusted, trustCode := approveSetupTrust(contractPath, c, stateDir, storeStdin, o.trust, out, diagnostics, getenv)
	if trustCode != 0 {
		return trustCode
	}
	missingRequired, missErr := missingRequiredSetupSecrets(ctx, store, c, allVars, o.profile, profile, profileChain, satisfied)
	if missErr != nil {
		fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), stateDir, "check required secrets", missErr))
		return storeErrExitCode(missErr)
	}
	if len(missingRequired) > 0 {
		reportMissingRequiredSecrets(diagnostics, missingRequired, "are still missing")
	}
	printSetupNextSteps(out, contractPath, c, o.profile, trusted, len(missingRequired))
	if len(missingRequired) > 0 {
		return 1
	}
	return 0
}

func missingRequiredSetupSecrets(ctx context.Context, store secretstore.Store, c *contract.Contract, allVars map[string]contract.Var, profileName string, profile contract.Profile, chain []string, satisfied map[string]bool) ([]missingRequiredSecret, error) {
	projectNames := make([]string, 0)
	sharedNames := make([]string, 0)
	for _, name := range c.SortedVarNames() {
		v := allVars[name]
		if !v.Secret || !v.IsRequired() || satisfied[name] || (profile.IsProxyOnly() && len(v.AllowHosts) == 0) {
			continue
		}
		if v.Shared {
			sharedNames = append(sharedNames, name)
		} else {
			projectNames = append(projectNames, name)
		}
	}
	foundProject := make(map[string]bool)
	for _, p := range chain {
		found, err := keysPresent(ctx, store, c.Project, p, projectNames)
		if err != nil {
			return nil, err
		}
		for name := range found {
			foundProject[name] = true
		}
	}
	foundShared, err := keysPresent(ctx, store, sharedSecretProject, sharedSecretProfile, sharedNames)
	if err != nil {
		return nil, err
	}
	missing := make([]missingRequiredSecret, 0)
	for _, name := range projectNames {
		if !foundProject[name] {
			missing = append(missing, missingRequiredSecret{key: name, profile: profileName, store: store.Name()})
		}
	}
	for _, name := range sharedNames {
		if !foundShared[name] {
			missing = append(missing, missingRequiredSecret{key: name, store: store.Name(), shared: true})
		}
	}
	return missing, nil
}

func approveSetupTrust(contractPath string, c *contract.Contract, stateDir string, stdin *os.File, autoTrust bool, out, diagnostics io.Writer, getenv func(string) string) (bool, int) {
	snap, fp, err := snapshotAndFingerprint(c)
	if err != nil {
		writeError(diagnostics, err)
		return false, 1
	}
	trustStore, code := loadTrustStore(stateDir, diagnostics, 1)
	if code != 0 {
		return false, code
	}
	repoDir := filepath.Dir(contractPath)
	status, code := checkTrustSnapshot(trustStore, repoDir, c.Project, fp, snap, diagnostics)
	if code != 0 {
		return false, code
	}
	if status.State == trust.StateTrusted {
		return true, 0
	}
	if autoTrust {
		if status.State == trust.StateChanged {
			if len(status.Changes) > 0 {
				writeTrustChanges(diagnostics, styleFor(diagnostics, getenv), status.ApprovedAt, status.Changes)
			}
			fmt.Fprintln(diagnostics, "withhold: refused --trust because withhold.toml already has unapproved changes; review with 'withhold trust status' and run 'withhold trust' to approve")
			return false, 2
		}
	} else {
		if stdin == nil || !setupIsTerminal(stdin) {
			return false, 0
		}
		if status.State == trust.StateChanged {
			if len(status.Changes) > 0 {
				fmt.Fprintln(diagnostics)
				writeTrustChanges(diagnostics, styleFor(diagnostics, getenv), status.ApprovedAt, status.Changes)
			}
			fmt.Fprintf(diagnostics, "\nwithhold.toml has changed since it was last approved. Approve updated withhold.toml for %s so live runs can proceed? [y/N]: ", c.Project)
		} else {
			fmt.Fprintf(diagnostics, "\nApprove withhold.toml for %s so live runs can proceed? [y/N]: ", c.Project)
		}
		line, readErr := readLineUnbuffered(stdin)
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return false, 0
			}
			if errors.Is(readErr, errTerminalInterrupted) {
				return false, 130
			}
			writeError(diagnostics, readErr)
			return false, 1
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans != "y" && ans != "yes" {
			return false, 0
		}
	}
	if _, code := approveTrustSnapshot(trustStore, repoDir, c.Project, fp, snap, diagnostics); code != 0 {
		return false, code
	}
	fmt.Fprintf(out, "Approved trust for %s.\n", c.Project)
	return true, 0
}
