package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/hooks"
	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/trust"
)

type envStatusOptions struct {
	profile, store, dir, configPath string
	shared                          bool
	json                            bool
}

func newEnvStatusFlagSet(o *envStatusOptions) *flag.FlagSet {
	f := flag.NewFlagSet("status", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.profile, "profile", "", "profile to report on (checks store presence for live profiles)")
	f.StringVar(&o.profile, "p", "", "shorthand for --profile")
	f.BoolVar(&o.shared, "shared", false, "report on user-level shared secrets, ignoring withhold.toml")
	f.StringVar(&o.store, "store", "", "store for --profile/--shared: keychain, vault, 1password, openbao")
	f.StringVar(&o.dir, "dir", "", "directory containing config.toml and local state")
	f.StringVar(&o.configPath, "config", "", "TOML user configuration (default WITHHOLD_CONFIG or DIR/config.toml)")
	f.BoolVar(&o.json, "json", false, "emit an indented JSON status report")
	return f
}

type envVarStatus struct {
	contract.VarStatus
	Stored string `json:"stored,omitempty"`
}

type envOrphanedKey struct {
	Key     string `json:"key"`
	Profile string `json:"profile"`
}

type envStatusReport struct {
	Schema           int              `json:"schema"`
	Project          string           `json:"project"`
	Profile          string           `json:"profile,omitempty"`
	Profiles         []string         `json:"profiles"`
	Trust            string           `json:"trust,omitempty"`
	TrustError       string           `json:"trust_error,omitempty"`
	TrustChanges     []trust.Change   `json:"trust_changes,omitempty"`
	GitHook          string           `json:"git_hook,omitempty"`
	Store            string           `json:"store,omitempty"`
	StoreError       string           `json:"store_error,omitempty"`
	Vars             []envVarStatus   `json:"vars"`
	StrayDotEnv      []string         `json:"stray_dotenv"`
	OrphanedKeys     []envOrphanedKey `json:"orphaned_keys,omitempty"`
	OrphanedKeysNote string           `json:"orphaned_keys_note,omitempty"`
}

type envSharedStatusItem struct {
	Key        string   `json:"key"`
	Status     string   `json:"status"`
	AllowHosts []string `json:"allow_hosts,omitempty"`
}

type envSharedStatusReport struct {
	Schema     int                   `json:"schema"`
	Namespace  string                `json:"namespace"`
	Store      string                `json:"store"`
	StoreError string                `json:"store_error,omitempty"`
	Keys       []envSharedStatusItem `json:"keys"`
}

func formatProfileSummaryMeta(p contract.Profile, store string) string {
	parts := make([]string, 0, 4)
	if p.IsFake() {
		parts = append(parts, "fake")
	} else {
		if p.IsProduction() {
			parts = append(parts, "production")
		}
		if p.IsProxyOnly() {
			parts = append(parts, "proxy-only")
		} else if !p.IsProxyEnabled() {
			parts = append(parts, "no-proxy")
		}
		if p.IsStrictEgress() {
			parts = append(parts, "strict-egress")
		}
		if store != "" {
			parts = append(parts, "store="+store)
		}
	}
	if p.Extends != "" {
		parts = append(parts, "extends="+p.Extends)
	}
	return strings.Join(parts, ", ")
}

func styleDelivery(s styler, delivery string) string {
	switch {
	case delivery == "-", delivery == "fake", delivery == "plain":
		return s.dim(delivery)
	case delivery == "injected":
		return s.warn(delivery)
	case strings.HasPrefix(delivery, "proxied"), strings.HasPrefix(delivery, "file "):
		return s.arg(delivery)
	default:
		return delivery
	}
}

func styleStoredCell(s styler, text string) string {
	state := text
	if prefix, rest, ok := strings.Cut(text, "="); ok && (prefix == "default" || prefix == "stored") {
		state = rest
	}
	switch {
	case state == "set", state == "yes", state == "ready", strings.HasPrefix(state, "from "):
		return s.ok(text)
	case state == "missing":
		return s.warn(text)
	case state == "invalid":
		return s.err(text)
	case state == "unknown", state == "fake", state == "omitted":
		return s.dim(text)
	default:
		return text
	}
}

func formatOrphanedKeys(keys []envOrphanedKey) string {
	parts := make([]string, 0, len(keys))
	for _, item := range keys {
		parts = append(parts, fmt.Sprintf("%s (%s)", item.Key, item.Profile))
	}
	return strings.Join(parts, ", ")
}

func sharedStatusKeys(ctx context.Context, store secretstore.Store, configured, listed []string, listErr error) (allKeys []string, storedSet map[string]bool, declaredChecks map[string]bool, err error) {
	var declaredFound map[string]bool
	if store.Name() == "keychain" {
		found, getErr := keysPresentFromListing(ctx, store, sharedSecretProject, sharedSecretProfile, configured, listed, listErr)
		if getErr != nil {
			err = getErr
		} else {
			declaredFound = found
			declaredChecks = make(map[string]bool, len(configured))
			for _, key := range configured {
				declaredChecks[key] = true
			}
		}
	} else if listErr != nil {
		err = listErr
	}
	storedSet = make(map[string]bool, len(listed)+len(configured))
	allKeySet := make(map[string]bool, len(listed)+len(configured))
	for _, key := range listed {
		if declaredChecks[key] {
			continue
		}
		storedSet[key] = true
		allKeySet[key] = true
	}
	for key, present := range declaredFound {
		allKeySet[key] = true
		if present {
			storedSet[key] = true
		}
	}
	for _, key := range configured {
		allKeySet[key] = true
	}
	allKeys = make([]string, 0, len(allKeySet))
	for key := range allKeySet {
		allKeys = append(allKeys, key)
	}
	slices.Sort(allKeys)
	return allKeys, storedSet, declaredChecks, err
}

func envStatusSharedCommand(out, diagnostics io.Writer, stdin *os.File, o *envStatusOptions, f *flag.FlagSet, getenv func(string) string) int {
	cfg, code := resolveValidatedConfig(o.dir, o.configPath, flagSet(f, "config"), "status", diagnostics, getenv)
	if code != 0 {
		return code
	}
	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	storeName := resolveStoreName(o.store, "", cfg)
	if code := validateSecretStoreName(storeName, diagnostics); code != 0 {
		return code
	}
	var (
		storeError         string
		listingUnavailable bool
		listed             []string
		storedSet          map[string]bool
		declaredChecks     map[string]bool
	)
	configured := make([]string, 0, len(cfg.Shared))
	for key := range cfg.Shared {
		configured = append(configured, key)
	}
	slices.Sort(configured)
	allKeys := append([]string(nil), configured...)
	store, openErr, missingVault, exitCode := openStatusSecretStore(storeName, stateDir, cfg.Stores, stdin, diagnostics, getenv, !o.json)
	if exitCode != 0 {
		return exitCode
	}
	if openErr != "" {
		storeError = openErr
	} else if !missingVault && store != nil {
		defer closeSecretStore(store)
		var listErr error
		listed, listErr = store.List(context.Background(), sharedSecretProject, sharedSecretProfile)
		if listErr != nil {
			listingUnavailable = errors.Is(listErr, secretstore.ErrListingUnavailable)
			storeError = formatStoreDetail(store.Name(), stateDir, listErr)
		}
		var presenceErr error
		allKeys, storedSet, declaredChecks, presenceErr = sharedStatusKeys(context.Background(), store, configured, listed, listErr)
		if presenceErr != nil && storeError == "" {
			storeError = formatStoreDetail(store.Name(), stateDir, presenceErr)
		}
	}

	items := make([]envSharedStatusItem, 0, len(allKeys))
	missingSharedCount := 0
	for _, key := range allKeys {
		_, allowHosts, _ := resolveSharedPolicy(cfg, key)
		status := "set"
		if !storedSet[key] {
			if declaredChecks[key] {
				status = "missing"
				missingSharedCount++
			} else if storeError != "" {
				status = "unknown"
			} else {
				status = "missing"
				missingSharedCount++
			}
		}
		items = append(items, envSharedStatusItem{
			Key:        key,
			Status:     status,
			AllowHosts: allowHosts,
		})
	}
	report := envSharedStatusReport{
		Schema:     1,
		Namespace:  sharedSecretProject + "/" + sharedSecretProfile,
		Store:      storeName,
		StoreError: storeError,
		Keys:       items,
	}
	if o.json {
		return encodeJSON(out, diagnostics, report)
	}
	s := styleFor(out, getenv)
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", s.bold("Namespace:"), report.Namespace)
	fmt.Fprintf(&b, "%s %s\n", s.bold("Store:"), report.Store)
	if storeError != "" {
		fmt.Fprintf(&b, "%s %s (%s)\n", s.bold("Store check:"), s.err("unavailable"), storeError)
	}
	storeSuffix := storeFlagSuffix(o.store)
	if len(items) == 0 {
		if storeError == "" {
			fmt.Fprintf(&b, "%s %s\n", s.bold("Shared secrets:"), s.dim("(none)"))
			fmt.Fprintf(&b, "%s store one with 'withhold set <KEY> --shared%s'.\n", s.bold("Next step:"), storeSuffix)
		} else if listingUnavailable {
			fmt.Fprintf(&b, "%s store one with 'withhold set <KEY> --shared%s'.\n", s.bold("Next step:"), storeSuffix)
		}
	} else {
		fmt.Fprintf(&b, "%s\n", s.header("Shared secrets:"))
		rows := make([][]styledCell, 0, len(items))
		for _, item := range items {
			delivery := formatDeliveryCell(item.AllowHosts, nil)
			rows = append(rows, []styledCell{
				cell(item.Key, s.cmd(item.Key)),
				cell(item.Status, styleStoredCell(s, item.Status)),
				cell(delivery, styleDelivery(s, delivery)),
			})
		}
		writeAlignedRows(&b, "  ", 2, rows)
		if missingSharedCount > 0 {
			fmt.Fprintf(&b, "%s store missing secrets with 'withhold set <KEY> --shared%s'.\n", s.bold("Next step:"), storeSuffix)
		}
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return 1
	}
	return 0
}

func statusCommand(out, diagnostics io.Writer, stdin *os.File, args []string, getenv func(string) string) int {
	var o envStatusOptions
	f := newEnvStatusFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return help(out, "status", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "status", err.Error())
	}
	if len(positional) > 1 {
		return commandUsageError(diagnostics, "status", "status accepts at most one variable name")
	}
	if len(positional) == 1 {
		return statusInspectVar(out, diagnostics, stdin, o, f, positional[0], getenv)
	}
	if o.shared {
		if o.profile != "" {
			return commandUsageError(diagnostics, "status", "--shared and --profile cannot be combined")
		}
		return envStatusSharedCommand(out, diagnostics, stdin, &o, f, getenv)
	}
	if flagSet(f, "config") || (getenv != nil && getenv("WITHHOLD_CONFIG") != "") {
		if _, code := resolveValidatedConfig(o.dir, o.configPath, flagSet(f, "config"), "status", diagnostics, getenv); code != 0 {
			return code
		}
	}
	path, c, code := findContract(diagnostics)
	if code != 0 {
		return code
	}
	var (
		profile      contract.Profile
		profileChain []string
		hasProfile   bool
	)
	if o.profile != "" {
		eff, code := resolveEffectiveProfile(c, o.profile, diagnostics)
		if code != 0 {
			return code
		}
		chain, err := c.ProfileChain(o.profile)
		if err != nil {
			writeError(diagnostics, err)
			return 2
		}
		profile = eff
		profileChain = chain
		hasProfile = true
	}
	baseReport := contract.BuildStatus(filepath.Dir(path), c, o.profile)
	if contractDir, err1 := filepath.Abs(filepath.Dir(path)); err1 == nil {
		if cwd, err2 := os.Getwd(); err2 == nil && filepath.Clean(cwd) != filepath.Clean(contractDir) {
			if cwdStray, strayErr := contract.FindStrayDotEnvFiles(cwd); strayErr == nil && len(cwdStray) > 0 {
				seen := make(map[string]bool, len(baseReport.StrayDotEnv))
				for _, name := range baseReport.StrayDotEnv {
					seen[name] = true
				}
				for _, name := range cwdStray {
					full := filepath.Join(cwd, name)
					entry := name
					if rel, relErr := filepath.Rel(contractDir, full); relErr == nil && !strings.HasPrefix(rel, "..") {
						entry = filepath.ToSlash(rel)
					}
					if !seen[entry] {
						seen[entry] = true
						baseReport.StrayDotEnv = append(baseReport.StrayDotEnv, entry)
					}
				}
				slices.Sort(baseReport.StrayDotEnv)
			}
		}
	}
	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}

	allVars := c.AllVars()
	declaredProject := make([]string, 0)
	declaredShared := make([]string, 0)
	declaredAny := make(map[string]bool, len(allVars))
	for _, name := range c.SortedVarNames() {
		declaredAny[name] = true
		v := allVars[name]
		if !v.Secret {
			continue
		}
		if v.Shared {
			declaredShared = append(declaredShared, name)
		} else {
			declaredProject = append(declaredProject, name)
		}
	}
	var (
		resolvedStoreName string
		storeError        string
		keysByProfile     map[string]map[string]bool
		sharedKeys        map[string]bool
		hasSharedVar      = len(declaredShared) > 0
		orphanedKeys      []envOrphanedKey
		orphanedKeysNote  string
	)

	if hasProfile && !profile.IsFake() {
		cfg, code := resolveValidatedConfig(o.dir, o.configPath, flagSet(f, "config"), "status", diagnostics, getenv)
		if code != 0 {
			return code
		}
		resolvedStoreName = resolveStoreName(o.store, profile.Store, cfg)
		if code := validateSecretStoreName(resolvedStoreName, diagnostics); code != 0 {
			return code
		}
		store, openErr, missingVault, exitCode := openStatusSecretStore(resolvedStoreName, stateDir, cfg.Stores, stdin, diagnostics, getenv, !o.json)
		if exitCode != 0 {
			return exitCode
		}
		if openErr != "" {
			storeError = openErr
		} else if !missingVault && store != nil {
			defer closeSecretStore(store)
			ctx := context.Background()
			keysByProfile = make(map[string]map[string]bool, len(profileChain))
			indexDerived := store.Name() == "keychain"
			orphanUnavailable := ""
			for _, prof := range profileChain {
				listed, listErr := store.List(ctx, c.Project, prof)
				if listErr != nil {
					if !indexDerived || !errors.Is(listErr, secretstore.ErrListingUnavailable) {
						storeError = formatStoreDetail(store.Name(), stateDir, listErr)
						break
					}
					orphanUnavailable = formatStoreDetail(store.Name(), stateDir, listErr)
				}
				found, err := keysPresentFromListing(ctx, store, c.Project, prof, declaredProject, listed, listErr)
				if err != nil {
					storeError = formatStoreDetail(store.Name(), stateDir, err)
					break
				}
				keysByProfile[prof] = found
				if listErr == nil {
					for _, key := range listed {
						if !declaredAny[key] {
							orphanedKeys = append(orphanedKeys, envOrphanedKey{Key: key, Profile: prof})
						}
					}
				}
			}
			if storeError == "" && hasSharedVar {
				sListed, sErr := store.List(ctx, sharedSecretProject, sharedSecretProfile)
				if sErr != nil && !(indexDerived && errors.Is(sErr, secretstore.ErrListingUnavailable)) {
					storeError = formatStoreDetail(store.Name(), stateDir, sErr)
				} else {
					found, err := keysPresentFromListing(ctx, store, sharedSecretProject, sharedSecretProfile, declaredShared, sListed, sErr)
					if err != nil {
						storeError = formatStoreDetail(store.Name(), stateDir, err)
					} else {
						sharedKeys = found
					}
				}
			}
			if storeError != "" {
				orphanedKeys = nil
				orphanedKeysNote = ""
			} else if orphanUnavailable != "" {
				orphanedKeysNote = orphanUnavailable
			} else if len(orphanedKeys) > 0 {
				slices.SortFunc(orphanedKeys, func(a, b envOrphanedKey) int {
					if cmp := strings.Compare(a.Profile, b.Profile); cmp != 0 {
						return cmp
					}
					return strings.Compare(a.Key, b.Key)
				})
				if indexDerived {
					orphanedKeysNote = "based on the keychain key list (keychain-index.json); may be incomplete — verify before removing"
				}
			}
		}
	}

	envVars := make([]envVarStatus, 0, len(baseReport.Vars))
	missingRequiredLive := 0
	missingRequiredPlain := 0
	for _, v := range baseReport.Vars {
		item := envVarStatus{VarStatus: v}
		if hasProfile {
			cv, _ := c.LookupVar(v.Name)
			if !cv.Secret {
				if profile.IsFake() {
					_, ok, fakeErr := c.ResolveFakeVar(v.Name, cv, o.profile)
					switch {
					case fakeErr != nil:
						item.Stored = "invalid"
					case ok:
						item.Stored = "ready"
					default:
						item.Stored = "missing"
						if cv.IsRequired() {
							missingRequiredPlain++
						}
					}
				} else if _, ok := c.DefaultForProfile(v.Name, cv, o.profile); ok {
					item.Stored = "ready"
				} else {
					item.Stored = "missing"
					if cv.IsRequired() {
						missingRequiredPlain++
					}
				}
			} else if profile.IsFake() || (profile.IsProxyOnly() && len(cv.AllowHosts) == 0) {
				_, ok, fakeErr := c.ResolveFakeVar(v.Name, cv, o.profile)
				switch {
				case fakeErr != nil:
					item.Stored = "invalid"
				case ok:
					item.Stored = "fake"
				case !cv.IsRequired():
					item.Stored = "omitted"
				default:
					item.Stored = "missing"
				}
			} else if storeError != "" {
				item.Stored = "unknown"
			} else {
				if cv.Shared {
					if sharedKeys[v.Name] {
						item.Stored = "yes"
					} else {
						item.Stored = "missing"
						if cv.IsRequired() {
							missingRequiredLive++
						}
					}
				} else {
					foundFrom := ""
					for idx, prof := range profileChain {
						if keysByProfile[prof][v.Name] {
							if idx == 0 {
								foundFrom = "yes"
							} else {
								foundFrom = "from " + prof
							}
							break
						}
					}
					if foundFrom != "" {
						item.Stored = foundFrom
					} else {
						item.Stored = "missing"
						if cv.IsRequired() {
							missingRequiredLive++
						}
					}
				}
			}
		}
		envVars = append(envVars, item)
	}

	repoDir := filepath.Dir(path)
	var (
		trustState      string
		trustError      string
		trustApprovedAt string
		trustChanges    []trust.Change
	)
	if snap, fp, fpErr := snapshotAndFingerprint(c); fpErr != nil {
		trustState = "error"
		trustError = fpErr.Error()
	} else if trustStore, loadErr := trust.Load(filepath.Join(stateDir, "trust.json")); loadErr != nil {
		trustState = "error"
		trustError = loadErr.Error()
	} else if status, checkErr := trustStore.CheckWithSnapshot(repoDir, c.Project, fp, snap); checkErr != nil {
		trustState = "error"
		trustError = checkErr.Error()
	} else {
		trustState = string(status.State)
		trustApprovedAt = status.ApprovedAt
		trustChanges = status.Changes
	}

	var gitHookState, gitHookError string
	if hookStatus, hookErr := hooks.StatusGitPreCommit(context.Background(), repoDir); hookErr != nil {
		if hookErr.Error() == "not a git repository" {
			gitHookState = "not_git"
		} else {
			gitHookState = "error"
			gitHookError = hookErr.Error()
		}
	} else if hookStatus.Installed {
		gitHookState = "installed"
	} else {
		gitHookState = "not_installed"
	}

	report := envStatusReport{
		Schema:           1,
		Project:          baseReport.Project,
		Profile:          baseReport.Profile,
		Profiles:         baseReport.Profiles,
		Trust:            trustState,
		TrustError:       trustError,
		TrustChanges:     trustChanges,
		GitHook:          gitHookState,
		Store:            resolvedStoreName,
		StoreError:       storeError,
		Vars:             envVars,
		StrayDotEnv:      baseReport.StrayDotEnv,
		OrphanedKeys:     orphanedKeys,
		OrphanedKeysNote: orphanedKeysNote,
	}
	if o.json {
		return encodeJSONWith(out, diagnostics, report, true, "withhold: cannot write status report", 1)
	}
	s := styleFor(out, getenv)
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", s.bold("Project:"), report.Project)
	fmt.Fprintf(&b, "%s %s\n", s.bold("Config:"), path)
	switch trustState {
	case string(trust.StateTrusted):
		fmt.Fprintf(&b, "%s %s\n", s.bold("Trust:"), s.ok("trusted"))
	case string(trust.StateChanged):
		fmt.Fprintf(&b, "%s %s (withhold.toml edited since approval; run 'withhold trust' to re-approve)\n", s.bold("Trust:"), s.warn("changed"))
		if len(trustChanges) > 0 {
			writeTrustChanges(&b, s, trustApprovedAt, trustChanges)
		}
	case string(trust.StateUntrusted):
		fmt.Fprintf(&b, "%s %s (run 'withhold trust' before live runs)\n", s.bold("Trust:"), s.warn("untrusted"))
	default:
		if trustError != "" {
			fmt.Fprintf(&b, "%s %s (%s)\n", s.bold("Trust:"), s.err("unavailable"), trustError)
		}
	}
	switch gitHookState {
	case "installed":
		fmt.Fprintf(&b, "%s %s\n", s.bold("Git hook:"), s.ok("installed"))
	case "not_installed":
		fmt.Fprintf(&b, "%s %s (run 'withhold hook install')\n", s.bold("Git hook:"), s.warn("not installed"))
	case "not_git":
		fmt.Fprintf(&b, "%s %s\n", s.bold("Git hook:"), s.dim("not a git repository"))
	default:
		if gitHookError != "" {
			fmt.Fprintf(&b, "%s %s (%s)\n", s.bold("Git hook:"), s.err("unavailable"), gitHookError)
		}
	}
	if report.Profile != "" {
		store := resolvedStoreName
		if store == "" {
			store = profile.Store
		}
		if store == "" && !profile.IsFake() {
			store = "default"
		}
		fmt.Fprintf(&b, "%s %s (%s)\n", s.bold("Profile:"), s.cmd(report.Profile), formatProfileSummaryMeta(profile, store))
	} else {
		fmt.Fprintf(&b, "%s\n", s.header("Profiles:"))
		for _, name := range report.Profiles {
			p, err := c.EffectiveProfile(name)
			if err != nil {
				p = c.Profiles[name]
			}
			store := p.Store
			if store == "" && !p.IsFake() {
				store = "default"
			}
			fmt.Fprintf(&b, "  %s (%s)\n", s.cmd(name), formatProfileSummaryMeta(p, store))
		}
	}
	if storeError != "" {
		fmt.Fprintf(&b, "%s %s (%s)\n", s.bold("Store check:"), s.err("unavailable"), storeError)
	}
	fmt.Fprintf(&b, "%s\n", s.header("Variables:"))
	if len(report.Vars) == 0 {
		fmt.Fprintf(&b, "  %s\n", s.dim("(none)"))
	} else {
		var profilePtr *contract.Profile
		if hasProfile {
			profilePtr = &profile
		}
		rows := make([][]styledCell, 0, len(report.Vars))
		for _, v := range report.Vars {
			secret := "plain"
			styledSecret := s.dim(secret)
			if v.Secret {
				secret = "secret"
				if v.Shared {
					secret = "secret(shared)"
				}
				styledSecret = s.bold(secret)
			}
			required := "optional"
			styledRequired := s.dim(required)
			if v.Required {
				required = "required"
				styledRequired = required
			}
			kind := v.Type
			if kind == "" {
				kind = "string"
			}
			fakeVal := "no"
			if v.HasFake {
				fakeVal = "yes"
			}
			fakeCell := "fake=" + fakeVal
			deliveryCell := "-"
			if v.Secret {
				deliveryCell = formatDeliveryCell(v.AllowHosts, profilePtr)
			}
			row := []styledCell{
				cell(v.Name, s.cmd(v.Name)),
				cell(secret, styledSecret),
				cell(required, styledRequired),
				plainCell(kind),
				cell(fakeCell, s.dim(fakeCell)),
				cell(deliveryCell, styleDelivery(s, deliveryCell)),
			}
			if v.Stored != "" {
				var storedText string
				if !v.Secret {
					switch v.Stored {
					case "ready":
						storedText = "default=set"
					case "missing":
						storedText = "default=missing"
					default:
						storedText = "default=" + v.Stored
					}
				} else {
					storedText = "stored=" + v.Stored
				}
				row = append(row, cell(storedText, styleStoredCell(s, storedText)))
			}
			if v.Description != "" {
				row = append(row, plainCell(v.Description))
			}
			rows = append(rows, row)
		}
		writeAlignedRows(&b, "  ", 2, rows)
	}
	if len(report.OrphanedKeys) > 0 {
		label := "Orphaned stored keys:"
		if resolvedStoreName == "keychain" {
			label = "Possibly orphaned stored keys (from the keychain key list; verify before removing):"
		}
		fmt.Fprintf(&b, "%s %s\n", s.warn(label), formatOrphanedKeys(report.OrphanedKeys))
	} else if report.OrphanedKeysNote != "" {
		fmt.Fprintf(&b, "%s %s (%s)\n", s.bold("Orphaned stored keys:"), s.warn("unavailable"), report.OrphanedKeysNote)
	}
	if !hasProfile {
		hasAnySecret := false
		for _, v := range report.Vars {
			if v.Secret {
				hasAnySecret = true
				break
			}
		}
		if hasAnySecret {
			suggestedProfile := c.EffectiveDefaultProfile()
			if eff, err := c.EffectiveProfile(suggestedProfile); err != nil || eff.IsFake() {
				if inferred, inferErr := defaultSetupProfile(c); inferErr == nil {
					suggestedProfile = inferred
				} else {
					suggestedProfile = "dev"
				}
			}
			fmt.Fprintf(&b, "%s not checked offline (run 'withhold status -p %s%s' to check stored secrets).\n", s.bold("Store presence:"), suggestedProfile, storeFlagSuffix(o.store))
		}
	}
	if len(report.StrayDotEnv) != 0 {
		fmt.Fprintf(&b, "%s stray dotenv files may contain plaintext secrets: %s\n", s.warn("Warning:"), strings.Join(report.StrayDotEnv, ", "))
		b.WriteString("Import needed values into a secret store and remove these files.\n")
	}
	nextSteps := make([]string, 0, 2)
	storeSuffix := storeFlagSuffix(o.store)
	if len(report.OrphanedKeys) > 0 {
		nextSteps = append(nextSteps, fmt.Sprintf("Remove unused keys with 'withhold unset <KEY> -p <profile>%s'.", storeSuffix))
	}
	if missingRequiredLive > 0 {
		nextSteps = append(nextSteps, fmt.Sprintf("Run 'withhold setup --profile %s%s' to configure missing secrets.", o.profile, storeSuffix))
	} else if missingRequiredPlain > 0 {
		nextSteps = append(nextSteps, fmt.Sprintf("Add defaults in withhold.toml for missing required plain variables in profile %q.", o.profile))
	}
	if len(nextSteps) == 1 {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Next step:"), nextSteps[0])
	} else if len(nextSteps) > 1 {
		fmt.Fprintf(&b, "%s\n", s.bold("Next steps:"))
		for _, step := range nextSteps {
			fmt.Fprintf(&b, "  %s\n", step)
		}
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return 1
	}
	return 0
}
