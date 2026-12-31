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
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/secretstore"
)

func envSetupFromStore(out, diagnostics io.Writer, stdin *os.File, o envSetupOptions, f *flag.FlagSet, getenv func(string) string) int {
	if code := validateSecretStoreName(o.fromStore, diagnostics); code != 0 {
		return code
	}
	cfg, code := resolveValidatedConfig(o.dir, o.configPath, flagSet(f, "config"), "setup", diagnostics, getenv)
	if code != 0 {
		return code
	}
	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	if o.shared {
		return envSetupFromStoreShared(out, diagnostics, stdin, o, cfg, stateDir, getenv)
	}
	return envSetupFromStoreProject(out, diagnostics, stdin, o, cfg, stateDir, getenv)
}

func envSetupFromStoreShared(out, diagnostics io.Writer, stdin *os.File, o envSetupOptions, cfg config.Config, stateDir string, getenv func(string) string) int {
	destStoreName := resolveStoreName(o.store, "", cfg)
	if code := validateSecretStoreName(destStoreName, diagnostics); code != 0 {
		return code
	}
	if destStoreName == o.fromStore {
		fmt.Fprintf(diagnostics, "withhold: source and destination stores are both %q; pass --store <other> or update [stores].default in config.toml\n", o.fromStore)
		return 2
	}

	// Open and list source BEFORE opening/creating destination so a locked or
	// unavailable source never prompts to create a brand-new vault.enc.
	if o.fromStore == "vault" && vaultFileMissing(stateDir) {
		fmt.Fprintf(diagnostics, "withhold: source vault file %s does not exist; nothing to copy\n", filepath.Join(stateDir, "vault.enc"))
		return 2
	}
	srcRaw, code := openSecretStore(o.fromStore, stateDir, cfg.Stores, stdin, diagnostics, getenv, false)
	if code != 0 {
		return code
	}
	defer closeSecretStore(srcRaw)
	srcCache := secretstore.NewReadCache(srcRaw)
	defer srcCache.Clear()

	ctx := context.Background()
	srcKeys, err := srcCache.List(ctx, sharedSecretProject, sharedSecretProfile)
	if err != nil {
		if errors.Is(err, secretstore.ErrListingUnavailable) {
			fmt.Fprintf(diagnostics, "withhold: cannot copy shared secrets because no keychain key list was found (%s) — store secrets first, restore it, or use another source store\n", filepath.Join(stateDir, keychainIndexFilename))
			return 2
		}
		fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(srcRaw.Name(), stateDir, "list shared secrets", err))
		return storeErrExitCode(err)
	}
	slices.Sort(srcKeys)

	destStore, code := openSecretStore(destStoreName, stateDir, cfg.Stores, stdin, diagnostics, getenv, true)
	if code != 0 {
		return code
	}
	defer closeSecretStore(destStore)
	destExisting, err := keysPresent(ctx, destStore, sharedSecretProject, sharedSecretProfile, srcKeys)
	if err != nil {
		fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(destStore.Name(), stateDir, "list shared secrets", err))
		return storeErrExitCode(err)
	}

	type pendingSharedCopy struct {
		key string
		val string
	}
	var pending []pendingSharedCopy
	skipped := 0
	for _, key := range srcKeys {
		if destExisting[key] && !o.all {
			skipped++
			continue
		}
		ref := secretstore.Ref{Project: sharedSecretProject, Profile: sharedSecretProfile, Key: key}
		val, getErr := srcCache.Get(ctx, ref)
		if getErr != nil {
			if errors.Is(getErr, secretstore.ErrNotFound) {
				continue
			}
			fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(srcRaw.Name(), stateDir, fmt.Sprintf("read shared secret %q", key), getErr))
			return storeErrExitCode(getErr)
		}
		if strings.IndexByte(val, 0) >= 0 {
			fmt.Fprintf(diagnostics, "withhold: shared secret %q contains a NUL (0x00) byte and cannot be copied as a shared environment value\n", key)
			return 2
		}
		pending = append(pending, pendingSharedCopy{key: key, val: val})
	}

	copied := 0
	if len(pending) > 0 {
		batch := make(map[string]string, len(pending))
		for _, p := range pending {
			batch[p.key] = p.val
		}
		if setErr := secretstore.SetProfile(ctx, destStore, sharedSecretProject, sharedSecretProfile, batch); setErr != nil {
			fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(destStore.Name(), stateDir, "store shared secrets", setErr))
			return storeErrExitCode(setErr)
		}
		for _, p := range pending {
			hygiene := inspectSecretValue(p.key, "string", p.val)
			writeSecretHygieneWarnings(diagnostics, p.key, hygiene.Warnings)
		}
		copied = len(pending)
	}

	fmt.Fprintf(out, "Copied %d shared secret(s) from %s to %s (%d skipped already set).\n", copied, srcRaw.Name(), destStore.Name(), skipped)
	return 0
}

type fromStoreProfileScope struct {
	name      string
	profile   contract.Profile
	chain     []string
	destStore string
	isProxyCh bool
}

type fromStorePlan struct {
	contractPath           string
	contract               *contract.Contract
	allVars                map[string]contract.Var
	sortedNames            []string
	scopes                 []fromStoreProfileScope
	skippedSameStore       []string
	skippedSharedSameStore bool
	sharedDestStore        string
	includeShared          bool
	singleProfileTarget    string
	singleProfileDestStore string
	singleProfileEff       contract.Profile
}

func resolveFromStorePlan(diagnostics io.Writer, o envSetupOptions, cfg config.Config) (*fromStorePlan, int) {
	contractPath, c, code := findContract(diagnostics)
	if code != 0 {
		return nil, code
	}
	plan := &fromStorePlan{
		contractPath: contractPath,
		contract:     c,
		allVars:      c.AllVars(),
		sortedNames:  c.SortedVarNames(),
	}
	hasDeclaredShared := false
	for _, name := range plan.sortedNames {
		if v := plan.allVars[name]; v.Secret && v.Shared {
			hasDeclaredShared = true
			break
		}
	}

	if o.allProfiles {
		hasExplicitLive := c.HasExplicitLiveProfiles()
		extended := extendedProfiles(c)
		defaultProfile := c.EffectiveDefaultProfile()
		for _, name := range availableProfiles(c) {
			if hasExplicitLive && c.IsImplicitProfile(name) && !extended[name] && name != defaultProfile {
				continue
			}
			eff, code := resolveEffectiveProfile(c, name, diagnostics)
			if code != 0 {
				return nil, code
			}
			if eff.IsFake() {
				continue
			}
			chain, err := c.ProfileChain(name)
			if err != nil {
				writeError(diagnostics, err)
				return nil, 2
			}
			isProxyChild := false
			if raw, ok := c.Profiles[name]; ok && eff.IsProxyOnly() && raw.Extends != "" && raw.Store == "" {
				isProxyChild = true
			}
			destName := resolveStoreName(o.store, eff.Store, cfg)
			if code := validateSecretStoreName(destName, diagnostics); code != 0 {
				return nil, code
			}
			if destName == o.fromStore {
				if !isProxyChild {
					plan.skippedSameStore = append(plan.skippedSameStore, name)
				}
				continue
			}
			plan.scopes = append(plan.scopes, fromStoreProfileScope{
				name:      name,
				profile:   eff,
				chain:     chain,
				destStore: destName,
				isProxyCh: isProxyChild,
			})
		}
		if hasDeclaredShared {
			sDest := resolveStoreName(o.store, "", cfg)
			if code := validateSecretStoreName(sDest, diagnostics); code != 0 {
				return nil, code
			}
			if sDest != o.fromStore {
				plan.includeShared = true
				plan.sharedDestStore = sDest
			} else {
				plan.skippedSharedSameStore = true
			}
		}
		if len(plan.scopes) == 0 && !plan.includeShared {
			fmt.Fprintf(diagnostics, "withhold: no target profile has a destination store different from %q; pass --store <other> or update store settings in withhold.toml/config.toml\n", o.fromStore)
			return nil, 2
		}
	} else {
		if o.profile == "" {
			inferred, inferErr := defaultSetupProfile(c)
			if inferErr != nil {
				return nil, commandUsageError(diagnostics, "setup", inferErr.Error())
			}
			o.profile = inferred
			fmt.Fprintf(diagnostics, "Using profile %q.\n", o.profile)
		}
		eff, code := resolveEffectiveProfile(c, o.profile, diagnostics)
		if code != 0 {
			return nil, code
		}
		if eff.IsFake() {
			fmt.Fprintf(diagnostics, "withhold: profile %q uses fake values and does not require stored secrets\n", o.profile)
			return nil, 2
		}
		chain, err := c.ProfileChain(o.profile)
		if err != nil {
			writeError(diagnostics, err)
			return nil, 2
		}
		destName := resolveStoreName(o.store, eff.Store, cfg)
		if code := validateSecretStoreName(destName, diagnostics); code != 0 {
			return nil, code
		}
		if destName == o.fromStore {
			fmt.Fprintf(diagnostics, "withhold: source and destination stores are both %q for profile %q; pass --store <other> or update store settings in withhold.toml/config.toml\n", o.fromStore, o.profile)
			return nil, 2
		}
		plan.singleProfileTarget = o.profile
		plan.singleProfileDestStore = destName
		plan.singleProfileEff = eff
		plan.scopes = append(plan.scopes, fromStoreProfileScope{
			name:      o.profile,
			profile:   eff,
			chain:     chain,
			destStore: destName,
		})
		for _, name := range plan.sortedNames {
			v := plan.allVars[name]
			if v.Secret && v.Shared && !(eff.IsProxyOnly() && len(v.AllowHosts) == 0) {
				plan.includeShared = true
				plan.sharedDestStore = destName
				break
			}
		}
	}
	return plan, 0
}

type missingRequiredSecret struct {
	key, profile, store string
	shared              bool
}

type fromStoreProjectRun struct {
	out, diagnostics io.Writer
	stdin            *os.File
	o                envSetupOptions
	cfg              config.Config
	stateDir         string
	getenv           func(string) string
	plan             *fromStorePlan
	ctx              context.Context
	srcRaw           secretstore.Store
	srcCache         *secretstore.ReadCache

	srcKeysByProfile map[string]map[string]bool
	activeScopes     []fromStoreProfileScope
	srcSharedSet     map[string]bool
	destStores       map[string]secretstore.Store

	copiedCount            int
	skippedExisting        int
	missingRequired        []missingRequiredSecret
	validationFailed       int
	storeFailed            int
	storeUnavailableFailed int
	brokenDestStores       map[string]bool
}

func envSetupFromStoreProject(out, diagnostics io.Writer, stdin *os.File, o envSetupOptions, cfg config.Config, stateDir string, getenv func(string) string) int {
	plan, code := resolveFromStorePlan(diagnostics, o, cfg)
	if code != 0 {
		return code
	}
	if o.trust {
		if code := refuseContractExplicitTrustIfChanged(plan.contractPath, plan.contract, stateDir, diagnostics, getenv); code != 0 {
			return code
		}
	}

	// Step 1: Open the source store BEFORE opening/creating any destination
	// store so a locked/unavailable source never triggers vault creation.
	if o.fromStore == "vault" && vaultFileMissing(stateDir) {
		fmt.Fprintf(diagnostics, "withhold: source vault file %s does not exist; nothing to copy\n", filepath.Join(stateDir, "vault.enc"))
		return 2
	}
	srcRaw, code := openSecretStore(o.fromStore, stateDir, cfg.Stores, stdin, diagnostics, getenv, false)
	if code != 0 {
		return code
	}
	defer closeSecretStore(srcRaw)
	srcCache := secretstore.NewReadCache(srcRaw)
	defer srcCache.Clear()

	run := &fromStoreProjectRun{
		out:              out,
		diagnostics:      diagnostics,
		stdin:            stdin,
		o:                o,
		cfg:              cfg,
		stateDir:         stateDir,
		getenv:           getenv,
		plan:             plan,
		ctx:              context.Background(),
		srcRaw:           srcRaw,
		srcCache:         srcCache,
		brokenDestStores: make(map[string]bool),
	}

	// Step 2: List source scopes and plan copies, preserving extends ownership.
	if code := run.listSource(); code != 0 {
		return code
	}

	// Step 3: Open each distinct destination store once and copy in memory.
	defer run.closeDestinations()
	if code := run.openDestinations(); code != 0 {
		return code
	}
	if code := run.copyProfiles(); code != 0 {
		return code
	}
	if code := run.copyShared(); code != 0 {
		return code
	}

	// Step 4: Render the report and optionally approve trust.
	return run.report()
}

func (r *fromStoreProjectRun) closeDestinations() {
	for _, st := range r.destStores {
		closeSecretStore(st)
	}
}

func (r *fromStoreProjectRun) declaredSecretKeys() (projectKeys, sharedKeys []string) {
	for _, name := range r.plan.sortedNames {
		v := r.plan.allVars[name]
		if !v.Secret {
			continue
		}
		if v.Shared {
			sharedKeys = append(sharedKeys, name)
		} else {
			projectKeys = append(projectKeys, name)
		}
	}
	return projectKeys, sharedKeys
}

func (r *fromStoreProjectRun) listSource() int {
	project := r.plan.contract.Project
	projectKeys, sharedKeys := r.declaredSecretKeys()
	r.srcKeysByProfile = make(map[string]map[string]bool)
	listSrcProfile := func(prof string) (map[string]bool, error) {
		if set, ok := r.srcKeysByProfile[prof]; ok {
			return set, nil
		}
		set, err := keysPresent(r.ctx, r.srcCache, project, prof, projectKeys)
		if err != nil {
			return nil, err
		}
		r.srcKeysByProfile[prof] = set
		return set, nil
	}

	r.activeScopes = make([]fromStoreProfileScope, 0, len(r.plan.scopes))
	for _, sc := range r.plan.scopes {
		directSet, err := listSrcProfile(sc.name)
		if err != nil {
			fmt.Fprintf(r.diagnostics, "withhold: %s\n", formatStoreError(r.srcRaw.Name(), r.stateDir, fmt.Sprintf("list secrets for %s/%s", project, sc.name), err))
			return storeErrExitCode(err)
		}
		// Under --all-profiles, skip proxy_only child profiles that have no direct
		// secrets of their own (they inherit from their parent profile).
		if r.o.allProfiles && sc.isProxyCh && len(directSet) == 0 {
			continue
		}
		// Also resolve ancestor profiles in source so missing-in-source accounting
		// recognizes inherited secrets cleanly.
		for _, anc := range sc.chain[1:] {
			if _, err := listSrcProfile(anc); err != nil {
				fmt.Fprintf(r.diagnostics, "withhold: %s\n", formatStoreError(r.srcRaw.Name(), r.stateDir, fmt.Sprintf("list secrets for %s/%s", project, anc), err))
				return storeErrExitCode(err)
			}
		}
		r.activeScopes = append(r.activeScopes, sc)
	}

	if r.plan.includeShared {
		found, err := keysPresent(r.ctx, r.srcCache, sharedSecretProject, sharedSecretProfile, sharedKeys)
		if err != nil {
			fmt.Fprintf(r.diagnostics, "withhold: %s\n", formatStoreError(r.srcRaw.Name(), r.stateDir, "list shared secrets", err))
			return storeErrExitCode(err)
		}
		r.srcSharedSet = found
	}
	return 0
}

func (r *fromStoreProjectRun) openDestinations() int {
	r.destStores = make(map[string]secretstore.Store)
	openDest := func(name string) (secretstore.Store, int) {
		if st, ok := r.destStores[name]; ok {
			return st, 0
		}
		st, code := openSecretStore(name, r.stateDir, r.cfg.Stores, r.stdin, r.diagnostics, r.getenv, true)
		if code != 0 {
			return nil, code
		}
		r.destStores[name] = st
		return st, 0
	}
	for _, sc := range r.activeScopes {
		if _, code := openDest(sc.destStore); code != 0 {
			return code
		}
	}
	if r.plan.includeShared {
		if _, code := openDest(r.plan.sharedDestStore); code != 0 {
			return code
		}
	}
	return 0
}

func (r *fromStoreProjectRun) copyProfiles() int {
	project := r.plan.contract.Project
	projectKeys, _ := r.declaredSecretKeys()
	destKeysByProfile := make(map[string]map[string]bool, len(r.activeScopes))

	// Pass 1: copy direct keys for every active profile and record resulting
	// destination presence per profile.
	for _, sc := range r.activeScopes {
		if r.brokenDestStores[sc.destStore] {
			continue
		}
		destStore := r.destStores[sc.destStore]
		destExisting, err := keysPresent(r.ctx, destStore, project, sc.name, projectKeys)
		if err != nil {
			fmt.Fprintf(r.diagnostics, "withhold: %s\n", formatStoreError(destStore.Name(), r.stateDir, fmt.Sprintf("list secrets for %s/%s", project, sc.name), err))
			if r.copiedCount > 0 {
				fmt.Fprintf(r.diagnostics, "withhold: copied %d secret(s) before failure\n", r.copiedCount)
			}
			return storeErrExitCode(err)
		}
		destKeysByProfile[sc.name] = destExisting
		srcDirect := r.srcKeysByProfile[sc.name]

		type pendingCopy struct {
			key     string
			varType string
			rawVal  string
		}
		var pending []pendingCopy

		for _, key := range r.plan.sortedNames {
			v := r.plan.allVars[key]
			if !v.Secret || v.Shared {
				continue
			}
			if sc.profile.IsProxyOnly() && len(v.AllowHosts) == 0 {
				continue
			}
			if !srcDirect[key] {
				continue
			}
			if destExisting[key] && !r.o.all {
				r.skippedExisting++
				continue
			}

			ref := secretstore.Ref{Project: project, Profile: sc.name, Key: key}
			rawVal, getErr := r.srcCache.Get(r.ctx, ref)
			if getErr != nil {
				if errors.Is(getErr, secretstore.ErrNotFound) {
					continue
				}
				fmt.Fprintf(r.diagnostics, "withhold: %s\n", formatStoreError(r.srcRaw.Name(), r.stateDir, fmt.Sprintf("read secret %q for %s/%s", key, project, sc.name), getErr))
				if storeErrExitCode(getErr) == 2 {
					r.storeUnavailableFailed++
				} else {
					r.storeFailed++
				}
				continue
			}

			if err := validateFromStoreSecret(r.diagnostics, key, sc.name, sc.profile, v, rawVal); err != nil {
				writeError(r.diagnostics, err)
				r.validationFailed++
				continue
			}
			pending = append(pending, pendingCopy{key: key, varType: v.Type, rawVal: rawVal})
		}

		if len(pending) > 0 {
			batch := make(map[string]string, len(pending))
			for _, p := range pending {
				batch[p.key] = p.rawVal
			}
			if setErr := secretstore.SetProfile(r.ctx, destStore, project, sc.name, batch); setErr != nil {
				fmt.Fprintf(r.diagnostics, "withhold: %s\n", formatStoreError(destStore.Name(), r.stateDir, fmt.Sprintf("store secrets for %s/%s", project, sc.name), setErr))
				if storeErrExitCode(setErr) == 2 {
					r.storeUnavailableFailed += len(pending)
					r.brokenDestStores[sc.destStore] = true
				} else {
					r.storeFailed += len(pending)
				}
				continue
			}
			for _, p := range pending {
				destExisting[p.key] = true
				hygiene := inspectSecretValue(p.key, p.varType, p.rawVal)
				writeSecretHygieneWarnings(r.diagnostics, p.key, hygiene.Warnings)
			}
			r.copiedCount += len(pending)
		}
	}

	// Pass 2: verify required secrets across each active scope's destination
	// inheritance chain (checking destination ancestors, not just source).
	lookupDestProfile := func(prof string, fallbackStore string) (map[string]bool, int) {
		if existing, ok := destKeysByProfile[prof]; ok {
			return existing, 0
		}
		storeName := fallbackStore
		if eff, err := r.plan.contract.EffectiveProfile(prof); err == nil {
			storeName = resolveStoreName(r.o.store, eff.Store, r.cfg)
		}
		var st secretstore.Store
		if existingStore, ok := r.destStores[storeName]; ok {
			st = existingStore
		} else if storeName == r.o.fromStore {
			st = r.srcCache
		} else if storeName == "vault" && vaultFileMissing(r.stateDir) {
			destKeysByProfile[prof] = map[string]bool{}
			return destKeysByProfile[prof], 0
		} else {
			opened, code := openSecretStore(storeName, r.stateDir, r.cfg.Stores, r.stdin, r.diagnostics, r.getenv, false)
			if code != 0 {
				return nil, code
			}
			r.destStores[storeName] = opened
			st = opened
		}
		present, err := keysPresent(r.ctx, st, project, prof, projectKeys)
		if err != nil {
			fmt.Fprintf(r.diagnostics, "withhold: %s\n", formatStoreError(st.Name(), r.stateDir, fmt.Sprintf("list secrets for %s/%s", project, prof), err))
			return nil, storeErrExitCode(err)
		}
		destKeysByProfile[prof] = present
		return present, 0
	}

	for _, sc := range r.activeScopes {
		if r.brokenDestStores[sc.destStore] {
			continue
		}
		for _, key := range r.plan.sortedNames {
			v := r.plan.allVars[key]
			if !v.Secret || v.Shared || !v.IsRequired() {
				continue
			}
			if sc.profile.IsProxyOnly() && len(v.AllowHosts) == 0 {
				continue
			}
			satisfied := false
			for _, prof := range sc.chain {
				present, code := lookupDestProfile(prof, sc.destStore)
				if code != 0 {
					return code
				}
				if present[key] {
					satisfied = true
					break
				}
			}
			if !satisfied {
				r.missingRequired = append(r.missingRequired, missingRequiredSecret{key: key, profile: sc.name, store: sc.destStore})
			}
		}
	}
	return 0
}

func (r *fromStoreProjectRun) copyShared() int {
	plan := r.plan
	if !plan.includeShared || r.brokenDestStores[plan.sharedDestStore] {
		return 0
	}
	destStore := r.destStores[plan.sharedDestStore]
	_, sharedKeys := r.declaredSecretKeys()
	destExisting, err := keysPresent(r.ctx, destStore, sharedSecretProject, sharedSecretProfile, sharedKeys)
	if err != nil {
		fmt.Fprintf(r.diagnostics, "withhold: %s\n", formatStoreError(destStore.Name(), r.stateDir, "list shared secrets", err))
		if r.copiedCount > 0 {
			fmt.Fprintf(r.diagnostics, "withhold: copied %d secret(s) before failure\n", r.copiedCount)
		}
		return storeErrExitCode(err)
	}

	type pendingShared struct {
		key     string
		varType string
		rawVal  string
	}
	var sharedPending []pendingShared

	for _, key := range plan.sortedNames {
		v := plan.allVars[key]
		if !v.Secret || !v.Shared {
			continue
		}
		if !r.o.allProfiles && plan.singleProfileEff.IsProxyOnly() && len(v.AllowHosts) == 0 {
			continue
		}
		if !r.srcSharedSet[key] {
			if v.IsRequired() && !destExisting[key] {
				r.missingRequired = append(r.missingRequired, missingRequiredSecret{key: key, store: plan.sharedDestStore, shared: true})
			}
			continue
		}
		if destExisting[key] && !r.o.all {
			r.skippedExisting++
			continue
		}
		ref := secretstore.Ref{Project: sharedSecretProject, Profile: sharedSecretProfile, Key: key}
		rawVal, getErr := r.srcCache.Get(r.ctx, ref)
		if getErr != nil {
			if errors.Is(getErr, secretstore.ErrNotFound) {
				continue
			}
			fmt.Fprintf(r.diagnostics, "withhold: %s\n", formatStoreError(r.srcRaw.Name(), r.stateDir, fmt.Sprintf("read shared secret %q", key), getErr))
			if storeErrExitCode(getErr) == 2 {
				r.storeUnavailableFailed++
			} else {
				r.storeFailed++
			}
			continue
		}
		if v.Type == "file" {
			decoded, _, decErr := decodeFileSecret(rawVal)
			if decErr != nil {
				fmt.Fprintf(r.diagnostics, "withhold: shared file secret %q %v; refusing to copy\n", key, decErr)
				r.validationFailed++
				continue
			}
			zeroBytes(decoded)
		} else if strings.IndexByte(rawVal, 0) >= 0 {
			fmt.Fprintf(r.diagnostics, "withhold: shared secret %q contains a NUL (0x00) byte; shared secrets cannot hold binary data\n", key)
			r.validationFailed++
			continue
		}
		sharedPending = append(sharedPending, pendingShared{key: key, varType: v.Type, rawVal: rawVal})
	}

	if len(sharedPending) > 0 {
		batch := make(map[string]string, len(sharedPending))
		for _, p := range sharedPending {
			batch[p.key] = p.rawVal
		}
		if setErr := secretstore.SetProfile(r.ctx, destStore, sharedSecretProject, sharedSecretProfile, batch); setErr != nil {
			fmt.Fprintf(r.diagnostics, "withhold: %s\n", formatStoreError(destStore.Name(), r.stateDir, "store shared secrets", setErr))
			if storeErrExitCode(setErr) == 2 {
				r.storeUnavailableFailed += len(sharedPending)
			} else {
				r.storeFailed += len(sharedPending)
			}
		} else {
			for _, p := range sharedPending {
				hygiene := inspectSecretValue(p.key, p.varType, p.rawVal)
				writeSecretHygieneWarnings(r.diagnostics, p.key, hygiene.Warnings)
			}
			r.copiedCount += len(sharedPending)
		}
	}
	return 0
}

func (r *fromStoreProjectRun) report() int {
	plan := r.plan
	totalFailed := r.storeFailed + r.storeUnavailableFailed + r.validationFailed
	if totalFailed > 0 {
		if r.copiedCount > 0 {
			fmt.Fprintf(r.diagnostics, "withhold: copied %d secret(s) before %d failure(s)\n", r.copiedCount, totalFailed)
		}
		if r.storeUnavailableFailed > 0 {
			return 2
		}
		if r.storeFailed > 0 {
			return 1
		}
		return 2
	}

	if r.o.allProfiles {
		sort.Strings(plan.skippedSameStore)
		destStores := make(map[string]struct{})
		for _, sc := range r.activeScopes {
			if sc.destStore != "" {
				destStores[sc.destStore] = struct{}{}
			}
		}
		if plan.includeShared && plan.sharedDestStore != "" {
			destStores[plan.sharedDestStore] = struct{}{}
		}
		destSuffix := ""
		if len(destStores) == 1 {
			for ds := range destStores {
				destSuffix = " to " + ds
			}
		}
		fmt.Fprintf(r.out, "Copied %d secret(s) across %d profile(s) for %s from %s%s (%d skipped already set, %d missing in source).\n",
			r.copiedCount, len(r.activeScopes), plan.contract.Project, r.srcRaw.Name(), destSuffix, r.skippedExisting, len(r.missingRequired))
		if len(plan.skippedSameStore) > 0 {
			fmt.Fprintf(r.out, "Skipped profile(s) already targeting %s: %s.\n", r.srcRaw.Name(), strings.Join(plan.skippedSameStore, ", "))
		}
		if plan.skippedSharedSameStore {
			fmt.Fprintf(r.out, "Skipped shared secrets (_shared/default) already targeting %s.\n", r.srcRaw.Name())
		}
	} else {
		fmt.Fprintf(r.out, "Copied %d secret(s) for %s/%s from %s to %s (%d skipped already set, %d missing in source).\n",
			r.copiedCount, plan.contract.Project, plan.singleProfileTarget, r.srcRaw.Name(), plan.singleProfileDestStore, r.skippedExisting, len(r.missingRequired))
	}

	if r.o.trust {
		if _, trustCode := approveSetupTrust(plan.contractPath, plan.contract, r.stateDir, r.stdin, true, r.out, r.diagnostics, r.getenv); trustCode != 0 {
			return trustCode
		}
	}

	if len(r.missingRequired) > 0 {
		reportMissingRequiredSecrets(r.diagnostics, r.missingRequired, "are missing from both source and destination")
		return 1
	}
	return 0
}

func reportMissingRequiredSecrets(diagnostics io.Writer, missing []missingRequiredSecret, reason string) {
	if len(missing) == 0 {
		return
	}
	sort.Slice(missing, func(i, j int) bool {
		if missing[i].shared != missing[j].shared {
			return !missing[i].shared
		}
		if missing[i].profile != missing[j].profile {
			return missing[i].profile < missing[j].profile
		}
		return missing[i].key < missing[j].key
	})
	fmt.Fprintf(diagnostics, "withhold: %d required secret(s) %s:\n", len(missing), reason)
	for _, missing := range missing {
		if missing.shared {
			fmt.Fprintf(diagnostics, "  %s (shared): run 'withhold set %s --shared --store %s'\n", missing.key, missing.key, missing.store)
		} else {
			fmt.Fprintf(diagnostics, "  %s (%s): run 'withhold set %s -p %s --store %s'\n", missing.key, missing.profile, missing.key, missing.profile, missing.store)
		}
	}
}

func validateFromStoreSecret(diagnostics io.Writer, key, profileName string, profile contract.Profile, v contract.Var, rawVal string) error {
	if v.Type == "file" {
		decoded, isBinary, decErr := decodeFileSecret(rawVal)
		if decErr != nil {
			return fmt.Errorf("secret %q for profile %q %v; refusing to copy", key, profileName, decErr)
		}
		defer zeroBytes(decoded)
		if !isBinary {
			if err := checkLiveKeyForProfile(diagnostics, key, profileName, profile, v, string(decoded)); err != nil {
				return fmt.Errorf("%v; refusing to copy", err)
			}
		}
		return nil
	}
	return validateEnvSetSecretValue(diagnostics, key, profileName, profile, v, rawVal)
}
