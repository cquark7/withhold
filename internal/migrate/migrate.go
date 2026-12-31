// Package migrate imports plaintext dotenv files into a value-free contract
// and secret store, then hardens repository guardrails.
package migrate

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/hooks"
	"github.com/cquark7/withhold/internal/policy"
	"github.com/cquark7/withhold/internal/secretstore"
)

var (
	contractVarPattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	profilePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
)

// Options configures a migration.
type Options struct {
	Dir            string   // target project directory (default ".")
	Files          []string // optional explicit dotenv files; empty discovers stray .env* files
	Project        string   // optional project name override when creating withhold.toml
	Profile        string   // target profile to store secrets under (default "dev")
	DryRun         bool     // plan only: write no files and store no secrets
	Wipe           bool     // zero-overwrite and delete migrated dotenv files after success
	deferredWipe   bool     // internal: ExecuteAllProfiles will wipe files after all profiles succeed
	SkipHook       bool     // do not install Git pre-commit hook
	SuggestedFlags []string // optional CLI flags preserved in multi-env conflict guidance
	StoreName      string   // resolved secret store name
	StoreExplicit  bool     // true when --store was explicitly passed
	OpenStore      func(storeName string) (secretstore.Store, error)
}

// KeyReport is a value-free classification of one imported variable.
type KeyReport struct {
	Name         string   `json:"name"`
	SourceFile   string   `json:"source_file"`
	Secret       bool     `json:"secret"`
	Empty        bool     `json:"empty,omitempty"`
	Type         string   `json:"type,omitempty"`
	Stored       bool     `json:"stored"`
	LiveKey      bool     `json:"live_key,omitempty"`
	PublicPrefix bool     `json:"public_prefix,omitempty"`
	RuleIDs      []string `json:"rule_ids,omitempty"`
	AllowHosts   []string `json:"allow_hosts,omitempty"`
}

// ErrUsage marks invalid user inputs or multi-environment discovery conflicts
// that CLI callers should report with exit code 2.
var ErrUsage = errors.New("init usage error")

type usageError struct {
	msg string
	err error
}

func (e usageError) Error() string { return e.msg }
func (e usageError) Unwrap() error { return e.err }
func (e usageError) Is(target error) bool {
	return target == ErrUsage
}

func newUsageError(msg string) error {
	return usageError{msg: msg}
}

func wrapUsageError(msg string, err error) error {
	return usageError{msg: msg, err: err}
}

// Report is the value-free summary of a migration.
type Report struct {
	DryRun          bool              `json:"dry_run"`
	Project         string            `json:"project"`
	Profile         string            `json:"profile"`
	DefaultProfile  string            `json:"default_profile,omitempty"`
	Store           string            `json:"store,omitempty"`
	ContractPath    string            `json:"contract_path"`
	ContractCreated bool              `json:"contract_created"`
	ContractUpdated bool              `json:"contract_updated"`
	SourceFiles     []string          `json:"source_files"`
	RemovedFiles    []string          `json:"removed_files"`
	RemovePlanned   []string          `json:"remove_planned,omitempty"`
	Keys            []KeyReport       `json:"keys"`
	HookInstalled   bool              `json:"hook_installed"`
	HookPlanned     bool              `json:"hook_planned,omitempty"`
	HookPath        string            `json:"hook_path,omitempty"`
	SubdirHints     []string          `json:"subdir_hints,omitempty"`
	Warnings        []string          `json:"warnings"`
	unsafeWipe      map[string]string // source file display name -> reason --wipe must preserve it
}

// Wipeable reports whether every source file in the report can be safely
// removed with --wipe.
func (r Report) Wipeable() bool {
	return len(r.SourceFiles) > 0 && len(r.unsafeWipe) == 0
}

type sourceFile struct {
	path string
	name string
	base string
}

type mergedEntry struct {
	key    string
	value  string
	source string
}

type storeItem struct {
	key    string
	value  string
	shared bool
}

// MultiReport is the value-free summary of a multi-profile migration
// (--all-profiles).
type MultiReport struct {
	DryRun        bool     `json:"dry_run"`
	Project       string   `json:"project"`
	Store         string   `json:"store,omitempty"`
	ContractPath  string   `json:"contract_path"`
	Profiles      []Report `json:"profiles"`
	RemovedFiles  []string `json:"removed_files"`
	RemovePlanned []string `json:"remove_planned,omitempty"`
	SubdirHints   []string `json:"subdir_hints,omitempty"`
	Warnings      []string `json:"warnings"`
}

// Wipeable reports whether every imported profile's source files can be safely
// removed with --wipe.
func (m MultiReport) Wipeable() bool {
	if len(m.Profiles) == 0 {
		return false
	}
	for _, rep := range m.Profiles {
		if !rep.Wipeable() {
			return false
		}
	}
	return true
}

// ExecuteAllProfiles discovers all stray dotenv environment groups in opts.Dir,
// skips .env.test* with a warning (since built-in test uses fake = true), runs
// Execute for each environment in deterministic order (dev first, then other
// non-prod profiles sorted, then production profiles sorted) using a single
// shared store handle, and defers --wipe until every profile succeeds.
func ExecuteAllProfiles(ctx context.Context, opts Options, store secretstore.Store, det *detector.Detector) (MultiReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return MultiReport{}, err
	}
	absDir, err := resolveTargetDir(opts.Dir)
	if err != nil {
		return MultiReport{}, err
	}

	contractPath := filepath.Join(absDir, contract.Filename)
	project := opts.Project
	var existingContract *contract.Contract
	if existing, loadErr := contract.Load(contractPath); loadErr == nil {
		existingContract = existing
		project = existing.Project
	} else if project == "" {
		project = contract.DefaultProjectName(absDir)
	} else {
		project = contract.SanitizeProject(project)
	}

	multi := MultiReport{
		DryRun:       opts.DryRun,
		Project:      project,
		Store:        opts.StoreName,
		ContractPath: contractPath,
		Profiles:     make([]Report, 0),
		RemovedFiles: make([]string, 0),
		Warnings:     make([]string, 0),
	}

	names, err := contract.FindStrayDotEnvFiles(absDir)
	if err != nil {
		return multi, err
	}
	if len(names) == 0 {
		multi.Warnings = append(multi.Warnings, "no stray .env files found")
		multi.SubdirHints = contract.FindSubdirDotEnvFiles(absDir, 2)
		return multi, nil
	}

	byProfile := make(map[string][]string)
	for _, name := range names {
		prof := contract.InferDotEnvProfile(name)
		byProfile[prof] = append(byProfile[prof], name)
	}
	skippedFakeProfiles := make([]string, 0)
	for prof := range byProfile {
		if isFakeProfileInContract(existingContract, prof) {
			skippedFakeProfiles = append(skippedFakeProfiles, prof)
		}
	}
	sort.Strings(skippedFakeProfiles)
	for _, prof := range skippedFakeProfiles {
		files := append([]string(nil), byProfile[prof]...)
		sort.Strings(files)
		multi.Warnings = append(multi.Warnings, formatSkippedFakeDotEnvWarning(prof, files))
		delete(byProfile, prof)
	}
	if len(byProfile) == 0 {
		return multi, nil
	}

	orderedProfiles := orderMigrateProfiles(byProfile)
	for _, prof := range orderedProfiles {
		groupFiles := append([]string(nil), byProfile[prof]...)
		sort.Strings(groupFiles)
		for _, name := range groupFiles {
			if _, err := parseSourceFile(ctx, filepath.Join(absDir, name), name); err != nil {
				return multi, err
			}
		}
	}
	openedStores := make(map[string]secretstore.Store)
	if store != nil {
		openedStores[store.Name()] = store
	}
	var sharedOpen func(storeName string) (secretstore.Store, error)
	if opts.OpenStore != nil {
		sharedOpen = func(storeName string) (secretstore.Store, error) {
			if existing, ok := openedStores[storeName]; ok {
				return existing, nil
			}
			opened, openErr := opts.OpenStore(storeName)
			if openErr != nil {
				return nil, openErr
			}
			if opened != nil {
				openedStores[storeName] = opened
			}
			return opened, nil
		}
	}

	type wipeTarget struct {
		profileIdx int
		name       string
		path       string
	}
	toWipe := make([]wipeTarget, 0)

	for i, prof := range orderedProfiles {
		groupFiles := byProfile[prof]
		sort.Strings(groupFiles)
		stepOpts := opts
		stepOpts.Dir = absDir
		stepOpts.Profile = prof
		stepOpts.Files = groupFiles
		stepOpts.Wipe = false
		stepOpts.deferredWipe = opts.Wipe
		stepOpts.SkipHook = opts.SkipHook || i > 0
		stepOpts.OpenStore = sharedOpen

		rep, execErr := Execute(ctx, stepOpts, store, det)
		if execErr != nil {
			return multi, execErr
		}
		if multi.Project == "" {
			multi.Project = rep.Project
		}
		if rep.Store != "" {
			multi.Store = rep.Store
		}
		idx := len(multi.Profiles)
		multi.Profiles = append(multi.Profiles, rep)
		for _, f := range rep.SourceFiles {
			if _, skip := rep.unsafeWipe[f]; skip {
				continue
			}
			toWipe = append(toWipe, wipeTarget{
				profileIdx: idx,
				name:       f,
				path:       filepath.Join(absDir, f),
			})
		}
	}

	if opts.Wipe && opts.DryRun {
		planned := make(map[string]bool)
		for _, target := range toWipe {
			if !planned[target.path] {
				planned[target.path] = true
				multi.RemovePlanned = append(multi.RemovePlanned, target.name)
			}
		}
	}

	if opts.Wipe && !opts.DryRun {
		wiped := make(map[string]bool)
		for _, target := range toWipe {
			if err := ctx.Err(); err != nil {
				return multi, err
			}
			if !wiped[target.path] {
				if err := ZeroAndRemove(target.path); err != nil {
					return multi, fmt.Errorf("init: cannot remove source file %q", target.name)
				}
				if warning := GitIndexedFileWarning(ctx, target.path); warning != "" {
					multi.Warnings = append(multi.Warnings, warning)
				}
				wiped[target.path] = true
				multi.RemovedFiles = append(multi.RemovedFiles, target.name)
			}
			multi.Profiles[target.profileIdx].RemovedFiles = append(multi.Profiles[target.profileIdx].RemovedFiles, target.name)
		}
	}

	return multi, nil
}

func resolveTargetDir(dir string) (string, error) {
	if dir == "" {
		dir = "."
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("init: cannot resolve target directory: %w", err)
	}
	info, err := os.Stat(absDir)
	if err != nil {
		return "", fmt.Errorf("init: cannot access target directory: %w", err)
	}
	if !info.IsDir() {
		return "", errors.New("init: target path is not a directory")
	}
	return absDir, nil
}

func orderMigrateProfiles(byProfile map[string][]string) []string {
	var nonProd, prod []string
	hasDev := false
	for p := range byProfile {
		switch {
		case p == "dev":
			hasDev = true
		case contract.IsProductionName(p):
			prod = append(prod, p)
		default:
			nonProd = append(nonProd, p)
		}
	}
	sort.Strings(nonProd)
	sort.Strings(prod)
	out := make([]string, 0, len(byProfile))
	if hasDev {
		out = append(out, "dev")
	}
	out = append(out, nonProd...)
	out = append(out, prod...)
	return out
}

// Execute rescues plaintext values from dotenv files into store and a
// value-free withhold.toml. Secret values never appear in the returned report,
// warnings, contract, or errors.
func Execute(ctx context.Context, opts Options, store secretstore.Store, det *detector.Detector) (Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	if opts.Profile == "" {
		opts.Profile = "dev"
	}
	if !profilePattern.MatchString(opts.Profile) {
		return Report{}, newUsageError(fmt.Sprintf("init: profile %q must be a lowercase name containing letters, digits, '_', or '-'", opts.Profile))
	}
	absDir, err := resolveTargetDir(opts.Dir)
	if err != nil {
		return Report{}, err
	}

	run := &migrationRun{
		ctx:    ctx,
		opts:   opts,
		store:  store,
		det:    det,
		absDir: absDir,
	}
	if err := run.loadContract(); err != nil {
		return Report{}, err
	}
	if err := run.resolveStoreAndProfile(); err != nil {
		return Report{}, err
	}
	run.initReport()

	// Stage 1: discover and parse source files.
	if err := run.discoverAndParseSources(); err != nil {
		return run.report, err
	}
	if len(run.sources) == 0 {
		return run.report, nil
	}

	// Stage 2: classify entries, apply non-production live-key guidance, and
	// build the migration plan before rendering the contract.
	if err := run.classifyEntries(); err != nil {
		return run.report, err
	}
	run.applyProfilePlan()
	if err := run.finalizeContract(); err != nil {
		return run.report, err
	}

	if run.opts.DryRun {
		if err := run.planDryRunGuardrails(); err != nil {
			return run.report, err
		}
		return run.report, nil
	}

	// Stage 3: import secrets into the secret store.
	if err := run.importSecrets(); err != nil {
		return run.report, err
	}

	// Stage 4: write or merge withhold.toml and install repository hook.
	if err := run.writeContract(); err != nil {
		return run.report, err
	}
	if err := run.installGitHook(); err != nil {
		return run.report, err
	}

	// Stage 5: optional --wipe zero-overwrite cleanup and Git exposure warnings.
	if err := run.wipeSources(); err != nil {
		return run.report, err
	}
	run.warnKeptGitSources()
	return run.report, nil
}

type migrationRun struct {
	ctx    context.Context
	opts   Options
	store  secretstore.Store
	det    *detector.Detector
	absDir string

	contractPath  string
	c             *contract.Contract
	existing      bool
	contractDirty bool

	profileExists    bool
	storeName        string
	profileStore     string
	isDefaultProfile bool
	prodProfile      bool

	report Report

	sources      []sourceFile
	sourceParses map[string]DotEnvParseResult
	merged       map[string]mergedEntry

	toStore             []storeItem
	profileVarOverrides map[string]string
	profileVarDeletes   map[string]bool

	contractChanged bool
	rendered        []byte
}

func (r *migrationRun) loadContract() error {
	r.contractPath = filepath.Join(r.absDir, contract.Filename)
	if _, statErr := os.Lstat(r.contractPath); statErr == nil {
		loaded, err := contract.Load(r.contractPath)
		if err != nil {
			return err
		}
		r.existing = true
		r.c = loaded
		if r.c.Secrets == nil {
			r.c.Secrets = make(map[string]contract.Secret)
		}
		if r.c.PlainVars == nil {
			r.c.PlainVars = make(map[string]contract.PlainVar)
		}
		if r.c.Profiles == nil {
			r.c.Profiles = make(map[string]contract.Profile)
		}
		return nil
	} else if os.IsNotExist(statErr) {
		project := r.opts.Project
		if project == "" {
			project = contract.DefaultProjectName(r.absDir)
		} else {
			project = contract.SanitizeProject(project)
		}
		r.c = &contract.Contract{
			Schema:    1,
			Project:   project,
			Profiles:  make(map[string]contract.Profile),
			Secrets:   make(map[string]contract.Secret),
			PlainVars: make(map[string]contract.PlainVar),
		}
		r.c.EnsureBuiltInProfiles()
		return r.c.Validate()
	} else {
		return fmt.Errorf("init: cannot inspect %s: %w", contract.Filename, statErr)
	}
}

func (r *migrationRun) resolveStoreAndProfile() error {
	existingProfile, profileExists := r.c.Profiles[r.opts.Profile]
	var effectiveProfile contract.Profile
	if profileExists {
		var err error
		effectiveProfile, err = r.c.EffectiveProfile(r.opts.Profile)
		if err != nil {
			return err
		}
		if effectiveProfile.IsFake() {
			return newUsageError(fmt.Sprintf("init: profile %q uses fake values (fake = true) and never reads stored secrets; choose a live profile (for example -p dev) or set fake = false on [profiles.%s]", r.opts.Profile, r.opts.Profile))
		}
	}
	storeName := ""
	switch {
	case r.opts.StoreExplicit:
		storeName = r.opts.StoreName
	case r.existing && profileExists && effectiveProfile.Store != "":
		storeName = effectiveProfile.Store
	case r.opts.StoreName != "":
		storeName = r.opts.StoreName
	case r.store != nil:
		storeName = r.store.Name()
	default:
		storeName = "keychain"
	}
	if storeName == "" {
		storeName = "keychain"
	}
	profileStore := normalizeProfileStoreName(storeName)
	if profileExists {
		if !effectiveProfile.IsFake() && effectiveProfile.Store != profileStore {
			if r.opts.StoreExplicit || existingProfile.Store != "" {
				existingProfile.Store = profileStore
				r.c.Profiles[r.opts.Profile] = existingProfile
				r.contractDirty = true
			}
		}
	}
	if !r.existing && r.opts.Profile != "dev" && !contract.IsProductionName(r.opts.Profile) {
		r.c.DefaultProfile = r.opts.Profile
	}
	isDefaultProfile := r.c.EffectiveDefaultProfile() != "" && r.c.EffectiveDefaultProfile() == r.opts.Profile
	prodProfile := contract.IsProductionName(r.opts.Profile)
	if profileExists {
		prodProfile = effectiveProfile.IsProduction()
	}
	r.profileExists = profileExists
	r.storeName = storeName
	r.profileStore = profileStore
	r.isDefaultProfile = isDefaultProfile
	r.prodProfile = prodProfile
	return nil
}

func (r *migrationRun) initReport() {
	r.report = Report{
		DryRun:       r.opts.DryRun,
		Project:      r.c.Project,
		Profile:      r.opts.Profile,
		Store:        r.storeName,
		ContractPath: r.contractPath,
		SourceFiles:  make([]string, 0),
		RemovedFiles: make([]string, 0),
		Keys:         make([]KeyReport, 0),
		Warnings:     make([]string, 0),
	}
}

func (r *migrationRun) markUnsafeWipe(sourceName, reason string) {
	if r.report.unsafeWipe == nil {
		r.report.unsafeWipe = make(map[string]string)
	}
	if _, exists := r.report.unsafeWipe[sourceName]; !exists {
		r.report.unsafeWipe[sourceName] = reason
	}
}

func parseSourceFile(ctx context.Context, path, name string) (DotEnvParseResult, error) {
	if err := ctx.Err(); err != nil {
		return DotEnvParseResult{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return DotEnvParseResult{}, fmt.Errorf("init: cannot read source file %q", name)
	}
	result, parseErr := ParseDotEnv(f)
	closeErr := f.Close()
	if parseErr != nil {
		return DotEnvParseResult{}, newUsageError(fmt.Sprintf("init: cannot parse source file %q: %v", name, parseErr))
	}
	if closeErr != nil {
		return DotEnvParseResult{}, fmt.Errorf("init: cannot read source file %q", name)
	}
	if len(result.Entries) == 0 && result.SkippedLines > 0 {
		return DotEnvParseResult{}, newUsageError(fmt.Sprintf("init: unsupported source file %q (found %d non-comment line(s) with no KEY=VALUE assignments); 'withhold init' only imports KEY=VALUE .env* or shell export files", name, result.SkippedLines))
	}
	return result, nil
}

func (r *migrationRun) discoverAndParseSources() error {
	sources, skippedWarnings, foundAny, err := discoverSources(r.absDir, r.opts.Files, r.opts.conflictFlags(), func(prof string) bool {
		return isFakeProfileInContract(r.c, prof)
	})
	if err != nil {
		return err
	}
	r.report.Warnings = append(r.report.Warnings, skippedWarnings...)
	if len(sources) == 0 {
		if !foundAny {
			r.report.Warnings = append(r.report.Warnings, "no stray .env files found")
			if len(r.opts.Files) == 0 {
				r.report.SubdirHints = contract.FindSubdirDotEnvFiles(r.absDir, 2)
			}
		}
		return nil
	}
	for _, s := range sources {
		r.report.SourceFiles = append(r.report.SourceFiles, s.name)
	}
	r.sources = sources

	merged := make(map[string]mergedEntry)
	parsedBySource := make(map[string]DotEnvParseResult, len(sources))
	for _, s := range sources {
		result, err := parseSourceFile(r.ctx, s.path, s.name)
		if err != nil {
			return err
		}
		for _, w := range result.Warnings {
			r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("%s: %s", s.name, w))
		}
		parsedBySource[s.name] = result
		for _, entry := range result.Entries {
			if previous, ok := merged[entry.Key]; ok && previous.source != s.name {
				reason := fmt.Sprintf("variable %q is assigned in multiple source files", entry.Key)
				r.markUnsafeWipe(previous.source, reason)
				r.markUnsafeWipe(s.name, reason)
				r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("variable %q is assigned in multiple source files (%s and %s); using the value from %s", entry.Key, previous.source, s.name, s.name))
			}
			merged[entry.Key] = mergedEntry{key: entry.Key, value: entry.Value, source: s.name}
		}
	}
	r.sourceParses = parsedBySource
	r.merged = merged
	return nil
}

func (r *migrationRun) classifyEntries() error {
	keys := make([]string, 0, len(r.merged))
	siblingEnv := make(map[string]string, len(r.merged))
	for key, entry := range r.merged {
		keys = append(keys, key)
		siblingEnv[strings.ToUpper(strings.TrimSpace(key))] = entry.value
	}
	sort.Strings(keys)

	profileVarOverrides := make(map[string]string)
	profileVarDeletes := make(map[string]bool)
	toStore := make([]storeItem, 0)
	persistedBySource := make(map[string]int)
	emptySecretsBySource := make(map[string][]string)
	for _, key := range keys {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		entry := r.merged[key]
		if !contractVarPattern.MatchString(key) {
			r.markUnsafeWipe(entry.source, "one or more keys were skipped")
			r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("skipped %q from %s: key is not a valid uppercase contract variable name", key, entry.source))
			continue
		}
		if policy.IsRestrictedEnvVar(key) {
			r.markUnsafeWipe(entry.source, "one or more keys were skipped")
			r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("skipped %q from %s: restricted system/runtime variable cannot be managed in withhold.toml", key, entry.source))
			continue
		}
		var ruleIDs []string
		if r.det != nil {
			findings, err := r.det.Inspect(r.ctx, key+"="+entry.value)
			if err != nil {
				return fmt.Errorf("init: cannot classify %q: %w", key, err)
			}
			seen := make(map[string]bool)
			for _, finding := range findings {
				if finding.Kind != "secret" || seen[finding.RuleID] {
					continue
				}
				seen[finding.RuleID] = true
				ruleIDs = append(ruleIDs, finding.RuleID)
			}
			sort.Strings(ruleIDs)
		}
		existingVar, hasExisting := r.c.LookupVar(key)
		liveKey := contract.LooksLikeLiveKey(entry.value)
		secret := (hasExisting && existingVar.Secret) || contract.LooksSecretName(key) || liveKey || len(ruleIDs) > 0 || contract.URLHasCredentials(entry.value)
		publicPrefix := secret && contract.IsPublicPrefix(key)
		if secret && strings.IndexByte(entry.value, 0) >= 0 {
			return newUsageError(fmt.Sprintf("init: secret %q from %s contains a NUL (0x00) byte; store it as a file secret with 'withhold set %s --type file --add --from-file <path>'", key, entry.source, key))
		}

		var varType string
		var allowHosts []string
		persisted := true
		if hasExisting {
			v := existingVar
			changed := false
			if secret && !v.Secret {
				v.Secret = true
				if v.Default != "" {
					v.Default = ""
				}
				for pName, pVal := range r.c.Profiles {
					if _, existsInProfile := pVal.Vars[key]; existsInProfile {
						delete(pVal.Vars, key)
						if len(pVal.Vars) == 0 {
							pVal.Vars = nil
						}
						r.c.Profiles[pName] = pVal
					}
				}
				changed = true
			}
			if v.Secret && len(v.AllowHosts) == 0 {
				if inferred := contract.InferAllowHostsWithSiblings(ruleIDs, key, siblingEnv); len(inferred) > 0 {
					v.AllowHosts = inferred
					if v.Placeholder == "" {
						v.Placeholder = contract.InferPlaceholder(ruleIDs, key)
					}
					changed = true
				}
			}
			if entry.value == "" {
				if v.IsRequired() {
					optional := false
					v.Required = &optional
					changed = true
				}
				if !v.Secret {
					profileVarDeletes[key] = true
				}
			} else if !v.Secret && !liveKey && len(ruleIDs) == 0 {
				if v.Type == "url" && !validURLString(entry.value) {
					persisted = false
					r.markUnsafeWipe(entry.source, fmt.Sprintf("variable %q is not a valid URL and was not saved", key))
					r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("variable %q from %s is not a valid URL for type = \"url\"; skipped updating %s", key, entry.source, contract.Filename))
				} else if r.isDefaultProfile {
					if v.Default != entry.value {
						v.Default = entry.value
						changed = true
					}
					if v.Fake != "" {
						v.Fake = ""
						changed = true
					}
					profileVarDeletes[key] = true
				} else {
					inheritedDefault, hasInherited := v.Default, v.Default != ""
					if parent := r.c.Profiles[r.opts.Profile].Extends; parent != "" {
						inheritedDefault, hasInherited = r.c.DefaultForProfile(key, v, parent)
					}
					if hasInherited && inheritedDefault == entry.value {
						profileVarDeletes[key] = true
					} else if r.c.Profiles[r.opts.Profile].Vars[key] != entry.value {
						profileVarOverrides[key] = entry.value
					}
				}
			}
			if changed {
				r.c.SetVar(key, v)
				r.contractDirty = true
			}
			varType = v.Type
			allowHosts = append([]string(nil), v.AllowHosts...)
		} else {
			v := contract.Var{
				Secret: secret,
			}
			if secret {
				v.AllowHosts = contract.InferAllowHostsWithSiblings(ruleIDs, key, siblingEnv)
				if len(v.AllowHosts) > 0 {
					v.Placeholder = contract.InferPlaceholder(ruleIDs, key)
				}
			}
			if entry.value == "" || (r.existing && !r.isDefaultProfile) {
				optional := false
				v.Required = &optional
			}
			if entry.value != "" && !secret && !liveKey && len(ruleIDs) == 0 {
				if r.isDefaultProfile {
					v.Default = entry.value
				} else {
					profileVarOverrides[key] = entry.value
					if v.IsRequired() {
						v.Fake = contract.AutoFakeValue(key, contract.Var{Secret: true})
					}
				}
			}
			r.c.SetVar(key, v)
			r.contractDirty = true
			varType = v.Type
			allowHosts = append([]string(nil), v.AllowHosts...)
		}

		if publicPrefix {
			r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("secret variable %q uses a public client prefix and may be exposed in browser bundles", key))
		}
		if secret {
			if entry.value == "" {
				emptySecretsBySource[entry.source] = append(emptySecretsBySource[entry.source], key)
			} else {
				toStore = append(toStore, storeItem{key: key, value: entry.value, shared: hasExisting && existingVar.Shared})
				persistedBySource[entry.source]++
			}
		} else if persisted {
			persistedBySource[entry.source]++
		}
		r.report.Keys = append(r.report.Keys, KeyReport{
			Name:         key,
			SourceFile:   entry.source,
			Secret:       secret,
			Empty:        entry.value == "",
			Type:         varType,
			LiveKey:      liveKey,
			PublicPrefix: publicPrefix,
			RuleIDs:      ruleIDs,
			AllowHosts:   allowHosts,
		})
	}
	r.profileVarOverrides = profileVarOverrides
	r.profileVarDeletes = profileVarDeletes
	for _, s := range r.sources {
		if emptyKeys := emptySecretsBySource[s.name]; len(emptyKeys) == 1 {
			r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("empty secret %q in %s marked optional (not stored)", emptyKeys[0], s.name))
		} else if len(emptyKeys) > 1 {
			r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("%d empty secrets in %s marked optional (not stored): %s", len(emptyKeys), s.name, strings.Join(emptyKeys, ", ")))
		}
		result := r.sourceParses[s.name]
		if reason := WipeBlockReason(result, persistedBySource[s.name]); reason != "" {
			r.markUnsafeWipe(s.name, reason)
		}
	}
	for _, k := range r.report.Keys {
		if !k.LiveKey {
			continue
		}
		if r.prodProfile {
			wiped := r.report.unsafeWipe[k.SourceFile] == ""
			switch {
			case (r.opts.Wipe || r.opts.deferredWipe) && !r.opts.DryRun && wiped:
				r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("variable %q from %s looks like a live credential; it was imported and wiped from disk (consider rotating the credential if it was previously exposed)", k.Name, k.SourceFile))
			case (r.opts.Wipe || r.opts.deferredWipe) && r.opts.DryRun && wiped:
				r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("variable %q from %s looks like a live credential; it will be imported and wiped from disk (consider rotating the credential if it was previously exposed)", k.Name, k.SourceFile))
			default:
				r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("variable %q from %s looks like a live credential still stored in plaintext on disk; rerun with --wipe to remove migrated dotenv files and consider rotating the credential if it was exposed", k.Name, k.SourceFile))
			}
		} else {
			r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("variable %q from %s looks like a live credential; prefer a test key or migrate live credentials with -p prod", k.Name, k.SourceFile))
		}
	}
	r.toStore = toStore
	return nil
}

func (r *migrationRun) applyProfilePlan() {
	explicitProfileStore := ""
	if r.opts.StoreExplicit {
		explicitProfileStore = r.profileStore
	}
	if r.opts.Profile == "dev" && (!r.existing || !r.profileExists) {
		p := r.c.Profiles["dev"]
		if explicitProfileStore != "" {
			p.Store = explicitProfileStore
		}
		r.c.Profiles["dev"] = p
		r.contractDirty = true
	} else if !r.profileExists {
		r.c.Profiles[r.opts.Profile] = contract.Profile{
			Store: explicitProfileStore,
		}
		r.contractDirty = true
	}

	if len(r.profileVarOverrides) > 0 || len(r.profileVarDeletes) > 0 {
		p := r.c.Profiles[r.opts.Profile]
		for key := range r.profileVarDeletes {
			if _, ok := p.Vars[key]; ok {
				delete(p.Vars, key)
				if len(p.Vars) == 0 {
					p.Vars = nil
				}
				r.contractDirty = true
			}
		}
		for key, val := range r.profileVarOverrides {
			if p.Vars == nil {
				p.Vars = make(map[string]string)
			}
			if p.Vars[key] != val {
				p.Vars[key] = val
				r.contractDirty = true
			}
		}
		r.c.Profiles[r.opts.Profile] = p
	}
}

func (r *migrationRun) finalizeContract() error {
	r.contractChanged = !r.existing || r.contractDirty
	if r.contractChanged {
		if err := r.c.Validate(); err != nil {
			return err
		}
		rendered, err := contract.Render(r.c)
		if err != nil {
			return errors.New("init: cannot render contract")
		}
		r.rendered = rendered
	}
	r.report.DefaultProfile = r.c.EffectiveDefaultProfile()
	return nil
}

func (r *migrationRun) planDryRunGuardrails() error {
	if !r.opts.SkipHook {
		if repoRoot, ok := findGitRoot(r.absDir); ok {
			status, err := hooks.StatusGitPreCommit(r.ctx, repoRoot)
			if err != nil {
				return fmt.Errorf("init: cannot inspect pre-commit hook: %w", err)
			}
			if !status.Installed {
				r.report.HookPlanned = true
				r.report.HookPath = status.HookPath
			}
		}
	}
	if r.opts.Wipe || r.opts.deferredWipe {
		for _, s := range r.sources {
			if reason, skip := r.report.unsafeWipe[s.name]; skip {
				r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("skipped --wipe for %s: %s; inspect and remove it manually", s.name, reason))
				continue
			}
			r.report.RemovePlanned = append(r.report.RemovePlanned, s.name)
		}
	}
	r.warnKeptGitSources()
	return nil
}

func (r *migrationRun) warnKeptGitSources() {
	for _, s := range r.sources {
		willWipe := (r.opts.Wipe || r.opts.deferredWipe) && r.report.unsafeWipe[s.name] == ""
		if willWipe {
			continue
		}
		if warning := gitSourceExposureWarning(r.ctx, s.path); warning != "" {
			r.report.Warnings = append(r.report.Warnings, warning)
		}
	}
}

func (r *migrationRun) importSecrets() error {
	if len(r.toStore) > 0 && r.store == nil {
		if r.opts.OpenStore == nil {
			return errors.New("init: a secret store is required to import secret variables")
		}
		opened, err := r.opts.OpenStore(r.storeName)
		if err != nil {
			return fmt.Errorf("init: cannot open secret store: %w", err)
		}
		if opened == nil {
			return errors.New("init: a secret store is required to import secret variables")
		}
		r.store = opened
	}

	keyIndex := make(map[string]int, len(r.report.Keys))
	for i, keyReport := range r.report.Keys {
		keyIndex[keyReport.Name] = i
	}
	if len(r.toStore) > 0 {
		projectBatch := make(map[string]string, len(r.toStore))
		sharedBatch := make(map[string]string)
		for _, item := range r.toStore {
			if item.shared {
				sharedBatch[item.key] = item.value
			} else {
				projectBatch[item.key] = item.value
			}
		}
		if len(projectBatch) > 0 {
			if err := secretstore.SetProfile(r.ctx, r.store, r.c.Project, r.opts.Profile, projectBatch); err != nil {
				return fmt.Errorf("init: cannot store secrets for %s/%s in secret store: %w", r.c.Project, r.opts.Profile, err)
			}
		}
		if len(sharedBatch) > 0 {
			if err := secretstore.SetProfile(r.ctx, r.store, "_shared", "default", sharedBatch); err != nil {
				return fmt.Errorf("init: cannot store shared secrets in secret store: %w", err)
			}
		}
		for _, item := range r.toStore {
			if i, ok := keyIndex[item.key]; ok {
				r.report.Keys[i].Stored = true
			}
		}
	}
	return nil
}

func (r *migrationRun) writeContract() error {
	if !r.contractChanged {
		return nil
	}
	if err := contract.WriteFile(r.contractPath, r.rendered, false); err != nil {
		return fmt.Errorf("init: cannot write %s: %w", contract.Filename, err)
	}
	if _, err := contract.Load(r.contractPath); err != nil {
		return wrapUsageError(fmt.Sprintf("init: rendered %s is invalid: %v", contract.Filename, err), err)
	}
	r.report.ContractCreated = !r.existing
	r.report.ContractUpdated = r.existing && r.contractDirty
	return nil
}

func (r *migrationRun) installGitHook() error {
	if r.opts.SkipHook {
		return nil
	}
	repoRoot, ok := findGitRoot(r.absDir)
	if !ok {
		return nil
	}
	status, err := hooks.InstallGitPreCommit(r.ctx, repoRoot, "")
	if err != nil {
		return fmt.Errorf("init: cannot install pre-commit hook: %w", err)
	}
	if status.Installed && !status.HadManagedBlock {
		r.report.HookInstalled = true
		r.report.HookPath = status.HookPath
	}
	return nil
}

func (r *migrationRun) wipeSources() error {
	if !r.opts.Wipe && !r.opts.deferredWipe {
		return nil
	}
	for _, s := range r.sources {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		if reason, skip := r.report.unsafeWipe[s.name]; skip {
			r.report.Warnings = append(r.report.Warnings, fmt.Sprintf("skipped --wipe for %s: %s; inspect and remove it manually", s.name, reason))
			continue
		}
		if !r.opts.Wipe {
			continue
		}
		if err := ZeroAndRemove(s.path); err != nil {
			return fmt.Errorf("init: cannot remove source file %q", s.name)
		}
		if warning := GitIndexedFileWarning(r.ctx, s.path); warning != "" {
			r.report.Warnings = append(r.report.Warnings, warning)
		}
		r.report.RemovedFiles = append(r.report.RemovedFiles, s.name)
	}
	return nil
}

func normalizeProfileStoreName(storeName string) string {
	switch storeName {
	case "keychain", "vault", "1password", "openbao":
		return storeName
	default:
		return "keychain"
	}
}

func validURLString(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme != "" && u.Host != ""
}
