package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/hooks"
	"github.com/cquark7/withhold/internal/inspect"
	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/migrate"
	"github.com/cquark7/withhold/internal/trust"
)

var (
	initIsTerminal    = inspect.IsTerminal
	initOutIsTerminal = func(w io.Writer) bool {
		if f, ok := w.(*os.File); ok {
			return initIsTerminal(f)
		}
		return false
	}
)

type initOptions struct {
	profile, store, project string
	template, profiles      string
	allProfiles             bool
	add, force              bool
	dryRun                  bool
	yes                     bool
	noImport                bool
	wipe                    bool
	trustApprove            bool
	noHook                  bool
	json                    bool
	dir, configPath         string
}

func newInitFlagSet(o *initOptions) *flag.FlagSet {
	f := flag.NewFlagSet("init", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.profile, "profile", "dev", "target profile when importing .env* files")
	f.StringVar(&o.profile, "p", "dev", "shorthand for --profile")
	f.BoolVar(&o.allProfiles, "all-profiles", false, "import all discovered .env* files (.env, .env.staging, .env.prod)")
	f.StringVar(&o.store, "store", "", "secret store to import into: keychain, vault, 1password, openbao")
	f.StringVar(&o.project, "project", "", "project name (default: directory name; Git root added in subdirectories)")
	f.StringVar(&o.template, "template", "", "add vars from a no-secret template (default: .env.example if no .env*)")
	f.StringVar(&o.profiles, "profiles", "test,dev", "comma-separated profiles to scaffold in withhold.toml")
	f.BoolVar(&o.add, "add", false, "merge missing profiles and template vars into existing withhold.toml")
	f.BoolVar(&o.force, "force", false, "overwrite an existing withhold.toml (requires --no-import when .env* files exist)")
	f.BoolVar(&o.dryRun, "dry-run", false, "preview planned changes without writing files or stores")
	f.BoolVar(&o.yes, "yes", false, "import discovered .env* files without interactive confirmation")
	f.BoolVar(&o.yes, "y", false, "shorthand for --yes")
	f.BoolVar(&o.noImport, "no-import", false, "skip discovered .env* files and create or update withhold.toml only")
	f.BoolVar(&o.wipe, "wipe", false, "overwrite and delete imported .env* files after every value is stored or already present")
	f.BoolVar(&o.trustApprove, "trust", false, "explicitly approve the resulting withhold.toml for live runs")
	f.BoolVar(&o.noHook, "no-hook", false, "skip Git pre-commit hook installation")
	f.BoolVar(&o.json, "json", false, "emit an indented JSON init report")
	f.StringVar(&o.dir, "dir", "", "directory containing config.toml and local state")
	f.StringVar(&o.configPath, "config", "", "TOML user configuration (default WITHHOLD_CONFIG or DIR/config.toml)")
	return f
}

type initStarterKeyReport struct {
	Name       string   `json:"name"`
	Secret     bool     `json:"secret"`
	Type       string   `json:"type,omitempty"`
	AllowHosts []string `json:"allow_hosts,omitempty"`
}

type initStarterCLIReport struct {
	Schema        int                    `json:"schema"`
	DryRun        bool                   `json:"dry_run,omitempty"`
	Project       string                 `json:"project"`
	ContractPath  string                 `json:"contract_path"`
	PlannedAction string                 `json:"planned_action,omitempty"`
	Created       bool                   `json:"created,omitempty"`
	Updated       bool                   `json:"updated,omitempty"`
	SeededFrom    string                 `json:"seeded_from,omitempty"`
	Profiles      []string               `json:"profiles,omitempty"`
	AddedProfiles []string               `json:"added_profiles,omitempty"`
	AddedVars     []string               `json:"added_vars,omitempty"`
	Keys          []initStarterKeyReport `json:"keys,omitempty"`
	HookInstalled bool                   `json:"hook_installed,omitempty"`
	HookPlanned   bool                   `json:"hook_planned,omitempty"`
	HookPath      string                 `json:"hook_path,omitempty"`
	Trusted       bool                   `json:"trusted,omitempty"`
	TrustPlanned  bool                   `json:"trust_planned,omitempty"`
	Warnings      []string               `json:"warnings,omitempty"`
}

func nonRegularDotEnvEntries(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	rawNames := make([]string, 0)
	kinds := make(map[string]string)
	for _, entry := range entries {
		name := entry.Name()
		if !contract.IsDotEnvFileName(name) || contract.IsTemplateDotEnvName(name) {
			continue
		}
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || info.Mode().IsRegular() {
			continue
		}
		kind := "special file"
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			kind = "symlink"
		case info.IsDir():
			kind = "directory"
		}
		rawNames = append(rawNames, name)
		kinds[name] = kind
	}
	liveNames, _ := migrate.FilterImportableDotEnvFiles(dir, rawNames)
	found := make([]string, 0, len(liveNames))
	for _, name := range liveNames {
		found = append(found, fmt.Sprintf("%s (%s)", name, kinds[name]))
	}
	return found
}

func initCommand(out, diagnostics io.Writer, stdin *os.File, args []string, getenv func(string) string) int {
	var o initOptions
	f := newInitFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return help(out, "init", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "init", err.Error())
	}
	if o.add && o.force {
		return commandUsageError(diagnostics, "init", "--add and --force cannot be combined")
	}
	if flagSet(f, "template") && strings.TrimSpace(o.template) == "" {
		return commandUsageError(diagnostics, "init", "--template requires a template file path")
	}
	if o.allProfiles {
		if flagSet(f, "profile") || flagSet(f, "p") {
			return commandUsageError(diagnostics, "init", "--all-profiles cannot be combined with --profile")
		}
		if len(positional) > 0 {
			return commandUsageError(diagnostics, "init", "--all-profiles discovers dotenv files automatically and cannot be combined with explicit file arguments")
		}
	}
	if o.noImport {
		if o.allProfiles || o.wipe {
			return commandUsageError(diagnostics, "init", "--no-import cannot be combined with --all-profiles or --wipe")
		}
	}
	if flagSet(f, "project") && !contract.ValidProjectName(o.project) {
		return commandUsageError(diagnostics, "init", fmt.Sprintf("invalid --project %q; use letters, digits, '.', '_', or '-' starting with a letter or digit", o.project))
	}

	starterFlagsExplicit := o.noImport || o.add || o.force || flagSet(f, "template") || flagSet(f, "profiles")
	importFlagsExplicit := o.allProfiles || o.wipe
	importOnlyModifierExplicit := flagSet(f, "profile") || flagSet(f, "p") || flagSet(f, "store")

	if starterFlagsExplicit && (importFlagsExplicit || importOnlyModifierExplicit || len(positional) > 0) {
		if flagSet(f, "profile") || flagSet(f, "p") {
			return commandUsageError(diagnostics, "init", "--profile/-p only selects the import target for .env* files; use --profiles <list> to scaffold profiles in withhold.toml")
		}
		return commandUsageError(diagnostics, "init", "--no-import/--add/--force/--template/--profiles cannot be combined with dotenv import flags or file arguments")
	}
	if o.force && !o.noImport {
		if absDir, absErr := filepath.Abs("."); absErr == nil {
			if stray, strayErr := importableStrayDotEnvFiles(absDir); strayErr == nil && len(stray) > 0 {
				fmt.Fprintf(diagnostics, "withhold: refusing 'init --force' while plaintext .env* files exist on disk (%s); rerun with 'withhold init --force --no-import' to overwrite withhold.toml and leave them untouched, or '%s' to preview importing them\n", strings.Join(stray, ", "), initDryRunPreviewHint(absDir, stray))
				return 2
			}
		}
	}

	targetDir := "."
	importFiles := positional
	isTTY := stdin != nil && initIsTerminal(stdin) && initOutIsTerminal(out) && !o.json

	var strayDotEnv []string
	if !starterFlagsExplicit {
		if absDir, absErr := filepath.Abs(targetDir); absErr == nil {
			stray, strayErr := importableStrayDotEnvFiles(absDir)
			if strayErr == nil {
				strayDotEnv = stray
			}
			ignored := nonRegularDotEnvEntries(absDir)
			if strayErr == nil && len(ignored) > 0 {
				if len(stray) == 0 {
					fmt.Fprintf(diagnostics, "withhold: cannot import .env entries (%s); withhold only reads regular files and does not follow symlinks. Replace each entry with a regular file and rerun 'withhold init'\n", strings.Join(ignored, ", "))
					return 2
				}
				fmt.Fprintf(diagnostics, "withhold: ignoring non-regular .env entries (%s); withhold only reads regular files and does not follow symlinks\n", strings.Join(ignored, ", "))
			}
		}
	}

	if importFlagsExplicit || len(importFiles) > 0 {
		if !o.dryRun && !o.yes && len(importFiles) == 0 && !isTTY {
			if len(strayDotEnv) > 0 {
				writeNonTTYInitDotEnvHint(diagnostics, targetDir, strayDotEnv)
				return 2
			}
			fmt.Fprintln(diagnostics, "withhold: non-interactive 'withhold init' import requires '--yes' to apply or '--dry-run' to preview")
			return 2
		}
		return initImportCommand(out, diagnostics, stdin, o, f, targetDir, importFiles, getenv)
	}

	if !starterFlagsExplicit && len(strayDotEnv) > 0 {
		if !o.dryRun && !o.yes && !isTTY {
			writeNonTTYInitDotEnvHint(diagnostics, targetDir, strayDotEnv)
			return 2
		}
		return initImportCommand(out, diagnostics, stdin, o, f, targetDir, nil, getenv)
	}

	return initStarterCommand(out, diagnostics, stdin, o, f, targetDir, getenv)
}

func initStarterCommand(out, diagnostics io.Writer, stdin *os.File, o initOptions, f *flag.FlagSet, dir string, getenv func(string) string) int {
	if flagSet(f, "store") {
		if code := validateSecretStoreName(o.store, diagnostics); code != 0 {
			return code
		}
		fmt.Fprintln(diagnostics, "withhold: note: --store applies when importing .env* files; no .env* files found")
	}
	if flagSet(f, "profile") || flagSet(f, "p") {
		fmt.Fprintln(diagnostics, "withhold: note: --profile applies when importing .env* files; use --profiles to scaffold profiles in withhold.toml")
	}
	profilesExplicit := flagSet(f, "profiles")
	profiles, err := contract.ParseProfileList(o.profiles)
	if err != nil {
		return commandUsageError(diagnostics, "init", strings.TrimPrefix(err.Error(), "contract: "))
	}

	absDir, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintf(diagnostics, "withhold: cannot resolve directory %q\n", dir)
		return 1
	}
	info, err := os.Stat(absDir)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(diagnostics, "withhold: directory does not exist: %s\n", absDir)
		} else {
			fmt.Fprintf(diagnostics, "withhold: cannot inspect directory: %v\n", err)
		}
		return 1
	}
	if !info.IsDir() {
		fmt.Fprintf(diagnostics, "withhold: not a directory: %s\n", absDir)
		return 1
	}

	dest := filepath.Join(absDir, contract.Filename)
	existingExists := false
	if _, statErr := os.Lstat(dest); statErr == nil {
		existingExists = true
		if !o.add && !o.force {
			fmt.Fprintf(diagnostics, "withhold: %s already exists; run 'withhold setup' to configure secrets, 'withhold init --add' to merge profiles/vars, or '--force' to overwrite: %s\n", contract.Filename, dest)
			return 1
		}
	} else if !os.IsNotExist(statErr) {
		fmt.Fprintf(diagnostics, "withhold: cannot inspect %s: %v\n", contract.Filename, statErr)
		return 1
	}

	stateDir, stateErr := resolveDir(o.dir, getenv)
	if o.trustApprove && stateErr != nil {
		writeError(diagnostics, stateErr)
		return 2
	}
	if existingExists && o.trustApprove {
		if code := refuseExplicitTrustIfChanged(dest, stateDir, diagnostics, getenv); code != 0 {
			return code
		}
	}
	priorTrust := trust.State("")
	if existingExists && stateErr == nil {
		priorTrust = priorContractTrustState(dest, stateDir)
	}

	var (
		existingContract *contract.Contract
		existingRaw      []byte
	)
	if o.add && existingExists {
		existingContract, err = contract.Load(dest)
		if err != nil {
			writeError(diagnostics, err)
			return 2
		}
		existingRaw, err = os.ReadFile(dest)
		if err != nil {
			fmt.Fprintf(diagnostics, "withhold: cannot read %s: %v\n", contract.Filename, err)
			return 1
		}
	}

	var (
		templateVars map[string]contract.Var
		warnings     []string
		seededFrom   string
	)
	templateSource := o.template
	explicitTemplate := o.template != ""
	if !explicitTemplate && !(o.add && existingContract != nil) {
		templateSource = contract.FindTemplateFile(absDir)
	}
	if templateSource != "" {
		templatePath := templateSource
		if !filepath.IsAbs(templatePath) {
			templatePath = filepath.Join(absDir, templatePath)
		}
		templatePath = filepath.Clean(templatePath)
		loadTemplate := func() (map[string]contract.Var, []string, error) {
			if err := localstate.Regular(templatePath); err != nil {
				return nil, nil, err
			}
			file, err := os.Open(templatePath)
			if err != nil {
				return nil, nil, err
			}
			entries, parseErr := contract.ParseDotEnvTemplate(file)
			_ = file.Close()
			if parseErr != nil {
				return nil, nil, parseErr
			}
			det, err := detector.NewInspection("medium")
			if err != nil {
				return nil, nil, fmt.Errorf("cannot initialize detector: %v", err)
			}
			return contract.BuildTemplateVars(context.Background(), entries, det)
		}
		vars, w, loadErr := loadTemplate()
		if loadErr != nil {
			if explicitTemplate {
				if os.IsNotExist(loadErr) {
					fmt.Fprintf(diagnostics, "withhold: template file does not exist: %s\n", templatePath)
				} else if strings.HasPrefix(loadErr.Error(), "contract:") || strings.HasPrefix(loadErr.Error(), "cannot initialize detector:") {
					writeError(diagnostics, loadErr)
				} else {
					fmt.Fprintf(diagnostics, "withhold: cannot read template file %q: %v\n", templateSource, loadErr)
				}
				return 1
			}
			fmt.Fprintf(diagnostics, "Warning: skipped %s: %v\n", templateSource, loadErr)
		} else {
			templateVars = vars
			warnings = w
			if len(templateVars) > 0 {
				seededFrom = templateSource
			} else if explicitTemplate {
				warnings = append(warnings, fmt.Sprintf("no KEY=VALUE variables found in %s", templateSource))
			}
		}
	}

	discardedTemplateSecret := false
	for _, w := range warnings {
		fmt.Fprintf(diagnostics, "Warning: %s\n", w)
		if explicitTemplate && strings.Contains(w, "looks like a real secret or live credential") {
			discardedTemplateSecret = true
		}
	}
	if discardedTemplateSecret {
		if o.dryRun {
			fmt.Fprintf(diagnostics, "Hint: --template only reads variable names and non-secret defaults; to preview importing values from %s into a secret store, run 'withhold init --dry-run %s' (without --template).\n", templateSource, templateSource)
		} else {
			fmt.Fprintf(diagnostics, "Hint: --template only reads variable names and non-secret defaults; to import values from %s into a secret store, run 'withhold init %s' (without --template).\n", templateSource, templateSource)
		}
	}

	canAutoTrust := stdin != nil && initIsTerminal(stdin) && initOutIsTerminal(out) && !o.json && !o.yes
	if !o.dryRun && o.force && existingExists && canAutoTrust && !o.trustApprove {
		fmt.Fprintln(diagnostics, "withhold: skipped auto-trust because --force replaced withhold.toml; review it and run 'withhold trust' to approve (or pass --trust next time)")
		canAutoTrust = false
	}

	if o.add && existingContract != nil {
		addProfiles := []string(nil)
		if profilesExplicit {
			addProfiles = profiles
		}
		if len(addProfiles) == 0 && len(templateVars) == 0 {
			if o.dryRun {
				rep := initStarterCLIReport{
					Schema:        1,
					DryRun:        true,
					Project:       existingContract.Project,
					ContractPath:  dest,
					PlannedAction: "unchanged",
					TrustPlanned:  o.trustApprove,
					Warnings:      warnings,
				}
				return writeInitStarterDryRun(out, diagnostics, o, absDir, rep)
			}
			trusted := false
			if o.trustApprove {
				var trustCode int
				trusted, trustCode = maybeApproveInitTrust(dest, true, priorTrust, true, false, stateDir, stateErr, diagnostics)
				if trustCode != 0 {
					return trustCode
				}
			}
			if o.json {
				return encodeJSON(out, diagnostics, initStarterCLIReport{Schema: 1, Project: existingContract.Project, ContractPath: dest, Trusted: trusted})
			}
			fmt.Fprintf(out, "No changes for %s (pass --profiles and/or --template PATH with --add)\n", dest)
			if trusted {
				fmt.Fprintln(out, "Trust: approved")
			}
			return 0
		}
		addedProfiles, addedVars, rendered, err := contract.MergeIntoContract(existingRaw, existingContract, addProfiles, templateVars)
		if err != nil {
			writeError(diagnostics, err)
			return 2
		}
		if len(addedProfiles) == 0 && len(addedVars) == 0 {
			if o.dryRun {
				rep := initStarterCLIReport{
					Schema:        1,
					DryRun:        true,
					Project:       existingContract.Project,
					ContractPath:  dest,
					PlannedAction: "unchanged",
					SeededFrom:    seededFrom,
					TrustPlanned:  o.trustApprove,
					Warnings:      warnings,
				}
				return writeInitStarterDryRun(out, diagnostics, o, absDir, rep)
			}
			trusted := false
			if o.trustApprove {
				var trustCode int
				trusted, trustCode = maybeApproveInitTrust(dest, true, priorTrust, true, false, stateDir, stateErr, diagnostics)
				if trustCode != 0 {
					return trustCode
				}
			}
			if o.json {
				return encodeJSON(out, diagnostics, initStarterCLIReport{Schema: 1, Project: existingContract.Project, ContractPath: dest, Trusted: trusted})
			}
			fmt.Fprintf(out, "Unchanged %s (all requested profiles and variables already declared)\n", dest)
			if trusted {
				fmt.Fprintln(out, "Trust: approved")
			}
			return 0
		}
		if o.dryRun {
			addedVarSet := make(map[string]contract.Var, len(addedVars))
			for _, name := range addedVars {
				if v, ok := templateVars[name]; ok {
					addedVarSet[name] = v
				}
			}
			rep := initStarterCLIReport{
				Schema:        1,
				DryRun:        true,
				Project:       existingContract.Project,
				ContractPath:  dest,
				PlannedAction: "update",
				SeededFrom:    seededFrom,
				AddedProfiles: addedProfiles,
				AddedVars:     addedVars,
				Keys:          buildStarterKeyReports(addedVarSet),
				TrustPlanned:  o.trustApprove,
				Warnings:      warnings,
			}
			return writeInitStarterDryRun(out, diagnostics, o, absDir, rep)
		}
		if err := contract.WriteFile(dest, rendered, false); err != nil {
			fmt.Fprintf(diagnostics, "withhold: cannot write %s: %v\n", contract.Filename, err)
			return 1
		}
		trusted, trustCode := maybeApproveInitTrust(dest, true, priorTrust, o.trustApprove, canAutoTrust, stateDir, stateErr, diagnostics)
		if trustCode != 0 {
			return trustCode
		}
		if o.json {
			return encodeJSON(out, diagnostics, initStarterCLIReport{
				Schema:       1,
				Project:      existingContract.Project,
				ContractPath: dest,
				Updated:      true,
				SeededFrom:   seededFrom,
				Trusted:      trusted,
			})
		}
		fmt.Fprintf(out, "Updated %s", dest)
		if len(addedProfiles) > 0 {
			fmt.Fprintf(out, " (+%d profile(s): %s)", len(addedProfiles), strings.Join(addedProfiles, ", "))
		}
		if len(addedVars) > 0 {
			fmt.Fprintf(out, " (+%d var(s))", len(addedVars))
		}
		if trusted {
			fmt.Fprint(out, "\nTrust: approved\nNext step:\n  withhold check\n")
		} else {
			fmt.Fprint(out, "\nNext steps:\n  withhold check\n  withhold trust\n")
		}
		return 0
	}

	project := o.project
	if project == "" {
		project = contract.DefaultProjectName(absDir)
	}
	data, err := contract.RenderStarter(contract.StarterOptions{
		Project:  project,
		Profiles: profiles,
		Vars:     templateVars,
	})
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	if o.dryRun {
		plannedAction := "create"
		if existingExists && o.force {
			plannedAction = "overwrite"
		}
		hookPlanned := false
		hookPath := ""
		if !o.noHook {
			if status, hookErr := hooks.StatusGitPreCommit(context.Background(), absDir); hookErr == nil && !status.Installed {
				hookPlanned = true
				hookPath = status.HookPath
			}
		}
		rep := initStarterCLIReport{
			Schema:        1,
			DryRun:        true,
			Project:       project,
			ContractPath:  dest,
			PlannedAction: plannedAction,
			SeededFrom:    seededFrom,
			Profiles:      profiles,
			Keys:          buildStarterKeyReports(templateVars),
			HookPlanned:   hookPlanned,
			HookPath:      hookPath,
			TrustPlanned:  o.trustApprove,
			Warnings:      warnings,
		}
		return writeInitStarterDryRun(out, diagnostics, o, absDir, rep)
	}
	if err := contract.WriteFile(dest, data, !o.force); err != nil {
		if errors.Is(err, os.ErrExist) {
			fmt.Fprintf(diagnostics, "withhold: %s already exists; run 'withhold setup' to configure secrets, 'withhold init --add' to merge profiles/vars, or '--force' to overwrite: %s\n", contract.Filename, dest)
		} else {
			fmt.Fprintf(diagnostics, "withhold: cannot write %s: %v\n", contract.Filename, err)
		}
		return 1
	}
	if existingExists && !o.trustApprove && stateErr == nil {
		if trustStore, loadErr := trust.Load(filepath.Join(stateDir, "trust.json")); loadErr == nil {
			removed, revokeErr := trustStore.Revoke(filepath.Dir(dest))
			if revokeErr != nil {
				writeError(diagnostics, revokeErr)
				return 1
			}
			if removed {
				if saveErr := trustStore.Save(); saveErr != nil {
					writeError(diagnostics, saveErr)
					return 1
				}
			}
		}
	}

	hookInstalled := false
	if !o.noHook && hasGitAncestor(absDir) {
		res, hookErr := hooks.InstallGitPreCommit(context.Background(), absDir, "")
		if hookErr != nil {
			if hookErr.Error() != "not a git repository" {
				fmt.Fprintf(diagnostics, "withhold: cannot install pre-commit hook: %v\n", hookErr)
				return 1
			}
		} else {
			hookInstalled = res.Installed && !res.HadManagedBlock
		}
	}

	trusted, trustCode := maybeApproveInitTrust(dest, existingExists, priorTrust, o.trustApprove, canAutoTrust, stateDir, stateErr, diagnostics)
	if trustCode != 0 {
		return trustCode
	}

	if o.json {
		return encodeJSON(out, diagnostics, initStarterCLIReport{
			Schema:        1,
			Project:       project,
			ContractPath:  dest,
			Created:       true,
			SeededFrom:    seededFrom,
			HookInstalled: hookInstalled,
			Trusted:       trusted,
		})
	}

	if seededFrom != "" {
		fmt.Fprintf(out, "Created %s (seeded %d var(s) from %s)\n", dest, len(templateVars), seededFrom)
	} else {
		fmt.Fprintf(out, "Created %s\n", dest)
	}
	if hookInstalled {
		fmt.Fprintln(out, "Git hook: installed (pre-commit)")
	}
	if trusted {
		fmt.Fprintln(out, "Trust: approved")
	}
	if len(templateVars) == 0 {
		fmt.Fprintf(out, "Next steps:\n  withhold set <VAR_NAME>\n  withhold check\n  withhold run -p %s <command>\n", firstFakeOrFirst(profiles))
	} else {
		fmt.Fprintf(out, "Next steps:\n  withhold check\n  withhold run -p %s <command>\n", firstFakeOrFirst(profiles))
	}
	if stray, err := importableStrayDotEnvFiles(absDir); err == nil && len(stray) > 0 {
		fmt.Fprintf(out, "Heads up: found %s on disk. Run '%s' to preview moving those secrets off disk.\n", strings.Join(stray, ", "), initDryRunPreviewHint(absDir, stray))
	}
	return 0
}

func maybeApproveInitTrust(contractPath string, existedBefore bool, priorTrust trust.State, explicitTrust, isTTY bool, stateDir string, stateErr error, diagnostics io.Writer) (bool, int) {
	if !explicitTrust && !isTTY {
		return false, 0
	}
	if stateErr != nil {
		if explicitTrust {
			writeError(diagnostics, stateErr)
			return false, 2
		}
		return false, 0
	}
	if !explicitTrust && existedBefore && priorTrust != trust.StateTrusted {
		if priorTrust == trust.StateChanged {
			fmt.Fprintln(diagnostics, "withhold: skipped auto-trust because withhold.toml already had unapproved changes; review with 'withhold trust status' and run 'withhold trust' to approve")
		} else {
			fmt.Fprintln(diagnostics, "withhold: skipped auto-trust because withhold.toml was not previously trusted; review withhold.toml and run 'withhold trust' to approve")
		}
		return false, 0
	}
	if explicitTrust && existedBefore && priorTrust == trust.StateChanged {
		fmt.Fprintln(diagnostics, "withhold: refused --trust because withhold.toml already has unapproved changes; review with 'withhold trust status' and run 'withhold trust' to approve")
		return false, 2
	}
	return approveMigrateTrust(contractPath, stateDir, diagnostics)
}

func buildStarterKeyReports(vars map[string]contract.Var) []initStarterKeyReport {
	if len(vars) == 0 {
		return nil
	}
	names := make([]string, 0, len(vars))
	for name := range vars {
		names = append(names, name)
	}
	sort.Strings(names)
	keys := make([]initStarterKeyReport, 0, len(names))
	for _, name := range names {
		v := vars[name]
		keys = append(keys, initStarterKeyReport{
			Name:       name,
			Secret:     v.Secret,
			Type:       v.Type,
			AllowHosts: append([]string(nil), v.AllowHosts...),
		})
	}
	return keys
}

func writeInitStarterDryRun(out, diagnostics io.Writer, o initOptions, absDir string, rep initStarterCLIReport) int {
	if o.json {
		return encodeJSON(out, diagnostics, rep)
	}
	var b strings.Builder
	b.WriteString("Dry run: no files or stores were modified\n")
	fmt.Fprintf(&b, "Project: %s\n", rep.Project)
	fmt.Fprintf(&b, "Config: %s\n", rep.ContractPath)
	if rep.PlannedAction == "unchanged" {
		b.WriteString("Config change: unchanged\n")
	} else {
		fmt.Fprintf(&b, "Config change: planned (%s)\n", rep.PlannedAction)
	}
	if rep.SeededFrom != "" {
		fmt.Fprintf(&b, "Seeded from: %s\n", rep.SeededFrom)
	}
	if len(rep.Profiles) > 0 {
		fmt.Fprintf(&b, "Profiles: %s\n", strings.Join(rep.Profiles, ", "))
	}
	if len(rep.AddedProfiles) > 0 {
		fmt.Fprintf(&b, "Added profiles: %s\n", strings.Join(rep.AddedProfiles, ", "))
	}
	if len(rep.Keys) > 0 {
		b.WriteString("Keys:\n")
		tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		for _, key := range rep.Keys {
			kind := "plain"
			if key.Secret {
				kind = "secret"
			}
			tags := make([]string, 0, 2)
			if key.Type != "" && key.Type != "string" {
				tags = append(tags, key.Type)
			}
			if key.Secret {
				if len(key.AllowHosts) > 0 {
					tags = append(tags, "proxied: "+strings.Join(key.AllowHosts, ", "))
				} else {
					tags = append(tags, "injected")
				}
			}
			if len(tags) > 0 {
				fmt.Fprintf(tw, "  %s\t%s\t%s\n", key.Name, kind, strings.Join(tags, "  "))
			} else {
				fmt.Fprintf(tw, "  %s\t%s\t\n", key.Name, kind)
			}
		}
		_ = tw.Flush()
	}
	if rep.HookPlanned {
		fmt.Fprintf(&b, "Git hook: planned (%s)\n", rep.HookPath)
	}
	if rep.TrustPlanned {
		b.WriteString("Trust: planned (--trust)\n")
	}
	if rep.PlannedAction != "unchanged" {
		b.WriteString("Next step: Re-run without --dry-run to apply.\n")
	}
	if !o.noImport {
		if stray, err := importableStrayDotEnvFiles(absDir); err == nil && len(stray) > 0 {
			fmt.Fprintf(&b, "Heads up: found %s on disk. Run '%s' to preview moving those secrets off disk.\n", strings.Join(stray, ", "), initDryRunPreviewHint(absDir, stray))
		}
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return 1
	}
	return 0
}

func initDryRunPreviewHint(dir string, stray []string) string {
	if migrate.HasMultipleDotEnvProfiles(dir, stray) {
		return "withhold init --dry-run --all-profiles"
	}
	return "withhold init --dry-run"
}

func writeNonTTYInitDotEnvHint(diagnostics io.Writer, dir string, strayDotEnv []string) {
	if migrate.HasMultipleDotEnvProfiles(dir, strayDotEnv) {
		fmt.Fprintf(diagnostics, "withhold: found .env* files for multiple profiles (%s); run 'withhold init --all-profiles' interactively, pass '--dry-run --all-profiles' to preview, '--all-profiles --yes' to import into your store, or '--no-import' to create withhold.toml without importing\n", strings.Join(strayDotEnv, ", "))
		return
	}
	fmt.Fprintf(diagnostics, "withhold: found .env* files on disk (%s); run 'withhold init' interactively, pass '--dry-run' to preview, '--yes' to import into your store, or '--no-import' to create withhold.toml without importing\n", strings.Join(strayDotEnv, ", "))
}

func importableStrayDotEnvFiles(absDir string) ([]string, error) {
	stray, err := contract.FindStrayDotEnvFiles(absDir)
	if err != nil {
		return nil, err
	}
	live, _ := migrate.FilterImportableDotEnvFiles(absDir, stray)
	return live, nil
}

func firstFakeOrFirst(profiles []string) string {
	for _, name := range profiles {
		if name == "test" {
			return name
		}
		if spec, _, err := contract.DefaultProfileSpec(name); err == nil && spec.IsFake() {
			return name
		}
	}
	if len(profiles) > 0 {
		return profiles[0]
	}
	return "test"
}
