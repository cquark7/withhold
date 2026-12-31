package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/mcp"
	"github.com/cquark7/withhold/internal/migrate"
	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/trust"
)

type initImportCLIReport struct {
	Schema int `json:"schema"`
	migrate.Report
	Trusted bool `json:"trusted,omitempty"`
}

type initImportMultiCLIReport struct {
	Schema int `json:"schema"`
	migrate.MultiReport
	Trusted bool `json:"trusted,omitempty"`
}

func priorContractTrustState(contractPath, stateDir string) trust.State {
	existing, err := contract.Load(contractPath)
	if err != nil {
		return ""
	}
	fp, err := trust.Fingerprint(existing)
	if err != nil {
		return ""
	}
	trustStore, err := trust.Load(filepath.Join(stateDir, "trust.json"))
	if err != nil {
		return ""
	}
	status, err := trustStore.Check(filepath.Dir(contractPath), existing.Project, fp)
	if err != nil {
		return ""
	}
	return status.State
}

func approveMigrateTrust(contractPath, stateDir string, diagnostics io.Writer) (bool, int) {
	loaded, loadErr := contract.Load(contractPath)
	if loadErr != nil {
		fmt.Fprintf(diagnostics, "withhold: cannot load withhold.toml for trust approval: %v\n", loadErr)
		return false, 1
	}
	snap, fp, err := snapshotAndFingerprint(loaded)
	if err != nil {
		fmt.Fprintf(diagnostics, "withhold: cannot fingerprint withhold.toml: %v\n", err)
		return false, 1
	}
	trustStore, code := loadTrustStore(stateDir, diagnostics, 1)
	if code != 0 {
		return false, code
	}
	if _, code := approveTrustSnapshot(trustStore, filepath.Dir(contractPath), loaded.Project, fp, snap, diagnostics); code != 0 {
		return false, code
	}
	return true, 0
}

func formatProjectCollisionWarnings(stateDir, repoDir, project string) []string {
	colliding := collidingApprovedReposInState(stateDir, repoDir, project)
	warnings := make([]string, 0, len(colliding))
	for _, repoPath := range colliding {
		warnings = append(warnings, formatProjectCollisionWarning(project, repoPath, true))
	}
	return warnings
}

func initImportProject(absContractPath, explicitProject string) string {
	if loaded, err := contract.Load(absContractPath); err == nil {
		return loaded.Project
	}
	if explicitProject != "" {
		return contract.SanitizeProject(explicitProject)
	}
	return contract.DefaultProjectName(filepath.Dir(absContractPath))
}

func initImportCommand(out, diagnostics io.Writer, stdin *os.File, o initOptions, f *flag.FlagSet, dir string, files []string, getenv func(string) string) int {
	cfg, code := resolveValidatedConfig(o.dir, o.configPath, flagSet(f, "config"), "init", diagnostics, getenv)
	if code != 0 {
		return code
	}
	storeName := resolveStoreName(o.store, "", cfg)
	if code := validateSecretStoreName(storeName, diagnostics); code != 0 {
		return code
	}
	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	det, err := detector.NewInspection("medium")
	if err != nil {
		fmt.Fprintf(diagnostics, "withhold: cannot initialize detector: %v\n", err)
		return 1
	}
	suggestedFlags := make([]string, 0, 14)
	if flagSet(f, "dir") {
		suggestedFlags = append(suggestedFlags, "--dir", o.dir)
	}
	if flagSet(f, "config") {
		suggestedFlags = append(suggestedFlags, "--config", o.configPath)
	}
	if flagSet(f, "store") {
		suggestedFlags = append(suggestedFlags, "--store", o.store)
	}
	if flagSet(f, "project") {
		suggestedFlags = append(suggestedFlags, "--project", o.project)
	}
	if o.dryRun {
		suggestedFlags = append(suggestedFlags, "--dry-run")
	}
	if o.yes {
		suggestedFlags = append(suggestedFlags, "--yes")
	}
	if o.wipe {
		suggestedFlags = append(suggestedFlags, "--wipe")
	}
	if o.trustApprove {
		suggestedFlags = append(suggestedFlags, "--trust")
	}
	if o.noHook {
		suggestedFlags = append(suggestedFlags, "--no-hook")
	}

	if dir == "" {
		dir = "."
	}
	absContractPath := filepath.Join(dir, contract.Filename)
	if absDir, absErr := filepath.Abs(dir); absErr == nil {
		absContractPath = filepath.Join(absDir, contract.Filename)
	}
	existedBefore := false
	if _, statErr := os.Lstat(absContractPath); statErr == nil {
		existedBefore = true
	}
	if existedBefore && o.trustApprove {
		if code := refuseExplicitTrustIfChanged(absContractPath, stateDir, diagnostics, getenv); code != 0 {
			return code
		}
	}
	priorTrust := priorContractTrustState(absContractPath, stateDir)
	collisionWarnings := formatProjectCollisionWarnings(stateDir, filepath.Dir(absContractPath), initImportProject(absContractPath, o.project))

	opener := newStoreOpener(stateDir, cfg.Stores, stdin, diagnostics, getenv, storeName)
	defer opener.Close()
	opts := migrate.Options{
		Dir:            dir,
		Files:          files,
		Project:        o.project,
		Profile:        o.profile,
		StoreName:      storeName,
		StoreExplicit:  flagSet(f, "store"),
		OpenStore:      opener.open,
		DryRun:         o.dryRun,
		Wipe:           o.wipe,
		SkipHook:       o.noHook,
		SuggestedFlags: suggestedFlags,
	}

	isTTY := stdin != nil && initIsTerminal(stdin) && initOutIsTerminal(out) && !o.json
	canAutoTrust := isTTY && !o.yes
	planAutoTrust := !o.trustApprove && canAutoTrust && (!existedBefore || priorTrust == trust.StateTrusted)

	// Interactive TTY `withhold init` import (bare, --all-profiles, --wipe, or
	// explicit files without --yes): preview first without touching stores or
	// files, then ask once before applying.
	previewed := false
	previewWarnings := make(map[string]bool)
	if isTTY && !o.dryRun && !o.yes {
		previewOpts := opts
		previewOpts.DryRun = true
		previewOpts.OpenStore = nil
		var (
			pb              strings.Builder
			previewStore    string
			hasItems        bool
			destructiveWipe bool
			plannedSecrets  int
		)
		previewCtx := context.Background()
		if o.allProfiles {
			previewMulti, previewErr := migrate.ExecuteAllProfiles(previewCtx, previewOpts, nil, det)
			if previewErr != nil {
				return opener.reportError(previewErr, previewMulti.Store, migrateErrorCode)
			}
			formatMigrateMultiBody(&pb, previewMulti, o.trustApprove, planAutoTrust, false, false)
			if len(previewMulti.Profiles) == 0 {
				writeMigrateEmptyHints(&pb)
			}
			previewStore = previewMulti.Store
			hasItems = len(previewMulti.Profiles) > 0
			destructiveWipe = o.wipe && len(previewMulti.RemovePlanned) > 0
			plannedSecrets = countPlannedMultiSecrets(previewMulti)
			collectWarnings(previewWarnings, previewMulti.Warnings)
			for _, rep := range previewMulti.Profiles {
				collectWarnings(previewWarnings, rep.Warnings)
			}
		} else {
			previewReport, previewErr := migrate.Execute(previewCtx, previewOpts, nil, det)
			if previewErr != nil {
				return opener.reportError(previewErr, previewReport.Store, migrateErrorCode)
			}
			formatMigrateReportBody(&pb, previewReport, o.trustApprove, planAutoTrust, false, false, true)
			previewStore = previewReport.Store
			hasItems = len(previewReport.SourceFiles) > 0
			destructiveWipe = o.wipe && len(previewReport.RemovePlanned) > 0
			plannedSecrets = countPlannedSecrets(previewReport)
			collectWarnings(previewWarnings, previewReport.Warnings)
		}
		if hasItems {
			for _, warning := range collisionWarnings {
				writeMigrateWarning(&pb, warning)
				previewWarnings[warning] = true
			}
		}
		if _, err := io.WriteString(out, pb.String()); err != nil {
			return 1
		}
		if !hasItems {
			return 0
		}
		fmt.Fprint(diagnostics, formatInitConfirmPrompt(plannedSecrets, previewStore, destructiveWipe))
		line, readErr := readLineUnbuffered(stdin)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			if errors.Is(readErr, errTerminalInterrupted) {
				return 130
			}
			fmt.Fprintf(diagnostics, "withhold: cannot read confirmation: %v\n", readErr)
			return 1
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if errors.Is(readErr, io.EOF) && ans == "" {
			fmt.Fprintln(out, "Cancelled; no files or stores were modified.")
			return 0
		}
		confirmed := false
		if destructiveWipe {
			confirmed = ans == "y" || ans == "yes"
		} else {
			confirmed = ans == "" || ans == "y" || ans == "yes"
		}
		if !confirmed {
			fmt.Fprintln(out, "Cancelled; no files or stores were modified.")
			return 0
		}
		previewed = true
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if !o.dryRun && !previewed {
		for _, warning := range collisionWarnings {
			fmt.Fprintf(diagnostics, "withhold: warning: %s\n", warning)
		}
	}
	if o.allProfiles {
		return runInitImportAllProfiles(ctx, opts, o, existedBefore, priorTrust, canAutoTrust, previewed, previewWarnings, collisionWarnings, stateDir, out, diagnostics, det, opener)
	}

	report, err := migrate.Execute(ctx, opts, nil, det)
	if err != nil {
		return opener.reportError(err, report.Store, migrateErrorCode)
	}

	trusted := false
	if !o.dryRun && len(report.SourceFiles) > 0 {
		var trustCode int
		trusted, trustCode = resolveInitImportTrust(report.ContractPath, existedBefore, priorTrust, o.trustApprove, canAutoTrust, stateDir, diagnostics)
		if trustCode != 0 {
			return trustCode
		}
	}

	if o.json {
		return encodeJSON(out, diagnostics, initImportCLIReport{Schema: 1, Report: report, Trusted: trusted})
	}

	var b strings.Builder
	if previewed {
		formatMigrateAppliedSummary(&b, report, trusted, previewWarnings)
	} else {
		formatMigrateReportBody(&b, report, o.trustApprove, false, trusted, o.dryRun, true)
		if o.dryRun && len(report.SourceFiles) > 0 {
			for _, warning := range collisionWarnings {
				writeMigrateWarning(&b, warning)
			}
		}
	}
	explicitProfile := ""
	if flagSet(f, "profile") || flagSet(f, "p") {
		explicitProfile = o.profile
	}
	writeMigrateNextSteps(&b, report, o.trustApprove, o.wipe, trusted, opts.SuggestedFlags, explicitProfile, o.store, files, report.Wipeable(), false)
	if _, err := io.WriteString(out, b.String()); err != nil {
		return 1
	}
	return 0
}

func runInitImportAllProfiles(ctx context.Context, opts migrate.Options, o initOptions, existedBefore bool, priorTrust trust.State, canAutoTrust, previewed bool, previewWarnings map[string]bool, collisionWarnings []string, stateDir string, out, diagnostics io.Writer, det *detector.Detector, opener *storeOpener) int {
	multi, err := migrate.ExecuteAllProfiles(ctx, opts, nil, det)
	if err != nil {
		return opener.reportError(err, multi.Store, migrateErrorCode)
	}

	hasMigrated := len(multi.Profiles) > 0
	trusted := false
	if !o.dryRun && hasMigrated {
		var trustCode int
		trusted, trustCode = resolveInitImportTrust(multi.ContractPath, existedBefore, priorTrust, o.trustApprove, canAutoTrust, stateDir, diagnostics)
		if trustCode != 0 {
			return trustCode
		}
	}

	if o.json {
		return encodeJSON(out, diagnostics, initImportMultiCLIReport{Schema: 1, MultiReport: multi, Trusted: trusted})
	}

	var b strings.Builder
	if previewed {
		formatMigrateMultiAppliedSummary(&b, multi, trusted, previewWarnings)
	} else {
		formatMigrateMultiBody(&b, multi, o.trustApprove, false, trusted, o.dryRun)
		if o.dryRun && hasMigrated {
			for _, warning := range collisionWarnings {
				writeMigrateWarning(&b, warning)
			}
		}
	}

	if !hasMigrated {
		writeMigrateEmptyHints(&b)
	} else {
		first := multi.Profiles[0]
		first.RemovedFiles = multi.RemovedFiles
		first.RemovePlanned = multi.RemovePlanned
		allSources := make([]string, 0)
		for _, rep := range multi.Profiles {
			allSources = append(allSources, rep.SourceFiles...)
		}
		first.SourceFiles = allSources
		writeMigrateNextSteps(&b, first, o.trustApprove, o.wipe, trusted, opts.SuggestedFlags, "", o.store, nil, multi.Wipeable(), true)
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return 1
	}
	return 0
}

func formatMigrateMultiBody(b *strings.Builder, multi migrate.MultiReport, wantTrust, planAutoTrust, trusted, includeDryRunHeader bool) {
	if includeDryRunHeader && multi.DryRun {
		b.WriteString("Dry run: no files or stores were modified\n")
	}
	if len(multi.Profiles) == 0 {
		fmt.Fprintf(b, "Project: %s\n", multi.Project)
		if multi.Store != "" {
			fmt.Fprintf(b, "Store: %s\n", multi.Store)
		}
		fmt.Fprintf(b, "Config: %s\n", multi.ContractPath)
	}
	for _, rep := range multi.Profiles {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		formatMigrateReportBody(b, rep, false, false, false, false, false)
	}
	if len(multi.RemovedFiles) > 0 {
		fmt.Fprintf(b, "\nRemoved files: %s\n", strings.Join(multi.RemovedFiles, ", "))
	} else if len(multi.RemovePlanned) > 0 {
		fmt.Fprintf(b, "\nPlanned removals (--wipe): %s\n", strings.Join(multi.RemovePlanned, ", "))
	}
	if trusted {
		b.WriteString("Trust: approved\n")
	} else if multi.DryRun && len(multi.Profiles) > 0 {
		if wantTrust {
			b.WriteString("Trust: planned (--trust)\n")
		} else if planAutoTrust {
			b.WriteString("Trust: planned (approve)\n")
		}
	}
	for _, warning := range multi.Warnings {
		writeMigrateWarning(b, warning)
	}
	if len(multi.SubdirHints) > 0 {
		fmt.Fprintf(b, "Found .env files in subdirectories: %s\n", strings.Join(multi.SubdirHints, ", "))
		b.WriteString("Run 'withhold init' inside each service directory (or pass file paths explicitly).\n")
	}
}

func resolveInitImportTrust(contractPath string, existedBefore bool, priorTrust trust.State, explicitTrust, canAutoTrust bool, stateDir string, diagnostics io.Writer) (bool, int) {
	if existedBefore && priorTrust == trust.StateChanged {
		if explicitTrust {
			fmt.Fprintln(diagnostics, "withhold: refused --trust because withhold.toml already has unapproved changes; review with 'withhold trust status' and run 'withhold trust' to approve")
			return false, 2
		}
		if canAutoTrust {
			fmt.Fprintln(diagnostics, "withhold: skipped auto-trust because withhold.toml already had unapproved changes; review with 'withhold trust status' and run 'withhold trust' to approve")
		}
		return false, 0
	}
	if explicitTrust {
		return approveMigrateTrust(contractPath, stateDir, diagnostics)
	}
	if !canAutoTrust {
		return false, 0
	}
	if existedBefore && priorTrust != trust.StateTrusted {
		fmt.Fprintln(diagnostics, "withhold: skipped auto-trust because withhold.toml was not previously trusted; review withhold.toml and run 'withhold trust' to approve")
		return false, 0
	}
	return approveMigrateTrust(contractPath, stateDir, diagnostics)
}

func formatMigrateReportBody(b *strings.Builder, report migrate.Report, wantTrust, planAutoTrust, trusted, includeDryRunHeader, showRemovals bool) {
	if includeDryRunHeader && report.DryRun {
		b.WriteString("Dry run: no files or stores were modified\n")
	}
	fmt.Fprintf(b, "Project: %s\n", report.Project)
	fmt.Fprintf(b, "Profile: %s\n", report.Profile)
	fmt.Fprintf(b, "Store: %s\n", report.Store)
	fmt.Fprintf(b, "Config: %s\n", report.ContractPath)
	change := "unchanged"
	switch {
	case report.ContractCreated:
		change = "created"
	case report.ContractUpdated:
		change = "updated"
	case report.DryRun && len(report.SourceFiles) > 0:
		change = "planned"
	case report.DryRun && len(report.SourceFiles) == 0 && contractPathMissing(report.ContractPath):
		change = "none"
	}
	fmt.Fprintf(b, "Config change: %s\n", change)
	if len(report.SourceFiles) == 0 {
		b.WriteString("Source files: (none)\n")
	} else {
		fmt.Fprintf(b, "Source files: %s\n", strings.Join(report.SourceFiles, ", "))
	}
	b.WriteString("Keys:\n")
	if len(report.Keys) == 0 {
		b.WriteString("  (none)\n")
	} else {
		tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
		for _, key := range report.Keys {
			kind := "plain"
			if key.Secret {
				switch {
				case key.Empty:
					kind = "secret (empty, optional)"
				case key.Stored:
					kind = "secret -> " + report.Store
				case report.DryRun:
					kind = "secret (planned -> " + report.Store + ")"
				default:
					kind = "secret (not stored)"
				}
			}
			tags := make([]string, 0, 4)
			if key.Type != "" && key.Type != "string" {
				tags = append(tags, key.Type)
			}
			if key.Secret && !key.Empty {
				if len(key.AllowHosts) > 0 {
					tags = append(tags, "proxied: "+strings.Join(key.AllowHosts, ", "))
				} else {
					tags = append(tags, "injected")
				}
			}
			if key.LiveKey {
				tags = append(tags, "[LIVE KEY]")
			}
			if key.PublicPrefix {
				tags = append(tags, "[PUBLIC PREFIX]")
			}
			if len(tags) > 0 {
				fmt.Fprintf(tw, "  %s\t%s\t%s\n", key.Name, kind, strings.Join(tags, "  "))
			} else {
				fmt.Fprintf(tw, "  %s\t%s\t\n", key.Name, kind)
			}
		}
		_ = tw.Flush()
	}
	if report.HookInstalled {
		fmt.Fprintf(b, "Git hook: installed (%s)\n", report.HookPath)
	} else if report.HookPlanned {
		fmt.Fprintf(b, "Git hook: planned (%s)\n", report.HookPath)
	}
	if showRemovals {
		if len(report.RemovedFiles) > 0 {
			fmt.Fprintf(b, "Removed files: %s\n", strings.Join(report.RemovedFiles, ", "))
		} else if len(report.RemovePlanned) > 0 {
			fmt.Fprintf(b, "Planned removals (--wipe): %s\n", strings.Join(report.RemovePlanned, ", "))
		}
	}
	if trusted {
		b.WriteString("Trust: approved\n")
	} else if report.DryRun && len(report.SourceFiles) > 0 {
		if wantTrust {
			b.WriteString("Trust: planned (--trust)\n")
		} else if planAutoTrust {
			b.WriteString("Trust: planned (approve)\n")
		}
	}
	for _, warning := range report.Warnings {
		writeMigrateWarning(b, warning)
	}
	if len(report.SubdirHints) > 0 {
		fmt.Fprintf(b, "Found .env files in subdirectories: %s\n", strings.Join(report.SubdirHints, ", "))
		b.WriteString("Run 'withhold init' inside each service directory (or pass file paths explicitly).\n")
	}
}

func countPlannedSecrets(report migrate.Report) int {
	n := 0
	for _, key := range report.Keys {
		if key.Secret && !key.Empty {
			n++
		}
	}
	return n
}

func countStoredSecrets(report migrate.Report) int {
	n := 0
	for _, key := range report.Keys {
		if key.Secret && key.Stored {
			n++
		}
	}
	return n
}

func countPlannedMultiSecrets(multi migrate.MultiReport) int {
	n := 0
	for _, rep := range multi.Profiles {
		n += countPlannedSecrets(rep)
	}
	return n
}

func collectWarnings(dst map[string]bool, warnings []string) {
	for _, w := range warnings {
		dst[w] = true
	}
}

func pluralCount(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func formatInitConfirmPrompt(plannedSecrets int, store string, destructiveWipe bool) string {
	if destructiveWipe {
		if plannedSecrets > 0 {
			return fmt.Sprintf("\nImport %s into %s, update withhold.toml, and DELETE the plaintext files above? [y/N]: ", pluralCount(plannedSecrets, "secret", "secrets"), store)
		}
		return "\nUpdate withhold.toml and DELETE the plaintext files above? [y/N]: "
	}
	if plannedSecrets > 0 {
		return fmt.Sprintf("\nImport %s into %s and update withhold.toml? [Y/n]: ", pluralCount(plannedSecrets, "secret", "secrets"), store)
	}
	return "\nUpdate withhold.toml? [Y/n]: "
}

func formatMigrateAppliedSummary(b *strings.Builder, report migrate.Report, trusted bool, seenWarnings map[string]bool) {
	if stored := countStoredSecrets(report); stored > 0 {
		fmt.Fprintf(b, "Imported %s into %s (%s)\n", pluralCount(stored, "secret", "secrets"), report.Store, report.Profile)
	}
	switch {
	case report.ContractCreated:
		fmt.Fprintf(b, "Config: created %s\n", report.ContractPath)
	case report.ContractUpdated:
		fmt.Fprintf(b, "Config: updated %s\n", report.ContractPath)
	default:
		fmt.Fprintf(b, "Config: unchanged (%s)\n", report.ContractPath)
	}
	if report.HookInstalled {
		fmt.Fprintf(b, "Git hook: installed (%s)\n", report.HookPath)
	}
	if len(report.RemovedFiles) > 0 {
		fmt.Fprintf(b, "Removed files: %s\n", strings.Join(report.RemovedFiles, ", "))
	}
	if trusted {
		b.WriteString("Trust: approved\n")
	}
	for _, warning := range report.Warnings {
		if !seenWarnings[warning] {
			writeMigrateWarning(b, warning)
		}
	}
}

func formatMigrateMultiAppliedSummary(b *strings.Builder, multi migrate.MultiReport, trusted bool, seenWarnings map[string]bool) {
	created, updated := false, false
	hookPath := ""
	for _, rep := range multi.Profiles {
		if stored := countStoredSecrets(rep); stored > 0 {
			fmt.Fprintf(b, "Imported %s into %s (%s)\n", pluralCount(stored, "secret", "secrets"), rep.Store, rep.Profile)
		}
		if rep.ContractCreated {
			created = true
		}
		if rep.ContractUpdated {
			updated = true
		}
		if rep.HookInstalled && hookPath == "" {
			hookPath = rep.HookPath
		}
	}
	switch {
	case created:
		fmt.Fprintf(b, "Config: created %s\n", multi.ContractPath)
	case updated:
		fmt.Fprintf(b, "Config: updated %s\n", multi.ContractPath)
	default:
		fmt.Fprintf(b, "Config: unchanged (%s)\n", multi.ContractPath)
	}
	if hookPath != "" {
		fmt.Fprintf(b, "Git hook: installed (%s)\n", hookPath)
	}
	if len(multi.RemovedFiles) > 0 {
		fmt.Fprintf(b, "Removed files: %s\n", strings.Join(multi.RemovedFiles, ", "))
	}
	if trusted {
		b.WriteString("Trust: approved\n")
	}
	for _, rep := range multi.Profiles {
		for _, warning := range rep.Warnings {
			if !seenWarnings[warning] {
				writeMigrateWarning(b, warning)
			}
		}
	}
	for _, warning := range multi.Warnings {
		if !seenWarnings[warning] {
			writeMigrateWarning(b, warning)
		}
	}
}

func writeMigrateWarning(b *strings.Builder, warning string) {
	if warning == "no stray .env files found" {
		b.WriteString("Note: no .env* files found\n")
		return
	}
	fmt.Fprintf(b, "Warning: %s\n", warning)
}

func contractPathMissing(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return os.IsNotExist(err)
}

func remainingSourceFiles(sources, removed []string) []string {
	removedSet := make(map[string]bool, len(removed))
	for _, name := range removed {
		removedSet[name] = true
	}
	remaining := make([]string, 0, len(sources))
	for _, name := range sources {
		if !removedSet[name] {
			remaining = append(remaining, name)
		}
	}
	return remaining
}

func writeMigrateNextSteps(b *strings.Builder, report migrate.Report, wantTrust, wantWipe, trusted bool, suggestedFlags []string, explicitProfile, flagStore string, explicitFiles []string, wipeable, allProfiles bool) {
	if len(report.SourceFiles) == 0 {
		writeMigrateEmptyHints(b)
		return
	}
	storeSuffix := storeFlagSuffix(flagStore)
	runCmd := fmt.Sprintf("withhold run -p %s%s <command>", report.Profile, storeSuffix)
	if report.DefaultProfile != "" && report.Profile == report.DefaultProfile {
		runCmd = fmt.Sprintf("withhold run%s <command>", storeSuffix)
	}
	if report.DryRun {
		applyArgs := []string{"withhold", "init", "--yes"}
		for _, tok := range suggestedFlags {
			if tok == "--dry-run" || tok == "--yes" {
				continue
			}
			applyArgs = append(applyArgs, formatShellToken(tok))
		}
		if allProfiles {
			applyArgs = append(applyArgs, "--all-profiles")
		} else {
			if explicitProfile != "" {
				applyArgs = append(applyArgs, "-p", formatShellToken(explicitProfile))
			}
			for _, file := range explicitFiles {
				applyArgs = append(applyArgs, formatShellToken(file))
			}
		}
		applyCmd := strings.Join(applyArgs, " ")
		extras := make([]string, 0, 2)
		if !wantTrust {
			extras = append(extras, "--trust to approve")
		}
		if !wantWipe && wipeable {
			extras = append(extras, "--wipe to remove plaintext files")
		}
		if len(extras) > 0 {
			fmt.Fprintf(b, "Next step: Run '%s' (or drop --yes to confirm interactively; add %s), then run '%s'.\n", applyCmd, strings.Join(extras, ", "), runCmd)
		} else {
			fmt.Fprintf(b, "Next step: Run '%s' (or drop --yes to confirm interactively), then run '%s'.\n", applyCmd, runCmd)
		}
		return
	}
	b.WriteString("Next steps:\n")
	remaining := remainingSourceFiles(report.SourceFiles, report.RemovedFiles)
	if len(remaining) > 0 {
		noun := "file"
		if len(remaining) > 1 {
			noun = "files"
		}
		switch {
		case len(report.RemovedFiles) > 0:
			fmt.Fprintf(b, "  Remove remaining plaintext source %s when ready: %s\n", noun, strings.Join(remaining, ", "))
		case wipeable && allProfiles:
			fmt.Fprintf(b, "  Remove plaintext source %s when ready (or run 'withhold init --all-profiles%s --wipe'): %s\n", noun, storeSuffix, strings.Join(remaining, ", "))
		case wipeable && len(explicitFiles) > 0:
			quotedFiles := make([]string, 0, len(explicitFiles))
			for _, file := range explicitFiles {
				quotedFiles = append(quotedFiles, formatShellToken(file))
			}
			profileSuffix := ""
			if explicitProfile != "" {
				profileSuffix = " -p " + formatShellToken(explicitProfile)
			}
			fmt.Fprintf(b, "  Remove plaintext source %s when ready (or run 'withhold init%s%s --wipe %s'): %s\n", noun, profileSuffix, storeSuffix, strings.Join(quotedFiles, " "), strings.Join(remaining, ", "))
		case wipeable:
			fmt.Fprintf(b, "  Remove plaintext source %s when ready (or re-run with --wipe): %s\n", noun, strings.Join(remaining, ", "))
		default:
			fmt.Fprintf(b, "  Remove plaintext source %s when ready: %s\n", noun, strings.Join(remaining, ", "))
		}
	}
	if !trusted {
		b.WriteString("  withhold trust\n")
	}
	fmt.Fprintf(b, "  %s\n", runCmd)
	if tip := detectTaskRunnerTip("."); tip != nil {
		fmt.Fprintf(b, "  For agents & CI (%s): %s\n", tip.runner, tip.snippet)
	}
	if mcpFiles, err := mcp.DiscoverConfigFiles("."); err == nil && len(mcpFiles) > 0 {
		fmt.Fprintf(b, "  Found MCP config (%s): run 'withhold mcp rescue' to move MCP keys off disk.\n", strings.Join(mcpFiles, ", "))
	}
}

func writeMigrateEmptyHints(b *strings.Builder) {
	if name := contract.FindTemplateFile("."); name != "" {
		fmt.Fprintf(b, "Hint: seed withhold.toml from %s with 'withhold init --template %s'.\n", name, name)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return
	}
	for dir := filepath.Dir(cwd); ; dir = filepath.Dir(dir) {
		contractPath := filepath.Join(dir, contract.Filename)
		if info, statErr := os.Lstat(contractPath); statErr == nil && info.Mode().IsRegular() {
			fmt.Fprintf(b, "Note: an ancestor directory already has withhold.toml at %s.\n", contractPath)
			break
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
}

type taskRunnerTip struct {
	runner  string
	snippet string
}

func detectTaskRunnerTip(dir string) *taskRunnerTip {
	checks := []struct {
		file    string
		runner  string
		snippet string
	}{
		{"package.json", "package.json", `"test": "withhold run -p test <your-test-cmd>"`},
		{"Makefile", "Makefile", `test: ; withhold run -p test <your-test-cmd>`},
		{"justfile", "justfile", `test: ; withhold run -p test <your-test-cmd>`},
		{"pyproject.toml", "pytest", `withhold run -p test pytest`},
	}
	for _, c := range checks {
		if info, err := os.Lstat(filepath.Join(dir, c.file)); err == nil && info.Mode().IsRegular() {
			return &taskRunnerTip{runner: c.runner, snippet: c.snippet}
		}
	}
	return nil
}

func migrateErrorCode(err error) int {
	if errors.Is(err, context.Canceled) {
		return 130
	}
	if errors.Is(err, secretstore.ErrUnavailable) || errors.Is(err, secretstore.ErrLocked) || errors.Is(err, migrate.ErrUsage) {
		return 2
	}
	message := err.Error()
	if strings.HasPrefix(message, "contract:") ||
		strings.HasPrefix(message, "withhold.toml:") {
		return 2
	}
	return 1
}
