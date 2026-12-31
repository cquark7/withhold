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
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/inspect"
	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/mcp"
)

var (
	scanIsTerminal = inspect.IsTerminal
	scanEnviron    = os.Environ
)

type scanOptions struct {
	dir, configPath, confidence, maxBytes, scanTimeout string
	format                                             string
	gitRange                                           string
	exclude, ignoreFile                                stringList
	json, noDefaultExcludes                            bool
	staged, git, home                                  bool
	maxCommits                                         int
}

func newScanFlagSet(o *scanOptions) *flag.FlagSet {
	f := flag.NewFlagSet("scan", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.BoolVar(&o.staged, "staged", false, "scan added lines in the Git index (git diff --cached)")
	f.BoolVar(&o.git, "git", false, "scan added lines across Git commit history")
	f.BoolVar(&o.home, "home", false, "audit shell histories/profiles, dotfiles, and AI/MCP configs (read-only)")
	f.StringVar(&o.format, "format", "", "output format: text, json, or sarif (default: text)")
	f.BoolVar(&o.json, "json", false, "shorthand for --format json")
	f.StringVar(&o.gitRange, "git-range", "", "Git revision or range for --git (default: HEAD)")
	f.IntVar(&o.maxCommits, "max-commits", 0, "maximum commits to inspect with --git (0 means unlimited)")
	f.StringVar(&o.confidence, "confidence", "", "low, medium, high, any, or off (default: config, built-in medium)")
	f.Var(&o.exclude, "exclude", "exclude a relative file or directory subtree (repeatable)")
	f.Var(&o.ignoreFile, "ignore-file", "load literal path exclusions from file (repeatable; not auto-loaded)")
	f.BoolVar(&o.noDefaultExcludes, "no-default-excludes", false, "include paths excluded by default dependency and build/cache filters")
	f.StringVar(&o.maxBytes, "max-bytes", "", "per-input cap (bytes or k/m/g, max 128m; default: config, else 32m)")
	f.StringVar(&o.scanTimeout, "scan-timeout", "", "per-input read/scan deadline (default: config, built-in 10s)")
	f.StringVar(&o.dir, "dir", "", "directory containing the default config.toml (no state is written)")
	f.StringVar(&o.configPath, "config", "", "TOML user configuration (default WITHHOLD_CONFIG or DIR/config.toml)")
	return f
}

func scanCommand(out, diagnostics io.Writer, stdin *os.File, args []string, getenv func(string) string) int {
	var o scanOptions
	f := newScanFlagSet(&o)
	paths, showHelp, err := parseArgs(f, args)
	if showHelp {
		return help(out, "scan", getenv)
	}
	usage := func(message string) int { return commandUsageError(diagnostics, "scan", message) }
	if err != nil {
		return usage(err.Error())
	}
	outputFormat := inspect.FormatText
	if flagSet(f, "format") {
		switch strings.ToLower(strings.TrimSpace(o.format)) {
		case "text":
			outputFormat = inspect.FormatText
		case "json":
			outputFormat = inspect.FormatJSON
		case "sarif":
			outputFormat = inspect.FormatSARIF
		default:
			return usage(fmt.Sprintf("unknown --format %q; use text, json, or sarif", o.format))
		}
	}
	if o.json {
		if flagSet(f, "format") && outputFormat != inspect.FormatJSON {
			return usage(fmt.Sprintf("--json cannot be combined with --format %s", outputFormat))
		}
		outputFormat = inspect.FormatJSON
	}
	buildInfo, _ := debug.ReadBuildInfo()
	toolVersion := displayVersion(version, buildInfo)
	if o.staged && len(paths) != 0 {
		return usage("--staged cannot be combined with paths")
	}
	if o.staged && len(o.exclude) != 0 {
		return usage("--staged cannot be combined with --exclude")
	}
	if o.staged && len(o.ignoreFile) != 0 {
		return usage("--staged cannot be combined with --ignore-file")
	}
	gitRepoDir := "."
	if o.git {
		if o.staged {
			return usage("--git cannot be combined with --staged")
		}
		if len(paths) > 1 {
			return usage("--git accepts at most one repository directory")
		}
		if len(paths) == 1 {
			if paths[0] == "-" {
				return usage("--git does not accept stdin")
			}
			info, statErr := os.Stat(paths[0])
			if statErr != nil || !info.IsDir() {
				return usage("--git path must be a repository directory")
			}
			gitRepoDir = paths[0]
		}
		if len(o.exclude) != 0 {
			return usage("--git cannot be combined with --exclude")
		}
		if len(o.ignoreFile) != 0 {
			return usage("--git cannot be combined with --ignore-file")
		}
	} else {
		if flagSet(f, "git-range") {
			return usage("--git-range requires --git")
		}
		if flagSet(f, "max-commits") {
			return usage("--max-commits requires --git")
		}
	}
	if o.home {
		if o.staged {
			return usage("--home cannot be combined with --staged")
		}
		if o.git {
			return usage("--home cannot be combined with --git")
		}
		if len(paths) != 0 {
			return usage("--home cannot be combined with paths")
		}
		if len(o.exclude) != 0 {
			return usage("--home cannot be combined with --exclude")
		}
		if len(o.ignoreFile) != 0 {
			return usage("--home cannot be combined with --ignore-file")
		}
	}
	if o.maxCommits < 0 {
		return usage("--max-commits must be 0 or greater")
	}
	if !o.staged && !o.git && !o.home && len(paths) == 0 {
		paths = []string{scanDefaultTarget(stdin)}
	}
	stdinCount := 0
	for _, path := range paths {
		if path == "-" {
			stdinCount++
		}
	}
	if stdinCount > 1 {
		return usage("stdin may be specified only once")
	}
	for _, exclusion := range o.exclude {
		if exclusion == "" {
			return usage("--exclude requires a nonempty path")
		}
	}
	for _, ignorePath := range o.ignoreFile {
		if strings.TrimSpace(ignorePath) == "" {
			return usage("--ignore-file requires a nonempty path")
		}
	}
	path, explicit, err := resolveConfigPath(o.dir, o.configPath, flagSet(f, "config"), getenv)
	if err != nil {
		return usage(err.Error())
	}
	c, err := loadConfig(path, explicit, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	if err := c.Validate(); err != nil {
		writeError(diagnostics, err)
		return 2
	}
	if flagSet(f, "confidence") {
		c.Scan.Confidence = o.confidence
	}
	if flagSet(f, "max-bytes") {
		c.Scan.MaxBytes = o.maxBytes
	}
	if flagSet(f, "scan-timeout") {
		c.Scan.Timeout = o.scanTimeout
	}
	if err := c.Validate(); err != nil {
		return usage(err.Error())
	}
	limit, err := config.Size(c.Scan.MaxBytes)
	if err != nil {
		return usage(err.Error())
	}
	timeout, err := time.ParseDuration(c.Scan.Timeout)
	if err != nil || timeout <= 0 {
		return usage("timeout must be a positive duration (for example 10s)")
	}
	settings := inspect.Selection{
		Secrets:       true,
		SecretVersion: detector.Version,
		Confidence:    c.Scan.Confidence,
		MaxBytes:      limit,
		ScanTimeout:   timeout.String(),
	}
	excludes := make([]string, 0, len(c.Scan.Exclude)+len(o.exclude))
	excludes = append(excludes, c.Scan.Exclude...)
	for _, ignorePath := range o.ignoreFile {
		entries, err := loadIgnoreFile(ignorePath)
		if err != nil {
			return usage(err.Error())
		}
		excludes = append(excludes, entries...)
	}
	excludes = append(excludes, o.exclude...)
	options := inspect.Options{Paths: paths, Stdin: stdin, Exclude: excludes, MaxBytes: limit, Timeout: timeout}
	var diffSkipPath func(string) bool
	if !o.noDefaultExcludes && (o.git || o.staged || (!o.home && (len(paths) != 1 || paths[0] != "-"))) {
		skipPath, err := detector.DefaultPathFilter()
		if err != nil {
			return usage("cannot initialize bundled path prefilter")
		}
		if o.git || o.staged {
			diffSkipPath = skipPath
		} else {
			options.SkipPath = skipPath
		}
	}
	s := styleFor(out, getenv)

	var (
		homeDir     string
		homeTargets []inspect.HomeLeakTarget
		homeMeta    map[string]homeTargetMeta
		homePaths   []string
	)
	if o.home {
		options.Exclude = nil
		options.DecodeZshHistory = true
		homeDir, err = resolveUserHomeDir(getenv)
		if err != nil {
			writeError(diagnostics, err)
			return 2
		}
		homeTargets, err = inspect.DiscoverHomeTargets(inspect.HomeDiscoveryOptions{
			HomeDir: homeDir,
			GOOS:    runtime.GOOS,
			Getenv:  getenv,
		})
		if err != nil {
			writeError(diagnostics, err)
			return 2
		}
		if len(homeTargets) == 0 && outputFormat != inspect.FormatText {
			output, err := inspect.NewOutputWithFormat(out, diagnostics, outputFormat, toolVersion, settings)
			if err != nil {
				return usage("cannot write scan report")
			}
			output.SetColor(s.color)
			if output.Finish(inspect.Summary{Complete: true, Skipped: map[string]int{}}) != nil {
				fmt.Fprintln(diagnostics, "withhold: cannot complete scan report")
				return 2
			}
			return 0
		}
		homePaths = make([]string, len(homeTargets))
		if outputFormat == inspect.FormatText {
			homeMeta = make(map[string]homeTargetMeta, len(homeTargets))
		}
		for i, target := range homeTargets {
			homePaths[i] = target.Path
			if outputFormat != inspect.FormatText {
				continue
			}
			meta := homeTargetMeta{target: target}
			isJSONToolConfig := target.Kind == inspect.HomeSinkToolConfig && strings.EqualFold(filepath.Ext(target.Path), ".json")
			if target.Kind == inspect.HomeSinkMCPConfig || isJSONToolConfig {
				hasMCP, wrapped := mcp.InspectConfigProtection(target.Path)
				meta.hasMCPServers = hasMCP
				meta.wrappedServers = wrapped
				if hasMCP && target.Kind != inspect.HomeSinkMCPConfig {
					meta.target.Kind = inspect.HomeSinkMCPConfig
				}
			}
			homeMeta[homeMetaKey(target.Path)] = meta
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	localScanner, err := inspect.NewLocalScanner(c.Scan.Confidence)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	defer localScanner.Close()
	if errors.Is(ctx.Err(), context.Canceled) {
		return 130
	}

	var activeScanner inspect.Scanner = &inspect.PublicPrefixScanner{Base: localScanner}
	if o.home {
		activeScanner = &inspect.JWTExpiryScanner{Base: activeScanner}
	}

	// Home text mode renders a grouped audit report (categories, MCP protection
	// badges, shortened paths, loose-permission notes, and ambient shell env).
	// JSON and SARIF stream through inspect.Output unchanged for schema stability.
	if o.home && outputFormat == inspect.FormatText {
		return runHomeTextScan(ctx, out, diagnostics, s, homeDir, homePaths, homeMeta, options, activeScanner, localScanner)
	}

	output, err := inspect.NewOutputWithFormat(out, diagnostics, outputFormat, toolVersion, settings)
	if err != nil {
		return usage("cannot write scan report")
	}
	output.SetColor(s.color)
	yield := func(result inspect.Result) error {
		return output.Write(result)
	}
	var summary inspect.Summary
	var runErr error
	switch {
	case o.staged:
		summary, runErr = inspect.RunStaged(ctx, inspect.StagedOptions{RepoDir: ".", MaxBytes: limit, Timeout: timeout, SkipPath: diffSkipPath}, activeScanner, yield)
	case o.home:
		options.Paths = homePaths
		options.SkipPath = nil
		summary, runErr = inspect.Run(ctx, options, activeScanner, yield)
	case o.git:
		summary, runErr = inspect.RunGit(ctx, inspect.GitOptions{
			RepoDir:    gitRepoDir,
			RevRange:   o.gitRange,
			MaxCommits: o.maxCommits,
			MaxBytes:   limit,
			Timeout:    timeout,
			SkipPath:   diffSkipPath,
		}, activeScanner, yield)
	default:
		summary, runErr = inspect.Run(ctx, options, activeScanner, yield)
	}
	if runErr != nil {
		writeError(diagnostics, runErr)
		return exitCodeForError(runErr, 2)
	}
	if output.Finish(summary) != nil {
		fmt.Fprintln(diagnostics, "withhold: cannot complete scan report")
		return 2
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return 130
	}
	if !summary.Complete {
		return 2
	}
	if summary.Findings != 0 {
		return 1
	}
	return 0
}

type homeTargetMeta struct {
	target         inspect.HomeLeakTarget
	hasMCPServers  bool
	wrappedServers int
}

type homeCategoryID int

const (
	homeCatHistory homeCategoryID = iota
	homeCatProfile
	homeCatAIMCP
	homeCatStaleBackup
	homeCatDotfile
)

var homeCategoryOrder = []homeCategoryID{
	homeCatHistory,
	homeCatProfile,
	homeCatAIMCP,
	homeCatStaleBackup,
	homeCatDotfile,
}

func homeCategoryLabel(cat homeCategoryID) string {
	switch cat {
	case homeCatHistory:
		return "Shell histories"
	case homeCatProfile:
		return "Shell profiles"
	case homeCatAIMCP:
		return "AI & MCP configs"
	case homeCatStaleBackup:
		return "Stale backups"
	default:
		return "Dev dotfiles"
	}
}

func homeCategoryForKind(kind inspect.HomeSinkKind) homeCategoryID {
	switch kind {
	case inspect.HomeSinkHistory:
		return homeCatHistory
	case inspect.HomeSinkShellProfile:
		return homeCatProfile
	case inspect.HomeSinkMCPConfig, inspect.HomeSinkToolConfig:
		return homeCatAIMCP
	case inspect.HomeSinkStaleBackup:
		return homeCatStaleBackup
	default:
		return homeCatDotfile
	}
}

type homeFileFinding struct {
	path     string
	meta     homeTargetMeta
	findings []detector.TextFinding
}

type homeCategoryOutcome struct {
	scanned int
	errors  int
	skipped int
}

func homeMetaKey(path string) string {
	return homeMetaKeyForOS(path, runtime.GOOS)
}

func homeMetaKeyForOS(path, goos string) string {
	clean := filepath.Clean(path)
	if goos == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}

func runHomeTextScan(
	ctx context.Context,
	out, diagnostics io.Writer,
	s styler,
	homeDir string,
	homePaths []string,
	homeMeta map[string]homeTargetMeta,
	options inspect.Options,
	activeScanner inspect.Scanner,
	envScanner inspect.Scanner,
) int {
	var (
		summary = inspect.Summary{Complete: true, Skipped: map[string]int{}}
		results []homeFileFinding
	)
	canonicalMeta := make(map[string]homeTargetMeta, len(homeMeta))
	for _, m := range homeMeta {
		p := m.target.Path
		if resolved, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
			canonicalMeta[homeMetaKey(filepath.Join(resolved, filepath.Base(p)))] = m
		}
	}
	lookupMeta := func(rawPath string) (homeTargetMeta, string, bool) {
		abs := resolveResultPath(rawPath)
		if meta, ok := homeMeta[homeMetaKey(abs)]; ok {
			return meta, abs, true
		}
		if meta, ok := homeMeta[homeMetaKey(rawPath)]; ok {
			return meta, abs, true
		}
		if resolved, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
			if meta, ok := canonicalMeta[homeMetaKey(filepath.Join(resolved, filepath.Base(abs)))]; ok {
				return meta, abs, true
			}
		}
		return homeTargetMeta{}, abs, false
	}
	outcomes := make(map[homeCategoryID]*homeCategoryOutcome, len(homeCategoryOrder))
	for _, cat := range homeCategoryOrder {
		outcomes[cat] = &homeCategoryOutcome{}
	}
	fileIssues := make(map[string]bool)

	if len(homePaths) > 0 {
		options.Paths = homePaths
		options.SkipPath = nil
		var runErr error
		summary, runErr = inspect.Run(ctx, options, activeScanner, func(r inspect.Result) error {
			if r.Error != "" {
				fmt.Fprintln(diagnostics, inspect.DiagnosticDetail(r))
			}
			if r.Path == nil {
				return nil
			}
			meta, abs, ok := lookupMeta(*r.Path)
			path := abs
			if ok && meta.target.Path != "" {
				path = meta.target.Path
			}
			cat := homeCategoryForKind(meta.target.Kind)
			if r.Scanned {
				outcomes[cat].scanned++
			}
			if r.Error != "" {
				outcomes[cat].errors++
				fileIssues[homeMetaKey(path)] = true
			}
			if r.Skipped != "" {
				outcomes[cat].skipped++
			}
			if len(r.Findings) > 0 {
				fileIssues[homeMetaKey(path)] = true
				results = append(results, homeFileFinding{
					path:     path,
					meta:     meta,
					findings: r.Findings,
				})
			}
			return nil
		})
		if runErr != nil {
			writeError(diagnostics, runErr)
			return exitCodeForError(runErr, 2)
		}
	}

	var ambientFindings []inspect.AmbientEnvFinding
	if ctx.Err() == nil {
		if envHits, envErr := inspect.ScanAmbientEnv(ctx, scanEnviron(), envScanner); envErr == nil {
			ambientFindings = envHits
		}
	}

	if errors.Is(ctx.Err(), context.Canceled) {
		return 130
	}

	writeHomeAuditReport(out, s, homeDir, homeMeta, outcomes, fileIssues, results, summary, ambientFindings)

	if !summary.Complete {
		return 2
	}
	if summary.Findings != 0 {
		return 1
	}
	return 0
}

func resolveResultPath(p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	if abs, err := filepath.Abs(p); err == nil {
		return filepath.Clean(abs)
	}
	return p
}

func writeHomeAuditReport(
	out io.Writer,
	s styler,
	homeDir string,
	homeMeta map[string]homeTargetMeta,
	outcomes map[homeCategoryID]*homeCategoryOutcome,
	fileIssues map[string]bool,
	results []homeFileFinding,
	summary inspect.Summary,
	ambientFindings []inspect.AmbientEnvFinding,
) {
	if len(homeMeta) == 0 {
		fmt.Fprintf(out, "%s — no standard home leak sinks found.\n", s.ok("Clean"))
		writeAmbientEnvSection(out, s, ambientFindings)
		return
	}

	type catStats struct {
		files     int
		scanned   int
		errors    int
		findings  int
		protected int
	}
	stats := make(map[homeCategoryID]*catStats, len(homeCategoryOrder))
	for _, cat := range homeCategoryOrder {
		st := &catStats{}
		if outc := outcomes[cat]; outc != nil {
			st.scanned = outc.scanned
			st.errors = outc.errors
		}
		stats[cat] = st
	}
	for key, meta := range homeMeta {
		cat := homeCategoryForKind(meta.target.Kind)
		stats[cat].files++
		if meta.wrappedServers > 0 && !fileIssues[key] {
			stats[cat].protected++
		}
	}

	grouped := make(map[homeCategoryID][]homeFileFinding)
	for _, res := range results {
		cat := homeCategoryForKind(res.meta.target.Kind)
		stats[cat].findings += len(res.findings)
		grouped[cat] = append(grouped[cat], res)
	}

	fileWord := "files"
	if summary.FilesScanned == 1 {
		fileWord = "file"
	}
	fmt.Fprintf(out, "%s %s\n\n",
		s.bold("Home audit"),
		s.dim(fmt.Sprintf("— %d %s scanned", summary.FilesScanned, fileWord)))

	rows := make([][]styledCell, 0, len(homeCategoryOrder))
	for _, cat := range homeCategoryOrder {
		st := stats[cat]
		if st.files == 0 && st.findings == 0 && st.errors == 0 {
			continue
		}
		countStr := fmt.Sprintf("%d %s", st.files, pluralWord(st.files, "file", "files"))
		var partsPlain []string
		var partsStyled []string
		if st.findings > 0 {
			txt := fmt.Sprintf("%d %s", st.findings, pluralWord(st.findings, "finding", "findings"))
			partsPlain = append(partsPlain, txt)
			partsStyled = append(partsStyled, s.err(txt))
		}
		if st.errors > 0 {
			txt := fmt.Sprintf("%d %s", st.errors, pluralWord(st.errors, "error", "errors"))
			partsPlain = append(partsPlain, txt)
			partsStyled = append(partsStyled, s.warn(txt))
		}
		var statusPlain, statusStyled string
		switch {
		case len(partsPlain) > 0:
			statusPlain = strings.Join(partsPlain, ", ")
			statusStyled = strings.Join(partsStyled, ", ")
		case !summary.Complete || st.scanned < st.files:
			statusPlain = "incomplete"
			statusStyled = s.warn("incomplete")
		default:
			statusPlain = "clean"
			statusStyled = s.ok("clean")
		}
		if st.protected > 0 {
			badge := fmt.Sprintf(" (%d protected by withhold)", st.protected)
			statusPlain += badge
			statusStyled += s.dim(badge)
		}
		rows = append(rows, []styledCell{
			plainCell(homeCategoryLabel(cat)),
			cell(countStr, s.dim(countStr)),
			cell(statusPlain, statusStyled),
		})
	}
	writeAlignedRows(out, "  ", 2, rows)

	if len(results) > 0 {
		fmt.Fprintf(out, "\n%s\n", s.bold("Findings"))
		for _, cat := range homeCategoryOrder {
			files := grouped[cat]
			if len(files) == 0 {
				continue
			}
			sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
			fmt.Fprintf(out, "\n  %s\n", s.bold(homeCategoryLabel(cat)))
			for _, ff := range files {
				short := shortenHomePath(ff.path, homeDir)
				displayShort := inspect.SanitizeDisplay(short)
				permNote := ""
				if runtime.GOOS != "windows" && ff.meta.target.Mode != 0 && ff.meta.target.Mode.Perm()&0o077 != 0 {
					permNote = s.warn(fmt.Sprintf(" (mode %04o — run chmod 600 %s)", ff.meta.target.Mode.Perm(), quoteHomeShellArg(short, ff.path)))
				}
				fmt.Fprintf(out, "    %s%s\n", s.arg(displayShort), permNote)
				for _, f := range ff.findings {
					kindStyled := s.warn(f.Kind)
					if f.Kind == "secret" {
						kindStyled = s.err(f.Kind)
					}
					note := ""
					if f.Encoded {
						note += s.dim(" (encoded source)")
					}
					if f.Expired {
						note += s.dim(" (expired)")
					}
					loc := s.dim(fmt.Sprintf(":%d:%d", f.StartLine, f.StartColumn))
					fmt.Fprintf(out, "      %s  %s  %s%s\n", loc, kindStyled, s.bold(f.RuleID), note)
				}
				if fix := homeFileFixHint(ff.meta, short, ff.path); fix != "" {
					fmt.Fprintf(out, "      %s %s\n", s.dim("Fix:"), fix)
				}
			}
		}
	}

	writeAmbientEnvSection(out, s, ambientFindings)

	var skipped []string
	for reason, count := range summary.Skipped {
		skipped = append(skipped, fmt.Sprintf("%s: %d", reason, count))
	}
	sort.Strings(skipped)
	skippedSuffix := ""
	if len(skipped) != 0 {
		skippedSuffix = " Skipped: " + strings.Join(skipped, ", ") + "."
	}

	fmt.Fprintln(out)
	switch {
	case !summary.Complete:
		fmt.Fprintf(out, "%s — %d %s, %d %s (%d %s scanned).%s\n",
			s.warn("Scan incomplete"),
			summary.Findings, pluralWord(summary.Findings, "finding", "findings"),
			summary.Errors, pluralWord(summary.Errors, "error", "errors"),
			summary.FilesScanned, pluralWord(summary.FilesScanned, "file", "files"),
			skippedSuffix)
	case summary.Findings == 0:
		fmt.Fprintf(out, "%s — %d %s scanned, no secrets found.%s\n",
			s.ok("Clean"),
			summary.FilesScanned, pluralWord(summary.FilesScanned, "file", "files"),
			skippedSuffix)
	default:
		countText := fmt.Sprintf("%d %s", summary.Findings, pluralWord(summary.Findings, "finding", "findings"))
		fmt.Fprintf(out, "%s in %d %s (%d %s scanned).%s\n",
			s.err(countText),
			summary.InputsWithFindings, pluralWord(summary.InputsWithFindings, "file", "files"),
			summary.FilesScanned, pluralWord(summary.FilesScanned, "file", "files"),
			skippedSuffix)
	}
}

func writeAmbientEnvSection(out io.Writer, s styler, ambient []inspect.AmbientEnvFinding) {
	if len(ambient) == 0 {
		return
	}
	fmt.Fprintf(out, "\n%s %s\n",
		s.bold("Active shell environment"),
		s.dim("(not counted as file leaks)"))
	rows := make([][]styledCell, 0, len(ambient))
	for _, f := range ambient {
		name := inspect.SanitizeDisplay(f.VarName)
		rows = append(rows, []styledCell{
			cell(name, s.warn(name)),
			cell(f.RuleID, s.bold(f.RuleID)),
		})
	}
	writeAlignedRows(out, "  ", 2, rows)
	fmt.Fprintf(out, "  %s Exported keys are visible to every AI agent launched from this shell.\n", s.dim("Tip:"))
	fmt.Fprintf(out, "       Store with 'withhold set <VAR> --shared' and run via 'withhold run --shared <cmd>'.\n")
}

func homeFileFixHint(meta homeTargetMeta, shortPath, fullPath string) string {
	switch meta.target.Kind {
	case inspect.HomeSinkMCPConfig:
		return fmt.Sprintf("withhold mcp rescue %s", quoteHomeShellArg(shortPath, fullPath))
	case inspect.HomeSinkShellProfile:
		return "move to 'withhold set <VAR> --shared', remove from profile, and run via 'withhold run --shared <cmd>'"
	case inspect.HomeSinkHistory:
		return "rotate exposed credentials and avoid passing secrets on the command line (use 'withhold run')"
	case inspect.HomeSinkStaleBackup:
		return "rotate if still live, then remove stale backup file"
	case inspect.HomeSinkDotfile:
		return "rotate exposed credentials or move to your secret store / credential helper"
	default:
		return "switch to env-var references or remove unused config (and rotate if exposed)"
	}
}

// quoteHomeShellArg produces a copy-paste-safe shell argument that preserves ~
// expansion on POSIX shells (since '~/...' does not expand inside quotes) and
// uses the full path on Windows without doubling backslashes.
func quoteHomeShellArg(shortPath, fullPath string) string {
	return quoteHomeShellArgForOS(shortPath, fullPath, runtime.GOOS)
}

func quoteHomeShellArgForOS(shortPath, fullPath, goos string) string {
	if goos == "windows" {
		return quoteWindowsShellArg(fullPath)
	}
	if strings.HasPrefix(shortPath, "~/") {
		rest := shortPath[2:]
		if needsPOSIXQuoting(rest) {
			return "~/" + quotePOSIXShellArg(rest)
		}
		return shortPath
	}
	return quotePOSIXShellArg(shortPath)
}

func needsPOSIXQuoting(arg string) bool {
	if arg == "" {
		return true
	}
	if strings.ContainsAny(arg, " \t\n\r'\"\\$`!&|;<>()*?[]{}#%=~") {
		return true
	}
	for _, r := range arg {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func quotePOSIXShellArg(arg string) string {
	if !needsPOSIXQuoting(arg) {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}

func quoteWindowsShellArg(arg string) string {
	if arg == "" {
		return `""`
	}
	if strings.ContainsAny(arg, "$`\"\n\r") {
		return "'" + strings.ReplaceAll(arg, "'", "''") + "'"
	}
	if strings.ContainsAny(arg, " \t'&|;<>()*?[]{}#%=") {
		return `"` + arg + `"`
	}
	return arg
}

func shortenHomePath(path, homeDir string) string {
	if homeDir == "" {
		return path
	}
	cleanHome := filepath.Clean(homeDir)
	cleanPath := filepath.Clean(path)
	rel, err := filepath.Rel(cleanHome, cleanPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return path
	}
	if runtime.GOOS == "windows" {
		return filepath.Join("%USERPROFILE%", rel)
	}
	return "~/" + filepath.ToSlash(rel)
}

func pluralWord(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}

// scanDefaultTarget chooses between scanning the working directory and reading
// stdin for a bare `withhold scan`. Character devices such as a terminal or
// /dev/null default to ".", while pipes and redirected regular files read stdin.
func scanDefaultTarget(stdin *os.File) string {
	if stdin == nil {
		return "."
	}
	if scanIsTerminal(stdin) {
		return "."
	}
	if info, err := stdin.Stat(); err == nil {
		mode := info.Mode()
		if mode&os.ModeCharDevice != 0 {
			return "."
		}
		if mode&os.ModeNamedPipe != 0 || mode.IsRegular() {
			return "-"
		}
	}
	return "."
}

func resolveUserHomeDir(getenv func(string) string) (string, error) {
	if getenv != nil {
		if runtime.GOOS == "windows" {
			if dir := strings.TrimSpace(getenv("USERPROFILE")); dir != "" {
				return dir, nil
			}
		} else {
			if dir := strings.TrimSpace(getenv("HOME")); dir != "" {
				return dir, nil
			}
		}
	}
	dir, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return "", errors.New("cannot resolve user home directory")
	}
	return dir, nil
}

func loadIgnoreFile(path string) ([]string, error) {
	if err := localstate.Regular(path); err != nil {
		return nil, fmt.Errorf("ignore file %q: %w", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("ignore file %q: cannot read", path)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("ignore file %q: cannot read", path)
	}
	if len(data) > 1<<20 {
		return nil, fmt.Errorf("ignore file %q exceeds 1 MiB limit", path)
	}
	if !utf8.Valid(data) || strings.ContainsRune(string(data), 0) {
		return nil, fmt.Errorf("ignore file %q must be valid UTF-8 text", path)
	}
	var entries []string
	for line := range strings.SplitSeq(string(data), "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		entries = append(entries, entry)
	}
	return entries, nil
}
