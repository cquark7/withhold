package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/inspect"
	"github.com/cquark7/withhold/internal/localstate"
)

var scanIsTerminal = inspect.IsTerminal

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
	f.BoolVar(&o.home, "home", false, "scan shell history/profiles, dotfiles, AI/MCP configs (read-only)")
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
	var homePaths []string
	var homeKinds map[string]inspect.HomeSinkKind
	if o.home {
		homeDir, err := resolveUserHomeDir(getenv)
		if err != nil {
			writeError(diagnostics, err)
			return 2
		}
		discovered, err := inspect.DiscoverHomeLeakTargets(homeDir)
		if err != nil {
			writeError(diagnostics, err)
			return 2
		}
		if len(discovered) == 0 {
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
		homePaths = make([]string, len(discovered))
		homeKinds = make(map[string]inspect.HomeSinkKind, len(discovered))
		for i, target := range discovered {
			homePaths[i] = target.Path
			homeKinds[target.Path] = target.Kind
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
	activeScanner := &inspect.PublicPrefixScanner{Base: localScanner}
	output, err := inspect.NewOutputWithFormat(out, diagnostics, outputFormat, toolVersion, settings)
	if err != nil {
		return usage("cannot write scan report")
	}
	output.SetColor(s.color)
	matchedHomeByKind := make(map[inspect.HomeSinkKind][]string)
	yield := func(result inspect.Result) error {
		if o.home && len(result.Findings) > 0 && result.Path != nil {
			if kind, ok := homeKinds[*result.Path]; ok {
				matchedHomeByKind[kind] = append(matchedHomeByKind[kind], *result.Path)
			}
		}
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
	if o.home && summary.Findings > 0 && outputFormat == inspect.FormatText {
		writeHomeScanNextSteps(out, s, matchedHomeByKind)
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

func writeHomeScanNextSteps(out io.Writer, s styler, matched map[inspect.HomeSinkKind][]string) {
	steps := make([]string, 0, 5)
	for _, p := range matched[inspect.HomeSinkMCPConfig] {
		steps = append(steps, fmt.Sprintf("MCP config: rescue server keys in place with 'withhold mcp rescue %s'", quoteShellArg(p)))
	}
	if len(matched[inspect.HomeSinkShellProfile]) > 0 {
		steps = append(steps, "Shell profile: store exported keys with 'withhold set <VAR_NAME> --shared', remove them from your profile, and run tools via 'withhold run --shared <command>'")
	}
	if len(matched[inspect.HomeSinkToolConfig]) > 0 {
		steps = append(steps, "Tool config: remove unused config files or switch supported tools to env-var references (removing a key directly stops that tool from authenticating)")
	}
	if len(matched[inspect.HomeSinkHistory]) > 0 {
		steps = append(steps, "Shell history: rotate or revoke exposed credentials and avoid passing secrets on the command line")
	}
	steps = append(steps, "Exposed keys: rotate or revoke any live credentials directly with the issuing provider")
	fmt.Fprintln(out, s.header("Next steps:"))
	for _, step := range steps {
		fmt.Fprintf(out, "  %s\n", step)
	}
}

func quoteShellArg(arg string) string {
	if arg == "" {
		return `""`
	}
	if strings.ContainsAny(arg, " \t\n'\"\\$`!&|;<>()*?[]{}") {
		return fmt.Sprintf("%q", arg)
	}
	return arg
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
