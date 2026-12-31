package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cquark7/withhold/internal/broker"
	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/inspect"
	"github.com/cquark7/withhold/internal/runner"
	"github.com/cquark7/withhold/internal/secretstore"
	"github.com/cquark7/withhold/internal/trust"
)

var (
	runIsTerminal     = inspect.IsTerminal
	runBrokerApprover = promptBrokerApproval
	openApprovalTTY   = openControllingTTY
)

type runOptions struct {
	passEnv                stringList
	vars                   stringList
	strict                 bool
	fake                   bool
	proxyOnly              bool
	noProxy                bool
	shared                 bool
	dryRun                 bool
	json                   bool
	proxyTrace             bool
	auditLog               string
	profile                string
	dir, configPath, store string
	noRedact               bool
}

func newRunFlagSet(o *runOptions) *flag.FlagSet {
	f := flag.NewFlagSet("run", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.profile, "profile", "", "profile name from withhold.toml (defaults to default_profile)")
	f.StringVar(&o.profile, "p", "", "shorthand for --profile")
	f.Var(&o.passEnv, "pass-env", "pass a named parent environment variable into the command (repeatable)")
	f.Var(&o.vars, "var", "with --shared, select a specific shared secret variable (repeatable)")
	f.BoolVar(&o.strict, "strict", false, "fail if stray .env* files exist alongside withhold.toml")
	f.BoolVar(&o.fake, "fake", false, "run offline with fake secret values without touching stores or trust")
	f.BoolVar(&o.proxyOnly, "proxy-only", false, "proxy secrets with allow_hosts; fake non-HTTP secrets")
	f.BoolVar(&o.noProxy, "no-proxy", false, "disable the local proxy and inject all live secrets directly")
	f.BoolVar(&o.shared, "shared", false, "run with user-level shared secrets without withhold.toml")
	f.BoolVar(&o.dryRun, "dry-run", false, "print offline plan with no secret values; no stores or command run")
	f.BoolVar(&o.json, "json", false, "with --dry-run, emit a JSON execution plan")
	f.BoolVar(&o.proxyTrace, "proxy-trace", false, "print one stderr line per proxied HTTP request (no secret values)")
	f.StringVar(&o.auditLog, "audit-log", "", "append JSONL proxy events (no secret values) to PATH")
	f.StringVar(&o.dir, "dir", "", "directory containing config.toml, trust.json, and local store state")
	f.StringVar(&o.configPath, "config", "", "TOML user configuration (default WITHHOLD_CONFIG or DIR/config.toml)")
	f.StringVar(&o.store, "store", "", "secret store for live profiles: keychain, vault, 1password, openbao")
	f.BoolVar(&o.noRedact, "no-redact", false, "disable best-effort hiding of injected secrets in command output")
	return f
}

// parseRunArgs parses leading run options until -- or the first non-flag
// token, then passes everything from the command onward verbatim.
func parseRunArgs(f *flag.FlagSet, o *runOptions, args []string) (cmdArgs []string, explicitDashDash bool, showHelp bool, err error) {
	var options []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			explicitDashDash = true
			cmdArgs = args[i+1:]
			break
		}
		if arg == "-h" || arg == "--help" {
			return nil, false, true, nil
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			trimmed := strings.TrimLeft(arg, "-")
			if trimmed == "" {
				return nil, false, false, errors.New("unknown option")
			}
			name, _, inline := strings.Cut(trimmed, "=")
			option := f.Lookup(name)
			if option == nil {
				return nil, false, false, fmt.Errorf("unknown option %q", canonicalFlagName(name))
			}
			options = append(options, arg)
			if !inline && !boolFlag(option) {
				if i+1 == len(args) {
					return nil, false, false, fmt.Errorf("%s requires a value", canonicalFlagName(name))
				}
				i++
				options = append(options, args[i])
			}
			continue
		}
		cmdArgs = args[i:]
		break
	}
	if err := f.Parse(options); err != nil {
		return nil, false, false, errors.New("invalid option value")
	}
	modeFlags := 0
	if o.fake {
		modeFlags++
	}
	if o.proxyOnly {
		modeFlags++
	}
	if o.noProxy {
		modeFlags++
	}
	if modeFlags > 1 {
		return nil, false, false, errors.New("--fake, --proxy-only, and --no-proxy cannot be combined")
	}
	if o.shared && o.fake {
		return nil, false, false, errors.New("--fake cannot be combined with --shared")
	}
	if o.shared && o.profile != "" {
		return nil, false, false, errors.New("--shared cannot be combined with -p/--profile")
	}
	if o.shared && o.strict {
		return nil, false, false, errors.New("--strict requires withhold.toml and cannot be combined with --shared")
	}
	if len(o.vars) > 0 && !o.shared {
		return nil, false, false, errors.New("--var requires --shared")
	}
	if o.json && !o.dryRun {
		return nil, false, false, errors.New("--json is only supported with --dry-run")
	}
	if len(cmdArgs) == 0 && !o.dryRun {
		return nil, false, false, errors.New("command is required")
	}
	return cmdArgs, explicitDashDash, false, nil
}

func checkStrayDotEnv(diagnostics io.Writer, path string, strict bool) int {
	stray, err := contract.FindStrayDotEnvFiles(filepath.Dir(path))
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	if len(stray) != 0 {
		if strict {
			fmt.Fprintf(diagnostics, "withhold: stray dotenv files found alongside withhold.toml: %s; move their values into a secret store and remove them, or omit --strict to run anyway\n", strings.Join(stray, ", "))
			return 2
		}
		fmt.Fprintf(diagnostics, "withhold: warning: stray dotenv files found alongside withhold.toml: %s\n", strings.Join(stray, ", "))
	}
	return 0
}

func runCommand(out, diagnostics io.Writer, stdin *os.File, args []string, getenv func(string) string) int {
	var o runOptions
	f := newRunFlagSet(&o)
	cmdArgs, explicitDashDash, showHelp, err := parseRunArgs(f, &o, args)
	if showHelp {
		return help(out, "run", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "run", err.Error())
	}
	for _, name := range o.passEnv {
		if name == "" || strings.Contains(name, "=") {
			return commandUsageError(diagnostics, "run", "--pass-env requires an environment variable name")
		}
	}
	if flagSet(f, "audit-log") && strings.TrimSpace(o.auditLog) == "" {
		return commandUsageError(diagnostics, "run", "--audit-log requires a file path")
	}
	if o.shared {
		cfg, code := resolveValidatedConfig(o.dir, o.configPath, flagSet(f, "config"), "run", diagnostics, getenv)
		if code != 0 {
			return code
		}
		passEnv := mergePassEnv(cfg.Run.PassEnv, o.passEnv)
		if o.dryRun {
			return runSharedDryRun(out, diagnostics, o, cfg, passEnv, cmdArgs, getenv)
		}
		return runShared(out, diagnostics, stdin, o, cfg, passEnv, cmdArgs, getenv)
	}
	path, c, code := findContract(diagnostics)
	if code != 0 {
		return code
	}
	if !explicitDashDash && o.profile == "" && len(cmdArgs) >= 2 {
		if _, ok := c.Profiles[cmdArgs[0]]; ok {
			if cmdArgs[1] == "--" {
				rest := strings.Join(cmdArgs[2:], " ")
				if rest == "" {
					rest = "<command>"
				}
				fmt.Fprintf(diagnostics, "withhold: %q is a profile, not a command; select it with -p: withhold run -p %s %s\n", cmdArgs[0], cmdArgs[0], rest)
				return 2
			}
			isTestProfileMistake := cmdArgs[0] == "test" && !strings.HasPrefix(cmdArgs[1], "-") && cmdArgs[1] != "!"
			_, lookErr := exec.LookPath(cmdArgs[0])
			if isTestProfileMistake || lookErr != nil {
				rest := strings.Join(cmdArgs[1:], " ")
				fmt.Fprintf(diagnostics, "withhold: %q is a profile, not a command; select it with -p: withhold run -p %s %s\n", cmdArgs[0], cmdArgs[0], rest)
				return 2
			}
		}
	}
	profileName := o.profile
	if profileName == "" {
		profileName = c.EffectiveDefaultProfile()
	}
	profile, code := resolveEffectiveProfile(c, profileName, diagnostics)
	if code != 0 {
		return code
	}
	cfg, code := resolveValidatedConfig(o.dir, o.configPath, flagSet(f, "config"), "run", diagnostics, getenv)
	if code != 0 {
		return code
	}
	passEnv := mergePassEnv(cfg.Run.PassEnv, o.passEnv)
	isFake := o.fake || profile.IsFake()
	if profile.IsFake() && o.proxyOnly {
		fmt.Fprintf(diagnostics, "withhold: --proxy-only cannot be used with fake profile %q; use a live profile\n", profileName)
		return 2
	}
	if profile.IsFake() && o.noProxy {
		fmt.Fprintf(diagnostics, "withhold: --no-proxy cannot be used with fake profile %q; use a live profile\n", profileName)
		return 2
	}
	proxyOnly := !isFake && (o.proxyOnly || (!o.noProxy && profile.IsProxyOnly()))
	noProxy := !isFake && (o.noProxy || (!o.proxyOnly && !profile.IsProxyEnabled()))
	if noProxy && profile.IsStrictEgress() {
		fmt.Fprintf(diagnostics, "withhold: profile %q enables strict_egress and cannot be run with --no-proxy; use a profile without strict_egress or edit withhold.toml\n", profileName)
		return 2
	}
	if (isFake || noProxy) && (o.proxyTrace || flagSet(f, "audit-log")) {
		fmt.Fprintln(diagnostics, "withhold: --proxy-trace and --audit-log cannot be used with fake or --no-proxy runs")
		return 2
	}
	if o.dryRun {
		return runProjectDryRun(out, diagnostics, path, c, profileName, profile, o, cfg, passEnv, isFake, proxyOnly, noProxy, cmdArgs, getenv)
	}
	if isFake {
		if runRestriction(getenv) != "" && o.noRedact {
			fmt.Fprintln(diagnostics, "withhold: cannot disable redaction inside a restricted withhold session")
			return 2
		}
		if code := checkStrayDotEnv(diagnostics, path, o.strict); code != 0 {
			return code
		}
		vars, err := c.ResolveFake(profileName)
		if err != nil {
			writeError(diagnostics, err)
			return 2
		}
		allVars := c.AllVars()
		fileVars := make(map[string]runner.FileVar)
		for name, value := range vars {
			if v, ok := allVars[name]; ok && v.Type == "file" {
				fileVars[name] = runner.FileVar{Filename: v.Filename, Content: []byte(value)}
				delete(vars, name)
			}
		}
		vars["WITHHOLD_RESTRICT"] = "fake"
		res, err := runner.Run(context.Background(), cmdArgs, runner.Options{
			Profile:          profileName,
			Mode:             "fake",
			Vars:             vars,
			FileVars:         fileVars,
			PassEnv:          passEnv,
			DisableRedaction: o.noRedact,
			Stdin:            stdin,
			Stdout:           out,
			Stderr:           diagnostics,
		})
		if err != nil {
			reportRunError(diagnostics, err, o, c, cmdArgs)
		}
		return res.ExitCode
	}
	return runLive(out, diagnostics, stdin, path, c, profileName, profile, o, cfg, passEnv, proxyOnly, noProxy, cmdArgs, getenv)
}

func checkNestedLiveProjectRun(diagnostics io.Writer, getenv func(string) string) int {
	if getenv == nil {
		return 0
	}
	if strings.TrimSpace(getenv("WITHHOLD_MODE")) != "live" {
		return 0
	}
	activeProfile := strings.TrimSpace(getenv("WITHHOLD_PROFILE"))
	if activeProfile == "" {
		return 0
	}
	fmt.Fprintf(diagnostics, "withhold: already inside a live withhold session (profile %q); run the inner command directly or remove the outer 'withhold run' wrapper (nested '-p test' / '--fake' runs are still allowed)\n", activeProfile)
	return 2
}

func runLive(out, diagnostics io.Writer, stdin *os.File, path string, c *contract.Contract, profileName string, profile contract.Profile, o runOptions, cfg config.Config, passEnv []string, proxyOnly, noProxy bool, cmdArgs []string, getenv func(string) string) int {
	diag := diagnostics
	if !noProxy {
		diag = &lockedWriter{w: diagnostics}
	}
	if code := checkNestedLiveProjectRun(diag, getenv); code != 0 {
		return code
	}
	restrict := runRestriction(getenv)
	isTTY := stdin != nil && runIsTerminal(stdin)
	if code := checkRestrictedSession(restrictCheck{restrict: restrict, noRedact: o.noRedact, noProxy: noProxy, diagnostics: diag}); code != 0 {
		return code
	}
	if o.noRedact && cfg.Run.RequireTTYForInjected && !isTTY {
		fmt.Fprintln(diag, "withhold: refusing non-interactive --no-redact run (no TTY; require_tty_for_injected is enabled in config.toml); run interactively, omit --no-redact, or set require_tty_for_injected = false under [run] in your user config.toml")
		return 2
	}
	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diag, err)
		return 2
	}

	fp, err := trust.Fingerprint(c)
	if err != nil {
		fmt.Fprintf(diag, "withhold: cannot compute withhold.toml fingerprint: %v\n", err)
		return 2
	}
	trustStore, code := loadTrustStore(stateDir, diag, 2)
	if code != 0 {
		return code
	}
	status, err := trustStore.Check(filepath.Dir(path), c.Project, fp)
	if err != nil {
		writeError(diag, err)
		return 2
	}
	switch status.State {
	case trust.StateTrusted:
	case trust.StateUntrusted:
		fmt.Fprintf(diag, "withhold: repository %s is not trusted for live runs; review withhold.toml and run 'withhold trust' to approve (or 'withhold run -p test <command>' for offline fakes)\n", status.RepoPath)
		return 2
	case trust.StateChanged:
		fmt.Fprintln(diag, "withhold: security-sensitive fields in withhold.toml changed since last approval; run 'withhold trust status' to review changes, then 'withhold trust' to re-approve (or 'withhold run -p test <command>' for offline fakes)")
		return 2
	default:
		fmt.Fprintln(diag, "withhold: repository trust state is invalid")
		return 2
	}

	if code := checkStrayDotEnv(diag, path, o.strict); code != 0 {
		return code
	}

	allVars := c.AllVars()
	vars := make(map[string]string)
	fileVars := make(map[string]runner.FileVar)
	scrubSecrets := make([]runner.ScrubSecret, 0)
	missingPlain := make([]string, 0)
	secretNames := make([]string, 0)
	for _, name := range c.SortedVarNames() {
		v := allVars[name]
		if v.Secret {
			secretNames = append(secretNames, name)
			continue
		}
		value, ok := c.DefaultForProfile(name, v, profileName)
		if !ok {
			if v.IsRequired() {
				missingPlain = append(missingPlain, name)
			}
			continue
		}
		if err := validateInjectValue(v, value); err != nil {
			fmt.Fprintf(diag, "withhold: variable %q default for profile %q %v\n", name, profileName, err)
			return 2
		}
		vars[name] = value
	}
	if len(missingPlain) > 0 {
		fmt.Fprintf(diag, "withhold: profile %q is missing values for required variables: %s\n", profileName, strings.Join(missingPlain, ", "))
		return 2
	}

	storeSecretNames := make([]string, 0, len(secretNames))
	missingFake := make([]string, 0)
	for _, name := range secretNames {
		v := allVars[name]
		willProxy := !noProxy && len(v.AllowHosts) > 0
		if proxyOnly && !willProxy {
			val, ok, err := c.ResolveFakeVar(name, v, profileName)
			if err != nil {
				writeError(diag, err)
				return 2
			}
			if !ok {
				if v.IsRequired() {
					missingFake = append(missingFake, name)
				}
				continue
			}
			if v.Type == "file" {
				fileVars[name] = runner.FileVar{Filename: v.Filename, Content: []byte(val)}
			} else {
				vars[name] = val
			}
			continue
		}
		if !willProxy && v.IsRequired() {
			if restrict == "proxy" {
				fmt.Fprintf(diag, "withhold: secret %q has no allow_hosts and would be injected into the command, which is disallowed inside a restricted withhold session; use --proxy-only or --fake\n", name)
				return 2
			}
			if cfg.Run.RequireTTYForInjected && !isTTY {
				fmt.Fprintf(diag, "withhold: refusing non-interactive injected secret %q (no TTY; require_tty_for_injected is enabled in config.toml); run interactively, use --proxy-only or --fake, add allow_hosts if it is an HTTP API, or set require_tty_for_injected = false under [run] in your user config.toml\n", name)
				return 2
			}
		}
		storeSecretNames = append(storeSecretNames, name)
	}
	if len(missingFake) > 0 {
		fmt.Fprintf(diag, "withhold: --proxy-only needs fake values in withhold.toml for: %s\n", strings.Join(missingFake, ", "))
		return 2
	}

	brokerSecrets := make([]broker.Secret, 0)
	injectedDirect := false
	if len(storeSecretNames) > 0 {
		chain, chainErr := c.ProfileChain(profileName)
		if chainErr != nil {
			writeError(diag, chainErr)
			return 2
		}
		storeName := resolveStoreName(o.store, profile.Store, cfg)
		if code := validateSecretStoreName(storeName, diag); code != 0 {
			return code
		}
		store, code := openSecretStore(storeName, stateDir, cfg.Stores, stdin, diag, getenv, false)
		if code != 0 {
			return code
		}
		defer closeSecretStore(store)
		cachedStore := secretstore.NewReadCache(store)
		defer cachedStore.Clear()
		ctx := context.Background()
		missingProject := make([]string, 0)
		missingShared := make([]string, 0)
		for _, name := range storeSecretNames {
			v := allVars[name]
			value, err := getSecretWithInheritance(ctx, cachedStore, c.Project, chain, name, v)
			if err != nil {
				if errors.Is(err, secretstore.ErrNotFound) {
					if v.IsRequired() {
						if v.Shared {
							missingShared = append(missingShared, name)
						} else {
							missingProject = append(missingProject, name)
						}
					}
					continue
				}
				fmt.Fprintf(diag, "withhold: %s\n", formatStoreError(store.Name(), stateDir, fmt.Sprintf("read secret %q for profile %q", name, profileName), err))
				return storeErrExitCode(err)
			}
			if err := checkLiveKeyForProfile(diag, name, profileName, profile, v, value); err != nil {
				writeError(diag, err)
				return 2
			}
			willProxy := !noProxy && len(v.AllowHosts) > 0
			if !willProxy {
				if restrict == "proxy" {
					fmt.Fprintf(diag, "withhold: secret %q has no allow_hosts and would be injected into the command, which is disallowed inside a restricted withhold session; use --proxy-only or --fake\n", name)
					return 2
				}
				if cfg.Run.RequireTTYForInjected && !isTTY {
					fmt.Fprintf(diag, "withhold: refusing non-interactive injected secret %q (no TTY; require_tty_for_injected is enabled in config.toml); run interactively, use --proxy-only or --fake, add allow_hosts if it is an HTTP API, or set require_tty_for_injected = false under [run] in your user config.toml\n", name)
					return 2
				}
				injectedDirect = true
			}
			if err := validateInjectValue(v, value); err != nil {
				fmt.Fprintf(diag, "withhold: secret %q for profile %q %v\n", name, profileName, err)
				return 2
			}
			switch v.Type {
			case "file":
				content, isBinary, decErr := decodeFileSecret(value)
				if decErr != nil {
					fmt.Fprintf(diag, "withhold: secret %q for profile %q: %v\n", name, profileName, decErr)
					return 2
				}
				fileVars[name] = runner.FileVar{Filename: v.Filename, Content: content}
				if !isBinary && len(content) > 0 {
					scrubSecrets = append(scrubSecrets, runner.ScrubSecret{Name: name, Value: string(content)})
				}
			case "", "string", "url", "enum":
				if !willProxy {
					vars[name] = value
				}
			default:
				fmt.Fprintf(diag, "withhold: variable %q has unsupported type %q\n", name, v.Type)
				return 2
			}
			if willProxy {
				brokerSecrets = append(brokerSecrets, broker.Secret{
					VarName:        name,
					Value:          value,
					AllowHosts:     v.AllowHosts,
					AllowMethods:   v.AllowMethods,
					AllowPaths:     v.AllowPaths,
					Placeholder:    v.Placeholder,
					Approve:        v.Approve,
					ApproveMethods: v.ApproveMethods,
				})
			}
			if !willProxy && v.Type != "file" && value != "" {
				scrubSecrets = append(scrubSecrets, runner.ScrubSecret{Name: name, Value: value})
			}
		}
		if len(missingProject) > 0 || len(missingShared) > 0 {
			allMissing := make([]string, 0, len(missingProject)+len(missingShared))
			allMissing = append(allMissing, missingProject...)
			for _, name := range missingShared {
				allMissing = append(allMissing, name+" (shared)")
			}
			fmt.Fprintf(diag, "withhold: missing required secrets for profile %q in %s: %s\n", profileName, store.Name(), strings.Join(allMissing, ", "))
			storeSuffix := storeFlagSuffix(o.store)
			if store.Name() == "1password" || store.Name() == "openbao" {
				fmt.Fprintf(diag, "withhold: check your %s vault or run 'withhold setup --profile %s%s' to configure missing secrets", store.Name(), profileName, storeSuffix)
			} else {
				fmt.Fprintf(diag, "withhold: run 'withhold setup --profile %s%s' to configure missing secrets", profileName, storeSuffix)
			}
			if len(missingShared) > 0 {
				fmt.Fprintf(diag, " (or 'withhold set <VAR_NAME> --shared%s' for shared secrets)", storeSuffix)
			}
			fmt.Fprintln(diag, "; use 'withhold run -p test <command>' for offline fakes")
			return 2
		}
	}

	needBroker := len(brokerSecrets) > 0 || profile.IsStrictEgress()
	activeBroker, auditLog, code := startRunBroker(needBroker, noProxy, o.auditLog, o.proxyTrace, brokerSecrets, profile.IsStrictEgress(), profile.AllowEgress, diag, getenv, vars)
	if code != 0 {
		return code
	}
	if restrict == "proxy" || !injectedDirect {
		vars["WITHHOLD_RESTRICT"] = "proxy"
	}

	childStderr := diag
	if f, ok := diagnostics.(*os.File); ok {
		childStderr = f
	}
	res, err := runner.Run(context.Background(), cmdArgs, runner.Options{
		Profile:          profileName,
		Mode:             "live",
		Vars:             vars,
		FileVars:         fileVars,
		PassEnv:          passEnv,
		ScrubSecrets:     scrubSecrets,
		DisableRedaction: o.noRedact,
		Stdin:            stdin,
		Stdout:           out,
		Stderr:           childStderr,
	})
	if err != nil {
		reportRunError(diag, err, o, c, cmdArgs)
	}
	reportBrokerFailureHints(diag, activeBroker, res.ExitCode, err, profile.IsStrictEgress(), o.proxyTrace)
	if activeBroker != nil {
		_ = activeBroker.Close()
	}
	exitCode := res.ExitCode
	if closeRunAuditLog(auditLog, diag) && exitCode == 0 {
		exitCode = 1
	}
	return exitCode
}

func reportRunError(w io.Writer, err error, o runOptions, c *contract.Contract, cmdArgs []string) {
	if errors.Is(err, exec.ErrNotFound) && o.profile == "" && c != nil && len(cmdArgs) > 0 {
		if _, ok := c.Profiles[cmdArgs[0]]; ok {
			rest := strings.Join(cmdArgs[1:], " ")
			if rest == "" {
				rest = "<command>"
			}
			fmt.Fprintf(w, "withhold: %q is not an executable, but it is a profile in withhold.toml; try: withhold run -p %s %s\n", cmdArgs[0], cmdArgs[0], rest)
			return
		}
	}
	writeError(w, err)
	if errors.Is(err, exec.ErrNotFound) && len(cmdArgs) > 0 {
		cmd0 := cmdArgs[0]
		switch {
		case strings.ContainsAny(cmd0, " \t"):
			fmt.Fprintln(w, "withhold: hint: withhold executes commands directly without a shell; pass arguments separately or wrap a shell command in sh -c '...'")
		case strings.Contains(cmd0, "="):
			fmt.Fprintln(w, "withhold: hint: inline VAR=VALUE prefixes require a shell or env; try 'withhold run -- env VAR=VALUE <command>' or 'withhold run -- sh -c ...'")
		case isShellBuiltin(cmd0):
			fmt.Fprintf(w, "withhold: hint: %q is a shell builtin, not a standalone executable; wrap shell syntax in 'withhold run -- sh -c ...'\n", cmd0)
		}
	}
}

func isShellBuiltin(name string) bool {
	switch name {
	case "export", "source", ".", "cd", "eval", "alias", "set", "unset":
		return true
	default:
		return false
	}
}

func runRestriction(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	return strings.TrimSpace(getenv("WITHHOLD_RESTRICT"))
}

type restrictCheck struct {
	restrict    string
	noRedact    bool
	noProxy     bool
	fakeRun     bool
	sharedMode  bool
	diagnostics io.Writer
}

func checkRestrictedSession(g restrictCheck) int {
	if g.restrict != "" && g.noRedact {
		fmt.Fprintln(g.diagnostics, "withhold: cannot disable redaction inside a restricted withhold session")
		return 2
	}
	if g.fakeRun {
		return 0
	}
	if g.restrict == "fake" {
		fmt.Fprintln(g.diagnostics, "withhold: cannot escalate to live run inside a fake-only withhold session; use --fake or a fake profile")
		return 2
	}
	if g.noProxy {
		if g.sharedMode {
			if g.restrict == "proxy" {
				fmt.Fprintln(g.diagnostics, "withhold: cannot disable proxy inside a restricted withhold session")
				return 2
			}
		} else if g.restrict != "" {
			fmt.Fprintln(g.diagnostics, "withhold: cannot disable proxy inside a restricted withhold session; omit --no-proxy or use --proxy-only")
			return 2
		}
	}
	return 0
}

const (
	sharedSecretProject = "_shared"
	sharedSecretProfile = "default"
)

func secretRefForVar(project, profileName, key string, v contract.Var) secretstore.Ref {
	if v.Shared {
		return secretstore.Ref{Project: sharedSecretProject, Profile: sharedSecretProfile, Key: key}
	}
	return secretstore.Ref{Project: project, Profile: profileName, Key: key}
}

func getSecretWithInheritance(ctx context.Context, store secretstore.Store, project string, chain []string, key string, v contract.Var) (string, error) {
	if v.Shared {
		return store.Get(ctx, secretstore.Ref{Project: sharedSecretProject, Profile: sharedSecretProfile, Key: key})
	}
	for _, p := range chain {
		val, err := store.Get(ctx, secretstore.Ref{Project: project, Profile: p, Key: key})
		if err == nil {
			return val, nil
		}
		if !errors.Is(err, secretstore.ErrNotFound) {
			return "", err
		}
	}
	return "", secretstore.ErrNotFound
}

func mergePassEnv(configVars, cliVars []string) []string {
	if len(configVars) == 0 {
		return cliVars
	}
	merged := make([]string, 0, len(configVars)+len(cliVars))
	seen := make(map[string]bool, len(configVars)+len(cliVars))
	for _, list := range [][]string{configVars, cliVars} {
		for _, name := range list {
			if !seen[name] {
				seen[name] = true
				merged = append(merged, name)
			}
		}
	}
	return merged
}

func validateInjectValue(v contract.Var, value string) error {
	if v.Type != "file" && strings.IndexByte(value, 0) >= 0 {
		return errors.New("must not contain NUL (0x00) bytes")
	}
	switch v.Type {
	case "url":
		u, err := url.Parse(value)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return errors.New("must be a URL with scheme and host")
		}
	case "enum":
		if !slices.Contains(v.Values, value) {
			return errors.New("must be one of the declared enum values")
		}
	}
	return nil
}

func validateNoNULSecretValue(v contract.Var, value string) error {
	if v.Type == "file" || strings.IndexByte(value, 0) < 0 {
		return nil
	}
	if v.Shared {
		return errors.New("must not contain NUL (0x00) bytes")
	}
	return errors.New(`must not contain NUL (0x00) bytes; use --type file (or type = "file" in withhold.toml) for binary values`)
}
