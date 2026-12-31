package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/cquark7/withhold/internal/broker"
	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/mcp"
	"github.com/cquark7/withhold/internal/policy"
	"github.com/cquark7/withhold/internal/runner"
	"github.com/cquark7/withhold/internal/secretstore"
)

type mcpRescueOptions struct {
	server, name, store string
	proxyOnly           bool
	allowHosts          stringList
	passEnv             stringList
	dryRun              bool
	json                bool
	dir, configPath     string
	cmd                 string
}

func newMCPRescueFlagSet(o *mcpRescueOptions) *flag.FlagSet {
	f := flag.NewFlagSet("mcp rescue", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.server, "server", "", "rescue only the named server from the MCP config file")
	f.StringVar(&o.name, "name", "", "registered alias name in mcp.json (requires --server)")
	f.StringVar(&o.store, "store", "", "secret store override: keychain, vault, 1password, or openbao")
	f.BoolVar(&o.proxyOnly, "proxy-only", false, "refuse to rescue if any secret lacks allowed hosts (allow_hosts)")
	f.Var(&o.allowHosts, "allow-host", "allowed host for a secret variable, as VAR_NAME=HOST (repeatable)")
	f.Var(&o.passEnv, "pass-env", "pass a parent environment variable into the MCP server (repeatable)")
	f.BoolVar(&o.dryRun, "dry-run", false, "report the rescue plan without modifying files or stores")
	f.BoolVar(&o.json, "json", false, "emit an indented JSON rescue report")
	f.StringVar(&o.dir, "dir", "", "directory containing config.toml, mcp.json, and local state")
	f.StringVar(&o.configPath, "config", "", "TOML user configuration (default WITHHOLD_CONFIG or DIR/config.toml)")
	f.StringVar(&o.cmd, "cmd", "withhold", "wrapper command path; absolute for GUI clients")
	return f
}

type mcpSetOptions struct {
	fromFile, store, dir string
	json                 bool
}

func newMCPSetFlagSet(o *mcpSetOptions) *flag.FlagSet {
	f := flag.NewFlagSet("mcp set", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.fromFile, "from-file", "", "read secret value from a regular file")
	f.StringVar(&o.store, "store", "", "confirm the server's configured secret store (must match mcp.json)")
	f.BoolVar(&o.json, "json", false, "emit an indented JSON set report")
	f.StringVar(&o.dir, "dir", "", "directory containing config.toml, mcp.json, and local state")
	return f
}

type mcpRunOptions struct {
	proxyOnly  bool
	noProxy    bool
	proxyTrace bool
	dir        string
	auditLog   string
}

func newMCPRunFlagSet(o *mcpRunOptions) *flag.FlagSet {
	f := flag.NewFlagSet("mcp run", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.BoolVar(&o.proxyOnly, "proxy-only", false, "refuse to run if any secret lacks allowed hosts (allow_hosts)")
	f.BoolVar(&o.noProxy, "no-proxy", false, "disable the local proxy and inject all server secrets directly")
	f.BoolVar(&o.proxyTrace, "proxy-trace", false, "print one stderr line per proxied HTTP request (no secret values)")
	f.StringVar(&o.auditLog, "audit-log", "", "append JSONL proxy events (no secret values) to PATH")
	f.StringVar(&o.dir, "dir", "", "directory containing config.toml, mcp.json, and local state")
	return f
}

type mcpStatusOptions struct {
	dir  string
	json bool
}

func newMCPStatusFlagSet(o *mcpStatusOptions) *flag.FlagSet {
	f := flag.NewFlagSet("mcp status", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.dir, "dir", "", "directory containing mcp.json and local state")
	f.BoolVar(&o.json, "json", false, "emit an indented JSON status report")
	return f
}

type mcpAllowOptions struct {
	dir string
}

func newMCPAllowFlagSet(o *mcpAllowOptions) *flag.FlagSet {
	f := flag.NewFlagSet("mcp allow", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.dir, "dir", "", "directory containing mcp.json and local state")
	return f
}

type mcpRemoveOptions struct {
	noUnwrap               bool
	store, dir, configPath string
	json                   bool
}

func newMCPRemoveFlagSet(o *mcpRemoveOptions) *flag.FlagSet {
	f := flag.NewFlagSet("mcp remove", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.BoolVar(&o.noUnwrap, "no-unwrap", false, "keep the wrapper entry in the source MCP config file unchanged")
	f.StringVar(&o.store, "store", "", "secret store override: keychain, vault, 1password, or openbao")
	f.BoolVar(&o.json, "json", false, "emit an indented JSON removal report")
	f.StringVar(&o.dir, "dir", "", "directory containing config.toml, mcp.json, and local state")
	f.StringVar(&o.configPath, "config", "", "TOML user configuration (default WITHHOLD_CONFIG or DIR/config.toml)")
	return f
}

func mcpCommand(out, diagnostics io.Writer, stdin *os.File, args []string, getenv func(string) string) int {
	if len(args) == 0 {
		return help(out, "mcp", getenv)
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		return help(out, "mcp", getenv)
	}
	switch args[0] {
	case "rescue":
		return mcpRescueCommand(out, diagnostics, stdin, args[1:], getenv)
	case "run":
		return mcpRunCommand(out, diagnostics, stdin, args[1:], getenv)
	case "set":
		return mcpSetCommand(out, diagnostics, stdin, args[1:], getenv)
	case "status":
		return mcpStatusCommand(out, diagnostics, args[1:], getenv)
	case "allow":
		return mcpAllowCommand(out, diagnostics, args[1:], getenv)
	case "remove":
		return mcpRemoveCommand(out, diagnostics, stdin, args[1:], getenv)
	default:
		return commandUsageError(diagnostics, "mcp", fmt.Sprintf("unknown subcommand %q; choose rescue, run, set, status, allow, or remove", args[0]))
	}
}

func mcpRescueCommand(out, diagnostics io.Writer, stdin *os.File, args []string, getenv func(string) string) int {
	var o mcpRescueOptions
	f := newMCPRescueFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return subcommandHelp(out, "mcp", "rescue", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "mcp rescue", err.Error())
	}
	if len(positional) > 1 {
		return commandUsageError(diagnostics, "mcp rescue", fmt.Sprintf("unexpected argument %q", positional[1]))
	}
	allowHosts := make(map[string][]string)
	for _, raw := range o.allowHosts {
		key, host, ok := strings.Cut(raw, "=")
		key = strings.TrimSpace(key)
		host = strings.TrimSpace(host)
		if !ok || key == "" || host == "" {
			return commandUsageError(diagnostics, "mcp rescue", "--allow-host requires VAR_NAME=HOST")
		}
		allowHosts[key] = append(allowHosts[key], host)
	}
	for _, name := range o.passEnv {
		if strings.TrimSpace(name) == "" || strings.Contains(name, "=") {
			return commandUsageError(diagnostics, "mcp rescue", "--pass-env requires an environment variable name")
		}
		if policy.IsRestrictedEnvVar(name) {
			return commandUsageError(diagnostics, "mcp rescue", fmt.Sprintf("--pass-env %q is a restricted system/runtime variable and cannot be forwarded", name))
		}
	}
	if flagSet(f, "cmd") && strings.TrimSpace(o.cmd) == "" {
		return commandUsageError(diagnostics, "mcp rescue", "--cmd requires a command path")
	}
	if o.name != "" && o.server == "" {
		return commandUsageError(diagnostics, "mcp rescue", "--name requires --server to select a single server")
	}

	cfg, code := resolveValidatedConfig(o.dir, o.configPath, flagSet(f, "config"), "mcp rescue", diagnostics, getenv)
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
	det, err := detector.NewInspection(cfg.Scan.Confidence)
	if err != nil {
		fmt.Fprintf(diagnostics, "withhold: cannot initialize detector: %v\n", err)
		return 1
	}

	var filePath string
	if len(positional) == 1 {
		filePath = positional[0]
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opener := newStoreOpener(stateDir, cfg.Stores, stdin, diagnostics, getenv, storeName)
	defer opener.Close()

	explicitCmd := flagSet(f, "cmd")
	wrapperCmd := ""
	autoResolvedCmd := false
	if explicitCmd {
		wrapperCmd = o.cmd
	} else if filePath != "" {
		if absTarget, absErr := filepath.Abs(filePath); absErr == nil && isUserLevelMCPConfig(absTarget, getenv) {
			if resolved := resolvedNonStandardWithholdPath(); resolved != "" {
				wrapperCmd = resolved
				autoResolvedCmd = true
			}
		}
	}

	report, err := mcp.Rescue(ctx, mcp.RescueOptions{
		Dir:                     ".",
		File:                    filePath,
		ServerFilter:            o.server,
		Alias:                   o.name,
		StoreName:               storeName,
		ProxyOnly:               o.proxyOnly,
		AllowHosts:              allowHosts,
		PassEnv:                 o.passEnv,
		DryRun:                  o.dryRun,
		Command:                 wrapperCmd,
		PreserveExistingWrapper: !explicitCmd,
		ManifestPath:            filepath.Join(stateDir, mcp.ManifestFileName),
		OpenStore:               opener.open,
	}, nil, det)
	if err != nil {
		return opener.reportError(err, report.Store, mcpRescueExitCode)
	}

	if o.json {
		return encodeJSON(out, diagnostics, report)
	}

	var b strings.Builder
	if report.DryRun {
		b.WriteString("Dry run: no files or stores were modified\n")
	}
	fmt.Fprintf(&b, "Config: %s\n", report.ConfigFile)
	fmt.Fprintf(&b, "Store: %s\n", report.Store)
	if len(report.Servers) == 0 {
		b.WriteString("Rescued servers: (none)\n")
	} else {
		b.WriteString("Rescued servers:\n")
		for _, srv := range report.Servers {
			if srv.ProxyOnly {
				fmt.Fprintf(&b, "  %s (proxy-only, command=%s)\n", srv.Name, srv.Command)
			} else {
				fmt.Fprintf(&b, "  %s (command=%s)\n", srv.Name, srv.Command)
			}
			tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
			for _, k := range srv.Keys {
				kind := "plain"
				if k.Secret {
					kind = "secret"
				}
				hosts := "-"
				if len(k.AllowHosts) > 0 {
					hosts = strings.Join(k.AllowHosts, ",")
				}
				if k.Secret {
					stored := "no"
					if k.Stored {
						stored = "yes"
					} else if report.DryRun {
						stored = "planned"
					}
					fmt.Fprintf(tw, "    %s\t%s\tstored=%s\tallow_hosts=%s\n", k.Name, kind, stored, hosts)
				} else {
					fmt.Fprintf(tw, "    %s\t%s\n", k.Name, kind)
				}
			}
			_ = tw.Flush()
		}
	}
	if len(report.UpdatedWrappers) > 0 {
		b.WriteString("Updated wrapper commands:\n")
		for _, u := range report.UpdatedWrappers {
			fmt.Fprintf(&b, "  %s (command=%s)\n", u.Name, u.Command)
		}
	}
	if len(report.Skipped) > 0 {
		b.WriteString("Skipped servers:\n")
		for _, sk := range report.Skipped {
			fmt.Fprintf(&b, "  %s: %s\n", sk.Name, sk.Reason)
		}
	}
	for _, w := range report.Warnings {
		fmt.Fprintf(&b, "Warning: %s\n", w)
	}
	if len(report.Servers) > 0 {
		if hint := rescueCommandPathHint(flagSet(f, "cmd") || autoResolvedCmd); hint != "" {
			fmt.Fprintf(&b, "Hint: %s\n", hint)
		}
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return 1
	}
	return 0
}

func resolvedNonStandardWithholdPath() string {
	resolved := ""
	if path, err := exec.LookPath("withhold"); err == nil {
		resolved = path
	} else if path, err := os.Executable(); err == nil {
		resolved = path
	}
	if strings.TrimSpace(resolved) == "" {
		return ""
	}
	cleaned := filepath.Clean(resolved)
	if !filepath.IsAbs(cleaned) {
		if abs, err := filepath.Abs(cleaned); err == nil {
			cleaned = abs
		}
	}
	dir := filepath.Dir(cleaned)
	if dir == "/usr/bin" || dir == "/usr/local/bin" {
		return ""
	}
	return cleaned
}

func isUserLevelMCPConfig(absTarget string, getenv func(string) string) bool {
	if hasGitAncestor(filepath.Dir(absTarget)) {
		return false
	}
	home, err := resolveUserHomeDir(getenv)
	if err != nil {
		return false
	}
	absHome, err := filepath.Abs(home)
	if err != nil {
		return false
	}
	relHome, err := filepath.Rel(absHome, absTarget)
	if err != nil || relHome == "." || relHome == ".." || strings.HasPrefix(relHome, ".."+string(filepath.Separator)) {
		return false
	}
	if cwd, err := os.Getwd(); err == nil {
		if absCwd, err := filepath.Abs(cwd); err == nil {
			if relCwd, err := filepath.Rel(absCwd, absTarget); err == nil && relCwd != ".." && !strings.HasPrefix(relCwd, ".."+string(filepath.Separator)) {
				// Inside cwd: treat as user-level only when cwd itself is $HOME
				// and the target is a known user config path rather than a repo.
				if absCwd != absHome {
					return false
				}
			}
		}
	}
	return true
}

func hasGitAncestor(dir string) bool {
	current := filepath.Clean(dir)
	for {
		if _, err := os.Lstat(filepath.Join(current, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(current)
		if parent == current {
			return false
		}
		current = parent
	}
}

func rescueCommandPathHint(explicitCmd bool) string {
	if explicitCmd {
		return ""
	}
	cleaned := resolvedNonStandardWithholdPath()
	if cleaned == "" {
		return ""
	}
	return fmt.Sprintf("GUI MCP clients (Claude Desktop, Cursor) may not inherit your shell PATH; re-run with --cmd %s to write an absolute wrapper path.", cleaned)
}

func mcpRunCommand(out, diagnostics io.Writer, stdin *os.File, args []string, getenv func(string) string) int {
	var o mcpRunOptions
	f := newMCPRunFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return subcommandHelp(out, "mcp", "run", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "mcp run", err.Error())
	}
	if len(positional) == 0 {
		return commandUsageError(diagnostics, "mcp run", "mcp run requires a registered SERVER name")
	}
	if len(positional) > 1 {
		return commandUsageError(diagnostics, "mcp run", "mcp run executes only the command registered in user-owned mcp.json; unexpected extra arguments")
	}
	if flagSet(f, "audit-log") && strings.TrimSpace(o.auditLog) == "" {
		return commandUsageError(diagnostics, "mcp run", "--audit-log requires a file path")
	}
	if o.proxyOnly && o.noProxy {
		return commandUsageError(diagnostics, "mcp run", "--proxy-only and --no-proxy cannot be combined")
	}
	if o.noProxy && (o.proxyTrace || flagSet(f, "audit-log")) {
		return commandUsageError(diagnostics, "mcp run", "--proxy-trace and --audit-log cannot be used with --no-proxy")
	}
	serverName := positional[0]

	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	cfg, code := resolveValidatedConfig(o.dir, "", false, "", diagnostics, getenv)
	if code != 0 {
		return code
	}

	manifest, err := mcp.LoadManifest(filepath.Join(stateDir, mcp.ManifestFileName))
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	srv, ok := manifest.Get(serverName)
	if !ok {
		fmt.Fprintf(diagnostics, "withhold: MCP server %q is not registered in %s; run 'withhold mcp rescue' first\n", serverName, filepath.Join(stateDir, mcp.ManifestFileName))
		return 2
	}

	proxyOnly := o.proxyOnly || (!o.noProxy && srv.ProxyOnly)
	noProxy := o.noProxy
	restrict := runRestriction(getenv)
	isTTY := stdin != nil && runIsTerminal(stdin)
	if restrict == "fake" {
		fmt.Fprintf(diagnostics, "withhold: cannot escalate to MCP server %q inside a fake-only withhold session\n", serverName)
		return 2
	}
	if restrict == "proxy" && noProxy {
		fmt.Fprintf(diagnostics, "withhold: cannot disable proxy for MCP server %q inside a restricted withhold session\n", serverName)
		return 2
	}
	if noProxy && srv.StrictEgress {
		fmt.Fprintf(diagnostics, "withhold: MCP server %q enables strict_egress and cannot be run with --no-proxy\n", serverName)
		return 2
	}

	vars := make(map[string]string, len(srv.Env))
	secretKeys := srv.SecretKeys()
	for k, ev := range srv.Env {
		if !ev.Secret {
			vars[k] = ev.Value
		}
	}

	directKeys := make([]string, 0)
	for _, k := range secretKeys {
		if noProxy || len(srv.Env[k].AllowHosts) == 0 {
			directKeys = append(directKeys, k)
		}
	}
	if proxyOnly && len(directKeys) > 0 {
		fmt.Fprintf(diagnostics, "withhold: MCP server %q requires allow_hosts for --proxy-only on: %s; run 'withhold mcp allow %s %s <host>'\n",
			serverName, strings.Join(directKeys, ", "), serverName, directKeys[0])
		return 2
	}
	if len(directKeys) > 0 {
		if restrict == "proxy" {
			fmt.Fprintf(diagnostics, "withhold: cannot inject secret(s) (%s) into MCP server %q inside a restricted withhold session; configure allow_hosts with 'withhold mcp allow %s %s <host>'\n",
				strings.Join(directKeys, ", "), serverName, serverName, directKeys[0])
			return 2
		}
		if cfg.Run.RequireTTYForInjected && !isTTY {
			fmt.Fprintf(diagnostics, "withhold: refusing non-interactive MCP server %q with injected secrets (no allow_hosts: %s; require_tty_for_injected is enabled in config.toml); configure allow_hosts with 'withhold mcp allow %s %s <host>', or set require_tty_for_injected = false under [run] in your user config.toml\n",
				serverName, strings.Join(directKeys, ", "), serverName, directKeys[0])
			return 2
		}
	}

	diag := diagnostics
	if !noProxy {
		diag = &lockedWriter{w: diagnostics}
	}

	brokerSecrets := make([]broker.Secret, 0, len(secretKeys))
	scrubSecrets := make([]runner.ScrubSecret, 0, len(secretKeys))
	injectedDirect := false
	if len(secretKeys) > 0 {
		store, code := openSecretStore(srv.Store, stateDir, cfg.Stores, stdin, diag, getenv, false)
		if code != 0 {
			return code
		}
		defer closeSecretStore(store)
		cachedStore := secretstore.NewReadCache(store)
		defer cachedStore.Clear()
		ctx := context.Background()
		missing := make([]string, 0)
		for _, key := range secretKeys {
			ref := secretstore.Ref{Project: mcp.SecretStoreProject, Profile: serverName, Key: key}
			value, err := cachedStore.Get(ctx, ref)
			if err != nil {
				if errors.Is(err, secretstore.ErrNotFound) {
					missing = append(missing, key)
					continue
				}
				fmt.Fprintf(diag, "withhold: %s\n", formatStoreError(store.Name(), stateDir, fmt.Sprintf("read MCP secret %q for %q", key, serverName), err))
				return storeErrExitCode(err)
			}
			ev := srv.Env[key]
			if !noProxy && len(ev.AllowHosts) > 0 {
				brokerSecrets = append(brokerSecrets, broker.Secret{
					VarName:      key,
					Value:        value,
					AllowHosts:   ev.AllowHosts,
					AllowMethods: ev.AllowMethods,
					AllowPaths:   ev.AllowPaths,
					Placeholder:  ev.Placeholder,
				})
			} else {
				vars[key] = value
				injectedDirect = true
				if value != "" {
					scrubSecrets = append(scrubSecrets, runner.ScrubSecret{Name: key, Value: value})
				}
			}
		}
		if len(missing) > 0 {
			fmt.Fprintf(diag, "withhold: missing secrets for MCP server %q in %s: %s\n", serverName, store.Name(), strings.Join(missing, ", "))
			return 2
		}
	}

	needBroker := len(brokerSecrets) > 0 || srv.StrictEgress
	activeBroker, auditLog, code := startRunBroker(needBroker, noProxy, o.auditLog, o.proxyTrace, brokerSecrets, srv.StrictEgress, srv.AllowEgress, diag, getenv, vars)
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
	cmdArgs := append([]string{srv.Command}, srv.Args...)
	res, err := runner.Run(context.Background(), cmdArgs, runner.Options{
		Profile:      serverName,
		Mode:         "live",
		Vars:         vars,
		PassEnv:      srv.PassEnv,
		ScrubSecrets: scrubSecrets,
		Stdin:        stdin,
		Stdout:       out,
		Stderr:       childStderr,
	})
	if err != nil {
		writeError(diag, err)
	}
	reportBrokerFailureHints(diag, activeBroker, res.ExitCode, err, srv.StrictEgress, o.proxyTrace)
	if activeBroker != nil {
		_ = activeBroker.Close()
	}
	exitCode := res.ExitCode
	if closeRunAuditLog(auditLog, diag) && exitCode == 0 {
		exitCode = 1
	}
	return exitCode
}

func mcpRescueExitCode(err error) int {
	if code := exitCodeForError(err, 0); code != 0 {
		return code
	}
	var pathErr *os.PathError
	var linkErr *os.LinkError
	var sysErr *os.SyscallError
	if errors.As(err, &pathErr) || errors.As(err, &linkErr) || errors.As(err, &sysErr) || errors.Is(err, os.ErrPermission) {
		if !errors.Is(err, os.ErrNotExist) {
			return 1
		}
	}
	return 2
}

func mcpSetCommand(out, diagnostics io.Writer, stdin *os.File, args []string, getenv func(string) string) int {
	var o mcpSetOptions
	f := newMCPSetFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return subcommandHelp(out, "mcp", "set", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "mcp set", err.Error())
	}
	if len(positional) < 2 {
		return commandUsageError(diagnostics, "mcp set", "mcp set requires <server> <VAR_NAME>")
	}
	if len(positional) > 2 {
		return commandUsageError(diagnostics, "mcp set", "secret values are never accepted as CLI arguments; pass via interactive prompt, stdin, or --from-file")
	}
	if flagSet(f, "from-file") && strings.TrimSpace(o.fromFile) == "" {
		return commandUsageError(diagnostics, "mcp set", "--from-file requires a file path")
	}
	serverName, key := positional[0], positional[1]
	if !mcp.ValidServerName(serverName) || contract.LooksLikeLiveKey(serverName) {
		return commandUsageError(diagnostics, "mcp set", "mcp set requires a registered <server> name and <VAR_NAME>; never pass a secret value on the command line")
	}
	if !mcp.ValidEnvKey(key) {
		return commandUsageError(diagnostics, "mcp set", "mcp set requires a valid environment variable name for the variable; never pass a secret value on the command line")
	}
	if contract.LooksLikeLiveKey(key) {
		return commandUsageError(diagnostics, "mcp set", "argument looks like a credential value, not a valid environment variable name; pass the variable name and provide the value separately")
	}
	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	manifestPath := filepath.Join(stateDir, mcp.ManifestFileName)
	manifest, err := mcp.LoadManifest(manifestPath)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	srv, ok := manifest.Get(serverName)
	if !ok {
		fmt.Fprintf(diagnostics, "withhold: MCP server %q is not registered in %s; run 'withhold mcp status' to list registered servers\n", serverName, manifestPath)
		return 2
	}
	ev, ok := srv.Env[key]
	if !ok || !ev.Secret {
		managed := srv.SecretKeys()
		switch {
		case len(managed) == 0:
			fmt.Fprintf(diagnostics, "withhold: MCP server %q has no managed secret variables\n", serverName)
		case !ok:
			fmt.Fprintf(diagnostics, "withhold: %q is not a managed secret variable for MCP server %q; managed secrets: %s\n", key, serverName, strings.Join(managed, ", "))
		default:
			fmt.Fprintf(diagnostics, "withhold: %q is not a secret variable for MCP server %q; managed secrets: %s\n", key, serverName, strings.Join(managed, ", "))
		}
		return 2
	}
	if flagSet(f, "store") {
		if strings.TrimSpace(o.store) == "" {
			return commandUsageError(diagnostics, "mcp set", "--store requires a store name")
		}
		if o.store != srv.Store {
			fmt.Fprintf(diagnostics, "withhold: MCP server %q is configured to use store %q; omit --store or pass --store %s\n", serverName, srv.Store, srv.Store)
			return 2
		}
	}
	if code := validateSecretStoreName(srv.Store, diagnostics); code != 0 {
		return code
	}
	var value string
	if o.fromFile != "" {
		value, err = readSecretFromFile(o.fromFile, false)
		if err != nil {
			writeError(diagnostics, err)
			return 1
		}
		if strings.IndexByte(value, 0) >= 0 {
			fmt.Fprintf(diagnostics, "withhold: secret %q for MCP server %q must not contain NUL (0x00) bytes; MCP secrets are passed as text environment variables and cannot hold binary data\n", key, serverName)
			return 2
		}
	}
	cfg, code := resolveValidatedConfig(o.dir, "", false, "", diagnostics, getenv)
	if code != 0 {
		return code
	}
	store, code := openSecretStore(srv.Store, stateDir, cfg.Stores, stdin, diagnostics, getenv, true)
	if code != 0 {
		return code
	}
	defer closeSecretStore(store)
	if o.fromFile == "" {
		value, err = readSecretInput(key, stdin, diagnostics)
		if err != nil {
			writeError(diagnostics, err)
			return exitCodeForError(err, 1)
		}
		if strings.IndexByte(value, 0) >= 0 {
			fmt.Fprintf(diagnostics, "withhold: secret %q for MCP server %q must not contain NUL (0x00) bytes; MCP secrets are passed as text environment variables and cannot hold binary data\n", key, serverName)
			return 2
		}
	}
	ctx := context.Background()
	ref := secretstore.Ref{Project: mcp.SecretStoreProject, Profile: serverName, Key: key}
	if err := store.Set(ctx, ref, value); err != nil {
		fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), stateDir, fmt.Sprintf("store MCP secret %q for server %q", key, serverName), err))
		return storeErrExitCode(err)
	}
	result := mcpSetResult{Schema: 1, Server: serverName, Key: key, Store: store.Name()}
	if o.json {
		return encodeJSON(out, diagnostics, result)
	}
	fmt.Fprintf(out, "Stored %s for MCP server %s in %s\n", key, serverName, store.Name())
	return 0
}

type mcpSetResult struct {
	Schema int    `json:"schema"`
	Server string `json:"server"`
	Key    string `json:"key"`
	Store  string `json:"store"`
}

type mcpRemoveCLIReport struct {
	Schema int `json:"schema"`
	mcp.RemoveResult
}

func mcpStatusCommand(out, diagnostics io.Writer, args []string, getenv func(string) string) int {
	var o mcpStatusOptions
	f := newMCPStatusFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return subcommandHelp(out, "mcp", "status", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "mcp status", err.Error())
	}
	if len(positional) != 0 {
		return commandUsageError(diagnostics, "mcp status", fmt.Sprintf("unexpected argument %q", positional[0]))
	}
	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	manifestPath := filepath.Join(stateDir, mcp.ManifestFileName)
	manifest, err := mcp.LoadManifest(manifestPath)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	servers := manifest.List()
	type mcpStatusEnvVar struct {
		Secret       bool     `json:"secret"`
		AllowHosts   []string `json:"allow_hosts,omitempty"`
		AllowMethods []string `json:"allow_methods,omitempty"`
		AllowPaths   []string `json:"allow_paths,omitempty"`
		Placeholder  string   `json:"placeholder,omitempty"`
	}
	type mcpStatusServer struct {
		Name         string                     `json:"name"`
		Command      string                     `json:"command"`
		Store        string                     `json:"store"`
		ProxyOnly    bool                       `json:"proxy_only,omitempty"`
		StrictEgress bool                       `json:"strict_egress,omitempty"`
		AllowEgress  []string                   `json:"allow_egress,omitempty"`
		PassEnv      []string                   `json:"pass_env,omitempty"`
		SourceConfig string                     `json:"source_config,omitempty"`
		SourceServer string                     `json:"source_server,omitempty"`
		Env          map[string]mcpStatusEnvVar `json:"env,omitempty"`
		UpdatedAt    string                     `json:"updated_at"`
	}
	if o.json {
		statusServers := make([]mcpStatusServer, 0, len(servers))
		for _, srv := range servers {
			envView := make(map[string]mcpStatusEnvVar, len(srv.Env))
			for k, ev := range srv.Env {
				envView[k] = mcpStatusEnvVar{
					Secret:       ev.Secret,
					AllowHosts:   ev.AllowHosts,
					AllowMethods: ev.AllowMethods,
					AllowPaths:   ev.AllowPaths,
					Placeholder:  ev.Placeholder,
				}
			}
			statusServers = append(statusServers, mcpStatusServer{
				Name:         srv.Name,
				Command:      srv.Command,
				Store:        srv.Store,
				ProxyOnly:    srv.ProxyOnly,
				StrictEgress: srv.StrictEgress,
				AllowEgress:  srv.AllowEgress,
				PassEnv:      srv.PassEnv,
				SourceConfig: srv.SourceConfig,
				SourceServer: srv.SourceServer,
				Env:          envView,
				UpdatedAt:    srv.UpdatedAt,
			})
		}
		return encodeJSON(out, diagnostics, struct {
			Schema   int               `json:"schema"`
			Manifest string            `json:"manifest"`
			Servers  []mcpStatusServer `json:"servers"`
		}{Schema: 1, Manifest: manifestPath, Servers: statusServers})
	}

	if len(servers) == 0 {
		fmt.Fprintln(out, "No registered MCP servers. Run 'withhold mcp rescue' in a project with .mcp.json or pass a config path.")
		return 0
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Manifest: %s\n", manifestPath)
	for _, srv := range servers {
		meta := make([]string, 0, 4)
		if srv.ProxyOnly {
			meta = append(meta, "proxy-only")
		}
		if srv.StrictEgress {
			meta = append(meta, "strict-egress")
		}
		meta = append(meta, "store="+srv.Store, "command="+srv.Command)
		fmt.Fprintf(&b, "  %s (%s)\n", srv.Name, strings.Join(meta, ", "))
		if srv.SourceConfig != "" {
			fmt.Fprintf(&b, "    source: %s\n", srv.SourceConfig)
		}
		if len(srv.AllowEgress) > 0 {
			fmt.Fprintf(&b, "    allow_egress: %s\n", strings.Join(srv.AllowEgress, ", "))
		}
		keys := srv.SecretKeys()
		for _, k := range keys {
			ev := srv.Env[k]
			delivery := "injected"
			if len(ev.AllowHosts) > 0 {
				details := []string{strings.Join(ev.AllowHosts, ", ")}
				if len(ev.AllowMethods) > 0 {
					details = append(details, "methods="+strings.Join(ev.AllowMethods, ","))
				}
				if len(ev.AllowPaths) > 0 {
					details = append(details, "paths="+strings.Join(ev.AllowPaths, ","))
				}
				if ev.Placeholder != "" {
					details = append(details, "placeholder="+ev.Placeholder)
				}
				delivery = fmt.Sprintf("proxied: %s", strings.Join(details, "; "))
			}
			fmt.Fprintf(&b, "    secret %s: %s\n", k, delivery)
		}
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return 1
	}
	return 0
}

func mcpAllowCommand(out, diagnostics io.Writer, args []string, getenv func(string) string) int {
	var o mcpAllowOptions
	f := newMCPAllowFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return subcommandHelp(out, "mcp", "allow", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "mcp allow", err.Error())
	}
	if len(positional) < 3 {
		return commandUsageError(diagnostics, "mcp allow", "mcp allow requires <server> <VAR_NAME> <host...>")
	}
	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	srv, err := mcp.AllowHosts(filepath.Join(stateDir, mcp.ManifestFileName), positional[0], positional[1], positional[2:])
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	fmt.Fprintf(out, "Updated %s.%s allow_hosts=%s\n", srv.Name, positional[1], strings.Join(srv.Env[positional[1]].AllowHosts, ","))
	remaining := make([]string, 0)
	for _, key := range srv.SecretKeys() {
		if len(srv.Env[key].AllowHosts) == 0 {
			remaining = append(remaining, key)
		}
	}
	if len(remaining) > 0 {
		fmt.Fprintf(out, "Remaining injected secrets (no allow_hosts): %s\n", strings.Join(remaining, ", "))
		for _, key := range remaining {
			fmt.Fprintf(out, "  run 'withhold mcp allow %s %s <host>' to proxy %s\n", srv.Name, key, key)
		}
	}
	return 0
}

func mcpRemoveCommand(out, diagnostics io.Writer, stdin *os.File, args []string, getenv func(string) string) int {
	var o mcpRemoveOptions
	f := newMCPRemoveFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return subcommandHelp(out, "mcp", "remove", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "mcp remove", err.Error())
	}
	if len(positional) != 1 {
		return commandUsageError(diagnostics, "mcp remove", "mcp remove requires exactly one SERVER name")
	}
	serverName := positional[0]

	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	cfg, code := resolveValidatedConfig(o.dir, o.configPath, flagSet(f, "config"), "mcp remove", diagnostics, getenv)
	if code != 0 {
		return code
	}
	manifestPath := filepath.Join(stateDir, mcp.ManifestFileName)
	manifest, err := mcp.LoadManifest(manifestPath)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	srv, ok := manifest.Get(serverName)
	if !ok {
		fmt.Fprintf(diagnostics, "withhold: MCP server %q is not registered\n", serverName)
		return 2
	}

	var store secretstore.Store
	var storeName string
	if len(srv.SecretKeys()) > 0 {
		storeName = resolveStoreName(o.store, srv.Store, cfg)
		opened, code := openSecretStore(storeName, stateDir, cfg.Stores, stdin, diagnostics, getenv, false)
		if code != 0 {
			return code
		}
		defer closeSecretStore(opened)
		store = opened
	}

	res, err := mcp.Remove(context.Background(), manifestPath, serverName, store, !o.noUnwrap)
	if err != nil {
		if storeName == "keychain" && errors.Is(err, secretstore.ErrUnavailable) {
			fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(storeName, stateDir, "remove MCP secrets", err))
		} else {
			detail := formatStoreDetail(storeName, stateDir, err)
			if !o.noUnwrap && srv.SourceConfig != "" && errors.Is(err, mcp.ErrUnwrapConfig) {
				fmt.Fprintf(diagnostics, "withhold: %s (re-run with --no-unwrap to remove without editing %s)\n", detail, srv.SourceConfig)
			} else {
				fmt.Fprintf(diagnostics, "withhold: %s\n", detail)
			}
		}
		return storeErrExitCode(err)
	}
	if o.json {
		return encodeJSON(out, diagnostics, mcpRemoveCLIReport{Schema: 1, RemoveResult: res})
	}
	if res.ConfigUnwrapped {
		fmt.Fprintf(out, "Removed MCP server %s (%d secret(s) deleted; unwrapped %s without writing raw secrets)\n", res.Name, len(res.DeletedSecrets), res.SourceConfig)
	} else if o.noUnwrap && res.SourceConfig != "" {
		fmt.Fprintf(out, "Removed MCP server %s (%d secret(s) deleted; left %s unchanged)\n", res.Name, len(res.DeletedSecrets), res.SourceConfig)
	} else {
		fmt.Fprintf(out, "Removed MCP server %s (%d secret(s) deleted)\n", res.Name, len(res.DeletedSecrets))
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(out, "Warning: %s\n", w)
	}
	return 0
}
