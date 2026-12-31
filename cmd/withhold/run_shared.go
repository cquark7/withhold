package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cquark7/withhold/internal/broker"
	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/policy"
	"github.com/cquark7/withhold/internal/runner"
	"github.com/cquark7/withhold/internal/secretstore"
)

func validateSharedVarArg(key string, diagnostics io.Writer) bool {
	if !validateVarNameArg(key, diagnostics) {
		return false
	}
	if strings.HasPrefix(key, "WITHHOLD_") {
		fmt.Fprintf(diagnostics, "withhold: shared variable %q must not start with WITHHOLD_\n", key)
		return false
	}
	if policy.IsRestrictedEnvVar(key) {
		fmt.Fprintf(diagnostics, "withhold: shared variable %q is a restricted system/runtime variable and cannot be injected\n", key)
		return false
	}
	return true
}

func runShared(out, diagnostics io.Writer, stdin *os.File, o runOptions, cfg config.Config, passEnv []string, cmdArgs []string, getenv func(string) string) int {
	if o.noProxy && (o.proxyTrace || o.auditLog != "") {
		fmt.Fprintln(diagnostics, "withhold: --proxy-trace and --audit-log cannot be used with --no-proxy")
		return 2
	}
	restrict := runRestriction(getenv)
	isTTY := stdin != nil && runIsTerminal(stdin)
	if code := checkRestrictedSession(restrictCheck{restrict: restrict, noRedact: o.noRedact, noProxy: o.noProxy, sharedMode: true, diagnostics: diagnostics}); code != 0 {
		return code
	}
	if o.noRedact && cfg.Run.RequireTTYForInjected && !isTTY {
		fmt.Fprintln(diagnostics, "withhold: refusing non-interactive --no-redact run (no TTY; require_tty_for_injected is enabled in config.toml); run interactively, omit --no-redact, or set require_tty_for_injected = false under [run] in your user config.toml")
		return 2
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
	var rawStore secretstore.Store
	var store *secretstore.ReadCache
	defer func() {
		if store != nil {
			store.Clear()
		}
		closeSecretStore(rawStore)
	}()
	openStore := func() (secretstore.Store, int) {
		if store != nil {
			return store, 0
		}
		opened, code := openSecretStore(storeName, stateDir, cfg.Stores, stdin, diagnostics, getenv, false)
		if code != 0 {
			return nil, code
		}
		rawStore = opened
		store = secretstore.NewReadCache(opened)
		return store, 0
	}
	ctx := context.Background()
	keys := make([]string, 0)
	if len(o.vars) > 0 {
		seen := make(map[string]bool, len(o.vars))
		for _, key := range o.vars {
			if !validateSharedVarArg(key, diagnostics) {
				return 2
			}
			if !seen[key] {
				seen[key] = true
				keys = append(keys, key)
			}
		}
	} else {
		s, code := openStore()
		if code != 0 {
			return code
		}
		listed, listErr := s.List(ctx, sharedSecretProject, sharedSecretProfile)
		if listErr != nil {
			if errors.Is(listErr, secretstore.ErrListingUnavailable) {
				fmt.Fprintf(diagnostics, "withhold: no keychain key list found (%s) — store a shared secret with 'withhold set <KEY> --shared%s', or pass '--var <KEY>' to load existing keys by name\n", filepath.Join(stateDir, keychainIndexFilename), storeFlagSuffix(o.store))
				return 2
			}
			fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(s.Name(), stateDir, "list shared secrets", listErr))
			return storeErrExitCode(listErr)
		}
		keys = append(keys, listed...)
		slices.Sort(keys)
	}
	if len(keys) == 0 {
		fmt.Fprintf(diagnostics, "withhold: no shared secrets stored; store one with 'withhold set <VAR_NAME> --shared%s'\n", storeFlagSuffix(o.store))
		return 2
	}

	vars := make(map[string]string)
	scrubSecrets := make([]runner.ScrubSecret, 0)
	brokerSecrets := make([]broker.Secret, 0)
	missing := make([]string, 0)
	getSharedValue := func(key string) (string, bool, int) {
		s, code := openStore()
		if code != 0 {
			return "", false, code
		}
		value, getErr := s.Get(ctx, secretstore.Ref{Project: sharedSecretProject, Profile: sharedSecretProfile, Key: key})
		if getErr != nil {
			if errors.Is(getErr, secretstore.ErrNotFound) {
				missing = append(missing, key)
				return "", false, 0
			}
			fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(s.Name(), stateDir, fmt.Sprintf("read shared secret %q", key), getErr))
			return "", false, storeErrExitCode(getErr)
		}
		return value, true, 0
	}
	injectedDirect := false
	for _, key := range keys {
		if policy.IsRestrictedEnvVar(key) {
			fmt.Fprintf(diagnostics, "withhold: stored shared secret %q is a restricted system/runtime variable and cannot be injected; remove it with 'withhold unset %s --shared%s'\n", key, key, storeFlagSuffix(o.store))
			return 2
		}
		sharedCfg, allowHosts, placeholder := resolveSharedPolicy(cfg, key)
		willProxy := !o.noProxy && len(allowHosts) > 0
		if o.proxyOnly && !willProxy {
			fmt.Fprintln(diagnostics, formatSharedProxyOnlyError(key, len(o.vars) > 0, o.store))
			return 2
		}
		if !willProxy {
			if restrict == "proxy" {
				fmt.Fprintf(diagnostics, "withhold: shared secret %q has no allow_hosts and would be injected into the command, which is disallowed inside a restricted withhold session\n", key)
				return 2
			}
			if cfg.Run.RequireTTYForInjected && !isTTY {
				fmt.Fprintf(diagnostics, "withhold: refusing non-interactive injected shared secret %q (no TTY; require_tty_for_injected is enabled in config.toml); run interactively, configure allow_hosts with 'withhold set %s --shared%s --allow-host <host>', or set require_tty_for_injected = false under [run] in your user config.toml\n", key, key, storeFlagSuffix(o.store))
				return 2
			}
		}
		value, ok, code := getSharedValue(key)
		if code != 0 {
			return code
		}
		if !ok {
			continue
		}
		if willProxy {
			brokerSecrets = append(brokerSecrets, broker.Secret{
				VarName:        key,
				Value:          value,
				AllowHosts:     allowHosts,
				AllowMethods:   sharedCfg.AllowMethods,
				AllowPaths:     sharedCfg.AllowPaths,
				Placeholder:    placeholder,
				Approve:        sharedCfg.Approve,
				ApproveMethods: sharedCfg.ApproveMethods,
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
		fmt.Fprintf(diagnostics, "withhold: missing shared secrets in %s: %s\n", store.Name(), strings.Join(missing, ", "))
		storeSuffix := storeFlagSuffix(o.store)
		if len(missing) == 1 {
			fmt.Fprintf(diagnostics, "withhold: run 'withhold set %s --shared%s' to store it\n", missing[0], storeSuffix)
		} else {
			fmt.Fprintf(diagnostics, "withhold: run 'withhold set <VAR_NAME> --shared%s' for each missing key\n", storeSuffix)
		}
		return 2
	}

	diag := diagnostics
	if len(brokerSecrets) > 0 {
		diag = &lockedWriter{w: diagnostics}
	}
	activeBroker, auditLog, code := startRunBroker(len(brokerSecrets) > 0, o.noProxy, o.auditLog, o.proxyTrace, brokerSecrets, false, nil, diag, getenv, vars)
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
		Mode:             "live",
		Vars:             vars,
		PassEnv:          passEnv,
		ScrubSecrets:     scrubSecrets,
		DisableRedaction: o.noRedact,
		Stdin:            stdin,
		Stdout:           out,
		Stderr:           childStderr,
	})
	if err != nil {
		reportRunError(diag, err, o, nil, cmdArgs)
	}
	reportBrokerFailureHints(diag, activeBroker, res.ExitCode, err, false, o.proxyTrace)
	if activeBroker != nil {
		_ = activeBroker.Close()
	}
	exitCode := res.ExitCode
	if closeRunAuditLog(auditLog, diag) && exitCode == 0 {
		exitCode = 1
	}
	return exitCode
}

func formatSharedProxyOnlyError(key string, hasVars bool, flagStore string) string {
	storeSuffix := storeFlagSuffix(flagStore)
	if hasVars {
		return fmt.Sprintf("withhold: shared secret %q has no allow_hosts for --proxy-only; set it with 'withhold set %s --shared%s --allow-host <host>' or declare [shared.%s] in config.toml", key, key, storeSuffix, key)
	}
	return fmt.Sprintf("withhold: shared secret %q has no allow_hosts for --proxy-only; set it with 'withhold set %s --shared%s --allow-host <host>' or declare [shared.%s] in config.toml, or pass --var <KEY> to select specific shared keys", key, key, storeSuffix, key)
}
