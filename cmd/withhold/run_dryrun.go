package main

import (
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/policy"
	"github.com/cquark7/withhold/internal/runner"
	"github.com/cquark7/withhold/internal/trust"
)

type dryRunVarPlan struct {
	Name             string   `json:"name"`
	Secret           bool     `json:"secret"`
	Mode             string   `json:"mode"` // "proxied" | "injected" | "fake" | "plain" | "omitted"
	Source           string   `json:"source,omitempty"`
	Type             string   `json:"type"`
	Filename         string   `json:"filename,omitempty"`
	Shared           bool     `json:"shared,omitempty"`
	Required         bool     `json:"required"`
	AllowHosts       []string `json:"allow_hosts,omitempty"`
	AllowMethods     []string `json:"allow_methods,omitempty"`
	AllowPaths       []string `json:"allow_paths,omitempty"`
	Approve          bool     `json:"approve,omitempty"`
	ApproveMethods   []string `json:"approve_methods,omitempty"`
	PlaceholderShape string   `json:"placeholder_shape,omitempty"`
}

type dryRunPlan struct {
	Schema              int             `json:"schema"`
	DryRun              bool            `json:"dry_run"`
	Project             string          `json:"project,omitempty"`
	Shared              bool            `json:"shared,omitempty"`
	Profile             string          `json:"profile,omitempty"`
	Extends             string          `json:"extends,omitempty"`
	Production          bool            `json:"production,omitempty"`
	Store               string          `json:"store,omitempty"`
	TrustState          string          `json:"trust_state"`
	Mode                string          `json:"mode"` // "fake" | "live" | "proxy_only" | "no_proxy"
	Restrict            string          `json:"restrict,omitempty"`
	ProxyEnabled        bool            `json:"proxy_enabled"`
	StrictEgress        bool            `json:"strict_egress"`
	AllowEgress         []string        `json:"allow_egress,omitempty"`
	Command             []string        `json:"command,omitempty"`
	PassEnv             []string        `json:"pass_env,omitempty"`
	BuiltinPassEnvCount int             `json:"builtin_pass_env_count"`
	Variables           []dryRunVarPlan `json:"variables"`
}

func runProjectDryRun(
	out, diagnostics io.Writer,
	path string,
	c *contract.Contract,
	profileName string,
	profile contract.Profile,
	o runOptions,
	cfg config.Config,
	passEnv []string,
	isFake, proxyOnly, noProxy bool,
	cmdArgs []string,
	getenv func(string) string,
) int {
	planMode := "live"
	switch {
	case isFake:
		planMode = "fake"
	case proxyOnly:
		planMode = "proxy_only"
	case noProxy:
		planMode = "no_proxy"
	}

	ambientRestrict := runRestriction(getenv)
	if !isFake {
		if code := checkNestedLiveProjectRun(diagnostics, getenv); code != 0 {
			return code
		}
	}
	if code := checkRestrictedSession(restrictCheck{restrict: ambientRestrict, noRedact: o.noRedact, noProxy: noProxy, fakeRun: isFake, diagnostics: diagnostics}); code != 0 {
		return code
	}
	if o.strict {
		if code := checkStrayDotEnv(diagnostics, path, true); code != 0 {
			return code
		}
	}

	storeName := ""
	trustState := "not_required"
	if !isFake {
		storeName = resolveStoreName(o.store, profile.Store, cfg)
		if code := validateSecretStoreName(storeName, diagnostics); code != 0 {
			return code
		}
		stateDir, err := resolveDir(o.dir, getenv)
		if err != nil {
			writeError(diagnostics, err)
			return 2
		}
		fp, err := trust.Fingerprint(c)
		if err != nil {
			fmt.Fprintf(diagnostics, "withhold: cannot compute withhold.toml fingerprint: %v\n", err)
			return 2
		}
		trustStore, code := loadTrustStore(stateDir, diagnostics, 2)
		if code != 0 {
			return code
		}
		status, err := trustStore.Check(filepath.Dir(path), c.Project, fp)
		if err != nil {
			writeError(diagnostics, err)
			return 2
		}
		trustState = string(status.State)
	}

	allVars := c.AllVars()
	varPlans := make([]dryRunVarPlan, 0, len(allVars))
	hasProxiedSecret := false
	hasDirectSecret := false

	for _, name := range c.SortedVarNames() {
		v := allVars[name]
		varType := v.Type
		if varType == "" {
			varType = "string"
		}
		item := dryRunVarPlan{
			Name:     name,
			Secret:   v.Secret,
			Type:     varType,
			Filename: v.Filename,
			Shared:   v.Shared,
			Required: v.IsRequired(),
		}

		if !v.Secret {
			item.Source = "contract"
			if isFake {
				if _, ok, _ := c.ResolveFakeVar(name, v, profileName); ok {
					item.Mode = "plain"
				} else {
					item.Mode = "omitted"
				}
			} else if _, ok := c.DefaultForProfile(name, v, profileName); ok {
				item.Mode = "plain"
			} else {
				item.Mode = "omitted"
			}
			varPlans = append(varPlans, item)
			continue
		}

		willProxy := !isFake && !noProxy && len(v.AllowHosts) > 0
		switch {
		case isFake:
			item.Source = "fake"
			if v.Fake != "" || v.IsRequired() {
				item.Mode = "fake"
			} else {
				item.Mode = "omitted"
			}
		case willProxy:
			item.Mode = "proxied"
			if v.Shared {
				item.Source = storeName + " (shared)"
			} else {
				item.Source = storeName
			}
			item.AllowHosts = append([]string(nil), v.AllowHosts...)
			item.AllowMethods = append([]string(nil), v.AllowMethods...)
			item.AllowPaths = append([]string(nil), v.AllowPaths...)
			item.Approve = v.Approve
			item.ApproveMethods = append([]string(nil), v.ApproveMethods...)
			item.PlaceholderShape = v.Placeholder
			hasProxiedSecret = true
		case proxyOnly:
			item.Source = "fake"
			if v.Fake != "" || v.IsRequired() {
				item.Mode = "fake"
			} else {
				item.Mode = "omitted"
			}
		default:
			if v.IsRequired() && ambientRestrict == "proxy" {
				fmt.Fprintf(diagnostics, "withhold: secret %q has no allow_hosts and would be injected into the command, which is disallowed inside a restricted withhold session; use --proxy-only or --fake\n", name)
				return 2
			}
			item.Mode = "injected"
			if v.Shared {
				item.Source = storeName + " (shared)"
			} else {
				item.Source = storeName
			}
			hasDirectSecret = true
		}
		varPlans = append(varPlans, item)
	}

	proxyEnabled := !isFake && !noProxy && (hasProxiedSecret || profile.IsStrictEgress())
	restrict := ambientRestrict
	if isFake {
		restrict = "fake"
	} else if restrict == "" && !hasDirectSecret {
		restrict = "proxy"
	}

	sortedPassEnv := append([]string(nil), passEnv...)
	sort.Strings(sortedPassEnv)

	var allowEgress []string
	if proxyEnabled && profile.IsStrictEgress() && len(profile.AllowEgress) > 0 {
		allowEgress = append([]string(nil), profile.AllowEgress...)
	}

	plan := dryRunPlan{
		Schema:              1,
		DryRun:              true,
		Project:             c.Project,
		Profile:             profileName,
		Extends:             profile.Extends,
		Production:          profile.IsProduction(),
		Store:               storeName,
		TrustState:          trustState,
		Mode:                planMode,
		Restrict:            restrict,
		ProxyEnabled:        proxyEnabled,
		StrictEgress:        !isFake && !noProxy && profile.IsStrictEgress(),
		AllowEgress:         allowEgress,
		Command:             append([]string(nil), cmdArgs...),
		PassEnv:             sortedPassEnv,
		BuiltinPassEnvCount: len(runner.AllowlistedBaseVars(runtime.GOOS)),
		Variables:           varPlans,
	}
	return writeDryRunPlan(out, diagnostics, o.json, styleFor(out, getenv), plan, false)
}

func runSharedDryRun(
	out, diagnostics io.Writer,
	o runOptions,
	cfg config.Config,
	passEnv []string,
	cmdArgs []string,
	getenv func(string) string,
) int {
	if o.noProxy && (o.proxyTrace || o.auditLog != "") {
		fmt.Fprintln(diagnostics, "withhold: --proxy-trace and --audit-log cannot be used with --no-proxy")
		return 2
	}
	ambientRestrict := runRestriction(getenv)
	if code := checkRestrictedSession(restrictCheck{restrict: ambientRestrict, noRedact: o.noRedact, noProxy: o.noProxy, sharedMode: true, diagnostics: diagnostics}); code != 0 {
		return code
	}
	storeName := resolveStoreName(o.store, "", cfg)
	if code := validateSecretStoreName(storeName, diagnostics); code != 0 {
		return code
	}

	keys := make([]string, 0)
	unspecifiedKeys := false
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
		slices.Sort(keys)
	} else {
		for key := range cfg.Shared {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		unspecifiedKeys = true
	}

	varPlans := make([]dryRunVarPlan, 0, len(keys))
	hasProxied := false
	hasDirect := false
	for _, key := range keys {
		if policy.IsRestrictedEnvVar(key) {
			fmt.Fprintf(diagnostics, "withhold: shared variable %q is a restricted system/runtime variable and cannot be injected\n", key)
			return 2
		}
		sharedCfg, allowHosts, placeholder := resolveSharedPolicy(cfg, key)
		willProxy := !o.noProxy && len(allowHosts) > 0
		if o.proxyOnly && !willProxy {
			fmt.Fprintf(diagnostics, "withhold: shared secret %q has no allow_hosts for --proxy-only; set it with 'withhold set %s --shared --allow-host <host>' or declare [shared.%s] in config.toml, or pass --var <KEY> to select specific shared keys\n", key, key, key)
			return 2
		}
		if !willProxy && ambientRestrict == "proxy" {
			fmt.Fprintf(diagnostics, "withhold: shared secret %q has no allow_hosts and would be injected into the command, which is disallowed inside a restricted withhold session\n", key)
			return 2
		}
		item := dryRunVarPlan{
			Name:     key,
			Secret:   true,
			Source:   storeName + " (shared)",
			Type:     "string",
			Shared:   true,
			Required: true,
		}
		if willProxy {
			item.Mode = "proxied"
			item.AllowHosts = append([]string(nil), allowHosts...)
			item.AllowMethods = append([]string(nil), sharedCfg.AllowMethods...)
			item.AllowPaths = append([]string(nil), sharedCfg.AllowPaths...)
			item.Approve = sharedCfg.Approve
			item.ApproveMethods = append([]string(nil), sharedCfg.ApproveMethods...)
			item.PlaceholderShape = placeholder
			hasProxied = true
		} else {
			item.Mode = "injected"
			hasDirect = true
		}
		varPlans = append(varPlans, item)
	}

	planMode := "live"
	switch {
	case o.proxyOnly:
		planMode = "proxy_only"
	case o.noProxy:
		planMode = "no_proxy"
	}
	restrict := ambientRestrict
	if restrict == "" && !hasDirect {
		restrict = "proxy"
	}
	sortedPassEnv := append([]string(nil), passEnv...)
	sort.Strings(sortedPassEnv)

	plan := dryRunPlan{
		Schema:              1,
		DryRun:              true,
		Shared:              true,
		Store:               storeName,
		TrustState:          "not_required",
		Mode:                planMode,
		Restrict:            restrict,
		ProxyEnabled:        !o.noProxy && hasProxied,
		StrictEgress:        false,
		Command:             append([]string(nil), cmdArgs...),
		PassEnv:             sortedPassEnv,
		BuiltinPassEnvCount: len(runner.AllowlistedBaseVars(runtime.GOOS)),
		Variables:           varPlans,
	}
	return writeDryRunPlan(out, diagnostics, o.json, styleFor(out, getenv), plan, unspecifiedKeys)
}

func styleDryRunMode(s styler, mode string) string {
	switch mode {
	case "proxied":
		return s.arg(mode)
	case "injected":
		return s.warn(mode)
	case "fake", "omitted", "plain":
		return s.dim(mode)
	default:
		return mode
	}
}

func writeDryRunPlan(out, diagnostics io.Writer, asJSON bool, s styler, plan dryRunPlan, sharedKeysDynamic bool) int {
	if asJSON {
		return encodeJSON(out, diagnostics, plan)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", s.dim("Dry run (offline, no stores opened, no command executed)"))
	if plan.Shared {
		fmt.Fprintf(&b, "%s shared (_shared/default)\n", s.bold("Scope:"))
	} else {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Project:"), plan.Project)
		var profileTags []string
		if plan.Extends != "" {
			profileTags = append(profileTags, "extends "+plan.Extends)
		}
		if plan.Production {
			profileTags = append(profileTags, "production")
		}
		if len(profileTags) > 0 {
			fmt.Fprintf(&b, "%s %s (%s)\n", s.bold("Profile:"), s.cmd(plan.Profile), strings.Join(profileTags, ", "))
		} else {
			fmt.Fprintf(&b, "%s %s\n", s.bold("Profile:"), s.cmd(plan.Profile))
		}
	}
	fmt.Fprintf(&b, "%s %s\n", s.bold("Mode:"), plan.Mode)
	if plan.Store != "" {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Store:"), plan.Store)
	}
	trustLabel := strings.ToUpper(plan.TrustState)
	switch trustLabel {
	case "TRUSTED":
		trustLabel = s.ok(trustLabel)
	case "NOT_REQUIRED":
		trustLabel = s.dim("not required")
	default:
		trustLabel = s.warn(trustLabel)
	}
	fmt.Fprintf(&b, "%s %s\n", s.bold("Trust:"), trustLabel)
	if plan.Restrict != "" {
		fmt.Fprintf(&b, "%s WITHHOLD_RESTRICT=%s\n", s.bold("Session restrict:"), plan.Restrict)
	}
	if plan.ProxyEnabled {
		if plan.StrictEgress {
			if len(plan.AllowEgress) > 0 {
				fmt.Fprintf(&b, "%s %s (strict_egress; allow_egress=%s)\n", s.bold("Proxy:"), s.ok("enabled"), strings.Join(plan.AllowEgress, ", "))
			} else {
				fmt.Fprintf(&b, "%s %s (strict_egress; secret allow_hosts only)\n", s.bold("Proxy:"), s.ok("enabled"))
			}
		} else {
			fmt.Fprintf(&b, "%s %s\n", s.bold("Proxy:"), s.ok("enabled"))
		}
	} else {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Proxy:"), s.dim("disabled"))
	}
	if len(plan.Command) > 0 {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Command:"), strings.Join(plan.Command, " "))
	}
	if len(plan.PassEnv) > 0 {
		fmt.Fprintf(&b, "%s %s (+ %d built-in safe vars)\n", s.bold("Pass-env:"), strings.Join(plan.PassEnv, ", "), plan.BuiltinPassEnvCount)
	} else {
		fmt.Fprintf(&b, "%s (%d built-in safe vars)\n", s.bold("Pass-env:"), plan.BuiltinPassEnvCount)
	}
	fmt.Fprintf(&b, "%s\n", s.header("Variables:"))
	if len(plan.Variables) == 0 {
		if sharedKeysDynamic {
			fmt.Fprintf(&b, "  %s\n", s.dim("(none configured in config.toml; keys resolved from store at runtime when --var is omitted)"))
		} else {
			fmt.Fprintf(&b, "  %s\n", s.dim("(none)"))
		}
	} else {
		for _, v := range plan.Variables {
			meta := make([]string, 0, 6)
			if v.Source != "" {
				meta = append(meta, "planned="+v.Source)
			}
			if v.Type != "" && v.Type != "string" {
				if v.Filename != "" {
					meta = append(meta, fmt.Sprintf("type=%s(%s)", v.Type, v.Filename))
				} else {
					meta = append(meta, "type="+v.Type)
				}
			}
			if len(v.AllowHosts) > 0 {
				meta = append(meta, "hosts="+strings.Join(v.AllowHosts, ","))
			}
			if len(v.AllowMethods) > 0 {
				meta = append(meta, "methods="+strings.Join(v.AllowMethods, ","))
			}
			if len(v.AllowPaths) > 0 {
				meta = append(meta, "paths="+strings.Join(v.AllowPaths, ","))
			}
			if v.Approve {
				meta = append(meta, "approve=all")
			} else if len(v.ApproveMethods) > 0 {
				meta = append(meta, "approve="+strings.Join(v.ApproveMethods, ","))
			}
			if v.PlaceholderShape != "" {
				meta = append(meta, "placeholder="+v.PlaceholderShape)
			}
			styledName := padRight(s.cmd(v.Name), utf8.RuneCountInString(v.Name), 24)
			styledMode := styleDryRunMode(s, v.Mode)
			if len(meta) > 0 {
				fmt.Fprintf(&b, "  %s %s %s\n", styledName, padRight(styledMode, utf8.RuneCountInString(v.Mode), 8), strings.Join(meta, "  "))
			} else {
				fmt.Fprintf(&b, "  %s %s\n", styledName, styledMode)
			}
		}
		if sharedKeysDynamic {
			fmt.Fprintf(&b, "  %s\n", s.dim(fmt.Sprintf("(additional shared keys stored in %s are resolved at runtime when --var is omitted)", plan.Store)))
		}
	}
	switch plan.TrustState {
	case "untrusted":
		fmt.Fprintf(&b, "%s Review withhold.toml and run 'withhold trust' before live runs.\n", s.bold("Next step:"))
	case "changed":
		fmt.Fprintf(&b, "%s Run 'withhold trust status' to review changes, then 'withhold trust' before live runs.\n", s.bold("Next step:"))
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return 1
	}
	return 0
}
