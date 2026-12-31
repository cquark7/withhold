package mcp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/policy"
	"github.com/cquark7/withhold/internal/secretstore"
)

// RescueOptions configures rescuing plaintext secrets from an MCP config file.
type RescueOptions struct {
	Dir                     string              // workspace directory for auto-discovery when File is empty
	File                    string              // explicit MCP JSON config file path
	ServerFilter            string              // optional server name in config file
	Alias                   string              // optional registered name override (requires ServerFilter)
	StoreName               string              // secret store name
	ProxyOnly               bool                // fail closed if any rescued secret lacks allow_hosts
	AllowHosts              map[string][]string // explicit KEY -> hosts overrides from --allow-host
	PassEnv                 []string            // optional parent env vars to pass through
	DryRun                  bool                // plan only; write no files or secrets
	Command                 string              // wrapper command path written to config file (default "withhold")
	PreserveExistingWrapper bool                // when true, leave already-wrapped server commands untouched
	ManifestPath            string              // user-owned <configDir>/mcp.json path
	OpenStore               func(storeName string) (secretstore.Store, error)
}

// RescuedKey is a value-free summary of one env var classified during rescue.
type RescuedKey struct {
	Name        string   `json:"name"`
	Secret      bool     `json:"secret"`
	Stored      bool     `json:"stored"`
	AllowHosts  []string `json:"allow_hosts,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	RuleIDs     []string `json:"rule_ids,omitempty"`
}

// RescuedServer is a value-free summary of one rescued MCP server.
type RescuedServer struct {
	Name            string       `json:"name"`
	SourceServer    string       `json:"source_server"`
	Command         string       `json:"command"`
	ProxyOnly       bool         `json:"proxy_only,omitempty"`
	Store           string       `json:"store"`
	ConfigRewritten bool         `json:"config_rewritten"`
	Keys            []RescuedKey `json:"keys"`
}

// UpdatedWrapper summarizes an already-protected MCP server whose wrapper
// command path was updated via --cmd.
type UpdatedWrapper struct {
	Name            string `json:"name"`
	SourceServer    string `json:"source_server"`
	Command         string `json:"command"`
	ConfigRewritten bool   `json:"config_rewritten"`
}

// SkippedServer explains why an MCP server entry was left untouched.
type SkippedServer struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// RescueReport is the value-free summary returned by Rescue.
type RescueReport struct {
	Schema          int              `json:"schema"`
	DryRun          bool             `json:"dry_run"`
	ConfigFile      string           `json:"config_file"`
	Store           string           `json:"store"`
	Servers         []RescuedServer  `json:"servers"`
	UpdatedWrappers []UpdatedWrapper `json:"updated_wrappers,omitempty"`
	Skipped         []SkippedServer  `json:"skipped"`
	Warnings        []string         `json:"warnings"`
}

type secretWrite struct {
	server string
	key    string
	value  string
}

type rescueSettings struct {
	storeName  string
	wrapperCmd string
}

type rescueTarget struct {
	configPath string
	config     *parsedConfig
	manifest   *Manifest
}

type plannedRescueServer struct {
	server       Server
	sourceServer string
	keys         []RescuedKey
	writes       []secretWrite
	keepEnv      map[string]string
}

type plannedWrapperUpdate struct {
	name         string
	sourceServer string
	keepEnv      map[string]string
}

type rescuePlan struct {
	servers        []plannedRescueServer
	wrapperUpdates []plannedWrapperUpdate
}

type rescueServerOutcome struct {
	planned *plannedRescueServer
	wrapper *plannedWrapperUpdate
	skip    *SkippedServer
}

type classifiedEnv struct {
	serverEnv         map[string]EnvVar
	keepEnv           map[string]string
	passEnv           []string
	keys              []RescuedKey
	writes            []secretWrite
	missingAllowHosts []string
}

// Rescue scans an MCP JSON config file for plaintext secret environment
// variables, moves them into the selected secret store under _mcp/<server>/,
// registers the server policy in user-owned mcp.json, and rewrites the config
// file entry to execute via `withhold mcp run <server>`.
func Rescue(ctx context.Context, opts RescueOptions, store secretstore.Store, det *detector.Detector) (RescueReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RescueReport{}, err
	}

	// Validate options and load the target config plus existing manifest.
	settings, err := validateRescueOptions(opts, store)
	if err != nil {
		return RescueReport{}, err
	}
	target, err := loadRescueTarget(opts)
	if err != nil {
		return RescueReport{}, err
	}
	names, err := rescueServerNames(target.config, opts.ServerFilter, target.configPath)
	if err != nil {
		return RescueReport{}, err
	}

	report := RescueReport{
		Schema:     1,
		DryRun:     opts.DryRun,
		ConfigFile: target.configPath,
		Store:      settings.storeName,
		Servers:    make([]RescuedServer, 0),
		Skipped:    make([]SkippedServer, 0),
		Warnings:   make([]string, 0),
	}

	// Inspect and classify every selected server without changing files or stores.
	plan, err := buildRescuePlan(ctx, opts, settings, target, names, det, &report)
	if err != nil {
		return report, err
	}
	if opts.DryRun {
		recordRescueReport(&report, plan, settings.wrapperCmd, false)
		return report, nil
	}
	if len(plan.servers) == 0 && len(plan.wrapperUpdates) == 0 {
		return report, nil
	}

	// Persist secrets, then commit the manifest and rewritten config atomically.
	if err := applyRescuePlan(ctx, opts, settings, target, &plan, store); err != nil {
		return report, err
	}
	recordRescueReport(&report, plan, settings.wrapperCmd, true)
	return report, nil
}

func validateRescueOptions(opts RescueOptions, store secretstore.Store) (rescueSettings, error) {
	if opts.Alias != "" && opts.ServerFilter == "" {
		return rescueSettings{}, errors.New("mcp: --name requires --server to select a single server")
	}
	if opts.Alias != "" && !ValidServerName(opts.Alias) {
		return rescueSettings{}, fmt.Errorf("mcp: invalid server name %q", opts.Alias)
	}
	if opts.ManifestPath == "" {
		return rescueSettings{}, errors.New("mcp: manifest path is required")
	}
	storeName := opts.StoreName
	if storeName == "" {
		if store != nil {
			storeName = store.Name()
		} else {
			storeName = "keychain"
		}
	}
	switch storeName {
	case "keychain", "vault", "1password", "openbao":
	default:
		return rescueSettings{}, fmt.Errorf("mcp: unknown secret store %q", storeName)
	}
	wrapperCmd := strings.TrimSpace(opts.Command)
	if wrapperCmd == "" {
		wrapperCmd = "withhold"
	}
	for k, hosts := range opts.AllowHosts {
		if !envKeyPattern.MatchString(k) {
			return rescueSettings{}, fmt.Errorf("mcp: invalid env key %q in --allow-host", k)
		}
		for _, h := range hosts {
			if !policy.ValidHostPattern(h) {
				return rescueSettings{}, fmt.Errorf("mcp: invalid host %q in --allow-host for %q (must be an exact hostname or *.domain wildcard)", h, k)
			}
		}
	}
	for _, pass := range opts.PassEnv {
		if policy.IsRestrictedEnvVar(pass) {
			return rescueSettings{}, fmt.Errorf("mcp: pass_env variable %q is a restricted system/runtime variable and cannot be forwarded", pass)
		}
	}
	return rescueSettings{storeName: storeName, wrapperCmd: wrapperCmd}, nil
}

func loadRescueTarget(opts RescueOptions) (rescueTarget, error) {
	dir := opts.Dir
	if dir == "" {
		dir = "."
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return rescueTarget{}, fmt.Errorf("mcp: cannot resolve directory: %w", err)
	}
	configPath, err := resolveConfigFilePath(absDir, opts.File)
	if err != nil {
		return rescueTarget{}, err
	}
	pc, err := loadConfigFile(configPath)
	if err != nil {
		return rescueTarget{}, err
	}
	manifest, err := LoadManifest(opts.ManifestPath)
	if err != nil {
		return rescueTarget{}, err
	}
	return rescueTarget{
		configPath: configPath,
		config:     pc,
		manifest:   manifest,
	}, nil
}

func rescueServerNames(pc *parsedConfig, serverFilter, configPath string) ([]string, error) {
	names := pc.serverNames()
	if serverFilter != "" {
		if _, ok := pc.servers[serverFilter]; !ok {
			return nil, fmt.Errorf("mcp: server %q not found in %q (available: %s)", serverFilter, configPath, strings.Join(names, ", "))
		}
		names = []string{serverFilter}
	}
	return names, nil
}

func buildRescuePlan(ctx context.Context, opts RescueOptions, settings rescueSettings, target rescueTarget, names []string, det *detector.Detector, report *RescueReport) (rescuePlan, error) {
	plan := rescuePlan{
		servers:        make([]plannedRescueServer, 0),
		wrapperUpdates: make([]plannedWrapperUpdate, 0),
	}
	for _, serverName := range names {
		if err := ctx.Err(); err != nil {
			return plan, err
		}
		entry, err := target.config.entry(serverName)
		if err != nil {
			return plan, err
		}
		outcome, err := planRescueServer(ctx, opts, settings, target, serverName, entry, det, report)
		if err != nil {
			return plan, err
		}
		switch {
		case outcome.planned != nil:
			plan.servers = append(plan.servers, *outcome.planned)
		case outcome.wrapper != nil:
			plan.wrapperUpdates = append(plan.wrapperUpdates, *outcome.wrapper)
		case outcome.skip != nil:
			report.Skipped = append(report.Skipped, *outcome.skip)
		}
	}
	return plan, nil
}

func planRescueServer(ctx context.Context, opts RescueOptions, settings rescueSettings, target rescueTarget, serverName string, entry configServerEntry, det *detector.Detector, report *RescueReport) (rescueServerOutcome, error) {
	skip := func(reason string) rescueServerOutcome {
		if len(entry.RiskyFields) > 0 {
			report.Warnings = append(report.Warnings, fmt.Sprintf("server %q was skipped (%s); review these fields manually for plaintext credentials: %s", serverName, reason, strings.Join(entry.RiskyFields, ", ")))
		}
		return rescueServerOutcome{skip: &SkippedServer{Name: serverName, Reason: reason}}
	}
	if wrappedName, wrapped := IsWrappedEntry(entry.Command, entry.Args); wrapped {
		if !opts.PreserveExistingWrapper && strings.TrimSpace(opts.Command) != "" && strings.TrimSpace(entry.Command) != settings.wrapperCmd {
			return rescueServerOutcome{wrapper: &plannedWrapperUpdate{
				name:         wrappedName,
				sourceServer: serverName,
				keepEnv:      entry.Env,
			}}, nil
		}
		return rescueServerOutcome{skip: &SkippedServer{Name: serverName, Reason: fmt.Sprintf("already protected by withhold (%s)", wrappedName)}}, nil
	}
	if strings.TrimSpace(entry.Command) == "" {
		return skip("no stdio command (remote/URL MCP server)"), nil
	}
	if err := rejectSecretArgs(ctx, serverName, entry.Args, det); err != nil {
		return rescueServerOutcome{}, err
	}
	if len(entry.Env) == 0 {
		return skip("no env variables declared"), nil
	}

	registeredName := serverName
	if opts.Alias != "" {
		registeredName = opts.Alias
	}
	if !ValidServerName(registeredName) {
		return rescueServerOutcome{}, fmt.Errorf("mcp: server %q is not a valid registered name; use --server %q --name <alias>", serverName, serverName)
	}
	if existing, ok := target.manifest.Get(registeredName); ok {
		if existing.SourceConfig != target.configPath || existing.SourceServer != serverName {
			return rescueServerOutcome{}, fmt.Errorf("mcp: server name %q is already registered for %s (%s); use --server %q --name <alias> to avoid collisions",
				registeredName, existing.SourceConfig, existing.SourceServer, serverName)
		}
	}

	classified, err := classifyServerEnv(ctx, opts, det, serverName, registeredName, entry.Env, report)
	if err != nil {
		return rescueServerOutcome{}, err
	}
	if len(classified.writes) == 0 {
		return skip("no secret env variables detected"), nil
	}
	if len(classified.missingAllowHosts) > 0 {
		if opts.ProxyOnly {
			return rescueServerOutcome{}, fmt.Errorf("mcp: server %q requires allow_hosts for --proxy-only on: %s; re-run with --allow-host %s=<host>",
				serverName, strings.Join(classified.missingAllowHosts, ", "), classified.missingAllowHosts[0])
		}
		report.Warnings = append(report.Warnings, fmt.Sprintf("server %q will inject %s (no allow_hosts inferred); if an HTTP API key, proxy it with 'withhold mcp allow %s <VAR_NAME> <host>' (leave non-HTTP secrets like database URLs injected)",
			registeredName, strings.Join(classified.missingAllowHosts, ", "), registeredName))
	}

	srv := Server{
		Name:         registeredName,
		Command:      entry.Command,
		Args:         append([]string(nil), entry.Args...),
		Store:        settings.storeName,
		ProxyOnly:    opts.ProxyOnly,
		PassEnv:      classified.passEnv,
		SourceConfig: target.configPath,
		SourceServer: serverName,
		Env:          classified.serverEnv,
		UpdatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	if err := srv.Validate(); err != nil {
		return rescueServerOutcome{}, err
	}
	return rescueServerOutcome{planned: &plannedRescueServer{
		server:       srv,
		sourceServer: serverName,
		keys:         classified.keys,
		writes:       classified.writes,
		keepEnv:      classified.keepEnv,
	}}, nil
}

func classifyServerEnv(ctx context.Context, opts RescueOptions, det *detector.Detector, serverName, registeredName string, env map[string]string, report *RescueReport) (classifiedEnv, error) {
	envKeys := make([]string, 0, len(env))
	for k := range env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)

	classified := classifiedEnv{
		serverEnv:         make(map[string]EnvVar, len(envKeys)),
		keepEnv:           make(map[string]string),
		passEnv:           mergeUniqueStrings(opts.PassEnv, nil),
		keys:              make([]RescuedKey, 0, len(envKeys)),
		writes:            make([]secretWrite, 0),
		missingAllowHosts: make([]string, 0),
	}

	for _, key := range envKeys {
		val := env[key]
		if !envKeyPattern.MatchString(key) {
			return classifiedEnv{}, fmt.Errorf("mcp: server %q env key %q is not a valid environment variable name", serverName, key)
		}
		unsafeFallback := false
		if varName, fallback, isDefaultTemplate, ok := parseEnvTemplateReference(val); ok {
			if isDefaultTemplate && fallback != "" {
				var err error
				unsafeFallback, err = templateFallbackHasSecret(ctx, det, key, varName, fallback)
				if err != nil {
					return classifiedEnv{}, fmt.Errorf("mcp: cannot classify %s.%s: %w", serverName, key, err)
				}
			}
			if !unsafeFallback {
				classified.keepEnv[key] = val
				if policy.IsRestrictedEnvVar(key) {
					report.Warnings = append(report.Warnings, fmt.Sprintf("server %q env %q uses a template reference and was left in config without pass_env forwarding", serverName, key))
				} else {
					classified.passEnv = mergeUniqueStrings(classified.passEnv, []string{key})
					report.Warnings = append(report.Warnings, fmt.Sprintf("server %q env %q uses a template reference and was preserved in config", serverName, key))
				}
				classified.keys = append(classified.keys, RescuedKey{Name: key, Secret: false})
				continue
			}
		}
		if policy.IsRestrictedEnvVar(key) {
			report.Warnings = append(report.Warnings, fmt.Sprintf("server %q skipped restricted system/runtime variable %q", serverName, key))
			continue
		}

		var ruleIDs []string
		if det != nil && val != "" {
			findings, inspectErr := det.Inspect(ctx, key+"="+val)
			if inspectErr != nil {
				return classifiedEnv{}, fmt.Errorf("mcp: cannot classify %s.%s: %w", serverName, key, inspectErr)
			}
			seen := make(map[string]bool)
			for _, f := range findings {
				if f.Kind != "secret" || seen[f.RuleID] {
					continue
				}
				seen[f.RuleID] = true
				ruleIDs = append(ruleIDs, f.RuleID)
			}
			sort.Strings(ruleIDs)
		}

		explicitHosts := opts.AllowHosts[key]
		secret := unsafeFallback || contract.LooksSecretName(key) || contract.LooksLikeLiveKey(val) || len(ruleIDs) > 0 || contract.URLHasCredentials(val) || len(explicitHosts) > 0
		if secret && strings.IndexByte(val, 0) >= 0 {
			return classifiedEnv{}, fmt.Errorf("mcp: server %q secret %q must not contain NUL (0x00) bytes; MCP secrets are passed as text environment variables and cannot hold binary data", serverName, key)
		}
		if !secret || val == "" {
			if secret && val == "" {
				report.Warnings = append(report.Warnings, fmt.Sprintf("server %q secret %q is empty; skipped secret store write", serverName, key))
			}
			classified.serverEnv[key] = EnvVar{Secret: false, Value: val}
			classified.keys = append(classified.keys, RescuedKey{Name: key, Secret: false})
			continue
		}

		hosts := mergeUniqueHosts(explicitHosts, nil)
		if len(hosts) == 0 {
			hosts = contract.InferAllowHosts(ruleIDs, key)
		}
		if len(hosts) == 0 {
			classified.missingAllowHosts = append(classified.missingAllowHosts, key)
		}
		placeholder := ""
		if len(hosts) > 0 {
			placeholder = contract.InferPlaceholder(ruleIDs, key)
		}

		classified.serverEnv[key] = EnvVar{
			Secret:      true,
			AllowHosts:  hosts,
			Placeholder: placeholder,
		}
		classified.writes = append(classified.writes, secretWrite{
			server: registeredName,
			key:    key,
			value:  val,
		})
		classified.keys = append(classified.keys, RescuedKey{
			Name:        key,
			Secret:      true,
			AllowHosts:  hosts,
			Placeholder: placeholder,
			RuleIDs:     ruleIDs,
		})
	}
	return classified, nil
}

func applyRescuePlan(ctx context.Context, opts RescueOptions, settings rescueSettings, target rescueTarget, plan *rescuePlan, store secretstore.Store) error {
	if len(plan.servers) > 0 && store == nil {
		if opts.OpenStore == nil {
			return errors.New("mcp: a secret store is required to rescue MCP secrets")
		}
		opened, err := opts.OpenStore(settings.storeName)
		if err != nil {
			return fmt.Errorf("mcp: cannot open secret store: %w", err)
		}
		if opened == nil {
			return errors.New("mcp: a secret store is required to rescue MCP secrets")
		}
		store = opened
	}
	for i := range plan.servers {
		p := &plan.servers[i]
		if err := storePlannedSecrets(ctx, store, p); err != nil {
			return err
		}
		if err := target.manifest.Upsert(p.server); err != nil {
			return err
		}
		if err := target.config.setWrapped(p.sourceServer, settings.wrapperCmd, p.server.Name, p.keepEnv); err != nil {
			return err
		}
	}
	for _, u := range plan.wrapperUpdates {
		if err := target.config.setWrapped(u.sourceServer, settings.wrapperCmd, u.name, u.keepEnv); err != nil {
			return err
		}
	}
	if len(plan.servers) > 0 {
		if err := target.manifest.Save(); err != nil {
			return err
		}
	}
	if err := target.config.writeAtomically(); err != nil {
		return err
	}
	return nil
}

func storePlannedSecrets(ctx context.Context, store secretstore.Store, p *plannedRescueServer) error {
	if len(p.writes) == 0 {
		return nil
	}
	keyIdx := make(map[string]int, len(p.keys))
	for idx, k := range p.keys {
		keyIdx[k.Name] = idx
	}
	batch := make(map[string]string, len(p.writes))
	for _, w := range p.writes {
		batch[w.key] = w.value
	}
	if err := secretstore.SetProfile(ctx, store, SecretStoreProject, p.server.Name, batch); err != nil {
		return fmt.Errorf("mcp: cannot store secrets for server %q in %s: %w", p.server.Name, store.Name(), err)
	}
	for _, w := range p.writes {
		if idx, ok := keyIdx[w.key]; ok {
			p.keys[idx].Stored = true
		}
	}
	return nil
}

func recordRescueReport(report *RescueReport, plan rescuePlan, wrapperCmd string, rewritten bool) {
	for _, p := range plan.servers {
		report.Servers = append(report.Servers, RescuedServer{
			Name:            p.server.Name,
			SourceServer:    p.sourceServer,
			Command:         p.server.Command,
			ProxyOnly:       p.server.ProxyOnly,
			Store:           p.server.Store,
			ConfigRewritten: rewritten,
			Keys:            p.keys,
		})
	}
	for _, u := range plan.wrapperUpdates {
		report.UpdatedWrappers = append(report.UpdatedWrappers, UpdatedWrapper{
			Name:            u.name,
			SourceServer:    u.sourceServer,
			Command:         wrapperCmd,
			ConfigRewritten: rewritten,
		})
	}
	if len(report.Servers) > 0 && report.Store == "vault" {
		report.Warnings = append(report.Warnings, "store \"vault\" requires interactive passphrase unlock; headless/GUI MCP clients cannot prompt for it — use --store keychain or 1password, or pass WITHHOLD_VAULT_PASSPHRASE in the client environment")
	}
}

// AllowHosts adds allowed host patterns to a secret variable on serverName.
// Secrets with allow_hosts are proxied automatically by `withhold mcp run`.
func AllowHosts(manifestPath, serverName, key string, hosts []string) (Server, error) {
	if len(hosts) == 0 {
		return Server{}, errors.New("mcp: at least one hostname is required")
	}
	for _, h := range hosts {
		if !policy.ValidHostPattern(h) {
			return Server{}, fmt.Errorf("mcp: %q is not a valid exact hostname or *.domain wildcard", h)
		}
	}
	manifest, err := LoadManifest(manifestPath)
	if err != nil {
		return Server{}, err
	}
	srv, ok := manifest.Get(serverName)
	if !ok {
		return Server{}, fmt.Errorf("mcp: server %q is not registered", serverName)
	}
	ev, ok := srv.Env[key]
	if !ok {
		return Server{}, fmt.Errorf("mcp: server %q does not declare env variable %q", serverName, key)
	}
	if !ev.Secret {
		return Server{}, fmt.Errorf("mcp: server %q env variable %q is not a secret", serverName, key)
	}
	ev.AllowHosts = mergeUniqueHosts(ev.AllowHosts, hosts)
	if ev.Placeholder == "" {
		ev.Placeholder = contract.InferPlaceholder(nil, key)
	}
	srv.Env[key] = ev
	srv.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := manifest.Upsert(srv); err != nil {
		return Server{}, err
	}
	if err := manifest.Save(); err != nil {
		return Server{}, err
	}
	return srv, nil
}

// ErrUnwrapConfig indicates Remove failed while loading or preparing the
// source MCP config file for unwrap before deleting any secrets or manifest
// entries.
var ErrUnwrapConfig = errors.New("cannot unwrap source config")

// RemoveResult reports the outcome of removing a registered MCP server.
type RemoveResult struct {
	Name            string   `json:"name"`
	DeletedSecrets  []string `json:"deleted_secrets"`
	ConfigUnwrapped bool     `json:"config_unwrapped"`
	SourceConfig    string   `json:"source_config,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}

// Remove deletes a registered MCP server from the manifest, removes its secrets
// from store, and optionally unwraps its config file entry without restoring
// raw secret values to disk.
func Remove(ctx context.Context, manifestPath, serverName string, store secretstore.Store, unwrap bool) (RemoveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	manifest, err := LoadManifest(manifestPath)
	if err != nil {
		return RemoveResult{}, err
	}
	srv, ok := manifest.Get(serverName)
	if !ok {
		return RemoveResult{}, fmt.Errorf("mcp: server %q is not registered", serverName)
	}

	var (
		pcToWrite *parsedConfig
		warnings  []string
	)
	if unwrap {
		if srv.SourceConfig == "" {
			warnings = append(warnings, fmt.Sprintf("server %q has no recorded source config; skipped unwrap", serverName))
		} else if _, statErr := os.Lstat(srv.SourceConfig); statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				warnings = append(warnings, fmt.Sprintf("source config %q not found; skipped unwrap", srv.SourceConfig))
			} else {
				return RemoveResult{}, fmt.Errorf("mcp: %w %q: %w", ErrUnwrapConfig, srv.SourceConfig, statErr)
			}
		} else {
			pc, err := loadConfigFile(srv.SourceConfig)
			if err != nil {
				return RemoveResult{}, fmt.Errorf("%w: %w", ErrUnwrapConfig, err)
			}
			targetName := srv.SourceServer
			if targetName == "" {
				targetName = srv.Name
			}
			entry, err := pc.entry(targetName)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("server %q not found in %q; skipped unwrap", targetName, srv.SourceConfig))
			} else if wrappedName, wrapped := IsWrappedEntry(entry.Command, entry.Args); !wrapped || wrappedName != srv.Name {
				warnings = append(warnings, fmt.Sprintf("server %q in %q is no longer wrapped by withhold; skipped unwrap", targetName, srv.SourceConfig))
			} else {
				if err := pc.setUnwrapped(targetName, srv); err != nil {
					return RemoveResult{}, fmt.Errorf("%w: %w", ErrUnwrapConfig, err)
				}
				pcToWrite = pc
			}
		}
	}

	deleted := make([]string, 0)
	secretKeys := srv.SecretKeys()
	if len(secretKeys) > 0 && store != nil {
		for _, key := range secretKeys {
			ref := secretstore.Ref{Project: SecretStoreProject, Profile: serverName, Key: key}
			if err := store.Delete(ctx, ref); err != nil {
				if errors.Is(err, secretstore.ErrNotFound) {
					continue
				}
				return RemoveResult{}, fmt.Errorf("mcp: cannot delete secret %q for server %q from %s: %w", key, serverName, store.Name(), err)
			}
			deleted = append(deleted, key)
		}
	}

	unwrapped := false
	if pcToWrite != nil {
		if err := pcToWrite.writeAtomically(); err != nil {
			return RemoveResult{}, err
		}
		unwrapped = true
	}

	manifest.Delete(serverName)
	if err := manifest.Save(); err != nil {
		return RemoveResult{}, err
	}

	return RemoveResult{
		Name:            serverName,
		DeletedSecrets:  deleted,
		ConfigUnwrapped: unwrapped,
		SourceConfig:    srv.SourceConfig,
		Warnings:        warnings,
	}, nil
}

// wrapConfigCandidates formats the auto-discovery candidate list for the
// missing-config diagnostic, wrapping comma-separated paths across lines.
func wrapConfigCandidates(candidates []string) string {
	const (
		prefix = "mcp: no MCP config file found ("
		suffix = "); pass a config file path explicitly"
		indent = "  "
		width  = 78
	)
	var b strings.Builder
	line := prefix
	count := 0
	for i, candidate := range candidates {
		token := candidate
		if i == len(candidates)-1 {
			token += suffix
		} else {
			token += ","
		}
		extra := len(token)
		if count > 0 {
			extra++
		}
		if count > 0 && len(line)+extra > width {
			b.WriteString(line)
			b.WriteString("\n")
			line = indent + token
			count = 1
			continue
		}
		if count > 0 {
			line += " "
		}
		line += token
		count++
	}
	b.WriteString(line)
	return b.String()
}

func resolveConfigFilePath(absDir, explicitFile string) (string, error) {
	if strings.TrimSpace(explicitFile) != "" {
		path := explicitFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(absDir, path)
		}
		path = filepath.Clean(path)
		resolved, err := filepath.EvalSymlinks(filepath.Dir(path))
		if err == nil {
			path = filepath.Join(resolved, filepath.Base(path))
		}
		return path, nil
	}
	found, err := DiscoverConfigFiles(absDir)
	if err != nil {
		return "", err
	}
	if len(found) == 0 {
		return "", errors.New(wrapConfigCandidates(defaultConfigCandidates))
	}
	if len(found) > 1 {
		return "", fmt.Errorf("mcp: multiple MCP config files found (%s); specify one file path explicitly", strings.Join(found, ", "))
	}
	path := filepath.Join(absDir, found[0])
	if resolved, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		path = filepath.Join(resolved, filepath.Base(path))
	}
	return filepath.Clean(path), nil
}

func mergeUniqueHosts(a, b []string) []string {
	hosts := mergeUniqueStrings(a, b)
	if hosts == nil {
		return nil
	}
	sort.Strings(hosts)
	return hosts
}

func rejectSecretArgs(ctx context.Context, serverName string, args []string, det *detector.Detector) error {
	for i, arg := range args {
		if strings.TrimSpace(arg) == "" {
			continue
		}
		if varName, fallback, isDefaultTemplate, ok := parseEnvTemplateReference(arg); ok {
			if !isDefaultTemplate || fallback == "" {
				continue
			}
			unsafe, err := templateFallbackHasSecret(ctx, det, "", varName, fallback)
			if err != nil {
				return fmt.Errorf("mcp: cannot inspect server %q args[%d]: %w", serverName, i, err)
			}
			if !unsafe {
				continue
			}
			return fmt.Errorf("mcp: server %q args[%d] appears to contain a secret; move credentials from \"args\" into \"env\" before rescuing", serverName, i)
		}
		if contract.LooksLikeLiveKey(arg) || contract.URLHasCredentials(arg) {
			return fmt.Errorf("mcp: server %q args[%d] appears to contain a secret; move credentials from \"args\" into \"env\" before rescuing", serverName, i)
		}
		if det != nil {
			findings, err := det.Inspect(ctx, arg)
			if err != nil {
				return fmt.Errorf("mcp: cannot inspect server %q args[%d]: %w", serverName, i, err)
			}
			for _, f := range findings {
				if f.Kind == "secret" {
					return fmt.Errorf("mcp: server %q args[%d] appears to contain a secret (%s); move credentials from \"args\" into \"env\" before rescuing", serverName, i, f.RuleID)
				}
			}
		}
	}
	return nil
}

func mergeUniqueStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, raw := range list {
			v := strings.TrimSpace(raw)
			if v == "" {
				continue
			}
			if _, ok := seen[v]; ok {
				continue
			}
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

var templateIDPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

// templateFallbackHasSecret reports whether a default fallback embedded in an
// env template reference appears to contain a secret (via secret-like env or
// template variable names, live-key prefixes, URL userinfo credentials, or
// detector findings). Callers must check this before preserving a template
// reference so hardcoded fallback secrets are never skipped.
func templateFallbackHasSecret(ctx context.Context, det *detector.Detector, key, varName, fallback string) (bool, error) {
	if fallback == "" {
		return false, nil
	}
	if contract.LooksSecretName(key) || contract.LooksSecretName(varName) ||
		contract.LooksLikeLiveKey(fallback) || contract.URLHasCredentials(fallback) {
		return true, nil
	}
	if det == nil {
		return false, nil
	}
	text := fallback
	if key != "" {
		text = key + "=" + fallback
	} else if varName != "" {
		text = varName + "=" + fallback
	}
	findings, err := det.Inspect(ctx, text)
	if err != nil {
		return false, err
	}
	for _, f := range findings {
		if f.Kind == "secret" {
			return true, nil
		}
	}
	return false, nil
}

// parseEnvTemplateReference parses a whole-value environment template
// reference rather than a literal value that merely contains a template
// fragment. Mixed values such as "prefix-${VAR}" are not references so they
// remain eligible for secret detection and rescue. When a reference carries a
// default fallback (${VAR:-default} or ${VAR-default}), both the referenced
// variable name and the fallback are returned so callers can inspect them for
// secrets before preserving the reference.
func parseEnvTemplateReference(val string) (varName, fallback string, isDefaultTemplate bool, ok bool) {
	t := strings.TrimSpace(val)
	if t == "" {
		return "", "", false, false
	}
	if strings.HasPrefix(t, "${") && strings.HasSuffix(t, "}") && len(t) > 3 {
		inner := t[2 : len(t)-1]
		if inner == "" || strings.ContainsAny(inner, "{}") {
			return "", "", false, false
		}
		if name, found := strings.CutPrefix(inner, "env:"); found {
			return name, "", false, templateIDPattern.MatchString(name)
		}
		if name, found := strings.CutPrefix(inner, "input:"); found {
			return name, "", false, templateIDPattern.MatchString(name)
		}
		if varPart, def, hasColonDash := strings.Cut(inner, ":-"); hasColonDash {
			if !envKeyPattern.MatchString(varPart) {
				return "", "", false, false
			}
			return varPart, def, true, true
		}
		if varPart, def, hasDash := strings.Cut(inner, "-"); hasDash {
			if !envKeyPattern.MatchString(varPart) {
				return "", "", false, false
			}
			return varPart, def, true, true
		}
		return inner, "", false, envKeyPattern.MatchString(inner)
	}
	if strings.HasPrefix(t, "{{") && strings.HasSuffix(t, "}}") && len(t) > 4 {
		inner := t[2 : len(t)-2]
		if inner == "" || strings.ContainsAny(inner, "{}") {
			return "", "", false, false
		}
		return inner, "", false, envKeyPattern.MatchString(inner)
	}
	if strings.HasPrefix(t, "$") && len(t) > 1 {
		return t[1:], "", false, envKeyPattern.MatchString(t[1:])
	}
	return "", "", false, false
}

// isEnvTemplateReference reports whether val is a whole-value environment
// template reference. Callers that preserve references with default fallbacks
// must also inspect the fallback with templateFallbackHasSecret.
func isEnvTemplateReference(val string) bool {
	_, _, _, ok := parseEnvTemplateReference(val)
	return ok
}
