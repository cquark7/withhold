package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cquark7/withhold/internal/secretstore"
)

type envInspectReport struct {
	Schema     int      `json:"schema"`
	Variable   string   `json:"variable"`
	Kind       string   `json:"kind"`
	Type       string   `json:"type"`
	Required   bool     `json:"required"`
	Shared     bool     `json:"shared,omitempty"`
	Project    string   `json:"project,omitempty"`
	Profile    string   `json:"profile,omitempty"`
	Store      string   `json:"store,omitempty"`
	StoreRef   string   `json:"store_ref,omitempty"`
	Stored     bool     `json:"stored"`
	Source     string   `json:"source"`
	Delivery   string   `json:"delivery"`
	Bytes      *int     `json:"bytes,omitempty"`
	Encoding   string   `json:"encoding,omitempty"`
	DBURLShape string   `json:"db_url_shape,omitempty"`
	Warnings   []string `json:"warnings,omitempty"`
}

func statusInspectVar(out, diagnostics io.Writer, stdin *os.File, o envStatusOptions, f *flag.FlagSet, key string, getenv func(string) string) int {
	if o.shared && o.profile != "" {
		return commandUsageError(diagnostics, "status", "--shared and --profile cannot be combined")
	}
	if !validateVarNameArg(key, diagnostics) {
		return 2
	}

	s := styleFor(out, getenv)
	if o.shared {
		cfg, code := resolveValidatedConfig(o.dir, o.configPath, flagSet(f, "config"), "status", diagnostics, getenv)
		if code != 0 {
			return code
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
		_, allowHosts, _ := resolveSharedPolicy(cfg, key)
		report := envInspectReport{
			Schema:   1,
			Variable: key,
			Kind:     "secret",
			Type:     "string",
			Required: true,
			Shared:   true,
			Project:  sharedSecretProject,
			Profile:  sharedSecretProfile,
			Store:    storeName,
			StoreRef: formatStoreRef(storeName, stateDir, sharedSecretProject, sharedSecretProfile, key, cfg.Stores, getenv),
			Delivery: formatDeliveryCell(allowHosts, nil),
		}
		if storeName == "vault" && vaultFileMissing(stateDir) {
			report.Stored = false
			report.Source = "missing"
			return writeEnvInspectReport(out, diagnostics, o.json, s, report, true, o.store)
		}
		store, code := openSecretStore(storeName, stateDir, cfg.Stores, stdin, diagnostics, getenv, false)
		if code != 0 {
			return code
		}
		defer closeSecretStore(store)
		report.Store = store.Name()
		report.StoreRef = formatStoreRef(store.Name(), stateDir, sharedSecretProject, sharedSecretProfile, key, cfg.Stores, getenv)
		rawVal, getErr := store.Get(context.Background(), secretstore.Ref{Project: sharedSecretProject, Profile: sharedSecretProfile, Key: key})
		switch {
		case getErr == nil:
			report.Stored = true
			report.Source = "shared"
			n := len(rawVal)
			report.Bytes = &n
			hygiene := inspectSecretValue(key, "string", rawVal)
			report.Warnings = hygiene.Warnings
			report.DBURLShape = hygiene.DBURLShape
		case errors.Is(getErr, secretstore.ErrNotFound):
			report.Stored = false
			report.Source = "missing"
		default:
			fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), stateDir, fmt.Sprintf("read shared secret %q", key), getErr))
			return storeErrExitCode(getErr)
		}
		return writeEnvInspectReport(out, diagnostics, o.json, s, report, true, o.store)
	}

	_, c, code := findContract(diagnostics)
	if code != 0 {
		return code
	}
	v, ok := c.LookupVar(key)
	if !ok {
		fmt.Fprintf(diagnostics, "withhold: variable %q is not declared in withhold.toml\n", key)
		return 2
	}
	selectedProfile := o.profile
	if selectedProfile == "" {
		if c.DefaultProfile != "" {
			if eff, effErr := c.EffectiveProfile(c.DefaultProfile); effErr == nil && !eff.IsProduction() {
				selectedProfile = c.DefaultProfile
			}
		}
		if selectedProfile == "" {
			inferred, inferErr := defaultLiveProfile(c)
			if inferErr != nil {
				return commandUsageError(diagnostics, "status", inferErr.Error())
			}
			selectedProfile = inferred
		}
		if !o.json {
			fmt.Fprintf(diagnostics, "Using profile %q.\n", selectedProfile)
		}
	}
	profile, code := resolveEffectiveProfile(c, selectedProfile, diagnostics)
	if code != 0 {
		return code
	}
	profileChain, err := c.ProfileChain(selectedProfile)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}

	varType := v.Type
	if varType == "" {
		varType = "string"
	}
	report := envInspectReport{
		Schema:   1,
		Variable: key,
		Kind:     "secret",
		Type:     varType,
		Required: v.IsRequired(),
		Shared:   v.Shared,
		Project:  c.Project,
		Profile:  selectedProfile,
	}

	// Plain [vars] are always 100% offline.
	if !v.Secret {
		report.Kind = "plain"
		report.Delivery = "plain"
		if profile.IsFake() {
			if _, hasVal, fakeErr := c.ResolveFakeVar(key, v, selectedProfile); fakeErr != nil {
				report.Source = "invalid"
			} else if hasVal {
				report.Source = "fake"
			} else {
				report.Source = "missing"
			}
		} else if _, hasDefault := c.DefaultForProfile(key, v, selectedProfile); hasDefault {
			report.Source = "default"
		} else {
			report.Source = "missing"
		}
		return writeEnvInspectReport(out, diagnostics, o.json, s, report, false, o.store)
	}

	// Fake profiles and proxy_only-faked non-HTTP secrets stay 100% offline
	// and never call openSecretStore.
	if profile.IsFake() || (profile.IsProxyOnly() && len(v.AllowHosts) == 0) {
		report.Delivery = "fake"
		_, hasFake, fakeErr := c.ResolveFakeVar(key, v, selectedProfile)
		switch {
		case fakeErr != nil:
			report.Source = "invalid"
		case hasFake:
			report.Source = "fake"
		case !v.IsRequired():
			report.Source = "omitted"
		default:
			report.Source = "missing"
		}
		return writeEnvInspectReport(out, diagnostics, o.json, s, report, false, o.store)
	}

	cfg, code := resolveValidatedConfig(o.dir, o.configPath, flagSet(f, "config"), "status", diagnostics, getenv)
	if code != 0 {
		return code
	}
	stateDir, err := resolveDir(o.dir, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return 2
	}
	storeName := resolveStoreName(o.store, profile.Store, cfg)
	if code := validateSecretStoreName(storeName, diagnostics); code != 0 {
		return code
	}
	if varType == "file" {
		fn := v.Filename
		if fn == "" {
			fn = key
		}
		report.Delivery = fmt.Sprintf("file (%s)", fn)
	} else {
		report.Delivery = formatDeliveryCell(v.AllowHosts, &profile)
	}

	if storeName == "vault" && vaultFileMissing(stateDir) {
		resolvedProject := c.Project
		resolvedProfile := selectedProfile
		if v.Shared {
			resolvedProject = sharedSecretProject
			resolvedProfile = sharedSecretProfile
		}
		report.Store = storeName
		report.StoreRef = formatStoreRef(storeName, stateDir, resolvedProject, resolvedProfile, key, cfg.Stores, getenv)
		report.Stored = false
		report.Source = "missing"
		return writeEnvInspectReport(out, diagnostics, o.json, s, report, v.Shared, o.store)
	}

	store, code := openSecretStore(storeName, stateDir, cfg.Stores, stdin, diagnostics, getenv, false)
	if code != 0 {
		return code
	}
	defer closeSecretStore(store)
	report.Store = store.Name()

	ctx := context.Background()
	var (
		rawVal          string
		resolvedProject = c.Project
		resolvedProfile = selectedProfile
	)
	if v.Shared {
		resolvedProject = sharedSecretProject
		resolvedProfile = sharedSecretProfile
		val, getErr := store.Get(ctx, secretstore.Ref{Project: resolvedProject, Profile: resolvedProfile, Key: key})
		switch {
		case getErr == nil:
			rawVal = val
			report.Stored = true
			report.Source = "shared"
		case errors.Is(getErr, secretstore.ErrNotFound):
			report.Stored = false
			report.Source = "missing"
		default:
			fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), stateDir, fmt.Sprintf("read shared secret %q", key), getErr))
			return storeErrExitCode(getErr)
		}
	} else {
		found := false
		for idx, prof := range profileChain {
			val, getErr := store.Get(ctx, secretstore.Ref{Project: c.Project, Profile: prof, Key: key})
			switch {
			case getErr == nil:
				rawVal = val
				report.Stored = true
				resolvedProfile = prof
				if idx == 0 {
					report.Source = fmt.Sprintf("stored (%s)", prof)
				} else {
					report.Source = fmt.Sprintf("inherited (%s)", prof)
				}
				found = true
			case errors.Is(getErr, secretstore.ErrNotFound):
				continue
			default:
				fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), stateDir, fmt.Sprintf("read secret %q for %s/%s", key, c.Project, prof), getErr))
				return storeErrExitCode(getErr)
			}
			if found {
				break
			}
		}
		if !found {
			report.Stored = false
			report.Source = "missing"
		}
	}
	report.StoreRef = formatStoreRef(store.Name(), stateDir, resolvedProject, resolvedProfile, key, cfg.Stores, getenv)

	if report.Stored {
		if varType == "file" {
			decoded, isBinary, decErr := decodeFileSecret(rawVal)
			if decErr != nil {
				n := len(rawVal)
				report.Bytes = &n
				report.Warnings = append(report.Warnings, decErr.Error())
			} else {
				n := len(decoded)
				report.Bytes = &n
				if isBinary {
					report.Encoding = "binary"
				} else {
					report.Encoding = "utf8"
				}
				zeroBytes(decoded)
			}
		} else {
			n := len(rawVal)
			report.Bytes = &n
			hygiene := inspectSecretValue(key, varType, rawVal)
			report.Warnings = hygiene.Warnings
			report.DBURLShape = hygiene.DBURLShape
		}
	}
	return writeEnvInspectReport(out, diagnostics, o.json, s, report, v.Shared, o.store)
}

func styleInspectSource(s styler, source string) string {
	switch {
	case source == "shared", source == "default", strings.HasPrefix(source, "stored "), strings.HasPrefix(source, "inherited "):
		return s.ok(source)
	case source == "missing":
		return s.warn(source)
	case source == "invalid":
		return s.err(source)
	case source == "fake", source == "omitted":
		return s.dim(source)
	default:
		return source
	}
}

func writeEnvInspectReport(out, diagnostics io.Writer, asJSON bool, s styler, report envInspectReport, isSharedTarget bool, flagStore string) int {
	if asJSON {
		return encodeJSON(out, diagnostics, report)
	}
	var b strings.Builder
	reqLabel := "optional"
	if report.Required {
		reqLabel = "required"
	}
	kindLabel := report.Kind
	if report.Kind == "secret" && report.Shared {
		kindLabel = "secret, shared"
	}
	fmt.Fprintf(&b, "%s %s (%s, %s, %s)\n", s.bold("Variable:"), s.cmd(report.Variable), kindLabel, reqLabel, report.Type)
	if report.Project != "" {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Project:"), report.Project)
	}
	if report.Profile != "" {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Profile:"), report.Profile)
	}
	if report.Store != "" {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Store:"), report.Store)
	}
	if report.StoreRef != "" {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Store ref:"), s.dim(report.StoreRef))
	}
	fmt.Fprintf(&b, "%s %s\n", s.bold("Source:"), styleInspectSource(s, report.Source))
	fmt.Fprintf(&b, "%s %s\n", s.bold("Delivery:"), styleDelivery(s, report.Delivery))
	if report.Bytes != nil {
		if report.Encoding != "" {
			fmt.Fprintf(&b, "%s %d bytes (%s)\n", s.bold("Length:"), *report.Bytes, report.Encoding)
		} else {
			fmt.Fprintf(&b, "%s %d bytes\n", s.bold("Length:"), *report.Bytes)
		}
	}
	if report.DBURLShape != "" {
		fmt.Fprintf(&b, "%s %s\n", s.bold("Shape:"), report.DBURLShape)
	}
	if len(report.Warnings) > 0 {
		fmt.Fprintf(&b, "%s\n", s.warn("Warnings:"))
		for _, w := range report.Warnings {
			fmt.Fprintf(&b, "  - %s\n", w)
		}
	}
	if report.Kind == "secret" && report.Source == "missing" {
		storeSuffix := storeFlagSuffix(flagStore)
		if isSharedTarget {
			fmt.Fprintf(&b, "%s Run 'withhold set %s --shared%s' to store it.\n", s.bold("Next step:"), report.Variable, storeSuffix)
		} else if report.Profile != "" {
			fmt.Fprintf(&b, "%s Run 'withhold set %s -p %s%s' to store it.\n", s.bold("Next step:"), report.Variable, report.Profile, storeSuffix)
		}
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return 1
	}
	return 0
}
