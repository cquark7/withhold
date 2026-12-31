package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/policy"
	"github.com/cquark7/withhold/internal/secretstore"
)

type envSecretOptions struct {
	profile, store, dir, configPath string
	shared                          bool
}

func newEnvSecretFlagSet(name string, o *envSecretOptions) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.profile, "profile", "", "profile name from withhold.toml")
	f.StringVar(&o.profile, "p", "", "shorthand for --profile")
	f.BoolVar(&o.shared, "shared", false, "store in the user-level shared namespace (no withhold.toml)")
	f.StringVar(&o.store, "store", "", "secret store override: keychain, vault, 1password, or openbao")
	f.StringVar(&o.dir, "dir", "", "directory containing config.toml and local state")
	f.StringVar(&o.configPath, "config", "", "TOML user configuration (default WITHHOLD_CONFIG or DIR/config.toml)")
	return f
}

type envSetOptions struct {
	envSecretOptions
	fromFile   string
	secretType string
	allowHosts stringList
	add        bool
	trust      bool
}

func newEnvSetFlagSet(o *envSetOptions) *flag.FlagSet {
	f := newEnvSecretFlagSet("set", &o.envSecretOptions)
	f.StringVar(&o.fromFile, "from-file", "", "read secret value from a regular file (such as auth.json or cert.pem)")
	f.StringVar(&o.secretType, "type", "", "when declaring a new secret, set type: string or file")
	f.Var(&o.allowHosts, "allow-host", "with --shared or a new secret, allow host or *.domain (repeatable)")
	f.BoolVar(&o.add, "add", false, "declare an undeclared secret in withhold.toml before storing it")
	f.BoolVar(&o.trust, "trust", false, "with --add, approve the updated withhold.toml for live runs")
	return f
}

func looksLikeCredentialFile(key, path string, raw []byte) bool {
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return true
	}
	trimmed := bytes.TrimSpace(raw)
	if bytes.Contains(trimmed, []byte("-----BEGIN ")) {
		return true
	}
	if len(trimmed) > 0 && trimmed[0] == '{' && (bytes.IndexByte(trimmed, '\n') >= 0 || bytes.Contains(trimmed, []byte(`"private_key"`))) {
		return true
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".p8", ".p12", ".pfx", ".jks", ".pem", ".crt", ".cer", ".der", ".key":
		return true
	}
	if key == "GOOGLE_APPLICATION_CREDENTIALS" || key == "KUBECONFIG" {
		return true
	}
	for _, suffix := range []string{"_FILE", "_PATH", "_CERT", "_PEM", "_KEYFILE", "_KEYSTORE"} {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}
	return false
}

func envSetCommand(out, diagnostics io.Writer, stdin *os.File, args []string, getenv func(string) string) int {
	var o envSetOptions
	f := newEnvSetFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return help(out, "set", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "set", err.Error())
	}
	if len(positional) == 0 {
		return commandUsageError(diagnostics, "set", "set requires a variable name (e.g. 'withhold set OPENAI_API_KEY --shared' or 'withhold set API_TOKEN -p dev')")
	}
	if len(positional) > 1 {
		return commandUsageError(diagnostics, "set", "secret values are never accepted as CLI arguments; pass via interactive prompt, stdin, or --from-file")
	}
	if flagSet(f, "from-file") && strings.TrimSpace(o.fromFile) == "" {
		return commandUsageError(diagnostics, "set", "--from-file requires a file path")
	}
	o.secretType = strings.TrimSpace(o.secretType)
	if flagSet(f, "type") && o.secretType != "string" && o.secretType != "file" {
		return commandUsageError(diagnostics, "set", "--type must be \"string\" or \"file\"")
	}
	if o.shared && (o.add || o.trust || o.secretType != "") {
		return commandUsageError(diagnostics, "set", "--add/--trust/--type cannot be used with --shared")
	}
	if o.trust && !o.add {
		return commandUsageError(diagnostics, "set", "--trust requires --add")
	}
	var allowHosts []string
	if len(o.allowHosts) > 0 {
		if o.secretType == "file" {
			return commandUsageError(diagnostics, "set", "--allow-host cannot be used with --type file")
		}
		seenHosts := make(map[string]bool, len(o.allowHosts))
		for _, rawHost := range o.allowHosts {
			host := strings.TrimSpace(rawHost)
			if !policy.ValidHostPattern(host) {
				return commandUsageError(diagnostics, "set", fmt.Sprintf("invalid --allow-host %q; use a hostname or *.example.com wildcard (at least two labels after '*.') without scheme, port, or path", rawHost))
			}
			if !seenHosts[host] {
				seenHosts[host] = true
				allowHosts = append(allowHosts, host)
			}
		}
	}
	key := positional[0]
	if o.shared && policy.IsRestrictedEnvVar(key) {
		fmt.Fprintf(diagnostics, "withhold: shared variable %q is a restricted system/runtime variable and cannot be stored as a shared secret\n", key)
		return 2
	}
	target, code := envSecretTarget("set", key, &o.envSecretOptions, f, diagnostics, getenv, false)
	if code != 0 {
		return code
	}
	if !o.shared && target.profile.IsFake() {
		fmt.Fprintf(diagnostics, "withhold: profile %q uses fake values and does not store secrets; choose a live profile or omit -p\n", target.profileName)
		return 2
	}
	var rawFileBytes []byte
	if o.fromFile != "" {
		rawFileBytes, err = readSecretBytesFromFile(o.fromFile)
		if err != nil {
			writeError(diagnostics, err)
			return 1
		}
		defer zeroBytes(rawFileBytes)
	}
	isTTY := stdin != nil && envIsTerminal(stdin)
	var (
		pendingAdd    bool
		pendingSecret contract.Secret
	)
	if !o.shared {
		v, declared := target.contract.LookupVar(key)
		switch {
		case declared && !v.Secret:
			fmt.Fprintf(diagnostics, "withhold: variable %q is not declared secret; non-secret variables belong in withhold.toml [vars]\n", key)
			return 2
		case declared && v.Shared:
			fmt.Fprintf(diagnostics, "withhold: variable %q uses shared = true; set it with 'withhold set %s --shared%s'\n", key, key, storeFlagSuffix(o.store))
			return 2
		case declared:
			if len(allowHosts) > 0 || o.secretType != "" {
				fmt.Fprintf(diagnostics, "withhold: variable %q is already declared in withhold.toml; edit [secrets.%s] directly to change allow_hosts or type\n", key, key)
				return 2
			}
			target.varType = v.Type
			target.varDecl = v
		default:
			newSecret := newUndeclaredSecret(key)
			if len(allowHosts) > 0 {
				newSecret.AllowHosts = allowHosts
			}
			wantFile := o.secretType == "file" || (o.secretType == "" && o.fromFile != "" && len(newSecret.AllowHosts) == 0 && looksLikeCredentialFile(key, o.fromFile, rawFileBytes))
			if wantFile {
				newSecret.Type = "file"
				newSecret.AllowHosts = nil
				newSecret.Placeholder = ""
				if o.fromFile != "" {
					if base := filepath.Base(o.fromFile); contract.ValidCredentialFilename(base) {
						newSecret.Filename = base
					}
				}
			}
			if err := contract.ValidateAppendSecret(target.contract, key, newSecret); err != nil {
				writeError(diagnostics, err)
				return 2
			}
			if o.add {
				if o.trust {
					if code := refuseContractExplicitTrustIfChanged(target.contractPath, target.contract, target.stateDir, diagnostics, getenv); code != 0 {
						return code
					}
				}
				pendingAdd = true
				pendingSecret = newSecret
			} else if isTTY {
				fields := make([]string, 0, 3)
				if newSecret.Type == "file" {
					fields = append(fields, `type = "file"`)
					if newSecret.Filename != "" {
						fields = append(fields, fmt.Sprintf("filename = %q", newSecret.Filename))
					}
				}
				if len(newSecret.AllowHosts) > 0 {
					fields = append(fields, fmt.Sprintf("allow_hosts = [%s]", quoteHosts(newSecret.AllowHosts)))
				}
				if newSecret.Placeholder != "" {
					fields = append(fields, fmt.Sprintf("placeholder = %q", newSecret.Placeholder))
				}
				if len(fields) > 0 {
					fmt.Fprintf(diagnostics, "%s is not declared in withhold.toml. Add [secrets.%s] (%s)? [y/N]: ", key, key, strings.Join(fields, ", "))
				} else {
					fmt.Fprintf(diagnostics, "%s is not declared in withhold.toml. Add [secrets.%s]? [y/N]: ", key, key)
				}
				line, readErr := readLineUnbuffered(stdin)
				if readErr != nil {
					if !errors.Is(readErr, io.EOF) {
						if errors.Is(readErr, errTerminalInterrupted) {
							return 130
						}
						fmt.Fprintf(diagnostics, "withhold: cannot read confirmation: %v\n", readErr)
						return 1
					}
					line = ""
				}
				switch strings.ToLower(strings.TrimSpace(line)) {
				case "y", "yes":
					pendingAdd = true
					pendingSecret = newSecret
				}
			}
			if !pendingAdd {
				fmt.Fprintf(diagnostics, "withhold: variable %q is not declared in withhold.toml%s", key, formatUndeclaredVarSnippet(key, o.profile, o.store, newSecret, allowHosts, o.secretType, o.fromFile))
				return 2
			}
			target.varType = pendingSecret.Type
			target.varDecl = contract.Var{
				Secret:      true,
				Type:        pendingSecret.Type,
				Filename:    pendingSecret.Filename,
				AllowHosts:  pendingSecret.AllowHosts,
				Placeholder: pendingSecret.Placeholder,
			}
		}
	}
	validate := func(value string) int {
		if o.shared {
			if strings.IndexByte(value, 0) >= 0 {
				fmt.Fprintf(diagnostics, "withhold: shared secret %q must not contain NUL (0x00) bytes; shared secrets cannot hold binary data\n", key)
				return 2
			}
			return 0
		}
		if err := validateEnvSetSecretValue(diagnostics, key, target.profileName, target.profile, target.varDecl, value); err != nil {
			writeError(diagnostics, err)
			return 2
		}
		return 0
	}
	var value string
	if o.fromFile != "" {
		if target.varType == "file" {
			value = encodeFileSecret(rawFileBytes)
		} else {
			value = trimOneTrailingNewline(string(rawFileBytes))
			if value == "" {
				fmt.Fprintln(diagnostics, "withhold: secret file must not be empty")
				return 1
			}
		}
		if code := validate(value); code != 0 {
			return code
		}
	}
	store, code := openSecretStore(target.storeName, target.stateDir, target.cfg.Stores, stdin, diagnostics, getenv, true)
	if code != 0 {
		return code
	}
	defer closeSecretStore(store)
	if o.fromFile == "" {
		if target.varType == "file" {
			var raw []byte
			if isTTY {
				fileRes, readErr := readInteractiveFileSecret(key, target.varDecl.Filename, false, stdin, diagnostics, getenv)
				if readErr != nil {
					if errors.Is(readErr, io.EOF) {
						fmt.Fprintln(diagnostics, "withhold: secret value must not be empty")
						return 1
					}
					if errors.Is(readErr, errTerminalInterrupted) {
						return 130
					}
					writeError(diagnostics, readErr)
					return exitCodeForError(readErr, 1)
				}
				if fileRes.fileErr != nil {
					writeError(diagnostics, fileRes.fileErr)
					return 1
				}
				raw = fileRes.data
			} else {
				var readErr error
				raw, readErr = readSecretFileInput(stdin)
				if readErr != nil {
					writeError(diagnostics, readErr)
					return exitCodeForError(readErr, 1)
				}
			}
			value = encodeFileSecret(raw)
			zeroBytes(raw)
			if code := validate(value); code != 0 {
				return code
			}
		} else {
			value, err = readSecretInput(key, stdin, diagnostics)
			if err != nil {
				writeError(diagnostics, err)
				return exitCodeForError(err, 1)
			}
			if code := validate(value); code != 0 {
				return code
			}
		}
	}
	ctx := context.Background()
	ref := secretstore.Ref{Project: target.project, Profile: target.profileName, Key: key}
	type secretWriteState int
	const (
		secretWriteUnknown secretWriteState = iota
		secretWriteNew
		secretWriteUpdated
		secretWriteUnchanged
	)
	writeState := secretWriteUnknown
	var prevValue string
	if existing, getErr := store.Get(ctx, ref); getErr == nil {
		if existing == value {
			writeState = secretWriteUnchanged
		} else {
			writeState = secretWriteUpdated
			prevValue = existing
		}
	} else if errors.Is(getErr, secretstore.ErrNotFound) {
		writeState = secretWriteNew
	} else if errors.Is(getErr, secretstore.ErrUnavailable) || errors.Is(getErr, secretstore.ErrLocked) {
		fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), target.stateDir, fmt.Sprintf("store secret %q for %s/%s", key, target.project, target.profileName), getErr))
		return storeErrExitCode(getErr)
	}
	if writeState != secretWriteUnchanged {
		if err := store.Set(ctx, ref, value); err != nil {
			fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), target.stateDir, fmt.Sprintf("store secret %q for %s/%s", key, target.project, target.profileName), err))
			return storeErrExitCode(err)
		}
	}
	if pendingAdd {
		addedVar, appended, addCode := appendSecretDeclaration(target.contractPath, key, pendingSecret, o.trust, isTTY, out, diagnostics, target.stateDir, getenv)
		if addCode != 0 {
			if !appended {
				switch writeState {
				case secretWriteNew:
					if delErr := store.Delete(ctx, ref); delErr != nil {
						fmt.Fprintf(diagnostics, "withhold: stored %s in %s before withhold.toml update failed; remove it with 'withhold unset %s -p %s%s'\n", key, store.Name(), key, target.profileName, storeFlagSuffix(o.store))
					}
				case secretWriteUpdated:
					if restoreErr := store.Set(ctx, ref, prevValue); restoreErr != nil {
						fmt.Fprintf(diagnostics, "withhold: updated %s in %s, but failed to update withhold.toml\n", key, store.Name())
					}
				}
			}
			return addCode
		}
		target.varDecl = addedVar
		target.varType = addedVar.Type
	}
	if o.shared && len(allowHosts) > 0 {
		sharedEntry := target.cfg.Shared[key]
		sharedEntry.AllowHosts = allowHosts
		if sharedEntry.Placeholder == "" {
			sharedEntry.Placeholder = contract.InferPlaceholder(nil, key)
		}
		if err := config.UpsertSharedSecret(target.configPath, key, sharedEntry); err != nil {
			fmt.Fprintf(diagnostics, "withhold: stored %s in %s, but failed to update [shared.%s] in %s: %v\n", key, store.Name(), key, target.configPath, err)
			return 1
		}
	}
	targetLabel := fmt.Sprintf("for %s/%s", target.project, target.profileName)
	if o.shared {
		targetLabel = "in shared namespace"
	}
	hostSuffix := ""
	if o.shared && len(allowHosts) > 0 {
		hostSuffix = fmt.Sprintf(" (allow_hosts: %s)", strings.Join(allowHosts, ", "))
	}
	switch writeState {
	case secretWriteNew:
		fmt.Fprintf(out, "Stored %s %s in %s (new)%s\n", key, targetLabel, store.Name(), hostSuffix)
	case secretWriteUpdated:
		fmt.Fprintf(out, "Updated %s %s in %s (value changed)%s\n", key, targetLabel, store.Name(), hostSuffix)
	case secretWriteUnchanged:
		fmt.Fprintf(out, "%s %s in %s unchanged (identical to stored value)%s\n", key, targetLabel, store.Name(), hostSuffix)
	default:
		fmt.Fprintf(out, "Stored %s %s in %s%s\n", key, targetLabel, store.Name(), hostSuffix)
	}
	hygiene := inspectSecretValue(key, target.varType, value)
	if hygiene.DBURLShape != "" {
		fmt.Fprintf(out, "Shape: %s\n", hygiene.DBURLShape)
	}
	writeSecretHygieneWarnings(diagnostics, key, hygiene.Warnings)
	return 0
}
func envRemoveCommand(out, diagnostics io.Writer, stdin *os.File, args []string, getenv func(string) string) int {
	var o envSecretOptions
	f := newEnvSecretFlagSet("unset", &o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return help(out, "unset", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "unset", err.Error())
	}
	if len(positional) == 0 {
		return commandUsageError(diagnostics, "unset", "unset requires a variable name (e.g. 'withhold unset API_TOKEN')")
	}
	if len(positional) > 1 {
		return commandUsageError(diagnostics, "unset", "unset accepts exactly one variable name")
	}
	key := positional[0]
	target, code := envSecretTarget("unset", key, &o, f, diagnostics, getenv, false)
	if code != 0 {
		return code
	}
	store, code := openSecretStore(target.storeName, target.stateDir, target.cfg.Stores, stdin, diagnostics, getenv, false)
	if code != 0 {
		return code
	}
	defer closeSecretStore(store)
	ctx := context.Background()
	targetLabel := fmt.Sprintf("for %s/%s", target.project, target.profileName)
	if o.shared {
		targetLabel = "from shared namespace"
	}
	if err := store.Delete(ctx, secretstore.Ref{Project: target.project, Profile: target.profileName, Key: key}); err != nil {
		if errors.Is(err, secretstore.ErrNotFound) {
			if !o.shared && target.contract != nil {
				if v, ok := target.contract.LookupVar(key); ok && v.Shared {
					fmt.Fprintf(diagnostics, "withhold: secret %q uses shared = true in withhold.toml and was not found %s in %s; remove the shared secret with 'withhold unset %s --shared%s'\n", key, targetLabel, store.Name(), key, storeFlagSuffix(o.store))
					return 1
				}
			}
			fmt.Fprintf(diagnostics, "withhold: secret %q %s was not found in %s\n", key, targetLabel, store.Name())
			return 1
		}
		fmt.Fprintf(diagnostics, "withhold: %s\n", formatStoreError(store.Name(), target.stateDir, fmt.Sprintf("remove secret %q %s", key, targetLabel), err))
		return storeErrExitCode(err)
	}
	if o.shared {
		fmt.Fprintf(out, "Removed %s from shared namespace in %s\n", key, store.Name())
	} else {
		fmt.Fprintf(out, "Removed %s for %s/%s from %s\n", key, target.project, target.profileName, store.Name())
	}
	return 0
}
