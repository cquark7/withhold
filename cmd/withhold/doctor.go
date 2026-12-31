package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/cquark7/withhold/internal/broker"
	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/detector"
	"github.com/cquark7/withhold/internal/localstate"
	"github.com/cquark7/withhold/internal/mcp"
	"github.com/cquark7/withhold/internal/runner"
	"github.com/cquark7/withhold/internal/secretstore/keychain"
	"github.com/cquark7/withhold/internal/secretstore/openbao"
	"github.com/cquark7/withhold/internal/trust"
)

var (
	doctorLookPath = exec.LookPath
	doctorStat     = os.Stat
	doctorGOOS     = runtime.GOOS
)

type doctorOptions struct {
	dir, configPath string
	json            bool
}

func newDoctorFlagSet(o *doctorOptions) *flag.FlagSet {
	f := flag.NewFlagSet("doctor", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.dir, "dir", "", "directory containing the default config.toml")
	f.StringVar(&o.configPath, "config", "", "TOML user configuration (default WITHHOLD_CONFIG or DIR/config.toml)")
	f.BoolVar(&o.json, "json", false, "emit a JSON health report")
	return f
}

type doctorCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Warn   bool   `json:"warn,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func checkDoctorStore(c config.Config, stateDir string, stateErr error, getenv func(string) string) doctorCheck {
	storeName := resolveStoreName("", "", c)
	switch storeName {
	case "keychain":
		if stateErr == nil && stateDir != "" {
			indexPath := filepath.Join(stateDir, keychainIndexFilename)
			if err := keychain.CheckIndex(indexPath); err != nil {
				detail := fmt.Sprintf("keychain key list invalid (%s): %v", indexPath, err)
				if errors.Is(err, keychain.ErrIndexPermissions) && doctorGOOS != "windows" {
					detail = fmt.Sprintf("keychain key list permissions invalid (%s): %v; fix with: chmod 0600 %s", indexPath, err, indexPath)
				}
				return doctorCheck{Name: "store", OK: false, Detail: detail}
			}
		}
		switch doctorGOOS {
		case "darwin":
			if _, err := doctorStat("/usr/bin/security"); err == nil {
				return doctorCheck{Name: "store", OK: true, Detail: "keychain backend available (/usr/bin/security)"}
			}
			return doctorCheck{
				Name:   "store",
				OK:     true,
				Warn:   true,
				Detail: keychainUnavailableMessage(stateDir),
			}
		case "linux":
			_, toolErr := doctorLookPath("secret-tool")
			dbus := ""
			if getenv != nil {
				dbus = strings.TrimSpace(getenv("DBUS_SESSION_BUS_ADDRESS"))
			}
			if toolErr == nil && dbus != "" {
				return doctorCheck{Name: "store", OK: true, Detail: "keychain backend available (secret-tool + D-Bus session)"}
			}
			return doctorCheck{
				Name:   "store",
				OK:     true,
				Warn:   true,
				Detail: "missing secret-tool or D-Bus session; " + keychainUnavailableMessage(stateDir),
			}
		case "windows":
			return doctorCheck{Name: "store", OK: true, Detail: "keychain backend available (Windows Credential Manager)"}
		default:
			return doctorCheck{
				Name:   "store",
				OK:     true,
				Warn:   true,
				Detail: keychainUnavailableMessage(stateDir),
			}
		}
	case "vault":
		if stateErr != nil {
			return doctorCheck{Name: "store", OK: false, Detail: stateErr.Error()}
		}
		vaultPath := filepath.Join(stateDir, "vault.enc")
		if _, err := os.Lstat(vaultPath); errors.Is(err, os.ErrNotExist) {
			return doctorCheck{Name: "store", OK: true, Detail: "vault ready (vault.enc will be created on first secret write)"}
		}
		if err := localstate.Regular(vaultPath); err != nil {
			return doctorCheck{Name: "store", OK: false, Detail: fmt.Sprintf("vault file invalid (%s): %v", vaultPath, err)}
		}
		if err := localstate.CheckPrivate(vaultPath); err != nil {
			hint := ""
			if doctorGOOS != "windows" {
				hint = fmt.Sprintf("; fix with: chmod 0600 %s", vaultPath)
			}
			return doctorCheck{Name: "store", OK: false, Detail: fmt.Sprintf("vault file permissions invalid (%s): %v%s", vaultPath, err, hint)}
		}
		vf, openErr := os.Open(vaultPath)
		if openErr != nil {
			return doctorCheck{Name: "store", OK: false, Detail: fmt.Sprintf("vault file is not readable (%s): %v", vaultPath, openErr)}
		}
		_ = vf.Close()
		return doctorCheck{Name: "store", OK: true, Detail: fmt.Sprintf("vault file readable and private (%s)", vaultPath)}
	case "1password":
		op := c.Stores.ResolveOnePassword(getenv)
		bin := op.Bin
		if bin == "" {
			bin = "op"
		}
		if _, err := doctorLookPath(bin); err != nil {
			detail := fmt.Sprintf("1password CLI %q not found on PATH; install 'op' or pass '--store vault|keychain|openbao'", bin)
			if strings.ContainsAny(bin, `/\`) {
				detail = fmt.Sprintf("1password CLI %q not found; check [stores.1password].bin / WITHHOLD_1PASSWORD_BIN or pass '--store vault|keychain|openbao'", bin)
			}
			return doctorCheck{
				Name:   "store",
				OK:     true,
				Warn:   true,
				Detail: detail,
			}
		}
		return doctorCheck{Name: "store", OK: true, Detail: fmt.Sprintf("1password CLI available (%s)", bin)}
	case "openbao":
		bao := c.Stores.ResolveOpenBao(getenv)
		addr := strings.TrimSpace(bao.Addr)
		if addr == "" {
			return doctorCheck{
				Name:   "store",
				OK:     true,
				Warn:   true,
				Detail: "openbao address unset (set [stores.openbao].addr or WITHHOLD_OPENBAO_ADDR, BAO_ADDR, or VAULT_ADDR)",
			}
		}
		if _, err := openbao.New(openbao.Options{
			Addr:      addr,
			Token:     "doctor-offline-check",
			Namespace: bao.Namespace,
			Mount:     bao.Mount,
			Prefix:    bao.Prefix,
		}); err != nil {
			return doctorCheck{Name: "store", OK: false, Detail: formatStoreDetail("openbao", stateDir, err)}
		}
		token, tokenErr := resolveOpenBaoToken(getenv)
		if tokenErr != nil {
			return doctorCheck{Name: "store", OK: false, Detail: tokenErr.Error()}
		}
		if token == "" {
			return doctorCheck{
				Name:   "store",
				OK:     true,
				Warn:   true,
				Detail: "openbao address valid, but token is unset (set WITHHOLD_OPENBAO_TOKEN, BAO_TOKEN, or VAULT_TOKEN, or run 'bao login')",
			}
		}
		return doctorCheck{Name: "store", OK: true, Detail: "openbao address and token configured"}
	default:
		return doctorCheck{Name: "store", OK: false, Detail: fmt.Sprintf("unknown default secret store %q", storeName)}
	}
}

type doctorReport struct {
	Schema int           `json:"schema"`
	OK     bool          `json:"ok"`
	Checks []doctorCheck `json:"checks"`
}

func checkDoctorLocalState(name, fileName, stateDir string, stateErr error, errPrefix, singular, plural, okFormat string, load func(string) (int, error)) doctorCheck {
	if stateErr != nil {
		return doctorCheck{Name: name, OK: false, Detail: stateErr.Error()}
	}
	path := filepath.Join(stateDir, fileName)
	count, err := load(path)
	if err != nil {
		return doctorCheck{Name: name, OK: false, Detail: fmt.Sprintf("%s (%s)", strings.TrimPrefix(err.Error(), errPrefix), path)}
	}
	noun := plural
	if count == 1 {
		noun = singular
	}
	return doctorCheck{Name: name, OK: true, Detail: fmt.Sprintf(okFormat, count, noun)}
}

func doctorCommand(out, diagnostics io.Writer, args []string, getenv func(string) string) int {
	var o doctorOptions
	f := newDoctorFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return help(out, "doctor", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "doctor", err.Error())
	}
	if len(positional) != 0 {
		return commandUsageError(diagnostics, "doctor", fmt.Sprintf("unexpected argument %q", positional[0]))
	}
	configSet := flagSet(f, "config")
	if configSet && o.configPath == "" {
		return commandUsageError(diagnostics, "doctor", "--config requires a file path")
	}
	checks := make([]doctorCheck, 0, 6)
	c := config.Defaults()
	configOK := true
	configDetail := "configuration valid"
	path, explicit, err := resolveConfigPath(o.dir, o.configPath, configSet, getenv)
	if err != nil {
		configOK = false
		configDetail = err.Error()
	} else if loaded, err := loadConfig(path, explicit, getenv); err != nil {
		configOK = false
		configDetail = err.Error()
	} else if err := loaded.Validate(); err != nil {
		configOK = false
		configDetail = err.Error()
	} else {
		c = loaded
	}
	checks = append(checks, doctorCheck{Name: "config", OK: configOK, Detail: configDetail})
	detectorOK := true
	detectorDetail := fmt.Sprintf("offline betterleaks %s; self-test passed", detector.Version)
	if _, err := detector.NewInspection(c.Scan.Confidence); err != nil {
		detectorOK = false
		detectorDetail = err.Error()
	}
	checks = append(checks, doctorCheck{Name: "detector", OK: detectorOK, Detail: detectorDetail})

	stateDir, stateErr := resolveDir(o.dir, getenv)
	trustCheck := checkDoctorLocalState("trust", "trust.json", stateDir, stateErr, "trust: ", "repository", "repositories", "trust store readable (%d approved %s)", func(path string) (int, error) {
		store, err := trust.Load(path)
		if err != nil {
			return 0, err
		}
		return len(store.List()), nil
	})
	checks = append(checks, trustCheck)

	storeCheck := checkDoctorStore(c, stateDir, stateErr, getenv)
	if !configOK {
		const note = "using default store settings because config failed validation"
		if storeCheck.Detail == "" {
			storeCheck.Detail = note
		} else {
			storeCheck.Detail = note + "; " + storeCheck.Detail
		}
	}
	checks = append(checks, storeCheck)

	orphanOK := true
	orphanDetail := "no orphaned temporary run directories"
	orphans, err := runner.FindOrphanedTempDirs("", time.Hour, runner.EphemeralDirPrefix, broker.TempDirPrefix)
	if err != nil {
		orphanOK = false
		orphanDetail = err.Error()
	} else if len(orphans) > 0 {
		orphanOK = false
		noun := "directories"
		if len(orphans) == 1 {
			noun = "directory"
		}
		orphanDetail = fmt.Sprintf("%d orphaned temporary run or proxy %s older than 1h found; remove stale withhold-run-* or withhold-broker-* directories in temp dir", len(orphans), noun)
	}
	checks = append(checks, doctorCheck{Name: "orphaned_runs", OK: orphanOK, Detail: orphanDetail})

	mcpCheck := checkDoctorLocalState("mcp", mcp.ManifestFileName, stateDir, stateErr, "mcp: ", "server", "servers", "MCP registry readable (%d registered %s)", func(path string) (int, error) {
		manifest, err := mcp.LoadManifest(path)
		if err != nil {
			return 0, err
		}
		return len(manifest.List()), nil
	})
	checks = append(checks, mcpCheck)

	ok := configOK && detectorOK && trustCheck.OK && storeCheck.OK && orphanOK && mcpCheck.OK
	if o.json {
		if code := encodeJSONWith(out, diagnostics, doctorReport{Schema: 1, OK: ok, Checks: checks}, true, "withhold: cannot write doctor report", 1); code != 0 {
			return code
		}
	} else {
		s := styleFor(out, getenv)
		for _, check := range checks {
			status := s.ok("PASS")
			if !check.OK {
				status = s.err("FAIL")
			} else if check.Warn {
				status = s.warn("WARN")
			}
			if _, err := fmt.Fprintf(out, "%s %s: %s\n", status, s.bold(check.Name), check.Detail); err != nil {
				return 1
			}
		}
	}
	if !ok {
		return 1
	}
	return 0
}
