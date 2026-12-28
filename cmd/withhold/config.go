package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cquark7/withhold/internal/config"
	"github.com/cquark7/withhold/internal/localstate"
)

type configOptions struct {
	dir, configPath     string
	init, example, json bool
}

func newConfigFlagSet(o *configOptions) *flag.FlagSet {
	f := flag.NewFlagSet("config", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.dir, "dir", "", "directory containing the default config.toml")
	f.StringVar(&o.configPath, "config", "", "TOML user configuration (default WITHHOLD_CONFIG or DIR/config.toml)")
	f.BoolVar(&o.init, "init", false, "create a starter TOML config without overwriting an existing file")
	f.BoolVar(&o.example, "example", false, "print commented TOML starter without reading config or writing files")
	f.BoolVar(&o.json, "json", false, "print effective settings as indented JSON")
	return f
}

func resolveDir(flagDir string, getenv func(string) string) (string, error) {
	if flagDir != "" {
		return flagDir, nil
	}
	if getenv != nil {
		if dir := getenv("WITHHOLD_DIR"); dir != "" {
			return dir, nil
		}
	}
	return config.DefaultDir()
}

func resolveConfigPath(flagDir, flagPath string, configSet bool, getenv func(string) string) (string, bool, error) {
	if configSet && flagPath == "" {
		return "", false, errors.New("--config requires a file path")
	}
	if flagPath != "" {
		return flagPath, true, nil
	}
	if getenv != nil {
		if path := getenv("WITHHOLD_CONFIG"); path != "" {
			return path, true, nil
		}
	}
	dir, err := resolveDir(flagDir, getenv)
	if err != nil {
		return "", false, err
	}
	return filepath.Join(dir, "config.toml"), false, nil
}

func loadConfig(path string, explicit bool, getenv func(string) string) (config.Config, error) {
	c, err := config.Load(path, explicit, config.Defaults())
	if err != nil {
		return c, err
	}
	if getenv != nil {
		c.Environment(getenv)
	}
	return c, nil
}

func loadValidatedConfig(path string, explicit bool, diagnostics io.Writer, getenv func(string) string) (config.Config, int) {
	cfg, err := loadConfig(path, explicit, getenv)
	if err != nil {
		writeError(diagnostics, err)
		return config.Config{}, 2
	}
	if err := cfg.Validate(); err != nil {
		writeError(diagnostics, err)
		return config.Config{}, 2
	}
	return cfg, 0
}

// resolveValidatedConfig resolves the config path and loads and validates the
// configuration. An empty command reports a plain diagnostic instead of
// command usage guidance.
func resolveValidatedConfig(dir, configPath string, configSet bool, command string, diagnostics io.Writer, getenv func(string) string) (config.Config, int) {
	path, explicit, err := resolveConfigPath(dir, configPath, configSet, getenv)
	if err != nil {
		if command == "" {
			writeError(diagnostics, err)
			return config.Config{}, 2
		}
		return config.Config{}, commandUsageError(diagnostics, command, err.Error())
	}
	return loadValidatedConfig(path, explicit, diagnostics, getenv)
}

func configCommand(out, diagnostics io.Writer, args []string, getenv func(string) string) int {
	var o configOptions
	f := newConfigFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return help(out, "config", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "config", err.Error())
	}
	if len(positional) != 0 {
		return commandUsageError(diagnostics, "config", fmt.Sprintf("unexpected argument %q", positional[0]))
	}
	modes := 0
	for _, enabled := range []bool{o.init, o.example, o.json} {
		if enabled {
			modes++
		}
	}
	if modes > 1 {
		return commandUsageError(diagnostics, "config", "--init, --example, and --json cannot be combined")
	}
	if o.example {
		if _, err := out.Write(config.Example()); err != nil {
			fmt.Fprintln(diagnostics, "withhold: cannot write configuration example")
			return 1
		}
		return 0
	}
	path, explicit, err := resolveConfigPath(o.dir, o.configPath, flagSet(f, "config"), getenv)
	if err != nil {
		return commandUsageError(diagnostics, "config", err.Error())
	}
	if o.init {
		absolute, err := filepath.Abs(path)
		if err != nil {
			fmt.Fprintln(diagnostics, "withhold: cannot resolve configuration path")
			return 1
		}
		if err := localstate.Write(absolute, config.Example(), true); err != nil {
			if errors.Is(err, os.ErrExist) {
				fmt.Fprintf(diagnostics, "withhold: configuration already exists; not overwritten: %s\n", absolute)
			} else {
				fmt.Fprintf(diagnostics, "withhold: cannot create configuration: %v\n", err)
			}
			return 1
		}
		fmt.Fprintf(out, "Created configuration: %s\nEdit this file, then view effective settings with 'withhold config'.\n", absolute)
		return 0
	}
	c, code := loadValidatedConfig(path, explicit, diagnostics, getenv)
	if code != 0 {
		return code
	}
	if o.json {
		return encodeJSONWith(out, diagnostics, c, true, "withhold: cannot write configuration", 1)
	}
	data, err := config.TOML(c)
	if err != nil {
		fmt.Fprintln(diagnostics, "withhold: cannot render effective TOML configuration")
		return 1
	}
	displayPath := path
	if absolute, err := filepath.Abs(path); err == nil {
		displayPath = absolute
	}
	displayPath = strings.NewReplacer("\r", `\r`, "\n", `\n`).Replace(displayPath)
	if _, err := fmt.Fprintf(out, "# Configuration file: %s\n", displayPath); err != nil {
		return 1
	}
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if _, err := fmt.Fprintln(out, "# No file found; use 'withhold config --init' to create one."); err != nil {
			return 1
		}
	}
	if _, err := fmt.Fprintln(out, "# Effective settings."); err != nil {
		return 1
	}
	if _, err := out.Write(data); err != nil {
		return 1
	}
	return 0
}
