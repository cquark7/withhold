// Package main implements the withhold CLI that keeps secrets off disk, out of
// logs, and away from coding agents.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"

	"github.com/cquark7/withhold/internal/detector"
)

var version = "dev"

func displayVersion(releaseVersion string, info *debug.BuildInfo) string {
	if releaseVersion != "dev" {
		return releaseVersion
	}
	if info != nil && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return releaseVersion
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func boolFlag(f *flag.Flag) bool {
	if f == nil {
		return false
	}
	v, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && v.IsBoolFlag()
}

func flagSet(f *flag.FlagSet, name string) bool {
	found := false
	f.Visit(func(option *flag.Flag) { found = found || option.Name == name })
	return found
}

// parseArgs accepts interspersed options and positional arguments while keeping
// help and option values unambiguous.
func canonicalFlagName(name string) string {
	if len(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

func parseArgs(f *flag.FlagSet, args []string) (positional []string, showHelp bool, err error) {
	var options []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if arg == "--help" || arg == "-h" {
			return nil, true, nil
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			continue
		}
		trimmed := strings.TrimLeft(arg, "-")
		if trimmed == "" {
			return nil, false, errors.New("unknown option")
		}
		name, _, inline := strings.Cut(trimmed, "=")
		option := f.Lookup(name)
		if option == nil {
			return nil, false, fmt.Errorf("unknown option %q", canonicalFlagName(name))
		}
		options = append(options, arg)
		if !inline && !boolFlag(option) {
			if i+1 == len(args) {
				return nil, false, fmt.Errorf("%s requires a value", canonicalFlagName(name))
			}
			i++
			options = append(options, args[i])
		}
	}
	if err := f.Parse(options); err != nil {
		return nil, false, errors.New("invalid option value")
	}
	return positional, false, nil
}

func commandUsageError(w io.Writer, command, message string) int {
	message = strings.TrimPrefix(message, command+": ")
	message = strings.TrimPrefix(message, command+" ")
	fmt.Fprintf(w, "withhold %s: %s\nRun 'withhold %s --help' for usage.\n", command, message, command)
	return 2
}

func dispatch(args []string, out, diagnostics io.Writer, stdin *os.File, getenv func(string) string) int {
	if len(args) == 0 {
		return overview(out, getenv)
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
		return help(out, "", getenv)
	}
	switch args[0] {
	case "help":
		if len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
			return overview(out, getenv)
		}
		if len(args) == 3 {
			if subs, ok := subcommands[args[1]]; ok {
				if _, ok := subs[args[2]]; ok {
					return subcommandHelp(out, args[1], args[2], getenv)
				}
				fmt.Fprintf(diagnostics, "withhold: unknown subcommand %q for %q; run 'withhold help %s'\n", args[2], args[1], args[1])
				return 2
			}
		}
		if len(args) != 2 {
			fmt.Fprintln(diagnostics, "withhold: help accepts one command (or command and subcommand)")
			fmt.Fprintln(diagnostics, "Run 'withhold --help' for available commands.")
			return 2
		}
		if _, ok := commands[args[1]]; !ok {
			return help(diagnostics, args[1], getenv)
		}
		return help(out, args[1], getenv)
	case "_complete":
		for _, candidate := range candidates(args[1:]) {
			fmt.Fprintln(out, candidate)
		}
		return 0
	case "version", "--version":
		if len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
			return help(out, "version", getenv)
		}
		if len(args) != 1 {
			return commandUsageError(diagnostics, "version", "version accepts no arguments or options")
		}
		info, _ := debug.ReadBuildInfo()
		fmt.Fprintf(out, "withhold %s (betterleaks %s)\n", displayVersion(version, info), detector.Version)
		return 0
	case "completion":
		return completionCommand(out, diagnostics, args[1:], getenv)
	case "init":
		return initCommand(out, diagnostics, stdin, args[1:], getenv)
	case "set":
		return envSetCommand(out, diagnostics, stdin, args[1:], getenv)
	case "unset":
		return envRemoveCommand(out, diagnostics, stdin, args[1:], getenv)
	case "setup":
		return envSetupCommand(out, diagnostics, stdin, args[1:], getenv)
	case "status":
		return statusCommand(out, diagnostics, stdin, args[1:], getenv)
	case "check":
		return envCheckCommand(out, diagnostics, args[1:], getenv)
	case "trust":
		return trustCommand(out, diagnostics, args[1:], getenv)
	case "run":
		return runCommand(out, diagnostics, stdin, args[1:], getenv)
	case "mcp":
		return mcpCommand(out, diagnostics, stdin, args[1:], getenv)
	case "scan":
		return scanCommand(out, diagnostics, stdin, args[1:], getenv)
	case "hook":
		return hookCommand(out, diagnostics, stdin, args[1:], getenv)
	case "config":
		return configCommand(out, diagnostics, args[1:], getenv)
	case "doctor":
		return doctorCommand(out, diagnostics, args[1:], getenv)
	default:
		if strings.HasPrefix(args[0], "-") && args[0] != "-" {
			fmt.Fprintf(diagnostics, "withhold: unknown option %q; place options after a command (for example 'withhold status --dir ...')\nRun 'withhold --help' for available commands.\n", args[0])
			return 2
		}
		fmt.Fprintf(diagnostics, "withhold: unknown command %q\nRun 'withhold --help' for available commands.\n", args[0])
		return 2
	}
}

func run(args []string) int {
	return dispatch(args, os.Stdout, os.Stderr, os.Stdin, os.Getenv)
}

func main() {
	defer func() {
		if recover() != nil {
			_, _ = io.WriteString(os.Stderr, "withhold: runtime failed\n")
			os.Exit(1)
		}
	}()
	os.Exit(run(os.Args[1:]))
}
