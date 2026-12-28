package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/cquark7/withhold/internal/hooks"
)

type hookOptions struct {
	cmd  string
	json bool
}

func newHookFlagSet(o *hookOptions) *flag.FlagSet {
	f := flag.NewFlagSet("hook", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.cmd, "cmd", "", "withhold path used by hook (install only; default: withhold)")
	f.BoolVar(&o.json, "json", false, "emit an indented JSON status report")
	return f
}

func newHookActionFlagSet(action string) *flag.FlagSet {
	var o hookOptions
	f := flag.NewFlagSet("hook", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	switch action {
	case "install":
		f.StringVar(&o.cmd, "cmd", "", "withhold path used by hook (install only; default: withhold)")
		f.BoolVar(&o.json, "json", false, "emit an indented JSON status report")
	case "remove", "status":
		f.BoolVar(&o.json, "json", false, "emit an indented JSON status report")
	}
	return f
}

func hookCommand(out, diagnostics io.Writer, _ *os.File, args []string, getenv func(string) string) int {
	if len(args) == 0 {
		return help(out, "hook", getenv)
	}
	var o hookOptions
	f := newHookFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return help(out, "hook", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "hook", err.Error())
	}
	if len(positional) == 0 {
		return commandUsageError(diagnostics, "hook", "choose an action: install, remove, or status")
	}
	action := positional[0]
	switch action {
	case "install", "remove", "status":
	default:
		return commandUsageError(diagnostics, "hook", fmt.Sprintf("unknown action %q; choose install, remove, or status", action))
	}
	if len(positional) > 1 {
		return commandUsageError(diagnostics, "hook", fmt.Sprintf("unexpected argument %q; withhold hook manages the Git pre-commit hook directly", positional[1]))
	}
	if action != "install" && flagSet(f, "cmd") {
		return commandUsageError(diagnostics, "hook", "--cmd is valid only with install")
	}
	if action == "install" && flagSet(f, "cmd") && strings.TrimSpace(o.cmd) == "" {
		return commandUsageError(diagnostics, "hook", "--cmd requires a non-empty command")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return hookGitAction(ctx, out, diagnostics, action, &o)
}

func hookGitAction(ctx context.Context, out, diagnostics io.Writer, action string, o *hookOptions) int {
	var status hooks.GitHookStatus
	var err error
	switch action {
	case "install":
		status, err = hooks.InstallGitPreCommit(ctx, ".", o.cmd)
	case "remove":
		status, err = hooks.RemoveGitPreCommit(ctx, ".")
	case "status":
		status, err = hooks.StatusGitPreCommit(ctx, ".")
	}
	if err != nil {
		writeError(diagnostics, err)
		return exitCodeForError(err, 1)
	}
	if o.json {
		return encodeJSONWith(out, diagnostics, status, true, "withhold: cannot write hook status", 1)
	}
	preserved := "no"
	if status.HasOtherCode {
		preserved = "yes"
	}
	switch action {
	case "install":
		fmt.Fprintf(out, "Installed Git pre-commit hook: %s\nOther hook code preserved: %s\n", status.HookPath, preserved)
	case "remove":
		if !status.HadManagedBlock {
			fmt.Fprintf(out, "Git pre-commit hook not installed: %s\n", status.HookPath)
		} else {
			fmt.Fprintf(out, "Removed withhold Git pre-commit hook: %s\nOther hook code preserved: %s\n", status.HookPath, preserved)
		}
	case "status":
		if status.Installed {
			fmt.Fprintf(out, "Git pre-commit hook installed: %s\n", status.HookPath)
		} else {
			fmt.Fprintf(out, "Git pre-commit hook not installed: %s\n", status.HookPath)
		}
		if status.HasOtherCode {
			fmt.Fprintln(out, "Other hook code present: yes")
		}
	}
	return 0
}
