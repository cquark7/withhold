package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/cquark7/withhold/internal/contract"
	"github.com/cquark7/withhold/internal/detector"
)

type envCheckOptions struct {
	strict bool
	json   bool
}

func newEnvCheckFlagSet(o *envCheckOptions) *flag.FlagSet {
	f := flag.NewFlagSet("check", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.BoolVar(&o.strict, "strict", false, "treat warnings as failures (such as stray .env* files)")
	f.BoolVar(&o.json, "json", false, "emit an indented JSON check report")
	return f
}
func envCheckCommand(out, diagnostics io.Writer, args []string, getenv func(string) string) int {
	var o envCheckOptions
	f := newEnvCheckFlagSet(&o)
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return help(out, "check", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "check", err.Error())
	}
	if len(positional) != 0 {
		return commandUsageError(diagnostics, "check", fmt.Sprintf("unexpected argument %q", positional[0]))
	}
	path, c, code := findContract(diagnostics)
	if code != 0 {
		return code
	}
	det, err := detector.NewInspection("medium")
	if err != nil {
		fmt.Fprintf(diagnostics, "withhold: cannot initialize detector: %v\n", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	report, err := contract.Check(ctx, filepath.Dir(path), c, det)
	if err != nil {
		writeError(diagnostics, err)
		return exitCodeForError(err, 2)
	}
	if o.strict && len(report.Issues) > 0 {
		report.OK = false
	}
	if o.json {
		if code := encodeJSONWith(out, diagnostics, report, true, "withhold: cannot write check report", 1); code != 0 {
			return code
		}
		if !report.OK {
			return 1
		}
		return 0
	}
	s := styleFor(out, getenv)
	var b strings.Builder
	errorsCount, warningsCount := 0, 0
	for _, issue := range report.Issues {
		badge := s.warn("[WARN]")
		if issue.Severity == "error" {
			badge = s.err("[ERROR]")
			errorsCount++
		} else {
			warningsCount++
		}
		if issue.Target != "" {
			fmt.Fprintf(&b, "%s %s (%s): %s\n", badge, s.bold(issue.Code), s.arg(issue.Target), issue.Message)
		} else {
			fmt.Fprintf(&b, "%s %s: %s\n", badge, s.bold(issue.Code), issue.Message)
		}
	}
	status := s.ok("OK")
	if !report.OK {
		status = s.err("FAIL")
	}
	errorNoun := "errors"
	if errorsCount == 1 {
		errorNoun = "error"
	}
	warningNoun := "warnings"
	if warningsCount == 1 {
		warningNoun = "warning"
	}
	fmt.Fprintf(&b, "%s: %s (%d %s, %d %s)\n", status, s.bold(report.Project), errorsCount, errorNoun, warningsCount, warningNoun)
	if _, err := io.WriteString(out, b.String()); err != nil {
		return 1
	}
	if !report.OK {
		return 1
	}
	return 0
}
