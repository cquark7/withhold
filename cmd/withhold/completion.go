package main

import (
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/config"
)

func sortedSubcommandNames(command string) []string {
	subs, ok := subcommands[command]
	if !ok {
		return nil
	}
	names := make([]string, 0, len(subs))
	for name := range subs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func orderedSubcommandNames(command string) []string {
	subs, ok := subcommands[command]
	if !ok {
		return nil
	}
	type orderedName struct {
		name  string
		order int
	}
	ordered := make([]orderedName, 0, len(subs))
	for name, spec := range subs {
		ordered = append(ordered, orderedName{name: name, order: spec.order})
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].order != ordered[j].order {
			return ordered[i].order < ordered[j].order
		}
		return ordered[i].name < ordered[j].name
	})
	names := make([]string, 0, len(ordered))
	for _, entry := range ordered {
		names = append(names, entry.name)
	}
	return names
}

var shells = []string{"bash", "zsh", "fish", "powershell"}

// The completion protocol never resolves runtime configuration or local state.
// Its output is data; shell functions pass it to completion APIs without eval.
func candidates(args []string) []string {
	current := ""
	if len(args) > 0 {
		current = args[len(args)-1]
	}
	if len(args) <= 1 {
		if strings.HasPrefix(current, "-") {
			return matching([]string{"--help", "--version"}, current)
		}
		return matching(append(append([]string{}, commandOrder...), "help"), current)
	}
	command := args[0]
	switch command {
	case "help":
		if len(args) == 2 {
			return matching(commandOrder, current)
		}
		if len(args) == 3 {
			if names := sortedSubcommandNames(args[1]); len(names) > 0 {
				return matching(names, current)
			}
		}
		return nil
	case "completion":
		if len(args) > 2 {
			return nil
		}
		return matching(append([]string{"--help"}, shells...), current)
	case "trust":
		return trustCandidates(args[1:], current)
	case "hook":
		return hookCandidates(args[1:], current)
	case "run":
		return runCandidates(args[1:], current)
	case "mcp":
		return mcpCandidates(args[1:], current)
	case "scan", "init":
		f := commandFlags(command)
		if f == nil {
			return nil
		}
		return flagCandidates(f, args[1:], current, true)
	case "set", "unset", "setup", "status", "check", "config", "doctor", "version":
		f := commandFlags(command)
		if f == nil {
			return nil
		}
		return flagCandidates(f, args[1:], current, false)
	default:
		return nil
	}
}

type flagCandidateMode struct {
	pathPositional    bool
	stopOnPositional  bool
	stopOnHelp        bool
	includeShortP     bool
	requireDashEquals bool
}

func flagCandidates(f *flag.FlagSet, args []string, current string, pathPositional bool) []string {
	return scanFlagCandidates(f, args, current, flagCandidateMode{pathPositional: pathPositional})
}

func scanFlagCandidates(f *flag.FlagSet, args []string, current string, mode flagCandidateMode) []string {
	for i := 0; i < len(args)-1; i++ {
		arg := args[i]
		if arg == "--" {
			return nil
		}
		if mode.stopOnHelp && (arg == "-h" || arg == "--help") {
			return nil
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			if mode.stopOnPositional {
				return nil
			}
			continue
		}
		name, _, inline := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		option := f.Lookup(name)
		if option == nil {
			continue
		}
		if !boolFlag(option) && !inline {
			if i == len(args)-2 {
				return valueCandidates(option.Name, current)
			}
			i++
		}
	}
	if name, value, ok := strings.Cut(current, "="); ok && (!mode.requireDashEquals || strings.HasPrefix(name, "-")) {
		values := valueCandidates(strings.TrimLeft(name, "-"), value)
		for i := range values {
			values[i] = name + "=" + values[i]
		}
		return values
	}
	if !strings.HasPrefix(current, "-") && (mode.pathPositional || mode.stopOnPositional) {
		return nil // Let the shell complete input paths.
	}
	choices := []string{"--help"}
	f.VisitAll(func(option *flag.Flag) {
		if len(option.Name) == 1 {
			if mode.includeShortP && option.Name == "p" {
				choices = append(choices, "-p")
			}
			return
		}
		choices = append(choices, "--"+option.Name)
	})
	return matching(choices, current)
}

func mcpCandidates(args []string, current string) []string {
	if len(args) == 0 {
		return nil
	}
	if len(args) == 1 {
		return matching(append(orderedSubcommandNames("mcp"), "--help"), current)
	}
	switch args[0] {
	case "rescue":
		var o mcpRescueOptions
		return flagCandidates(newMCPRescueFlagSet(&o), args[1:], current, true)
	case "run":
		var o mcpRunOptions
		return flagCandidates(newMCPRunFlagSet(&o), args[1:], current, false)
	case "set":
		var o mcpSetOptions
		return flagCandidates(newMCPSetFlagSet(&o), args[1:], current, true)
	case "status":
		var o mcpStatusOptions
		return flagCandidates(newMCPStatusFlagSet(&o), args[1:], current, false)
	case "allow":
		var o mcpAllowOptions
		return flagCandidates(newMCPAllowFlagSet(&o), args[1:], current, false)
	case "remove":
		var o mcpRemoveOptions
		return flagCandidates(newMCPRemoveFlagSet(&o), args[1:], current, false)
	}
	return nil
}

func trustCandidates(args []string, current string) []string {
	if len(args) == 0 {
		return nil
	}
	var o trustOptions
	f := newTrustFlagSet(&o)
	if len(args) == 1 {
		if strings.HasPrefix(current, "-") {
			return flagCandidates(f, args, current, false)
		}
		return matching([]string{"approve", "status", "revoke", "list", "--help"}, current)
	}
	switch args[0] {
	case "approve":
		return flagCandidates(f, args[1:], current, false)
	case "status", "revoke", "list":
		all := flagCandidates(f, args[1:], current, false)
		filtered := make([]string, 0, len(all))
		for _, item := range all {
			if item == "--fingerprint" || strings.HasPrefix(item, "--fingerprint=") {
				continue
			}
			filtered = append(filtered, item)
		}
		return filtered
	default:
		if strings.HasPrefix(args[0], "-") {
			return flagCandidates(f, args, current, false)
		}
		return nil
	}
}

func hookCandidates(args []string, current string) []string {
	if len(args) == 0 {
		return nil
	}
	if len(args) == 1 {
		return matching([]string{"install", "remove", "status", "--help"}, current)
	}
	action := args[0]
	switch action {
	case "install", "remove", "status":
	default:
		return nil
	}
	f := newHookActionFlagSet(action)
	return flagCandidates(f, args[1:], current, false)
}

func runCandidates(args []string, current string) []string {
	var o runOptions
	f := newRunFlagSet(&o)
	return scanFlagCandidates(f, args, current, flagCandidateMode{
		stopOnPositional:  true,
		stopOnHelp:        true,
		includeShortP:     true,
		requireDashEquals: true,
	})
}

func valueCandidates(name, prefix string) []string {
	switch name {
	case "store", "from-store":
		return matching(config.StoreNames(), prefix)
	case "format":
		return matching([]string{"text", "json", "sarif"}, prefix)
	case "no-default-excludes", "staged", "git", "home", "strict", "fake", "proxy-only", "no-proxy", "proxy-trace", "no-redact", "force", "add", "all-profiles", "dry-run", "yes", "no-import", "wipe", "trust", "no-hook", "json", "init", "example", "shared", "all", "no-unwrap":
		return matching([]string{"true", "false"}, prefix)
	case "profiles":
		return matching([]string{"test,dev", "test,agent,dev", "test,agent,dev,staging,prod", "test,dev,staging,prod"}, prefix)
	case "confidence":
		return matching([]string{"low", "medium", "high", "any", "off"}, prefix)
	case "type":
		return matching([]string{"string", "file"}, prefix)
	}
	return nil
}

func matching(choices []string, prefix string) []string {
	var result []string
	for _, choice := range choices {
		if strings.HasPrefix(choice, prefix) {
			result = append(result, choice)
		}
	}
	return result
}

func completion(out, diagnostics io.Writer, args []string) int {
	return completionCommand(out, diagnostics, args, nil)
}

func completionCommand(out, diagnostics io.Writer, args []string, getenv func(string) string) int {
	f := commandFlags("completion")
	positional, showHelp, err := parseArgs(f, args)
	if showHelp {
		return help(out, "completion", getenv)
	}
	if err != nil {
		return commandUsageError(diagnostics, "completion", err.Error())
	}
	if len(positional) == 0 {
		return commandUsageError(diagnostics, "completion", "choose a shell: bash, zsh, fish, or powershell")
	}
	if len(positional) > 1 {
		return commandUsageError(diagnostics, "completion", fmt.Sprintf("unexpected argument %q; pass one shell: bash, zsh, fish, or powershell", positional[1]))
	}
	var script string
	switch positional[0] {
	case "bash":
		script = `_withhold_complete() {
    local candidate
    COMPREPLY=()
    while IFS= read -r candidate; do
        COMPREPLY+=("$candidate")
    done < <(withhold _complete "${COMP_WORDS[@]:1:COMP_CWORD}")
}
complete -o default -F _withhold_complete withhold
`
	case "zsh":
		script = `#compdef withhold
_withhold_complete() {
    local -a candidates
    candidates=("${(@f)$(withhold _complete "${words[@]:1:$((CURRENT-1))}")}")
    if [[ -n "${candidates[1]}" ]]; then
        compadd -- "${candidates[@]}"
    else
        _files
    fi
}
compdef _withhold_complete withhold
`
	case "fish":
		script = `complete -c withhold -a '(withhold _complete (commandline -opc)[2..-1] (commandline -ct))'
`
	case "powershell":
		script = `Register-ArgumentCompleter -Native -CommandName withhold -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $elements = @($commandAst.CommandElements | Select-Object -Skip 1 | Where-Object { $_.Extent.StartOffset -lt $cursorPosition })
    $words = @($elements | ForEach-Object { $_.ToString() })
    if ($wordToComplete -eq '' -or $words.Count -eq 0) { $words += '' }
    withhold _complete @words | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
`
	default:
		return commandUsageError(diagnostics, "completion", "unsupported shell; choose bash, zsh, fish, or powershell")
	}
	if _, err := io.WriteString(out, script); err != nil {
		fmt.Fprintln(diagnostics, "withhold: cannot write completion script")
		return 1
	}
	return 0
}
