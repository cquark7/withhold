package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/cquark7/withhold/internal/inspect"
	"github.com/cquark7/withhold/internal/policy"
)

var commandOrder = []string{
	"init", "run", "set", "unset", "setup", "status", "check",
	"scan", "trust", "mcp", "hook",
	"doctor", "config", "completion", "version",
}

var commands = map[string]string{
	"init":       "Initialize withhold.toml (imports .env* secrets or seeds from .env.example).",
	"run":        "Run a command in a clean environment with proxied or fake secrets.",
	"set":        "Store or rotate one secret via hidden prompt, stdin, or --from-file.",
	"unset":      "Delete a stored secret value from your store (keeps withhold.toml).",
	"setup":      "Populate missing secrets for this repo, import secrets from a file, or copy between stores.",
	"status":     "Show repo status, or inspect one variable (withhold status [VAR]).",
	"check":      "Validate withhold.toml and flag stray .env* files, live keys, or secrets in public env prefixes.",
	"scan":       "Find leaked secrets in files, Git history, or your home directory.",
	"trust":      "Approve, review changes, list, or revoke this repo's withhold.toml before live runs.",
	"mcp":        "Rescue MCP server keys off disk and run servers through the proxy.",
	"hook":       "Install, check, or remove the Git pre-commit hook.",
	"doctor":     "Check config, detectors, trust approvals, store access, MCP registry, and leftover temp dirs.",
	"config":     "View or initialize ~/.config/withhold/config.toml.",
	"completion": "Print shell completion for bash, zsh, fish, or powershell.",
	"version":    "Print build and bundled detector versions.",
}

var examples = map[string]string{
	"init":       "withhold init\n  withhold init --dry-run\n  withhold init -p staging .env.staging\n  withhold init --all-profiles --yes --trust\n  withhold init --template .env.example --dry-run\n  withhold init --template .env.example --add\n  withhold init --force --no-import",
	"run":        "withhold run -p test go test ./...\n  withhold run --fake npm test\n  withhold run --proxy-only npm run dev\n  withhold run --no-proxy docker compose up",
	"set":        "withhold set API_TOKEN\n  withhold set OPENAI_API_KEY --add --trust\n  withhold set ANTHROPIC_API_KEY --shared\n  withhold set MY_KEY --shared --allow-host api.internal.example\n  withhold set GCP_CREDENTIALS --from-file auth.json",
	"unset":      "withhold unset API_TOKEN\n  withhold unset API_TOKEN -p staging\n  withhold unset OPENAI_API_KEY --shared",
	"setup":      "withhold setup\n  withhold setup -p dev --trust\n  withhold setup --from secrets.env --wipe --trust\n  pbpaste | withhold setup --from - --store vault\n  withhold setup --from-store keychain --store vault --all-profiles",
	"status":     "withhold status\n  withhold status -p dev\n  withhold status --shared\n  withhold status DATABASE_URL -p staging --json\n  withhold status OPENAI_API_KEY --shared",
	"check":      "withhold check\n  withhold check --strict\n  withhold check --json",
	"trust":      "withhold trust\n  withhold trust approve --fingerprint sha256:<64-hex>\n  withhold trust status\n  withhold trust revoke\n  withhold trust list",
	"mcp":        "withhold mcp rescue\n  withhold mcp rescue ~/.cursor/mcp.json --proxy-only\n  withhold mcp set github GITHUB_TOKEN\n  withhold mcp allow linear LINEAR_API_KEY api.linear.app\n  withhold mcp run github --proxy-trace",
	"scan":       "withhold scan\n  withhold scan --staged\n  withhold scan --git --max-commits 100\n  withhold scan --home\n  withhold scan --format sarif . > withhold.sarif",
	"hook":       "withhold hook install\n  withhold hook status\n  withhold hook remove\n  withhold hook install --cmd /path/to/withhold",
	"config":     "withhold config\n  withhold config --example\n  withhold config --init\n  withhold config --json",
	"doctor":     "withhold doctor\n  withhold doctor --json",
	"version":    "withhold version",
	"completion": "withhold completion bash\n  withhold completion zsh\n  withhold completion fish\n  withhold completion powershell",
}

type subcommandSpec struct {
	order       int // stable tab-completion order
	usage       string
	description string
	flags       func() *flag.FlagSet
	examples    string
	notes       string
}

var subcommands = map[string]map[string]subcommandSpec{
	"mcp": {
		"rescue": {
			order:       1,
			usage:       "withhold mcp rescue [options] [file]",
			description: "Move plaintext MCP server secrets into a store and wrap the config entry.",
			flags:       func() *flag.FlagSet { var o mcpRescueOptions; return newMCPRescueFlagSet(&o) },
			examples:    "withhold mcp rescue\n  withhold mcp rescue --dry-run\n  withhold mcp rescue ~/.cursor/mcp.json --proxy-only\n  withhold mcp rescue --cmd /path/to/withhold",
			notes:       "Imports plaintext secrets from command-based MCP servers (URL-only servers are skipped). Skipped entries that contain url, headers, args, or env fields print warnings (never values) so you can check those fields manually. Registered servers live only in your private mcp.json in the withhold config directory.\n\nExit codes: 0 ok; 1 store or I/O error; 2 invalid usage or blocked by security rules.",
		},
		"run": {
			order:       2,
			usage:       "withhold mcp run <server> [options]",
			description: "Run a registered MCP server with secrets injected or proxied to allowed hosts.",
			flags:       func() *flag.FlagSet { var o mcpRunOptions; return newMCPRunFlagSet(&o) },
			examples:    "withhold mcp run github\n  withhold mcp run github --proxy-only --proxy-trace\n  withhold mcp run github --audit-log ./mcp-audit.jsonl",
			notes:       "Secrets with allow_hosts (allowed hosts) are proxied through the local proxy automatically, enforcing allowed methods, paths, placeholders, and strict egress rules from mcp.json; other secrets are injected into the server environment unless --proxy-only is set. --proxy-only refuses to run if any secret lacks allowed hosts; --no-proxy refuses to run when strict egress is enabled.\n\nExit codes: child's exit code; 127 start failure; 1 store error; 2 invalid usage or blocked by security rules.",
		},
		"set": {
			order:       3,
			usage:       "withhold mcp set <server> <VAR_NAME> [options]",
			description: "Rotate a managed secret for a rescued MCP server (never CLI args).",
			flags:       func() *flag.FlagSet { var o mcpSetOptions; return newMCPSetFlagSet(&o) },
			examples:    "withhold mcp set github GITHUB_TOKEN\n  withhold mcp set gcp GOOGLE_CREDENTIALS --from-file auth.json",
			notes:       "Reads the value from a hidden prompt, stdin, or --from-file. MCP secrets are passed as text environment variables, so NUL (0x00) bytes and binary data are not supported.\n\nExit codes: 0 ok; 1 store or I/O error; 2 invalid usage or unregistered server/key.",
		},
		"status": {
			order:       4,
			usage:       "withhold mcp status [options]",
			description: "List registered MCP servers without echoing args or env values.",
			flags:       func() *flag.FlagSet { var o mcpStatusOptions; return newMCPStatusFlagSet(&o) },
			examples:    "withhold mcp status\n  withhold mcp status --json",
			notes:       "Exit codes: 0 ok; 1 write error; 2 invalid usage or corrupt mcp.json.",
		},
		"allow": {
			order:       5,
			usage:       "withhold mcp allow <server> <VAR_NAME> <host...> [options]",
			description: "Add allowed hostname or anchored *. wildcard(s) for a server secret.",
			flags:       func() *flag.FlagSet { var o mcpAllowOptions; return newMCPAllowFlagSet(&o) },
			examples:    "withhold mcp allow linear LINEAR_API_KEY api.linear.app\n  withhold mcp allow github GITHUB_TOKEN api.github.com uploads.github.com",
			notes:       "Once allowed hosts (allow_hosts) are configured, the secret is proxied automatically by 'withhold mcp run'.\n\nExit codes: 0 ok; 2 invalid usage, host pattern, or unregistered server/key.",
		},
		"remove": {
			order:       6,
			usage:       "withhold mcp remove <server> [options]",
			description: "Unregister an MCP server, delete its stored secrets, and unwrap its source config entry.",
			flags:       func() *flag.FlagSet { var o mcpRemoveOptions; return newMCPRemoveFlagSet(&o) },
			examples:    "withhold mcp remove github\n  withhold mcp remove github --no-unwrap",
			notes:       "By default, restores the original command, args, and non-secret env in the source MCP config file without writing raw secrets back to disk. Pass --no-unwrap to leave the source config file unchanged.\n\nExit codes: 0 ok; 1 store or I/O error; 2 invalid usage or unregistered server.",
		},
	},
}

func commandFlags(command string) *flag.FlagSet {
	switch command {
	case "init":
		var options initOptions
		return newInitFlagSet(&options)
	case "set":
		var options envSetOptions
		return newEnvSetFlagSet(&options)
	case "unset":
		var options envSecretOptions
		return newEnvSecretFlagSet("unset", &options)
	case "setup":
		var options envSetupOptions
		return newEnvSetupFlagSet(&options)
	case "status":
		var options envStatusOptions
		return newEnvStatusFlagSet(&options)
	case "check":
		var options envCheckOptions
		return newEnvCheckFlagSet(&options)
	case "trust":
		var options trustOptions
		return newTrustFlagSet(&options)
	case "run":
		var options runOptions
		return newRunFlagSet(&options)
	case "scan":
		var options scanOptions
		return newScanFlagSet(&options)
	case "hook":
		var options hookOptions
		return newHookFlagSet(&options)
	case "config":
		var options configOptions
		return newConfigFlagSet(&options)
	case "doctor":
		var options doctorOptions
		return newDoctorFlagSet(&options)
	case "version", "completion":
		f := flag.NewFlagSet(command, flag.ContinueOnError)
		f.SetOutput(io.Discard)
		return f
	}
	return nil
}

func subcommandHelp(w io.Writer, command, subcommand string, getenv func(string) string) int {
	subs, ok := subcommands[command]
	if !ok {
		return help(w, command, getenv)
	}
	spec, ok := subs[subcommand]
	if !ok {
		return help(w, command, getenv)
	}
	s := styleFor(w, getenv)
	fmt.Fprintf(w, "%s %s\n\n%s\n", s.header("Usage:"), formatUsage(s, spec.usage), spec.description)
	writeGroupedFlags(w, s, command+" "+subcommand, spec.flags())
	if spec.examples != "" {
		writeExamples(w, s, command+" "+subcommand, spec.examples)
	}
	if spec.notes != "" {
		fmt.Fprintln(w)
		writeHelpNotes(w, s, spec.notes)
	}
	return 0
}

type overviewEntry struct {
	name string
	desc string
}

type overviewGroup struct {
	title string
	items []overviewEntry
}

var overviewGroups = []overviewGroup{
	{
		title: "Daily workflow:",
		items: []overviewEntry{
			{"init", "Initialize withhold.toml (imports .env* secrets or seeds from .env.example)"},
			{"run", "Run a command in a clean environment with proxied or fake secrets"},
			{"set", "Store or rotate a secret (hidden prompt, stdin, or --from-file)"},
			{"unset", "Delete a stored secret value from your store"},
			{"setup", "Populate missing secrets for this repo (--from file|-, --from-store)"},
			{"status", "Show repo status, or inspect one variable (withhold status [VAR])"},
			{"check", "Validate withhold.toml; flag stray .env*, live keys, or public env-prefix secrets"},
		},
	},
	{
		title: "Security & MCP:",
		items: []overviewEntry{
			{"scan", "Find leaked secrets in files, Git history, or your home directory"},
			{"trust", "Approve, review changes, list, or revoke this repo's withhold.toml"},
			{"mcp", "Rescue MCP server keys off disk and run servers through the proxy"},
			{"hook", "Install, check, or remove the Git pre-commit hook"},
		},
	},
	{
		title: "Utilities:",
		items: []overviewEntry{
			{"doctor", "Check config, detectors, trust, store access, MCP registry, leftover temp dirs"},
			{"config", "View or initialize ~/.config/withhold/config.toml"},
			{"completion", "Print shell completion for bash, zsh, fish, or powershell"},
			{"version", "Print build and bundled detector versions"},
		},
	},
}

func overview(w io.Writer, getenv func(string) string) int {
	s := styleFor(w, getenv)
	colWidth := 0
	for _, g := range overviewGroups {
		for _, item := range g.items {
			if len(item.name) > colWidth {
				colWidth = len(item.name)
			}
		}
	}
	fmt.Fprintf(w, "%s — keep secrets off disk, out of logs, and away from coding agents\n\n", s.bold("withhold"))
	fmt.Fprintf(w, "%s %s\n", s.header("Usage:"), formatUsage(s, "withhold <command> [options]"))
	for _, g := range overviewGroups {
		fmt.Fprintf(w, "\n%s\n", s.header(g.title))
		for _, item := range g.items {
			fmt.Fprintf(w, "  %s  %s\n", padRight(s.cmd(item.name), len(item.name), colWidth), item.desc)
		}
	}
	fmt.Fprintf(w, "\n%s%s%s%s%s\n",
		s.dim("Run '"),
		s.cmd("withhold help <command>"),
		s.dim("' or '"),
		s.cmd("withhold <command> --help"),
		s.dim("' for options and exit codes."),
	)
	return 0
}

func help(w io.Writer, command string, getenv func(string) string) int {
	if command == "" {
		return overview(w, getenv)
	}
	description, ok := commands[command]
	if !ok {
		fmt.Fprintf(w, "withhold: unknown command %q; run 'withhold --help'\n", command)
		return 2
	}
	s := styleFor(w, getenv)
	usage := "withhold " + command + " [options]"
	switch command {
	case "version":
		usage = "withhold version"
	case "completion":
		usage = "withhold completion <shell>"
	case "init":
		usage = "withhold init [options] [file...]"
	case "set":
		usage = "withhold set <VAR_NAME> [options]"
	case "unset":
		usage = "withhold unset <VAR_NAME> [options]"
	case "setup":
		usage = "withhold setup [options]"
	case "status":
		usage = "withhold status [VAR_NAME] [options]"
	case "check":
		usage = "withhold check [options]"
	case "trust":
		usage = "withhold trust [approve|status|revoke [dir] | list] [options]"
	case "run":
		usage = "withhold run [options] [--] <command...>"
	case "mcp":
		usage = "withhold mcp <rescue|set|run|status|allow|remove> [options]"
	case "scan":
		usage = "withhold scan [options] [path...]"
	case "hook":
		usage = "withhold hook <install|remove|status> [options]"
	}
	fmt.Fprintf(w, "%s %s\n\n%s\n", s.header("Usage:"), formatUsage(s, usage), description)
	if _, hasSubcommands := subcommands[command]; !hasSubcommands {
		writeGroupedFlags(w, s, command, commandFlags(command))
		writeExamples(w, s, command, examples[command])
	}
	switch command {
	case "init":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Sets up withhold in the current repository:\n  - With plaintext .env* files (or explicit files / --all-profiles): imports\n    secrets into keychain, vault, 1password, or openbao, writes/updates\n    withhold.toml (including allowed proxy hosts for known HTTP APIs and\n    sibling URLs), warns if kept source files are tracked or not ignored by\n    Git, and installs the Git pre-commit hook.\n    Auto-discovery skips .env.test* when test uses fake values (fake = true),\n    and importing into a fake profile fails closed. Interactive terminals\n    preview and ask [Y/n]; in non-TTY pipes pass --dry-run, --yes,\n    --no-import, or explicit .env* files.\n    --wipe removes files only when every value was stored or already present; malformed input stops with an error before changing anything. Symlinks or directories are refused when no regular import file exists, and wiping a staged file warns with its git rm --cached command.\n  - Otherwise creates withhold.toml offline from .env.example (or --template\n    PATH) without copying real secrets, and installs the Git hook.\n    --dry-run previews both import and scaffold/template changes without writing files, hooks, trust, or stores.\n    --force refuses when .env* files exist unless --no-import is also passed, and never trusts a replacement automatically.\n\nIn an interactive terminal (without --yes or --json), trust is recorded automatically when creating a new withhold.toml or extending an already-trusted one (never silently rubber-stamping untrusted or externally changed files).\n\nExit codes: 0 ok; 1 store, I/O, or existing-file error; 2 invalid usage, blocked non-interactive import or overwrite, or unavailable store.")
	case "set":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Reads the value from a hidden prompt, stdin, or --from-file (never CLI args). Omitting -p/--profile and --shared defaults to default_profile (or built-in dev) when live and non-production. In an interactive terminal, undeclared project secrets prompt to add [secrets.<VAR_NAME>] to withhold.toml (inferring allow_hosts and placeholder) and auto-update trust only if already trusted. String and shared secrets cannot contain NUL (0x00) bytes; use --type file for binary data, and piped file input keeps the exact bytes. Fake profiles do not store secrets. If a prompt is interrupted or ends early, no partial value is saved.\n\nExit codes: 0 ok; 1 store or I/O failure; 2 invalid usage, undeclared var, disallowed live key, or unavailable store.")
	case "unset":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Deletes the stored secret value without editing withhold.toml; omitting -p/--profile and --shared defaults to default_profile (or built-in dev) when live and non-production.\n\nExit codes: 0 ok; 1 store, missing-secret, or I/O failure; 2 invalid usage or unavailable store.")
	case "setup":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Requires a TTY unless --from <path|-> or --from-store <store> is passed. --from - reads .env text from stdin (not with --wipe); --from FILE stops before changing anything if the file is empty, has only malformed lines, or has an unclosed quote, warns about skipped lines or duplicate keys, and keeps the file if any value was not stored. --from-store copies declared secrets directly from another store without deleting source keys, skipping destination keys already set unless --all; if required keys remain missing after setup (interactive, --from, or --from-store), setup exits 1 and prints the exact set commands to run. Without -p/--profile, defaults to default_profile (or built-in dev) when live and non-production. If the keychain key list (keychain-index.json) is missing, setup says it cannot list stored keys, but named keys (and run --shared --var) still work by checking each key individually.\n\nTeam stores: configure [stores.1password] or [stores.openbao] in config.toml, or set WITHHOLD_1PASSWORD_VAULT/ACCOUNT/BIN and WITHHOLD_OPENBAO_* (or BAO_*/VAULT_*).\n\nExit codes: 0 ok; 1 store, I/O, or missing required key; 2 invalid usage, malformed input file, non-interactive stdin, or unavailable store.")
	case "status":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Without VAR_NAME:\n  Shows this repo's trust/approval state (with inline +/-/~ changes), Git hook, profiles, declared variables, and stray .env* files. Strictly offline unless -p/--profile (checks store presence) or --shared is passed. When a live store is opened, stored keys missing from withhold.toml are listed as orphans; keychain results note when they come from the keychain key list, which may be incomplete or missing.\n\nWith VAR_NAME:\n  Shows where one variable comes from, how it is delivered, its length, database URL format, and likely paste mistakes without printing its value. Fake profiles, plain [vars], and fake values in proxy-only profiles stay offline.\n\nExit codes: 0 ok (including missing on single-var inspect, or store lookup errors on overview); 1 store or I/O failure; 2 invalid usage, undeclared variable, or unavailable store.")
	case "check":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Always offline; never prints secret values. Pass --strict in CI to fail on warnings as well as errors.\n\nExit codes: 0 ok; 1 check errors (or warnings with --strict); 2 invalid usage or missing/invalid withhold.toml.")
	case "trust":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Records explicit per-repository approval in your config directory (trust.json). Pins a SHA-256 fingerprint (and a snapshot with no secret values for exact +/-/~ changes) of security-sensitive fields in withhold.toml:\n  project, default_profile, profile extends/store/vars/fake/proxy/proxy_only/\n  strict_egress/allow_egress/production, plain variable defaults, and secret\n  shared/allow_live/required/type/filename/allow_hosts/allow_methods/\n  allow_paths/placeholder/approve/approve_methods.\nEditing descriptions or variable fake placeholders never invalidates trust; changing a profile's fake setting does.\nIf a project name is already approved for another repository, trust warns that both repositories share the same stored secrets but continues.\n\nBare 'withhold trust' defaults to approve. approve, status, and revoke accept an optional [dir]; list accepts no directory. Pass --fingerprint sha256:<64-hex> on approve for pinned CI or container jobs (no env-var override; mismatches exit 2 without writing trust.json).\n\nExit codes: 0 trusted or ok; 1 untrusted or changed on status, or I/O error; 2 invalid usage, fingerprint mismatch, or missing/invalid withhold.toml.")
	case "run":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Runs COMMAND in a filtered environment built from safe OS/toolchain defaults, [run].pass_env, --pass-env, and the selected profile (plus any parent profiles). -p/--profile defaults to default_profile (or dev); options stop at the command token or --, and everything after is passed verbatim.\n\nHow secrets are delivered:\n  Live (default)  Trusted profile reads your store. Secrets with allow_hosts\n                  (allowed hosts) are proxied: the command sees only a temporary\n                  placeholder, and the local proxy swaps in the real value for\n                  allowed hosts (OS trust stores untouched). Other secrets are\n                  injected: the command gets the real value in its environment\n                  or a 0600 type = \"file\" temp file, and output is scrubbed\n                  (best-effort).\n  --fake / test   Offline fake values for any profile; no store or trust needed.\n  --proxy-only    Uses the proxy for allow_hosts secrets and fake values for\n                  non-HTTP ones, so no real secret enters the command. With\n                  --shared, every key needs allow_hosts.\n  --no-proxy      Skips the local proxy and injects all live secrets (Docker or\n                  pinned certificates); rejected on profiles with strict egress\n                  enabled or with --proxy-trace/--audit-log.\n  --dry-run       Prints an offline plan with no secret values (--json and\n                  optional command supported); no store, proxy, or command run.\n\n[run].require_tty_for_injected = true requires a TTY for live secrets using injected delivery (or --no-redact). Fake and proxy-only runs block nested runs from escalating to injected live secrets. --shared [--var VAR_NAME]... omits withhold.toml and uses [shared.<VAR_NAME>] + shared stored secrets (not with --fake, --strict, or -p/--profile). Restricted system/runtime variables (such as PATH or LD_PRELOAD) are rejected. If the keychain key list is missing, list shared keys explicitly with --var.\n\nExit codes: command's exit code; 127 start failure; 2 invalid usage, untrusted repo, missing secret, blocked nested runs, or --strict failure.")
	case "mcp":
		writeMCPSubcommands(w, s)
		writeExamples(w, s, command, examples[command])
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Registered servers live only in your private mcp.json in the withhold config directory.\n\nRun 'withhold mcp <subcommand> --help' for subcommand options.\n\nExit codes: 0 ok (or child's exit code on run; 127 start failure); 1 store or I/O error; 2 invalid usage or blocked by security rules.")
	case "scan":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, fmt.Sprintf("Scans files, directories, stdin, staged Git diffs (--staged), Git history (--git [dir]), or your home directory (--home). Also flags secrets in public client env-var prefixes (public-prefix-secret):\n%s\nWith no arguments in a terminal, scans \".\"; when stdin is piped, reads stdin. Never prints detected values or excerpts. Incomplete-scan errors identify the ignore file or Git revision range without printing raw Git errors or file contents.\n\n--home is strictly read-only: audits shell histories and profiles (respecting XDG, ZDOTDIR, HISTFILE, and Windows PowerShell paths), plaintext dev dotfiles, stale AI backups, user-level AI/MCP configs, and active shell exports; skips symlinks and dedicated credential/auth stores (.ssh, .aws, .kube, .gnupg, and tool login files).\n\nPrecedence: flags > WITHHOLD_* environment variables > config.toml > defaults.\n\nExit codes: 0 clean; 1 findings; 2 invalid usage or config, or incomplete scan.", publicPrefixHelpList()))
	case "hook":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Manages the reversible Git pre-commit hook (runs 'withhold scan --staged'). Existing custom pre-commit hook code is preserved on install and remove. If no withhold block is present, remove reports that it is not installed (exit 0).\n\nExit codes: 0 ok; 1 Git or I/O failure; 2 invalid usage.")
	case "config":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Prints effective user settings (~/.config/withhold/config.toml), a commented starter (--example), or creates a new file without overwriting (--init).\n\nExit codes: 0 ok; 1 write failure; 2 invalid usage or config.")
	case "doctor":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Runs offline health checks on your user config, bundled detectors, saved trust approvals (trust.json), configured store access (unavailable stores warn), MCP registry (mcp.json), and leftover temporary run and proxy directories.\n\nExit codes: 0 all checks pass (including WARN); 1 one or more checks failed; 2 invalid usage.")
	case "version":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Exit codes: 0 ok; 2 invalid usage.")
	case "completion":
		fmt.Fprintln(w)
		writeHelpNotes(w, s, "Exit codes: 0 ok; 1 write failure; 2 invalid usage.")
	}
	return 0
}

func formatUsage(s styler, usage string) string {
	parts := strings.Split(usage, " ")
	splitAt := len(parts)
	for i, p := range parts {
		if strings.HasPrefix(p, "[") || strings.HasPrefix(p, "<") {
			splitAt = i
			break
		}
	}
	cmdPart := strings.Join(parts[:splitAt], " ")
	if splitAt == len(parts) {
		return s.cmd(cmdPart)
	}
	argPart := strings.Join(parts[splitAt:], " ")
	return s.cmd(cmdPart) + " " + s.arg(argPart)
}

func writeMCPSubcommands(w io.Writer, s styler) {
	type subRow struct {
		name string
		args string
		desc string
	}
	rows := []subRow{
		{"rescue", "[file]", "Move plaintext MCP secrets into a store; wrap config entry"},
		{"set", "<server> <VAR_NAME>", "Rotate a stored secret for an MCP server (never CLI args)"},
		{"run", "<server>", "Run a registered MCP server with injected or proxied secrets"},
		{"status", "", "List registered MCP servers without echoing args or env values"},
		{"allow", "<server> <VAR_NAME> <host..>", "Add host or anchored *. wildcard(s) for a server secret"},
		{"remove", "<server>", "Unregister an MCP server, delete secrets, and unwrap its config"},
	}
	colWidth := 0
	for _, r := range rows {
		width := len(r.name)
		if r.args != "" {
			width += 1 + len(r.args)
		}
		if width > colWidth {
			colWidth = width
		}
	}
	fmt.Fprintf(w, "\n%s\n", s.header("Subcommands:"))
	for _, r := range rows {
		plainWidth := len(r.name)
		styled := s.cmd(r.name)
		if r.args != "" {
			plainWidth += 1 + len(r.args)
			styled += " " + s.arg(r.args)
		}
		fmt.Fprintf(w, "  %s  %s\n", padRight(styled, plainWidth, colWidth), r.desc)
	}
}

func writeExamples(w io.Writer, s styler, command, raw string) {
	if raw == "" {
		return
	}
	fmt.Fprintf(w, "\n%s\n", s.header("Examples:"))
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fmt.Fprintf(w, "  %s\n", styleExampleLine(s, command, trimmed))
	}
}

func styleExampleLine(s styler, command, line string) string {
	if !s.color || !strings.HasPrefix(line, "withhold ") {
		return line
	}
	fields := strings.Fields(line)
	prefixCount := 2 // "withhold <cmd>"
	if strings.Contains(command, " ") {
		prefixCount = 3 // "withhold <cmd> <sub>"
	} else if len(fields) >= 3 && (command == "mcp" || command == "hook" || command == "trust") && !strings.HasPrefix(fields[2], "-") {
		prefixCount = 3
	}
	if len(fields) <= prefixCount {
		return s.cmd(line)
	}
	// Preserve exact spacing from line after the prefix tokens.
	pos := 0
	for i := 0; i < prefixCount; i++ {
		idx := strings.Index(line[pos:], fields[i])
		if idx < 0 {
			return line
		}
		pos += idx + len(fields[i])
	}
	return s.cmd(line[:pos]) + line[pos:]
}

const defaultHelpNoteWidth = 80

func helpNoteWidth(w io.Writer) int {
	if f, ok := w.(*os.File); ok && f != nil {
		if cols := inspect.TerminalWidth(f); cols > 0 {
			return cols
		}
	}
	if cols, err := strconv.Atoi(strings.TrimSpace(os.Getenv("COLUMNS"))); err == nil && cols > 0 {
		return cols
	}
	return defaultHelpNoteWidth
}

func wrapHelpLine(line string, width int) []string {
	if len(line) <= width {
		return []string{line}
	}
	content := strings.TrimLeft(line, " \t")
	if content == "" {
		return []string{line}
	}
	indent := line[:len(line)-len(content)]
	if len(indent) >= 10 || strings.Contains(content, "  ") || strings.ContainsRune(content, '\t') {
		return []string{line}
	}
	prefix, continuation := indent, indent
	if strings.HasPrefix(content, "- ") || strings.HasPrefix(content, "* ") {
		prefix += content[:2]
		continuation += "  "
		content = content[2:]
	}
	words := strings.Fields(content)
	if len(words) == 0 {
		return []string{line}
	}
	wrapped := make([]string, 0, 2)
	current := prefix + words[0]
	for _, word := range words[1:] {
		if len(current)+1+len(word) > width {
			wrapped = append(wrapped, current)
			current = continuation + word
			continue
		}
		current += " " + word
	}
	return append(wrapped, current)
}

func writeHelpNotes(w io.Writer, s styler, notes string) {
	deliveryModes := []string{
		"Live (default)",
		"--fake / test",
		"--proxy-only",
		"--no-proxy",
		"--dry-run",
	}
	width := helpNoteWidth(w)
	for _, rawLine := range strings.Split(notes, "\n") {
		for _, line := range wrapHelpLine(rawLine, width) {
			switch {
			case strings.HasPrefix(line, "Exit codes:"):
				fmt.Fprintf(w, "%s%s\n", s.header("Exit codes:"), strings.TrimPrefix(line, "Exit codes:"))
			case line == "How secrets are delivered:" || line == "Without VAR_NAME:" || line == "With VAR_NAME:":
				fmt.Fprintln(w, s.header(line))
			case strings.HasPrefix(line, "Precedence:"):
				fmt.Fprintf(w, "%s%s\n", s.bold("Precedence:"), strings.TrimPrefix(line, "Precedence:"))
			case line == "Run 'withhold mcp <subcommand> --help' for subcommand options.":
				fmt.Fprintf(w, "%s%s%s\n", s.dim("Run '"), s.cmd("withhold mcp <subcommand> --help"), s.dim("' for subcommand options."))
			default:
				styled := false
				if s.color && strings.HasPrefix(line, "  ") {
					rest := line[2:]
					for _, mode := range deliveryModes {
						if strings.HasPrefix(rest, mode) {
							fmt.Fprintf(w, "  %s%s\n", s.cmd(mode), rest[len(mode):])
							styled = true
							break
						}
					}
				}
				if !styled {
					fmt.Fprintln(w, line)
				}
			}
		}
	}
}

var scanTuningFlags = map[string]bool{
	"git-range":           true,
	"max-commits":         true,
	"confidence":          true,
	"exclude":             true,
	"ignore-file":         true,
	"no-default-excludes": true,
	"max-bytes":           true,
	"scan-timeout":        true,
}

var initImportFlags = map[string]bool{
	"profile":      true,
	"all-profiles": true,
	"store":        true,
	"wipe":         true,
}

var initScaffoldFlags = map[string]bool{
	"template":  true,
	"profiles":  true,
	"add":       true,
	"force":     true,
	"no-import": true,
}

var runDebugAuditFlags = map[string]bool{
	"dry-run":     true,
	"json":        true,
	"proxy-trace": true,
	"audit-log":   true,
}

var runAdvancedFlags = map[string]bool{
	"pass-env":  true,
	"strict":    true,
	"no-redact": true,
}

var configOverrideFlags = map[string]bool{
	"dir":    true,
	"config": true,
}

type flagRow struct {
	short string // e.g. "-h, " or ""
	long  string // e.g. "--help"
	val   string // e.g. "NAME" or ""
	desc  string
	def   string // e.g. "(default medium)" or ""
}

type flagGroup struct {
	title string
	rows  []flagRow
}

func makeFlagRow(command string, option *flag.Flag, shortPrefix string) flagRow {
	row := flagRow{
		short: shortPrefix,
		long:  "--" + option.Name,
		desc:  option.Usage,
	}
	if !boolFlag(option) {
		row.val = flagValueName(command, option.Name)
	}
	if option.DefValue != "" && option.DefValue != "false" {
		row.def = "(default " + option.DefValue + ")"
	}
	return row
}

func writeGroupedFlags(w io.Writer, s styler, command string, f *flag.FlagSet) {
	var primary, secondary, tertiary, overrides []*flag.Flag
	hasShortProfile := f != nil && f.Lookup("p") != nil
	hasShortYes := f != nil && f.Lookup("y") != nil
	if f != nil {
		f.VisitAll(func(option *flag.Flag) {
			if len(option.Name) == 1 {
				return
			}
			switch {
			case configOverrideFlags[option.Name]:
				overrides = append(overrides, option)
			case command == "init" && initImportFlags[option.Name]:
				secondary = append(secondary, option)
			case command == "init" && initScaffoldFlags[option.Name]:
				tertiary = append(tertiary, option)
			case command == "scan" && scanTuningFlags[option.Name]:
				secondary = append(secondary, option)
			case command == "run" && runDebugAuditFlags[option.Name]:
				secondary = append(secondary, option)
			case command == "run" && runAdvancedFlags[option.Name]:
				tertiary = append(tertiary, option)
			default:
				primary = append(primary, option)
			}
		})
	}
	sortFlags := func(list []*flag.Flag) {
		sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	}
	sortFlags(primary)
	sortFlags(secondary)
	sortFlags(tertiary)
	sortFlags(overrides)

	shortPrefix := func(option *flag.Flag) string {
		if hasShortProfile && option.Name == "profile" {
			return "-p, "
		}
		if hasShortYes && option.Name == "yes" {
			return "-y, "
		}
		return ""
	}

	firstTitle := "Options:"
	switch command {
	case "run":
		firstTitle = "Profile & delivery:"
	case "init":
		firstTitle = "General:"
	}
	primaryRows := make([]flagRow, 0, len(primary)+1)
	primaryRows = append(primaryRows, flagRow{
		short: "-h, ",
		long:  "--help",
		desc:  "Show help without changing local state",
	})
	for _, option := range primary {
		primaryRows = append(primaryRows, makeFlagRow(command, option, shortPrefix(option)))
	}
	groups := []flagGroup{{title: firstTitle, rows: primaryRows}}
	if len(secondary) > 0 {
		title := "Tuning & exclusions:"
		switch command {
		case "run":
			title = "Debugging & audit:"
		case "init":
			title = "Import .env* files:"
		}
		rows := make([]flagRow, 0, len(secondary))
		for _, option := range secondary {
			rows = append(rows, makeFlagRow(command, option, shortPrefix(option)))
		}
		groups = append(groups, flagGroup{title: title, rows: rows})
	}
	if len(tertiary) > 0 {
		title := "Advanced:"
		if command == "init" {
			title = "Scaffold withhold.toml:"
		}
		rows := make([]flagRow, 0, len(tertiary))
		for _, option := range tertiary {
			rows = append(rows, makeFlagRow(command, option, shortPrefix(option)))
		}
		groups = append(groups, flagGroup{title: title, rows: rows})
	}
	if len(overrides) > 0 {
		rows := make([]flagRow, 0, len(overrides))
		for _, option := range overrides {
			rows = append(rows, makeFlagRow(command, option, ""))
		}
		groups = append(groups, flagGroup{title: "Config overrides:", rows: rows})
	}

	colWidth := 24
	for _, g := range groups {
		for _, r := range g.rows {
			width := 4 + len(r.long)
			if r.val != "" {
				width += 1 + len(r.val)
			}
			if width > colWidth {
				colWidth = width
			}
		}
	}

	for _, g := range groups {
		fmt.Fprintf(w, "\n%s\n", s.header(g.title))
		for _, r := range g.rows {
			plainWidth := 4 + len(r.long)
			var styledLabel string
			if r.short != "" {
				styledLabel = s.cmd(r.short + r.long)
			} else {
				styledLabel = "    " + s.cmd(r.long)
			}
			if r.val != "" {
				plainWidth += 1 + len(r.val)
				styledLabel += " " + s.arg(r.val)
			}
			desc := r.desc
			if r.def != "" {
				desc += " " + s.dim(r.def)
			}
			fmt.Fprintf(w, "  %s  %s\n", padRight(styledLabel, plainWidth, colWidth), desc)
		}
	}
}

func flagValueName(command, name string) string {
	switch name {
	case "dir":
		return "DIR"
	case "config":
		return "PATH"
	case "max-bytes":
		return "SIZE"
	case "scan-timeout":
		return "DURATION"
	case "confidence":
		return "LEVEL"
	case "exclude", "ignore-file", "template":
		return "PATH"
	case "project":
		return "NAME"
	case "type":
		return "TYPE"
	case "profile":
		return "NAME"
	case "store", "from-store":
		return "NAME"
	case "pass-env":
		return "VAR"
	case "var":
		return "VAR_NAME"
	case "audit-log":
		return "PATH"
	case "cmd":
		return "PATH"
	case "git-range":
		return "REV"
	case "max-commits":
		return "N"
	case "from":
		return "PATH"
	case "fingerprint":
		return "SHA256"
	case "profiles":
		return "LIST"
	case "from-file":
		return "PATH"
	case "format":
		return "FORMAT"
	case "server", "name":
		return "NAME"
	case "allow-host":
		if command == "set" {
			return "HOST"
		}
		return "VAR=HOST"
	default:
		return "VALUE"
	}
}

func publicPrefixHelpList() string {
	prefixes := policy.PublicEnvPrefixes()
	parts := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		parts[i] = prefix + "*"
	}
	return wrapCommaList("  ", ".", "  ", parts, 78)
}

// wrapCommaList joins items with commas and wraps them at width columns,
// indenting continuation lines. Only prefix starts the first line; suffix is
// appended directly to the final item.
func wrapCommaList(prefix, suffix, indent string, items []string, width int) string {
	var b strings.Builder
	line := prefix
	count := 0
	for i, item := range items {
		token := item
		if i == len(items)-1 {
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
