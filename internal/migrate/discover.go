package migrate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cquark7/withhold/internal/contract"
)

func isFakeProfileInContract(c *contract.Contract, name string) bool {
	if c == nil {
		return name == "test"
	}
	if _, ok := c.Profiles[name]; !ok {
		return false
	}
	eff, err := c.EffectiveProfile(name)
	return err == nil && eff.IsFake()
}

// FilterImportableDotEnvFiles partitions discovered .env* filenames into files
// targeting live profiles and files targeting fake profiles (for example
// .env.test* when the built-in test profile uses fake = true).
func FilterImportableDotEnvFiles(dir string, names []string) (live, skipped []string) {
	if len(names) == 0 {
		return nil, nil
	}
	var existing *contract.Contract
	if c, err := contract.Load(filepath.Join(dir, contract.Filename)); err == nil {
		existing = c
	}
	for _, name := range names {
		if isFakeProfileInContract(existing, inferDotEnvProfile(name)) {
			skipped = append(skipped, name)
			continue
		}
		live = append(live, name)
	}
	return live, skipped
}

// HasMultipleDotEnvProfiles reports whether the given .env* filenames target
// more than one live profile.
func HasMultipleDotEnvProfiles(dir string, names []string) bool {
	live, _ := FilterImportableDotEnvFiles(dir, names)
	seen := ""
	for _, name := range live {
		prof := inferDotEnvProfile(name)
		if seen == "" {
			seen = prof
		} else if prof != seen {
			return true
		}
	}
	return false
}

func formatSkippedFakeDotEnvWarning(profile string, files []string) string {
	if profile == "test" {
		return fmt.Sprintf("skipped %s: built-in test profile uses fake values (fake = true) and never reads stored secrets", strings.Join(files, ", "))
	}
	return fmt.Sprintf("skipped %s: profile %q uses fake values (fake = true) and never reads stored secrets", strings.Join(files, ", "), profile)
}

func discoverSources(absDir string, files, suggestedFlags []string, isFakeProfile func(string) bool) ([]sourceFile, []string, bool, error) {
	sources := make([]sourceFile, 0)
	if len(files) == 0 {
		names, err := contract.FindStrayDotEnvFiles(absDir)
		if err != nil {
			return nil, nil, false, err
		}
		if len(names) == 0 {
			return sources, nil, false, nil
		}
		liveNames := make([]string, 0, len(names))
		skippedByProfile := make(map[string][]string)
		for _, name := range names {
			prof := inferDotEnvProfile(name)
			if isFakeProfile != nil && isFakeProfile(prof) {
				skippedByProfile[prof] = append(skippedByProfile[prof], name)
				continue
			}
			liveNames = append(liveNames, name)
		}
		skippedProfiles := make([]string, 0, len(skippedByProfile))
		for prof := range skippedByProfile {
			skippedProfiles = append(skippedProfiles, prof)
		}
		sort.Strings(skippedProfiles)
		skippedWarnings := make([]string, 0, len(skippedProfiles))
		for _, prof := range skippedProfiles {
			skipped := append([]string(nil), skippedByProfile[prof]...)
			sort.Strings(skipped)
			skippedWarnings = append(skippedWarnings, formatSkippedFakeDotEnvWarning(prof, skipped))
		}
		if len(liveNames) == 0 {
			return sources, skippedWarnings, true, nil
		}
		if err := checkConflictingDotEnvEnvs(liveNames, suggestedFlags); err != nil {
			return nil, skippedWarnings, true, err
		}
		for _, name := range liveNames {
			sources = append(sources, sourceFile{
				path: filepath.Join(absDir, name),
				name: name,
				base: name,
			})
		}
		return sources, skippedWarnings, true, nil
	}
	seen := make(map[string]bool)
	for _, file := range files {
		if strings.TrimSpace(file) == "" {
			return nil, nil, false, errors.New("init: source file path must not be empty")
		}
		path := file
		if !filepath.IsAbs(path) {
			path = filepath.Join(absDir, path)
		}
		path = filepath.Clean(path)
		if seen[path] {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, nil, false, fmt.Errorf("init: source file %q does not exist", file)
			}
			return nil, nil, false, fmt.Errorf("init: cannot inspect source file %q: %w", file, err)
		}
		if !info.Mode().IsRegular() {
			return nil, nil, false, fmt.Errorf("init: source file %q is not a regular file", file)
		}
		if ext := unsupportedMigrateExtension(path); ext != "" {
			return nil, nil, false, newUsageError(fmt.Sprintf("init: unsupported source file %q (%s is not a dotenv or shell export file); 'withhold init' only imports KEY=VALUE .env* or shell export files (for individual keys or files, use 'withhold set <VAR_NAME> --add' or '--type file --from-file')", displayPath(absDir, path), ext))
		}
		seen[path] = true
		sources = append(sources, sourceFile{
			path: path,
			name: displayPath(absDir, path),
			base: filepath.Base(path),
		})
	}
	return sources, nil, len(sources) > 0, nil
}

func displayPath(absDir, path string) string {
	rel, err := filepath.Rel(absDir, path)
	if err != nil || rel == "" || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return path
	}
	return rel
}

func inferDotEnvProfile(base string) string {
	lower := strings.ToLower(strings.TrimSpace(base))
	switch lower {
	case ".env", ".env.local", ".env.dev", ".env.development", ".env.dev.local", ".env.development.local":
		return "dev"
	case ".env.test", ".env.test.local", ".env.testing", ".env.testing.local":
		return "test"
	case ".env.staging", ".env.stage", ".env.staging.local", ".env.stage.local":
		return "staging"
	case ".env.prod", ".env.production", ".env.prod.local", ".env.production.local":
		return "prod"
	}
	trimmed := strings.TrimPrefix(lower, ".env.")
	trimmed = strings.TrimSuffix(trimmed, ".local")
	if trimmed == "" || !profilePattern.MatchString(trimmed) {
		return "dev"
	}
	return trimmed
}

func (o Options) conflictFlags() []string {
	if len(o.SuggestedFlags) > 0 {
		return o.SuggestedFlags
	}
	flags := make([]string, 0, 5)
	if o.Project != "" {
		flags = append(flags, "--project", o.Project)
	}
	if o.DryRun {
		flags = append(flags, "--dry-run")
	}
	if o.Wipe {
		flags = append(flags, "--wipe")
	}
	if o.SkipHook {
		flags = append(flags, "--no-hook")
	}
	return flags
}

func formatCommandToken(tok string) string {
	if tok == "" {
		return `""`
	}
	for _, r := range tok {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' || r == '/' || r == ':' || r == '@' || r == '=' || r == '+' {
			continue
		}
		return fmt.Sprintf("%q", tok)
	}
	return tok
}

func checkConflictingDotEnvEnvs(names, suggestedFlags []string) error {
	if len(names) <= 1 {
		return nil
	}
	byProfile := make(map[string][]string)
	for _, name := range names {
		profile := inferDotEnvProfile(name)
		byProfile[profile] = append(byProfile[profile], name)
	}
	if len(byProfile) <= 1 {
		return nil
	}
	profiles := make([]string, 0, len(byProfile))
	for profile := range byProfile {
		profiles = append(profiles, profile)
	}
	sort.Strings(profiles)
	prefix := "withhold init"
	if len(suggestedFlags) > 0 {
		formatted := make([]string, 0, len(suggestedFlags))
		for _, tok := range suggestedFlags {
			formatted = append(formatted, formatCommandToken(tok))
		}
		prefix += " " + strings.Join(formatted, " ")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "init: multiple environment dotenv files found (%s); rerun with --all-profiles or import each profile explicitly:", strings.Join(names, ", "))
	fmt.Fprintf(&b, "\n  %s --all-profiles", prefix)
	for _, profile := range profiles {
		fmt.Fprintf(&b, "\n  %s --profile %s %s", prefix, profile, strings.Join(byProfile[profile], " "))
	}
	return newUsageError(b.String())
}

func findSubdirDotEnvFiles(root string, maxDepth int) []string {
	found := make([]string, 0)
	var walk func(dir, rel string, depth int)
	walk = func(dir, rel string, depth int) {
		if depth > maxDepth || len(found) >= 20 {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			childRel := name
			if rel != "" {
				childRel = rel + "/" + name
			}
			if entry.IsDir() {
				switch name {
				case ".git", "node_modules", ".venv", "venv", "vendor", "dist", "build", ".next", ".nuxt", ".turbo", "__pycache__":
					continue
				}
				if strings.HasPrefix(name, ".") {
					continue
				}
				walk(filepath.Join(dir, name), childRel, depth+1)
				continue
			}
			if depth > 0 && contract.IsDotEnvFileName(name) && !contract.IsTemplateDotEnvName(name) && entry.Type().IsRegular() {
				found = append(found, childRel)
			}
		}
	}
	walk(root, "", 0)
	sort.Strings(found)
	return found
}

func unsupportedMigrateExtension(path string) string {
	ext := strings.ToLower(filepath.Ext(filepath.Base(path)))
	switch ext {
	case ".yaml", ".yml", ".json", ".toml", ".xml":
		return ext
	default:
		return ""
	}
}
