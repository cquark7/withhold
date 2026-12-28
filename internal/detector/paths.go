package detector

import (
	"errors"
	"strings"
	"sync"

	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/prefilter"
)

var (
	defaultPathFilterOnce sync.Once
	defaultPathFilterFn   func(string) bool
	defaultPathFilterErr  error
)

var defaultExcludedDirs = map[string]bool{
	".astro":        true,
	".mypy_cache":   true,
	".next":         true,
	".nuxt":         true,
	".parcel-cache": true,
	".pytest_cache": true,
	".ruff_cache":   true,
	".svelte-kit":   true,
	".tox":          true,
	".turbo":        true,
	".venv":         true,
	".vitest":       true,
	".wrangler":     true,
	"__pycache__":   true,
}

func isDefaultGeneratedPath(path string) bool {
	if strings.HasSuffix(path, ".tsbuildinfo") {
		return true
	}
	for part := range strings.SplitSeq(path, "/") {
		if defaultExcludedDirs[part] {
			return true
		}
	}
	return false
}

// DefaultPathFilter combines unambiguous tool/cache exclusions with the bundled
// Betterleaks prefilter without building a scanner or reading repository
// configuration. Paths use forward slashes.
func DefaultPathFilter() (func(string) bool, error) {
	defaultPathFilterOnce.Do(func() {
		cfg, err := detectorConfig()
		if err != nil || cfg.PrefilterExpr == "" {
			defaultPathFilterErr = errors.New("cannot load bundled path prefilter")
			return
		}
		skip, err := prefilter.Compile(cfg.PrefilterExpr, prefilter.Options{})
		if err != nil || skip == nil {
			defaultPathFilterErr = errors.New("cannot compile bundled path prefilter")
			return
		}
		defaultPathFilterFn = func(path string) bool {
			return isDefaultGeneratedPath(path) || skip(map[string]string{sources.AttrPath: path})
		}
	})
	return defaultPathFilterFn, defaultPathFilterErr
}
