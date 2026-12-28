package detector

import "testing"

func TestDefaultPathFilterUsesBundledDependencyAndGeneratedPathExclusions(t *testing.T) {
	t.Parallel()
	skip, err := DefaultPathFilter()
	if err != nil {
		t.Fatal(err)
	}
	for path, excluded := range map[string]bool{
		"project/packages/app/node_modules/pkg.js": true,
		"project/vendor/github.com/module":         true,
		"project/package-lock.json":                true,
		"project/assets/font.woff2":                true,
		"project/.astro/types.d.ts":                true,
		"project/.mypy_cache/3.12/mod.json":        true,
		"project/.next/static/chunks/main.js":      true,
		"project/.nuxt/nitro.mjs":                  true,
		"project/.parcel-cache/snapshot":           true,
		"project/.svelte-kit/output/client.js":     true,
		"project/.tox/py312/lib/mod.py":            true,
		"project/.turbo/cache/meta.json":           true,
		"project/.venv/lib/python3.12/site.py":     true,
		"project/.vitest/results.json":             true,
		"project/.wrangler/state/v3/kv.sqlite":     true,
		"project/.pytest_cache/v/cache/nodeids":    true,
		"project/.ruff_cache/0.8.0/cache":          true,
		"project/pkg/__pycache__/mod.cpython.pyc":  true,
		"project/packages/web/app.tsbuildinfo":     true,
		"project/out/index.html":                   false,
		"project/src/next/index.ts":                false,
		"project/src/my.next.ts":                   false,
		"project/src/tsbuildinfo.ts":               false,
		"project/.env":                             false,
		"project/.gitignore":                       false,
		"project/src/node_modules_helper.js":       false,
		"project/vendor/custom/config.env":         false,
	} {
		if got := skip(path); got != excluded {
			t.Errorf("skip(%q)=%t, want %t", path, got, excluded)
		}
	}
}
