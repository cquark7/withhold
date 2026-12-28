package config

// Example returns a commented starter config.toml that loads and validates.
func Example() []byte {
	return []byte(`# withhold configuration. Save as config.toml and uncomment settings to override defaults.
schema = 1

[scan]
# Minimum offline secret confidence: any, off (no minimum), low, medium, or high.
# confidence = "medium"
# Maximum bytes scanned per input, in bytes or with a k/m/g suffix (at most 128m).
# max_bytes = "32m"
# Scan deadline as a positive Go duration.
# timeout = "10s"
# Literal paths or directory subtrees excluded from filesystem scans (not globs).
# exclude = []

[stores]
# Secret storage backend: keychain, vault, 1password, or openbao.
# default = "keychain"

# Optional non-secret per-store routing settings (env vars override these; never put tokens or passphrases here).
# [stores.1password]
# vault = "withhold"
# account = ""
# bin = "op"
#
# [stores.openbao]
# addr = "https://bao.example.com"
# mount = "secret"
# prefix = "withhold"
# namespace = ""

[run]
# Workstation-specific non-secret parent env vars to pass through into 'withhold run'.
# Never read from repositories; use for tools like ANDROID_HOME or CUDA_VISIBLE_DEVICES.
# pass_env = []
# Opt-in stricter guard: require an interactive TTY whenever any live secret uses injected delivery, or with --no-redact (config.toml only; no env override).
# require_tty_for_injected = false

# User-owned shared secret proxy rules (keys are uppercase environment variable names).
# Secrets with allow_hosts are proxied automatically; secrets without allow_hosts are injected.
# [shared.OPENAI_API_KEY]
# allow_hosts = ["api.openai.com"]
# allow_methods = ["GET", "POST"]
# allow_paths = ["/v1/*"]
# Optional shaped proxy placeholder template (one '*' with prefix/suffix).
# placeholder = "sk-*"
# Optional interactive approval policy for risky HTTP methods.
# approve = true
# approve_methods = ["POST", "DELETE"]
`)
}
