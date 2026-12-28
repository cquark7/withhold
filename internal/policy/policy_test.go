package policy

import "testing"

func TestIsRestrictedEnvVarBlocksCAAndLoaderVars(t *testing.T) {
	t.Parallel()
	restricted := []string{
		"SSL_CERT_FILE",
		"REQUESTS_CA_BUNDLE",
		"CURL_CA_BUNDLE",
		"NODE_EXTRA_CA_CERTS",
		"AWS_CA_BUNDLE",
		"PIP_CERT",
		"npm_config_cafile",
		"NPM_CONFIG_CAFILE",
		"CARGO_HTTP_CAINFO",
		"DENO_CERT",
		"GIT_SSL_CAINFO",
		"WITHHOLD_RESTRICT",
		"LD_PRELOAD",
		"DYLD_INSERT_LIBRARIES",
	}
	for _, key := range restricted {
		if !IsRestrictedEnvVar(key) {
			t.Errorf("IsRestrictedEnvVar(%q) = false, want true", key)
		}
	}
	allowed := []string{
		"OPENAI_API_KEY",
		"DATABASE_URL",
		"AWS_ACCESS_KEY_ID",
		"GOOGLE_APPLICATION_CREDENTIALS",
	}
	for _, key := range allowed {
		if IsRestrictedEnvVar(key) {
			t.Errorf("IsRestrictedEnvVar(%q) = true, want false", key)
		}
	}
}

func TestIsRestrictedEnvVarBlocksCodeExecutionAndTLSVectors(t *testing.T) {
	t.Parallel()
	restricted := []string{
		"WITHHOLD_RESTRICT",
		"DYLD_INSERT_LIBRARIES",
		"LD_PRELOAD",
		"bash_func_foo%%",
		"BASH_FUNC_echo%%",
		"git_config_parameters",
		"GIT_CONFIG_GLOBAL",
		"coreclr_profiler_path",
		"CORECLR_PROFILER_PATH",
		"dotnet_profiler_enable",
		"DOTNET_PROFILER_PATH",
		"sslkeylogfile",
		"SSLKEYLOGFILE",
		"OPENSSL_CONF",
		"OPENSSL_CONF_INCLUDE",
		"OPENSSL_MODULES",
		"GCONV_PATH",
		"GLIBC_TUNABLES",
		"NODE_TLS_REJECT_UNAUTHORIZED",
		"CDPATH",
		"GIT_EXEC_PATH",
		"GIT_ASKPASS",
		"SSH_ASKPASS",
		"SSH_ASKPASS_REQUIRE",
		"NODE_PATH",
		"PYTHONUSERBASE",
		"RUBYLIB",
		"RUBYPATH",
		"PERL5LIB",
		"PERLLIB",
		"JDK_JAVA_OPTIONS",
		"_JAVA_OPTIONS",
		"GRADLE_OPTS",
		"MAVEN_OPTS",
		"DOTNET_STARTUP_HOOKS",
		"CORECLR_ENABLE_PROFILING",
		"DOTNET_ENABLE_PROFILING",
		"GOENV",
		"GOCACHEPROG",
		"RUSTC_WRAPPER",
		"RUSTC_WORKSPACE_WRAPPER",
	}
	for _, key := range restricted {
		if !IsRestrictedEnvVar(key) {
			t.Errorf("IsRestrictedEnvVar(%q) = false, want true", key)
		}
	}
	allowed := []string{
		"ENV",
		"APP_ENV",
		"ENVIRONMENT",
		"DATABASE_URL",
		"CLIENT_ID",
		"NPM_CONFIG_REGISTRY",
		"PIP_INDEX_URL",
		"UV_INDEX_URL",
		"GOPROXY",
		"CARGO_HOME",
		"DENO_DIR",
	}
	for _, key := range allowed {
		if IsRestrictedEnvVar(key) {
			t.Errorf("IsRestrictedEnvVar(%q) = true, want false", key)
		}
	}
}

func TestPublicEnvPrefixesAndIsPublicEnvPrefix(t *testing.T) {
	t.Parallel()
	want := []string{
		"PLASMO_PUBLIC_",
		"NEXT_PUBLIC_",
		"NUXT_PUBLIC_",
		"EXPO_PUBLIC_",
		"REACT_APP_",
		"STORYBOOK_",
		"TAURI_ENV_",
		"GATSBY_",
		"PUBLIC_",
		"VITE_",
		"WXT_",
	}
	got := PublicEnvPrefixes()
	if len(got) != len(want) {
		t.Fatalf("PublicEnvPrefixes() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("PublicEnvPrefixes()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	got[0] = "MUTATED_"
	if PublicEnvPrefixes()[0] != want[0] {
		t.Fatal("PublicEnvPrefixes() returned an alias of internal state")
	}
	for _, prefix := range want {
		if !IsPublicEnvPrefix(prefix + "API_KEY") {
			t.Errorf("IsPublicEnvPrefix(%q) = false, want true", prefix+"API_KEY")
		}
	}
	for _, name := range []string{
		"CLIENT_SECRET",
		"CLIENT_ID",
		"NEXT_PRIVATE_KEY",
		"GATSBYPRIVATE_KEY",
		"VITE",
		"PUBLICITY",
		"",
	} {
		if IsPublicEnvPrefix(name) {
			t.Errorf("IsPublicEnvPrefix(%q) = true, want false", name)
		}
	}
}

func TestPathPolicyUnsafeFailsClosedOnDeepEncoding(t *testing.T) {
	t.Parallel()
	if !PathPolicyUnsafe("/v1/%252525252e%252525252e/admin") {
		t.Fatal("PathPolicyUnsafe accepted 5x-encoded traversal, want true")
	}
	if PathPolicyUnsafe("/v1/messages") {
		t.Fatal("PathPolicyUnsafe rejected clean path")
	}
}

func TestIsLoopbackHost(t *testing.T) {
	t.Parallel()
	loopback := []string{
		"localhost",
		"LocalHost",
		"LOCALHOST",
		"localhost.",
		"LOCALHOST.",
		" app.localhost ",
		"api.localhost",
		"a.b.localhost",
		"api.localhost.",
		"127.0.0.1",
		"127.0.0.2",
		"127.1.2.3",
		"127.255.255.254",
		"127.0.0.1.",
		"::1",
		"[::1]",
		"[::1].",
		"0:0:0:0:0:0:0:1",
		"::1%lo0",
		"::ffff:127.0.0.1",
		"[::ffff:127.0.0.1]",
		"::ffff:7f00:1",
	}
	for _, host := range loopback {
		if !IsLoopbackHost(host) {
			t.Errorf("IsLoopbackHost(%q) = false, want true", host)
		}
	}

	notLoopback := []string{
		"",
		".",
		"[::1",
		"::1]",
		".localhost",
		"notlocalhost",
		"localhost.evil.example",
		"foo.localhost.evil.example",
		"localhost.localdomain",
		"127.0.0.1.example.com",
		"127.0.0.1:8080",
		"127.0.0.256",
		"126.255.255.255",
		"128.0.0.1",
		"10.0.0.1",
		"192.168.1.1",
		"0.0.0.0",
		"::",
		"::2",
		"::ffff:10.0.0.1",
		"fe80::1",
		"2001:db8::1",
		"example.com",
	}
	for _, host := range notLoopback {
		if IsLoopbackHost(host) {
			t.Errorf("IsLoopbackHost(%q) = true, want false", host)
		}
	}
}
