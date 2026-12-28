package broker

// ChildEnv returns the environment variables that overlay a child process so
// it routes through the broker, trusts only the ephemeral CA and system roots,
// and sees only opaque placeholders for brokered secrets.
func (b *Broker) ChildEnv() map[string]string {
	proxyURL := b.ProxyURL()
	caPath := b.CAPath()
	bundlePath := b.CABundlePath()
	env := map[string]string{
		"HTTP_PROXY":                         proxyURL,
		"HTTPS_PROXY":                        proxyURL,
		"http_proxy":                         proxyURL,
		"https_proxy":                        proxyURL,
		"NO_PROXY":                           "",
		"no_proxy":                           "",
		"NODE_USE_ENV_PROXY":                 "1",
		"NODE_EXTRA_CA_CERTS":                caPath,
		"SSL_CERT_FILE":                      bundlePath,
		"REQUESTS_CA_BUNDLE":                 bundlePath,
		"CURL_CA_BUNDLE":                     bundlePath,
		"AWS_CA_BUNDLE":                      bundlePath,
		"PIP_CERT":                           bundlePath,
		"CARGO_HTTP_CAINFO":                  bundlePath,
		"npm_config_cafile":                  bundlePath,
		"pnpm_config_cafile":                 bundlePath,
		"YARN_HTTPS_CA_FILE_PATH":            bundlePath,
		"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH":   bundlePath,
		"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE": bundlePath,
		"COMPOSER_CAFILE":                    bundlePath,
		"DENO_CERT":                          bundlePath,
		"GIT_SSL_CAINFO":                     bundlePath,
	}
	st := b.currentState()
	if st != nil {
		if len(st.sigv4Pairs) > 0 {
			env["AWS_EC2_METADATA_DISABLED"] = "true"
		}
		for name, entry := range st.byVar {
			env[name] = entry.placeholder
		}
	}
	return env
}
