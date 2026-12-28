package broker

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cquark7/withhold/internal/certstore"
	"github.com/cquark7/withhold/internal/localstate"
)

var systemCABundlePaths = []string{
	"/etc/ssl/cert.pem",
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
}

func buildCABundle(certPEM []byte) []byte {
	var parts [][]byte
	seen := make(map[string]bool)
	appendFile := func(p string) bool {
		if p == "" || seen[p] {
			return false
		}
		seen[p] = true
		data, err := os.ReadFile(p)
		if err != nil || len(bytes.TrimSpace(data)) == 0 {
			return false
		}
		parts = append(parts, data)
		return true
	}
	for _, candidate := range systemCABundlePaths {
		if appendFile(candidate) {
			break
		}
	}
	for _, envVar := range []string{
		"SSL_CERT_FILE",
		"REQUESTS_CA_BUNDLE",
		"CURL_CA_BUNDLE",
		"NODE_EXTRA_CA_CERTS",
		"AWS_CA_BUNDLE",
		"PIP_CERT",
		"CARGO_HTTP_CAINFO",
		"npm_config_cafile",
		"NPM_CONFIG_CAFILE",
		"pnpm_config_cafile",
		"PNPM_CONFIG_CAFILE",
		"YARN_HTTPS_CA_FILE_PATH",
		"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
		"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE",
		"COMPOSER_CAFILE",
		"DENO_CERT",
		"GIT_SSL_CAINFO",
	} {
		if envPath := strings.TrimSpace(os.Getenv(envVar)); envPath != "" {
			appendFile(envPath)
		}
	}
	if len(parts) == 0 {
		return certPEM
	}
	total := len(certPEM)
	for _, p := range parts {
		total += len(p) + 1
	}
	out := make([]byte, 0, total)
	for _, p := range parts {
		out = append(out, p...)
		if p[len(p)-1] != '\n' {
			out = append(out, '\n')
		}
	}
	out = append(out, certPEM...)
	return out
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

type startSettings struct {
	maxBody         int64
	upstreamTimeout time.Duration
	approvalTimeout time.Duration
	tempRoot        string
}

func resolveStartSettings(opts Options) (startSettings, error) {
	maxBody := opts.MaxBodyBytes
	switch {
	case maxBody == 0:
		maxBody = defaultMaxBodyBytes
	case maxBody < 0:
		return startSettings{}, errors.New("broker: MaxBodyBytes must not be negative")
	case maxBody > maxMaxBodyBytes:
		maxBody = maxMaxBodyBytes
	}
	timeout := opts.UpstreamTimeout
	if timeout <= 0 {
		timeout = defaultUpstreamTimeout
	}
	approvalTimeout := opts.ApprovalTimeout
	if approvalTimeout <= 0 {
		approvalTimeout = defaultApprovalTimeout
	}
	tempRoot := opts.TempRoot
	if tempRoot == "" {
		tempRoot = os.TempDir()
	}
	return startSettings{
		maxBody:         maxBody,
		upstreamTimeout: timeout,
		approvalTimeout: approvalTimeout,
		tempRoot:        tempRoot,
	}, nil
}

type caFiles struct {
	dir        string
	certPath   string
	bundlePath string
}

func createEphemeralCA(tempRoot string) (*certstore.CA, caFiles, error) {
	ca, certPEM, err := certstore.NewEphemeral()
	if err != nil {
		return nil, caFiles{}, fmt.Errorf("broker: create ephemeral CA: %w", err)
	}
	dir, err := os.MkdirTemp(tempRoot, brokerDirPrefix)
	if err != nil {
		return nil, caFiles{}, fmt.Errorf("broker: create ephemeral CA directory: %w", err)
	}
	keepDir := false
	defer func() {
		if !keepDir {
			_ = os.RemoveAll(dir)
		}
	}()
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, caFiles{}, fmt.Errorf("broker: restrict ephemeral CA directory: %w", err)
	}
	caPath := filepath.Join(dir, caFileName)
	if err := localstate.Write(caPath, certPEM, true); err != nil {
		return nil, caFiles{}, fmt.Errorf("broker: write ephemeral CA certificate: %w", err)
	}
	if err := localstate.Protect(caPath); err != nil {
		return nil, caFiles{}, fmt.Errorf("broker: restrict ephemeral CA certificate: %w", err)
	}
	caBundlePath := filepath.Join(dir, caBundleFileName)
	if err := localstate.Write(caBundlePath, buildCABundle(certPEM), true); err != nil {
		return nil, caFiles{}, fmt.Errorf("broker: write ephemeral CA bundle: %w", err)
	}
	if err := localstate.Protect(caBundlePath); err != nil {
		return nil, caFiles{}, fmt.Errorf("broker: restrict ephemeral CA bundle: %w", err)
	}
	keepDir = true
	return ca, caFiles{dir: dir, certPath: caPath, bundlePath: caBundlePath}, nil
}

func listenLoopback() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("broker: listen on loopback: %w", err)
	}
	return ln, nil
}

func newProxyTransport(opts Options, timeout time.Duration) *http.Transport {
	tlsCfg := opts.UpstreamTLSConfig
	if tlsCfg != nil {
		tlsCfg = tlsCfg.Clone()
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           makeSafeDialContext(dialer, opts.LookupIPAddr),
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
	}
}
