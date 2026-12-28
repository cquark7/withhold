package broker

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

func startTestBroker(t *testing.T, opts Options) *Broker {
	t.Helper()
	b, err := Start(opts)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		if err := b.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return b
}

func startSingleSecretTLSBroker(t *testing.T, varName, val string, upstreamTLS *tls.Config) *Broker {
	t.Helper()
	return startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    varName,
			Value:      val,
			AllowHosts: []string{"127.0.0.1"},
		}},
		TempRoot:          t.TempDir(),
		UpstreamTLSConfig: upstreamTLS,
	})
}

func newChildClient(t *testing.T, b *Broker) *http.Client {
	t.Helper()
	pemBytes, err := os.ReadFile(b.CAPath())
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("failed to parse broker CA")
	}
	proxyURL, err := url.Parse(b.ProxyURL())
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: false,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 15 * time.Second}
}

func upstreamTLSConfig(t *testing.T, server *httptest.Server) *tls.Config {
	t.Helper()
	tr, ok := server.Client().Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		t.Fatal("test TLS server has no TLS client config")
	}
	return tr.TLSClientConfig
}

func doOK(t *testing.T, client *http.Client, req *http.Request) {
	t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", resp.StatusCode, body)
	}
}

func signTestSigV4(t *testing.T, req *http.Request, body []byte, akid, secret, service string) {
	t.Helper()
	req.Header.Set("X-Amz-Date", "20261227T010203Z")
	signed := []string{"host", "x-amz-date"}
	for _, header := range []string{"X-Amz-Content-Sha256", "Content-MD5", "X-Amz-Checksum-Crc32"} {
		if req.Header.Get(header) != "" {
			signed = append(signed, strings.ToLower(header))
		}
	}
	sort.Strings(signed)
	req.Host = req.URL.Host
	pair := &sigv4Pair{
		accessKey: &secretEntry{value: akid},
		secretKey: &secretEntry{value: secret},
	}
	if err := resignSigV4(req, body, sigv4Auth{
		accessKeyID:   akid,
		date:          "20261227",
		region:        "us-east-1",
		service:       service,
		signedHeaders: signed,
	}, pair); err != nil {
		t.Fatalf("sign test SigV4 request: %v", err)
	}
}

func rawProxyRequest(t *testing.T, addr, requestText string) (int, http.Header, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if _, err := io.WriteString(conn, requestText); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, resp.Header, string(body)
}

func dialProxyCONNECT(t *testing.T, b *Broker, target string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", b.addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	auth := base64.StdEncoding.EncodeToString([]byte("withhold:" + b.proxyPass))
	request := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, auth)
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT status: %v", err)
	}
	if !strings.Contains(statusLine, " 200 ") {
		t.Fatalf("CONNECT status = %q, want 200", strings.TrimSpace(statusLine))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT headers: %v", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return conn, br
}

func testDecodeBasic(header string) (string, bool) {
	header = strings.TrimSpace(header)
	idx := strings.IndexByte(header, ' ')
	if idx <= 0 || !strings.EqualFold(header[:idx], "basic") {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[idx+1:]))
	if err != nil {
		return "", false
	}
	return string(decoded), true
}

func gzipTestBody(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func zlibTestBody(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("zlib write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close: %v", err)
	}
	return buf.Bytes()
}

type chunkedTestReader struct {
	data []byte
	size int
}

func (r *chunkedTestReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := r.size
	if n > len(p) {
		n = len(p)
	}
	if n > len(r.data) {
		n = len(r.data)
	}
	copy(p, r.data[:n])
	r.data = r.data[n:]
	return n, nil
}

func decodeForbiddenBody(t *testing.T, body []byte) brokerForbiddenBody {
	t.Helper()
	var parsed brokerForbiddenBody
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("403 body is not valid JSON: %v", err)
	}
	return parsed
}

func blockUpstreamDials(t *testing.T, b *Broker) *atomic.Int32 {
	t.Helper()
	var dialed atomic.Int32
	original := b.transport
	b.transport = &http.Transport{
		Proxy:              nil,
		DisableCompression: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed.Add(1)
			return nil, errors.New("unexpected upstream dial")
		},
	}
	t.Cleanup(func() {
		b.transport.CloseIdleConnections()
		b.transport = original
	})
	return &dialed
}

func brotliTestBody(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	if _, err := bw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := bw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zstdTestBody(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatalf("zstd writer: %v", err)
	}
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
