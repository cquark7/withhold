package broker

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cquark7/withhold/internal/policy"
)

func (b *Broker) handleServeHTTP(w http.ResponseWriter, req *http.Request) {
	if !b.beginHandler() {
		http.Error(w, "broker closed", http.StatusServiceUnavailable)
		return
	}
	defer b.handlers.Done()

	if !b.checkProxyAuth(req.Header.Get("Proxy-Authorization")) {
		writeProxyAuthRequired(w)
		return
	}
	if req.Method == http.MethodConnect {
		b.handleConnect(w, req)
		return
	}

	scheme := req.URL.Scheme
	if scheme == "" {
		scheme = "http"
	}
	if scheme != "http" && scheme != "https" {
		writeJSONToWriter(w, http.StatusBadRequest, "{\"error\":\"withhold_broker_bad_scheme\"}\n")
		return
	}
	targetHostPort := req.URL.Host
	if targetHostPort == "" {
		targetHostPort = req.Host
	}
	if targetHostPort == "" {
		writeJSONToWriter(w, http.StatusBadRequest, "{\"error\":\"withhold_broker_bad_target\"}\n")
		return
	}
	if req.URL.Host != "" && req.Host != "" && !authorityMatches(scheme, req.URL.Host, req.Host) {
		writeJSONToWriter(w, http.StatusBadRequest, "{\"error\":\"withhold_broker_host_mismatch\"}\n")
		return
	}
	resp := b.serveRequest(req, scheme, targetHostPort)
	writeResponseToWriter(w, resp)
}

func (b *Broker) handleConnect(w http.ResponseWriter, req *http.Request) {
	b.statsMu.Lock()
	b.stats.TotalConnects++
	b.statsMu.Unlock()

	connectHostPort := req.Host
	if connectHostPort == "" && req.URL != nil {
		connectHostPort = req.URL.Host
	}
	if connectHostPort == "" {
		writeJSONToWriter(w, http.StatusBadRequest, "{\"error\":\"withhold_broker_bad_target\"}\n")
		return
	}
	host := normalizeTargetHost(connectHostPort)
	if host == "" {
		writeJSONToWriter(w, http.StatusBadRequest, "{\"error\":\"withhold_broker_bad_target\"}\n")
		return
	}
	if reason, blocked := checkBlockedLiteralTarget(host); blocked {
		writeResponseToWriter(w, b.denyEgress(host, http.MethodConnect, "/", reason, false, nil))
		return
	}
	if !b.allowsEgress(host) {
		const reason = "host is outside profile strict_egress allowlist"
		writeResponseToWriter(w, b.denyEgress(host, http.MethodConnect, "/", reason, true, nil))
		return
	}
	leaf, err := b.ca.Leaf(host)
	if err != nil {
		writeJSONToWriter(w, http.StatusBadGateway, "{\"error\":\"withhold_broker_certificate_error\"}\n")
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		writeJSONToWriter(w, http.StatusInternalServerError, "{\"error\":\"withhold_broker_hijack_unsupported\"}\n")
		return
	}
	rawConn, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	connCtx, cancel := context.WithCancel(b.runCtx)
	if !b.registerTunnel(rawConn, cancel) {
		cancel()
		_ = rawConn.Close()
		return
	}
	defer func() {
		cancel()
		b.unregisterTunnel(rawConn)
		_ = rawConn.Close()
	}()
	if _, err := rawConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	var baseConn net.Conn = rawConn
	if rw != nil && rw.Reader != nil && rw.Reader.Buffered() > 0 {
		baseConn = &bufferedConn{Conn: rawConn, r: rw.Reader}
	}

	// Plain HTTP over CONNECT is only permitted for loopback targets (for
	// example Node's undici wrapping loopback http:// requests in CONNECT).
	// Non-loopback targets remain strictly TLS-only.
	if policy.IsLoopbackHost(host) {
		reader := bufio.NewReader(baseConn)
		_ = baseConn.SetReadDeadline(time.Now().Add(15 * time.Second))
		first, peekErr := reader.Peek(1)
		_ = baseConn.SetReadDeadline(time.Time{})
		if peekErr != nil {
			return
		}
		if first[0] != 0x16 {
			b.serveTunnelRequests(baseConn, reader, connCtx, "http", host, connectHostPort)
			return
		}
		baseConn = &bufferedConn{Conn: baseConn, r: reader}
	}

	tlsConn := tls.Server(baseConn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	hsCtx, hsCancel := context.WithTimeout(connCtx, 15*time.Second)
	err = tlsConn.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		b.recordTLSHandshakeError(connCtx, err)
		return
	}
	b.serveTunnelRequests(tlsConn, bufio.NewReader(tlsConn), connCtx, "https", host, connectHostPort)
}

func (b *Broker) recordTLSHandshakeError(connCtx context.Context, err error) {
	if err == nil || connCtx.Err() != nil || errors.Is(err, context.Canceled) {
		return
	}
	b.statsMu.Lock()
	b.stats.TLSHandshakeErrors++
	b.statsMu.Unlock()
}

func (b *Broker) serveTunnelRequests(conn net.Conn, reader *bufio.Reader, connCtx context.Context, scheme, host, connectHostPort string) {
	for {
		r, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		closeAfter := requestWantsClose(r)
		r = r.WithContext(connCtx)
		if r.ProtoAtLeast(1, 1) && strings.EqualFold(strings.TrimSpace(r.Header.Get("Expect")), "100-continue") && r.Body != nil && r.Body != http.NoBody {
			r.Body = &expectContinueBody{ReadCloser: r.Body, w: conn}
		}

		targetHostPort := connectHostPort
		if r.Host != "" && !authorityMatches(scheme, connectHostPort, r.Host) {
			resp := newJSONResponse(http.StatusMisdirectedRequest, "{\"error\":\"withhold_broker_host_mismatch\"}\n")
			resp.Request = r
			resp.Close = true
			_ = resp.Write(conn)
			return
		}
		if r.URL != nil && r.URL.Host != "" && !authorityMatches(scheme, connectHostPort, r.URL.Host) {
			resp := newJSONResponse(http.StatusMisdirectedRequest, "{\"error\":\"withhold_broker_host_mismatch\"}\n")
			resp.Request = r
			resp.Close = true
			_ = resp.Write(conn)
			return
		}

		resp := b.serveRequest(r, scheme, targetHostPort)
		resp.Request = r
		resp.Close = closeAfter || resp.Close
		if resp.ProtoMajor == 0 {
			resp.Proto = "HTTP/1.1"
			resp.ProtoMajor = 1
			resp.ProtoMinor = 1
		}
		writeErr := resp.Write(conn)
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		if writeErr != nil || resp.Close {
			return
		}
	}
}

type expectContinueBody struct {
	io.ReadCloser
	w    io.Writer
	sent bool
}

func (e *expectContinueBody) Read(p []byte) (int, error) {
	if !e.sent {
		e.sent = true
		if _, err := io.WriteString(e.w, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return 0, err
		}
	}
	return e.ReadCloser.Read(p)
}

func (b *Broker) checkProxyAuth(header string) bool {
	if header == "" || b.proxyPass == "" {
		return false
	}
	idx := strings.IndexByte(header, ' ')
	if idx <= 0 {
		return false
	}
	if !strings.EqualFold(header[:idx], "basic") {
		return false
	}
	raw := strings.TrimSpace(header[idx+1:])
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return false
	}
	expected := []byte("withhold:" + b.proxyPass)
	if len(decoded) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare(decoded, expected) == 1
}

func (b *Broker) registerTunnel(conn net.Conn, cancel context.CancelFunc) bool {
	b.tunnelsMu.Lock()
	if b.tunnelsClosed {
		b.tunnelsMu.Unlock()
		return false
	}
	b.tunnels[conn] = cancel
	b.tunnelsMu.Unlock()
	return true
}

func (b *Broker) unregisterTunnel(conn net.Conn) {
	b.tunnelsMu.Lock()
	delete(b.tunnels, conn)
	b.tunnelsMu.Unlock()
}

func (b *Broker) closeTunnels() {
	b.tunnelsMu.Lock()
	b.tunnelsClosed = true
	conns := make(map[net.Conn]context.CancelFunc, len(b.tunnels))
	for conn, cancel := range b.tunnels {
		conns[conn] = cancel
	}
	b.tunnelsMu.Unlock()
	for conn, cancel := range conns {
		if cancel != nil {
			cancel()
		}
		_ = conn.Close()
	}
}

func writeProxyAuthRequired(w http.ResponseWriter) {
	const body = "{\"error\":\"withhold_broker_proxy_auth_required\"}\n"
	w.Header().Set("Proxy-Authenticate", `Basic realm="withhold-broker"`)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusProxyAuthRequired)
	_, _ = io.WriteString(w, body)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
