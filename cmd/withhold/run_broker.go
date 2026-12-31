package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cquark7/withhold/internal/broker"
)

func reportBrokerFailureHints(w io.Writer, b *broker.Broker, exitCode int, runErr error, strictEgress, proxyTrace bool) {
	if b == nil || exitCode == 0 {
		return
	}
	_ = b.Close()
	stats := b.Stats()
	ordinaryFailure := runErr == nil && exitCode > 0 && exitCode < 126
	// Handshake errors are observed asynchronously by the proxy goroutine, so a
	// fast child exit can shut the broker down before the counter updates. A
	// CONNECT tunnel with no request and no blocked event means the child never
	// completed the tunnel handshake.
	tunnelHandshakeFailed := ordinaryFailure && stats.TotalRequests == 0 && stats.TotalConnects > 0 && stats.Blocked == 0
	if stats.TLSHandshakeErrors > 0 || tunnelHandshakeFailed {
		if strictEgress {
			fmt.Fprintln(w, "withhold: local proxy TLS handshake failed (child may pin certificates or ignore CA env vars); strict_egress profiles reject --no-proxy")
		} else {
			fmt.Fprintln(w, "withhold: local proxy TLS handshake failed (child may pin certificates or ignore CA env vars); try --no-proxy if expected")
		}
		return
	}
	if proxyTrace && ordinaryFailure && stats.TotalRequests == 0 && stats.TotalConnects == 0 && b.HasProxiedSecrets() {
		if strictEgress {
			fmt.Fprintln(w, "withhold: note: 0 requests reached the local proxy during this failed run — if this was an auth error (401/403), your runtime may ignore HTTPS_PROXY (strict_egress profiles reject --no-proxy)")
		} else {
			fmt.Fprintln(w, "withhold: note: 0 requests reached the local proxy during this failed run — if this was an auth error (401/403), your runtime may ignore HTTPS_PROXY (try --no-proxy)")
		}
	}
}

func noProxyAdvice(strictEgress bool) string {
	if strictEgress {
		return "use a profile without strict_egress to run with --no-proxy"
	}
	return "run with --no-proxy"
}

func openRunAuditLog(path string, diagnostics io.Writer) (*broker.AuditLog, int) {
	if path == "" {
		return nil, 0
	}
	auditLog, err := broker.OpenAuditLog(path)
	if err != nil {
		fmt.Fprintf(diagnostics, "withhold: cannot open audit log: %v\n", err)
		return nil, 1
	}
	return auditLog, 0
}

func closeRunAuditLog(auditLog *broker.AuditLog, diagnostics io.Writer) bool {
	if auditLog == nil {
		return false
	}
	if err := auditLog.Close(); err != nil {
		fmt.Fprintf(diagnostics, "withhold: cannot close audit log: %v\n", err)
		return true
	}
	return false
}

func formatBrokerMethodPath(method, reqPath string) string {
	if method == "CONNECT" && (reqPath == "" || reqPath == "/") {
		return "CONNECT"
	}
	return method + " " + reqPath
}

func formatBrokerHostPath(method, host, reqPath string) string {
	if method == "CONNECT" && (reqPath == "" || reqPath == "/") {
		return host
	}
	return host + reqPath
}

func brokerAuditHandler(auditLog *broker.AuditLog, diagnostics io.Writer, strictEgress bool) func(broker.Event) {
	var mu sync.Mutex
	return func(ev broker.Event) {
		if auditLog != nil {
			auditLog.Record(ev)
		}
		var message string
		methodPath := formatBrokerMethodPath(ev.Method, ev.Path)
		switch ev.Action {
		case "blocked_exfiltration":
			if strings.Contains(ev.Reason, "cleartext") {
				message = fmt.Sprintf("withhold: proxy blocked placeholder for %s over cleartext HTTP to %s (%s) — use https:// instead\n", ev.VarName, ev.Host, methodPath)
			} else {
				message = fmt.Sprintf("withhold: proxy blocked placeholder for %s to unapproved host %s (%s) — add %q to allow_hosts if expected\n", ev.VarName, ev.Host, methodPath, ev.Host)
			}
		case "blocked_policy":
			switch {
			case strings.Contains(ev.Reason, "streaming AWS SigV4"):
				message = fmt.Sprintf("withhold: proxy rejected streaming AWS SigV4 chunked payload for %s to %s (%s) — set AWS_REQUEST_CHECKSUM_CALCULATION=when_required, disable chunked signing, or %s\n", ev.VarName, ev.Host, methodPath, noProxyAdvice(strictEgress))
			case strings.Contains(ev.Reason, "AWS SigV4"):
				message = fmt.Sprintf("withhold: proxy rejected %s for %s to %s (%s) — use standard buffered AWS SigV4 or %s\n", ev.Reason, ev.VarName, ev.Host, methodPath, noProxyAdvice(strictEgress))
			default:
				message = fmt.Sprintf("withhold: proxy blocked placeholder for %s by method/path policy (%s on %s) — adjust allow_methods or allow_paths if expected\n", ev.VarName, methodPath, ev.Host)
			}
		case "blocked_egress":
			if strings.Contains(ev.Reason, "strict_egress") {
				message = fmt.Sprintf("withhold: proxy blocked egress to %s (%s) — outside strict_egress allowlist (add %q to allow_egress if expected)\n", ev.Host, methodPath, ev.Host)
			} else if ev.Reason != "" {
				message = fmt.Sprintf("withhold: proxy blocked egress to %s (%s) — %s (unconditionally blocked by SSRF/IMDS protection)\n", ev.Host, methodPath, ev.Reason)
			} else {
				message = fmt.Sprintf("withhold: proxy blocked egress to %s (%s) — blocked by strict_egress or SSRF/IMDS protection\n", ev.Host, methodPath)
			}
		case "approval_denied":
			message = fmt.Sprintf("withhold: proxy denied %s %s for %s (approval denied, timed out, or non-interactive)\n", ev.Method, formatBrokerHostPath(ev.Method, ev.Host, ev.Path), ev.VarName)
		default:
			return
		}
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(diagnostics, message)
	}
}

func brokerTraceHandler(diagnostics io.Writer) func(broker.TraceEvent) {
	var mu sync.Mutex
	return func(ev broker.TraceEvent) {
		target := formatBrokerHostPath(ev.Method, ev.Host, ev.Path)
		var line string
		switch {
		case ev.Blocked != "" && ev.VarName != "":
			line = fmt.Sprintf("[proxy] %s %s -> %d (%s: %s)\n", ev.Method, target, ev.Status, ev.Blocked, ev.VarName)
		case ev.Blocked != "":
			line = fmt.Sprintf("[proxy] %s %s -> %d (%s)\n", ev.Method, target, ev.Status, ev.Blocked)
		case len(ev.Injected) > 0:
			line = fmt.Sprintf("[proxy] %s %s -> %d (injected: %s)\n", ev.Method, target, ev.Status, strings.Join(ev.Injected, ", "))
		default:
			line = fmt.Sprintf("[proxy] %s %s -> %d\n", ev.Method, target, ev.Status)
		}
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(diagnostics, line)
	}
}

func brokerSecretsNeedApproval(secrets []broker.Secret) bool {
	for _, secret := range secrets {
		if secret.Approve || len(secret.ApproveMethods) > 0 {
			return true
		}
	}
	return false
}

func startRunBroker(needBroker, noProxy bool, auditLogPath string, proxyTrace bool, secrets []broker.Secret, strictEgress bool, allowEgress []string, diag io.Writer, getenv func(string) string, vars map[string]string) (*broker.Broker, *broker.AuditLog, int) {
	if noProxy {
		return nil, nil, 0
	}
	if !needBroker && proxyTrace {
		fmt.Fprintln(diag, "withhold: note: local proxy did not start because no secrets in this run declare allow_hosts (and strict_egress is off); --proxy-trace will emit no events")
	}
	if !needBroker && auditLogPath == "" {
		return nil, nil, 0
	}
	auditLog, code := openRunAuditLog(auditLogPath, diag)
	if code != 0 {
		return nil, nil, code
	}
	if !needBroker {
		return nil, auditLog, 0
	}
	upstreamTLSConfig, err := brokerUpstreamTLSConfig(getenv)
	if err != nil {
		writeError(diag, err)
		closeRunAuditLog(auditLog, diag)
		return nil, nil, 2
	}
	brokerOptions := broker.Options{
		Secrets:           secrets,
		Audit:             brokerAuditHandler(auditLog, diag, strictEgress),
		UpstreamTLSConfig: upstreamTLSConfig,
		StrictEgress:      strictEgress,
		AllowEgress:       allowEgress,
	}
	if brokerSecretsNeedApproval(secrets) {
		brokerOptions.ApproveFunc = runBrokerApprover
	}
	if proxyTrace {
		brokerOptions.OnRequest = brokerTraceHandler(diag)
	}
	b, err := broker.Start(brokerOptions)
	if err != nil {
		writeError(diag, err)
		closeRunAuditLog(auditLog, diag)
		return nil, nil, 2
	}
	for k, v := range b.ChildEnv() {
		vars[k] = v
	}
	return b, auditLog, 0
}

func promptBrokerApproval(ctx context.Context, req broker.ApprovalRequest) (broker.ApprovalDecision, error) {
	tty, err := openApprovalTTY()
	if err != nil {
		return broker.ApprovalDeny, err
	}
	defer func() { _ = tty.Close() }()

	prompt := fmt.Sprintf("\r\nwithhold: allow %s %s%s (%s)? [y]es / [s]ession (all %s %s) / [n]o: ", req.Method, req.Host, req.Path, req.VarName, req.Method, req.Host)
	if _, err := io.WriteString(tty.out, prompt); err != nil {
		return broker.ApprovalDeny, err
	}

	type readResult struct {
		line string
		err  error
	}
	resultCh := make(chan readResult, 1)
	go func() {
		line, readErr := readLineUnbuffered(tty.in)
		resultCh <- readResult{line: line, err: readErr}
	}()

	var res readResult
	select {
	case res = <-resultCh:
	case <-ctx.Done():
		_ = tty.Close()
		select {
		case <-resultCh:
		case <-time.After(100 * time.Millisecond):
		}
		return broker.ApprovalDeny, ctx.Err()
	}
	if res.err != nil {
		if errors.Is(res.err, io.EOF) {
			return broker.ApprovalDeny, nil
		}
		return broker.ApprovalDeny, res.err
	}
	switch strings.ToLower(strings.TrimSpace(res.line)) {
	case "y", "yes":
		return broker.ApprovalAllowOnce, nil
	case "s", "session":
		return broker.ApprovalAllowSession, nil
	default:
		return broker.ApprovalDeny, nil
	}
}

func brokerUpstreamTLSConfig(getenv func(string) string) (*tls.Config, error) {
	if getenv == nil {
		return nil, nil
	}
	caFile := strings.TrimSpace(getenv("SSL_CERT_FILE"))
	if caFile == "" {
		return nil, nil
	}
	pemData, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("proxy: cannot read SSL_CERT_FILE %q: %w", caFile, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, fmt.Errorf("proxy: SSL_CERT_FILE %q contains no valid PEM certificates", caFile)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, nil
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (lw *lockedWriter) Write(p []byte) (int, error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.w.Write(p)
}
