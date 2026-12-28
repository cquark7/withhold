// Package broker implements an ephemeral, child-scoped loopback HTTP/HTTPS
// credential-injecting proxy. The child process only sees opaque placeholders
// and an ephemeral run CA; real secrets are injected only for approved hosts,
// exfiltration attempts are blocked and audited, and nothing touches any OS
// trust store.
//
// Security invariants:
//   - Errors, HTTP 403/400 bodies, audit logs, and trace events are value-free:
//     secret values never appear in responses, logs, or errors.
//   - Anonymous [WITHHELD] response redaction prevents variable-name oracles:
//     scrubbed responses never reveal which secret variable matched.
//   - The per-run ECDSA P-256 CA and its private key live only in memory; only
//     public certificate PEMs are written to a 0700 temporary directory that is
//     removed on Close.
//   - Credential placeholders are never swapped over cleartext HTTP to
//     non-loopback hosts; requests fail closed with a value-free 403 before
//     dialing upstream.
//   - The always-on IMDS/SSRF/loopback-rebind dial guard validates resolved IP
//     addresses and dials validated IPs directly regardless of egress policy.
package broker

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cquark7/withhold/internal/certstore"
)

const (
	defaultMaxBodyBytes    int64 = 10 << 20
	maxMaxBodyBytes        int64 = 32 << 20
	defaultUpstreamTimeout       = 60 * time.Second
	brokerDirPrefix              = "withhold-broker-"
	// TempDirPrefix identifies ephemeral broker CA directories under the OS temp dir.
	TempDirPrefix           = brokerDirPrefix
	caFileName              = "broker-ca.pem"
	caBundleFileName        = "broker-ca-bundle.pem"
	placeholderPrefix       = "wh_tok_"
	redactedMarker          = "[WITHHELD]"
	defaultApprovalTimeout  = 45 * time.Second
	jwtDummyHeader          = "eyJhbGciOiJub25lIn0"
	jwtDummyPayload         = "eyJpc3MiOiJ3aXRob2xkIn0"
	requestBodyTooLargeBody = "{\"error\":\"withhold_broker_body_too_large\",\"message\":\"request body exceeds broker inspection limit\"}\n"
	unsupportedEncodingBody = "{\"error\":\"withhold_broker_unsupported_encoding\",\"message\":\"unsupported or invalid content encoding\"}\n"
	upstreamErrorBody       = "{\"error\":\"withhold_broker_upstream_error\",\"message\":\"upstream request failed\"}\n"
	maxRetainedEvents       = 1000
	streamScrubChunkSize    = 32 << 10
)

// noProxyAdvice returns a value-free hint for unsupported proxy cases. Profiles
// with strict_egress reject --no-proxy, so suggest a compatible profile there.
func (b *Broker) noProxyAdvice() string {
	if b != nil && b.strictEgress {
		return "use a profile without strict_egress to run with --no-proxy"
	}
	return "run with --no-proxy"
}

// Secret describes a single credential to broker.
type Secret struct {
	VarName        string
	Value          string
	AllowHosts     []string
	AllowMethods   []string
	AllowPaths     []string
	Placeholder    string
	Approve        bool
	ApproveMethods []string
}

// ApprovalDecision is the outcome of an interactive proxy approval check.
type ApprovalDecision int

const (
	ApprovalDeny ApprovalDecision = iota
	ApprovalAllowOnce
	ApprovalAllowSession
)

// ApprovalRequest is the value-free metadata presented to an approval callback.
type ApprovalRequest struct {
	VarName string
	Host    string
	Method  string
	Path    string
}

// TraceEvent is a value-free per-request summary for optional live tracing.
type TraceEvent struct {
	Method   string
	Host     string
	Path     string
	Status   int
	Injected []string
	Blocked  string // "", "blocked_exfiltration", "blocked_policy", "blocked_egress", "approval_denied"
	VarName  string
}

// Options configures a Broker run.
type Options struct {
	Secrets           []Secret
	TempRoot          string
	MaxBodyBytes      int64
	Audit             func(Event)
	UpstreamTLSConfig *tls.Config
	UpstreamTimeout   time.Duration
	ApproveFunc       func(ctx context.Context, req ApprovalRequest) (ApprovalDecision, error)
	ApprovalTimeout   time.Duration
	OnRequest         func(TraceEvent)
	StrictEgress      bool
	AllowEgress       []string
	LookupIPAddr      func(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Event is a value-free audit record for broker activity.
type Event struct {
	Timestamp string `json:"timestamp,omitempty"`
	Action    string `json:"action"`
	VarName   string `json:"var_name,omitempty"`
	Host      string `json:"host"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Reason    string `json:"reason,omitempty"`
}

// Stats is a thread-safe snapshot of broker activity.
type Stats struct {
	Injected           int     `json:"injected"`
	Blocked            int     `json:"blocked"`
	Scrubbed           int     `json:"scrubbed"`
	TLSHandshakeErrors int     `json:"tls_handshake_errors,omitempty"`
	TotalRequests      int     `json:"total_requests,omitempty"`
	TotalConnects      int     `json:"total_connects,omitempty"`
	Events             []Event `json:"events,omitempty"`
}

type runState struct {
	entries       []*secretEntry
	byPlaceholder map[string]*secretEntry
	byVar         map[string]*secretEntry
	sigv4Pairs    map[string]*sigv4Pair
	scrubPatterns []string
	scrubReplacer *strings.Replacer
}

// Broker is a running ephemeral credential-injecting proxy.
type Broker struct {
	ca           *certstore.CA
	listener     net.Listener
	server       *http.Server
	transport    *http.Transport
	maxBody      int64
	audit        func(Event)
	addr         string
	proxyPass    string
	caDir        string
	caPath       string
	caBundlePath string

	approveFunc       func(context.Context, ApprovalRequest) (ApprovalDecision, error)
	approvalTimeout   time.Duration
	onRequest         func(TraceEvent)
	strictEgress      bool
	hasProxiedSecrets bool
	egressAllow       hostAllowlist
	runCtx            context.Context
	runCancel         context.CancelFunc

	approvalMu      sync.Mutex
	sessionApproved map[approvalKey]struct{}

	stateMu sync.RWMutex
	state   *runState

	statsMu sync.Mutex
	stats   Stats

	handlersMu sync.Mutex
	closed     bool
	handlers   sync.WaitGroup

	tunnelsMu     sync.Mutex
	tunnelsClosed bool
	tunnels       map[net.Conn]context.CancelFunc

	closeOnce sync.Once
	closeErr  error
}

// Start validates options, creates a per-run ephemeral CA and loopback proxy,
// and starts serving in the background.
func Start(opts Options) (*Broker, error) {
	settings, err := resolveStartSettings(opts)
	if err != nil {
		return nil, err
	}
	policies, egressAllow, err := parseSecretPolicies(opts)
	if err != nil {
		return nil, err
	}
	entries, byPlaceholder, byVar, err := buildSecretEntries(opts.Secrets, policies)
	if err != nil {
		return nil, err
	}
	proxyPass, err := randomHex(16)
	if err != nil {
		return nil, fmt.Errorf("broker: generate proxy password: %w", err)
	}
	ca, files, err := createEphemeralCA(settings.tempRoot)
	if err != nil {
		return nil, err
	}
	ln, err := listenLoopback()
	if err != nil {
		_ = os.RemoveAll(files.dir)
		return nil, err
	}
	keepListener := false
	defer func() {
		if !keepListener {
			_ = ln.Close()
		}
	}()

	transport := newProxyTransport(opts, settings.upstreamTimeout)
	patterns := buildScrubPatterns(entries)
	sigv4Pairs := buildSigV4Pairs(byVar)
	runCtx, runCancel := context.WithCancel(context.Background())
	b := &Broker{
		ca:                ca,
		listener:          ln,
		transport:         transport,
		maxBody:           settings.maxBody,
		audit:             opts.Audit,
		addr:              ln.Addr().String(),
		proxyPass:         proxyPass,
		caDir:             files.dir,
		caPath:            files.certPath,
		caBundlePath:      files.bundlePath,
		approveFunc:       opts.ApproveFunc,
		approvalTimeout:   settings.approvalTimeout,
		onRequest:         opts.OnRequest,
		strictEgress:      opts.StrictEgress,
		hasProxiedSecrets: len(entries) > 0,
		egressAllow:       egressAllow,
		runCtx:            runCtx,
		runCancel:         runCancel,
		sessionApproved:   make(map[approvalKey]struct{}),
		state: &runState{
			entries:       entries,
			byPlaceholder: byPlaceholder,
			byVar:         byVar,
			sigv4Pairs:    sigv4Pairs,
			scrubPatterns: patterns,
			scrubReplacer: newScrubReplacer(patterns),
		},
		tunnels: make(map[net.Conn]context.CancelFunc),
	}
	b.server = &http.Server{
		Handler:           http.HandlerFunc(b.handleServeHTTP),
		ReadHeaderTimeout: 15 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}

	keepListener = true
	go func() {
		_ = b.server.Serve(ln)
	}()
	return b, nil
}

// ProxyURL returns the authenticated loopback proxy URL for the child process.
func (b *Broker) ProxyURL() string {
	return fmt.Sprintf("http://withhold:%s@%s", b.proxyPass, b.addr)
}

// CAPath returns the path to the ephemeral public CA certificate PEM.
func (b *Broker) CAPath() string {
	return b.caPath
}

// CABundlePath returns the path to the ephemeral public CA certificate PEM
// combined with the host system root CA bundle when one is available.
func (b *Broker) CABundlePath() string {
	return b.caBundlePath
}

// Placeholders returns a copy of the varName -> child placeholder map.
func (b *Broker) Placeholders() map[string]string {
	st := b.currentState()
	out := make(map[string]string)
	if st == nil {
		return out
	}
	for name, entry := range st.byVar {
		out[name] = entry.placeholder
	}
	return out
}

// Stats returns a thread-safe snapshot of broker counters and audit events.
func (b *Broker) Stats() Stats {
	b.statsMu.Lock()
	defer b.statsMu.Unlock()
	out := Stats{
		Injected:           b.stats.Injected,
		Blocked:            b.stats.Blocked,
		Scrubbed:           b.stats.Scrubbed,
		TLSHandshakeErrors: b.stats.TLSHandshakeErrors,
		TotalRequests:      b.stats.TotalRequests,
		TotalConnects:      b.stats.TotalConnects,
	}
	if len(b.stats.Events) > 0 {
		out.Events = append([]Event(nil), b.stats.Events...)
	}
	return out
}

// HasProxiedSecrets reports whether the broker was started with at least one
// proxied secret (as opposed to a strict_egress-only proxy).
func (b *Broker) HasProxiedSecrets() bool {
	return b != nil && b.hasProxiedSecrets
}

// Close shuts down the proxy, clears secret material, and removes the
// ephemeral CA directory and certificate. It is idempotent.
func (b *Broker) Close() error {
	b.closeOnce.Do(func() {
		b.handlersMu.Lock()
		b.closed = true
		b.handlersMu.Unlock()
		if b.runCancel != nil {
			b.runCancel()
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := b.server.Shutdown(ctx)
		cancel()
		if err != nil {
			b.closeErr = b.server.Close()
		}
		b.closeTunnels()
		b.handlers.Wait()
		if b.ca != nil {
			b.ca.Close()
		}
		b.transport.CloseIdleConnections()
		if b.listener != nil {
			_ = b.listener.Close()
		}

		b.approvalMu.Lock()
		b.sessionApproved = nil
		b.approvalMu.Unlock()

		b.stateMu.Lock()
		st := b.state
		b.state = nil
		b.stateMu.Unlock()
		if st != nil {
			for _, entry := range st.entries {
				entry.value = ""
				entry.coreToken = ""
				clear(entry.coreBytes)
				entry.coreBytes = nil
				entry.placeholder = ""
				clear(entry.phBytes)
				entry.phBytes = nil
				entry.realUser = ""
				entry.realPass = ""
				entry.realPath = ""
				entry.realRawPath = ""
				entry.realRawQuery = ""
				entry.scrubExtra = nil
			}
			for k := range st.byPlaceholder {
				delete(st.byPlaceholder, k)
			}
			for k := range st.byVar {
				delete(st.byVar, k)
			}
			for k := range st.sigv4Pairs {
				delete(st.sigv4Pairs, k)
			}
			st.entries = nil
			st.scrubPatterns = nil
			st.scrubReplacer = nil
		}
		b.proxyPass = ""

		if b.caDir != "" {
			if rmErr := os.RemoveAll(b.caDir); rmErr != nil && b.closeErr == nil {
				b.closeErr = rmErr
			}
		}
	})
	return b.closeErr
}

func (b *Broker) currentState() *runState {
	b.stateMu.RLock()
	defer b.stateMu.RUnlock()
	return b.state
}

func (b *Broker) beginHandler() bool {
	b.handlersMu.Lock()
	defer b.handlersMu.Unlock()
	if b.closed {
		return false
	}
	b.handlers.Add(1)
	return true
}

func (b *Broker) contextWithRun(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	if b.runCtx.Err() != nil {
		cancel()
		return ctx, cancel
	}
	stop := context.AfterFunc(b.runCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func (b *Broker) requestApproval(parent context.Context, entry *secretEntry, host, method, requestPath string) bool {
	upperMethod := strings.ToUpper(method)
	key := approvalKey{varName: entry.varName, host: host, method: upperMethod}
	b.approvalMu.Lock()
	if _, ok := b.sessionApproved[key]; ok {
		b.approvalMu.Unlock()
		return true
	}
	fn := b.approveFunc
	if fn == nil {
		b.approvalMu.Unlock()
		return false
	}
	timeout := b.approvalTimeout
	if timeout <= 0 {
		timeout = defaultApprovalTimeout
	}
	parentCtx, cancelParent := b.contextWithRun(parent)
	approvalCtx, cancelTimeout := context.WithTimeout(parentCtx, timeout)
	decision, err := fn(approvalCtx, ApprovalRequest{
		VarName: entry.varName,
		Host:    host,
		Method:  upperMethod,
		Path:    requestPath,
	})
	cancelTimeout()
	cancelParent()
	allowed := false
	if err == nil {
		switch decision {
		case ApprovalAllowOnce:
			allowed = true
		case ApprovalAllowSession:
			b.sessionApproved[key] = struct{}{}
			allowed = true
		}
	}
	b.approvalMu.Unlock()
	return allowed
}

func (b *Broker) sanitizeAuditString(s string) string {
	if s == "" {
		return s
	}
	st := b.currentState()
	if st == nil {
		return s
	}
	for _, entry := range st.entries {
		if entry.placeholder != "" && strings.Contains(s, entry.placeholder) {
			s = strings.ReplaceAll(s, entry.placeholder, redactedMarker)
		}
		if entry.coreToken != "" && strings.Contains(s, entry.coreToken) {
			s = strings.ReplaceAll(s, entry.coreToken, redactedMarker)
		}
	}
	if scrubbed, changed := scrubWith(st.scrubReplacer, s); changed {
		s = scrubbed
	}
	return s
}

func (b *Broker) recordEvent(ev Event) {
	ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	ev.VarName = b.sanitizeAuditString(ev.VarName)
	ev.Host = b.sanitizeAuditString(ev.Host)
	ev.Method = b.sanitizeAuditString(ev.Method)
	ev.Path = b.sanitizeAuditString(ev.Path)
	ev.Reason = b.sanitizeAuditString(ev.Reason)
	b.statsMu.Lock()
	switch ev.Action {
	case "injected":
		b.stats.Injected++
	case "blocked_exfiltration", "blocked_policy", "blocked_egress", "approval_denied":
		b.stats.Blocked++
	case "response_scrubbed":
		b.stats.Scrubbed++
	}
	if len(b.stats.Events) < maxRetainedEvents {
		b.stats.Events = append(b.stats.Events, ev)
	} else {
		copy(b.stats.Events, b.stats.Events[1:])
		b.stats.Events[maxRetainedEvents-1] = ev
	}
	b.statsMu.Unlock()
	if b.audit != nil {
		b.audit(ev)
	}
}
