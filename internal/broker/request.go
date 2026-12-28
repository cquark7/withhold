package broker

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"

	"github.com/cquark7/withhold/internal/policy"
)

// requestContext carries per-request state through the linear stages of
// serveRequest without exposing secret values.
type requestContext struct {
	b              *Broker
	st             *runState
	req            *http.Request
	scheme         string
	targetHostPort string
	targetHost     string
	cleanPath      string
	method         string
	unsafePath     bool
	trace          TraceEvent
	found          map[*secretEntry]struct{}

	sigv4ReqAuth           sigv4Auth
	sigv4ReqPair           *sigv4Pair
	unsupportedSigV4Pair   *sigv4Pair
	unsupportedSigV4Reason string
	unsupportedSigV4Hint   string

	reqEncoding string
	hadBody     bool
	decodedBody bool
	prefix      []byte
	injected    []*secretEntry
	extraScrub  []string
	cancel      context.CancelFunc
}

func newRequestContext(b *Broker, req *http.Request, scheme, targetHostPort string) *requestContext {
	targetHost := normalizeTargetHost(targetHostPort)
	cleanPath := "/"
	method := ""
	if req != nil {
		method = req.Method
		if req.URL != nil {
			cleanPath = cleanRequestPath(req.URL.Path)
		}
	}
	return &requestContext{
		b:              b,
		req:            req,
		scheme:         scheme,
		targetHostPort: targetHostPort,
		targetHost:     targetHost,
		cleanPath:      cleanPath,
		method:         method,
		trace: TraceEvent{
			Method: method,
			Host:   targetHost,
			Path:   cleanPath,
		},
	}
}

// serveRequest handles one proxied HTTP request or tunneled request in linear
// stages: validate & scan, enforce policy, decode/inspect body, enforce egress,
// collect approval, swap placeholders & re-sign SigV4, then forward and scrub.
func (b *Broker) serveRequest(req *http.Request, scheme, targetHostPort string) (outResponse *http.Response) {
	b.statsMu.Lock()
	b.stats.TotalRequests++
	b.statsMu.Unlock()

	rc := newRequestContext(b, req, scheme, targetHostPort)
	defer func() {
		rc.emitTrace(outResponse)
	}()

	if resp := rc.validate(); resp != nil {
		return resp
	}
	rc.scanPlaceholders()
	if resp := rc.enforceRequestPolicy(); resp != nil {
		return resp
	}
	if resp := rc.readRequestBody(); resp != nil {
		return resp
	}
	if resp := rc.enforceEgress(); resp != nil {
		return resp
	}
	if resp := rc.approvePlaceholders(); resp != nil {
		return resp
	}
	outReq, blockedResp := rc.buildUpstreamRequest()
	if blockedResp != nil {
		return blockedResp
	}

	resp, err := b.transport.RoundTrip(outReq)
	if err != nil {
		rc.cancelRun()
		var dialBlocked *blockedDialError
		if errors.As(err, &dialBlocked) {
			blockedResp := b.denyEgress(rc.targetHost, rc.req.Method, rc.cleanPath, dialBlocked.Reason, false, &rc.trace)
			blockedResp.Request = rc.req
			blockedResp.Close = true
			return blockedResp
		}
		return newJSONResponse(http.StatusBadGateway, upstreamErrorBody)
	}
	return rc.scrubResponse(resp)
}

func (rc *requestContext) emitTrace(outResponse *http.Response) {
	b := rc.b
	if b.onRequest == nil || outResponse == nil {
		return
	}
	ev := rc.trace
	ev.Status = outResponse.StatusCode
	ev.Method = b.sanitizeAuditString(ev.Method)
	ev.Host = b.sanitizeAuditString(ev.Host)
	ev.Path = b.sanitizeAuditString(ev.Path)
	ev.VarName = b.sanitizeAuditString(ev.VarName)
	if len(ev.Injected) > 0 {
		injectedNames := make([]string, 0, len(ev.Injected))
		for _, name := range ev.Injected {
			injectedNames = append(injectedNames, b.sanitizeAuditString(name))
		}
		ev.Injected = injectedNames
	}
	b.onRequest(ev)
}

func (rc *requestContext) validate() *http.Response {
	st := rc.b.currentState()
	if st == nil {
		return newJSONResponse(http.StatusServiceUnavailable, "{\"error\":\"withhold_broker_closed\"}\n")
	}
	rc.st = st
	if rc.targetHost == "" {
		return newJSONResponse(http.StatusBadRequest, "{\"error\":\"withhold_broker_bad_target\"}\n")
	}
	if rc.req == nil || rc.req.URL == nil {
		return newJSONResponse(http.StatusBadRequest, "{\"error\":\"withhold_broker_bad_request\"}\n")
	}
	rc.unsafePath = requestPathUnsafe(rc.req.URL)
	rc.found = make(map[*secretEntry]struct{})
	return nil
}

func (rc *requestContext) closeRequestBody() {
	if rc.req != nil && rc.req.Body != nil {
		_ = rc.req.Body.Close()
	}
}

func (rc *requestContext) enforceRequestPolicy() *http.Response {
	req := rc.req
	found := rc.found
	b := rc.b

	if offending := unauthorizedEntries(found, rc.targetHost); len(offending) > 0 {
		rc.closeRequestBody()
		b.recordBlocked(offending, rc.targetHost, req.Method, rc.cleanPath)
		rc.trace.Blocked = "blocked_exfiltration"
		rc.trace.VarName = offending[0].varName
		resp := b.blockedExfilResponse(offending[0].varName, rc.targetHost, req.Method, rc.cleanPath)
		resp.Request = req
		resp.Close = true
		return resp
	}
	if len(found) > 0 && rc.scheme != "https" && !policy.IsLoopbackHost(rc.targetHost) {
		rc.closeRequestBody()
		blocked := sortedFound(found)
		b.recordBlockedWithReason(blocked, rc.targetHost, req.Method, rc.cleanPath, "cleartext HTTP is blocked for non-loopback hosts")
		rc.trace.Blocked = "blocked_exfiltration"
		rc.trace.VarName = blocked[0].varName
		resp := b.cleartextBlockedResponse(blocked[0].varName, rc.targetHost, req.Method, rc.cleanPath)
		resp.Request = req
		resp.Close = true
		return resp
	}
	if offending := policyViolatingEntries(found, req.Method, req.URL.Path, rc.cleanPath, rc.unsafePath); len(offending) > 0 {
		rc.closeRequestBody()
		b.recordPolicyBlocked(offending, rc.targetHost, req.Method, rc.cleanPath)
		rc.trace.Blocked = "blocked_policy"
		rc.trace.VarName = offending[0].varName
		resp := b.policyBlockedResponse(offending[0].varName, rc.targetHost, req.Method, rc.cleanPath)
		resp.Request = req
		resp.Close = true
		return resp
	}
	if rc.unsupportedSigV4Pair != nil {
		pair := rc.unsupportedSigV4Pair
		rc.closeRequestBody()
		b.recordEvent(Event{
			Action:  "blocked_policy",
			VarName: pair.secretKey.varName,
			Host:    rc.targetHost,
			Method:  req.Method,
			Path:    rc.cleanPath,
			Reason:  rc.unsupportedSigV4Reason,
		})
		rc.trace.Blocked = "blocked_policy"
		rc.trace.VarName = pair.secretKey.varName
		resp := b.sigv4ErrorResponse(http.StatusBadRequest, "withhold_broker_sigv4_unsupported",
			rc.unsupportedSigV4Reason,
			pair.secretKey.varName, rc.targetHost, req.Method, rc.cleanPath,
			rc.unsupportedSigV4Hint)
		resp.Request = req
		resp.Close = true
		return resp
	}
	if rc.sigv4ReqPair != nil {
		if reason, unsupported := isUnsupportedSigV4Payload(req.Header); unsupported {
			rc.closeRequestBody()
			pair := rc.sigv4ReqPair
			b.recordEvent(Event{
				Action:  "blocked_policy",
				VarName: pair.secretKey.varName,
				Host:    rc.targetHost,
				Method:  req.Method,
				Path:    rc.cleanPath,
				Reason:  reason,
			})
			rc.trace.Blocked = "blocked_policy"
			rc.trace.VarName = pair.secretKey.varName
			resp := b.sigv4ErrorResponse(http.StatusBadRequest, "withhold_broker_sigv4_unsupported",
				"streaming AWS SigV4 chunked payloads are not supported by the withhold proxy",
				pair.secretKey.varName, rc.targetHost, req.Method, rc.cleanPath,
				"disable streaming/chunked payload signing (or flexible S3 checksums) or "+b.noProxyAdvice())
			resp.Request = req
			resp.Close = true
			return resp
		}
	}
	return nil
}

func (rc *requestContext) readRequestBody() *http.Response {
	req := rc.req
	reqEncoding, encodingOK := singleContentEncoding(req.Header)
	if !encodingOK {
		rc.closeRequestBody()
		resp := newJSONResponse(http.StatusUnsupportedMediaType, unsupportedEncodingBody)
		resp.Request = req
		resp.Close = true
		return resp
	}
	hadBody := req.Body != nil && req.Body != http.NoBody
	if reqEncoding != "" && !hadBody {
		resp := newJSONResponse(http.StatusUnsupportedMediaType, unsupportedEncodingBody)
		resp.Request = req
		resp.Close = true
		return resp
	}
	rc.reqEncoding = reqEncoding
	rc.hadBody = hadBody

	var prefix []byte
	decodedBody := false
	if hadBody {
		origBody := req.Body
		if reqEncoding != "" {
			data, tooLarge, decodeErr := readEncodedRequestBody(origBody, reqEncoding, rc.b.maxBody)
			_ = origBody.Close()
			if tooLarge {
				resp := bodyTooLargeResponse()
				resp.Request = req
				return resp
			}
			if decodeErr != nil {
				resp := newJSONResponse(http.StatusUnsupportedMediaType, unsupportedEncodingBody)
				resp.Request = req
				resp.Close = true
				return resp
			}
			prefix = data
			decodedBody = true
		} else {
			buf, err := io.ReadAll(io.LimitReader(origBody, rc.b.maxBody+1))
			_ = origBody.Close()
			if err != nil {
				return newJSONResponse(http.StatusBadRequest, "{\"error\":\"withhold_broker_bad_request\"}\n")
			}
			if int64(len(buf)) > rc.b.maxBody {
				resp := bodyTooLargeResponse()
				resp.Request = req
				return resp
			}
			prefix = buf
		}
	}
	rc.prefix = prefix
	rc.decodedBody = decodedBody
	if len(prefix) == 0 {
		return nil
	}

	rc.st.findInBytes(prefix, rc.found)
	b := rc.b
	if offending := unauthorizedEntries(rc.found, rc.targetHost); len(offending) > 0 {
		b.recordBlocked(offending, rc.targetHost, req.Method, rc.cleanPath)
		rc.trace.Blocked = "blocked_exfiltration"
		rc.trace.VarName = offending[0].varName
		resp := b.blockedExfilResponse(offending[0].varName, rc.targetHost, req.Method, rc.cleanPath)
		resp.Request = req
		return resp
	}
	if len(rc.found) > 0 && rc.scheme != "https" && !policy.IsLoopbackHost(rc.targetHost) {
		blocked := sortedFound(rc.found)
		b.recordBlockedWithReason(blocked, rc.targetHost, req.Method, rc.cleanPath, "cleartext HTTP is blocked for non-loopback hosts")
		rc.trace.Blocked = "blocked_exfiltration"
		rc.trace.VarName = blocked[0].varName
		resp := b.cleartextBlockedResponse(blocked[0].varName, rc.targetHost, req.Method, rc.cleanPath)
		resp.Request = req
		return resp
	}
	if offending := policyViolatingEntries(rc.found, req.Method, req.URL.Path, rc.cleanPath, rc.unsafePath); len(offending) > 0 {
		b.recordPolicyBlocked(offending, rc.targetHost, req.Method, rc.cleanPath)
		rc.trace.Blocked = "blocked_policy"
		rc.trace.VarName = offending[0].varName
		resp := b.policyBlockedResponse(offending[0].varName, rc.targetHost, req.Method, rc.cleanPath)
		resp.Request = req
		resp.Close = true
		return resp
	}
	return nil
}

func (rc *requestContext) enforceEgress() *http.Response {
	if reason, blocked := checkBlockedLiteralTarget(rc.targetHost); blocked {
		resp := rc.b.denyEgress(rc.targetHost, rc.req.Method, rc.cleanPath, reason, false, &rc.trace)
		resp.Request = rc.req
		resp.Close = true
		return resp
	}
	if !rc.b.allowsEgress(rc.targetHost) {
		const reason = "host is outside profile strict_egress allowlist"
		resp := rc.b.denyEgress(rc.targetHost, rc.req.Method, rc.cleanPath, reason, true, &rc.trace)
		resp.Request = rc.req
		resp.Close = true
		return resp
	}
	return nil
}

func (rc *requestContext) approvePlaceholders() *http.Response {
	req := rc.req
	rc.injected = sortedFound(rc.found)
	for _, entry := range rc.injected {
		if !entry.requiresApproval(req.Method) {
			continue
		}
		approvalPath := rc.b.sanitizeAuditString(rc.cleanPath)
		if !rc.b.requestApproval(req.Context(), entry, rc.targetHost, req.Method, approvalPath) {
			rc.closeRequestBody()
			rc.b.recordEvent(Event{
				Action:  "approval_denied",
				VarName: entry.varName,
				Host:    rc.targetHost,
				Method:  req.Method,
				Path:    rc.cleanPath,
			})
			rc.trace.Blocked = "approval_denied"
			rc.trace.VarName = entry.varName
			resp := rc.b.approvalDeniedResponse(entry.varName, rc.targetHost, req.Method, rc.cleanPath)
			resp.Request = req
			resp.Close = true
			return resp
		}
		rc.b.recordEvent(Event{
			Action:  "approval_allowed",
			VarName: entry.varName,
			Host:    rc.targetHost,
			Method:  req.Method,
			Path:    rc.cleanPath,
		})
	}
	return nil
}

func (rc *requestContext) buildUpstreamRequest() (*http.Request, *http.Response) {
	b := rc.b
	req := rc.req
	ctx, cancel := b.contextWithRun(req.Context())
	rc.cancel = cancel
	outReq := req.Clone(ctx)
	outReq.RequestURI = ""
	outReq.Close = false
	outReq.Host = formatUpstreamHost(rc.scheme, rc.targetHostPort)
	outReq.URL.Scheme = rc.scheme
	outReq.URL.Host = rc.targetHostPort
	stripHopByHop(outReq.Header)
	outReq.Header.Del("Expect")
	outReq.Header.Del("Accept-Encoding")
	if rc.decodedBody {
		outReq.Header.Del("Content-Encoding")
	}

	if len(rc.injected) > 0 {
		rc.trace.Injected = make([]string, 0, len(rc.injected))
		for _, entry := range rc.injected {
			rc.trace.Injected = append(rc.trace.Injected, entry.varName)
		}
		rewriteURLPlaceholders(outReq, rc.injected)
		rc.extraScrub = rewriteHeaderPlaceholders(outReq, rc.injected, rc.sigv4ReqPair)
	}

	bodyChanged := false
	newPrefix := rc.prefix
	if len(rc.prefix) > 0 {
		if replaced, changed := replacePlaceholdersBytes(rc.prefix, rc.injected, nil); changed {
			newPrefix = replaced
			bodyChanged = true
		}
	}
	if rc.hadBody {
		outReq.Body = io.NopCloser(bytes.NewReader(newPrefix))
		outReq.ContentLength = int64(len(newPrefix))
		outReq.Header.Del("Content-Length")
		outReq.TransferEncoding = nil
	}

	if (bodyChanged || rc.decodedBody) && hasSigV4BodyChecksumHeader(outReq.Header) {
		rc.cancelRun()
		varName := ""
		if rc.sigv4ReqPair != nil {
			varName = rc.sigv4ReqPair.secretKey.varName
		} else if len(rc.injected) > 0 {
			varName = rc.injected[0].varName
		}
		reason := "request body checksum headers cannot be updated after proxy body transformation"
		msg := "request body checksum headers (Content-MD5 or x-amz-checksum-*) are invalid after proxy body transformation"
		hint := "send an uncompressed body without embedded placeholders when using body checksum headers, or " + b.noProxyAdvice()
		if rc.sigv4ReqPair != nil {
			reason = "AWS SigV4 body checksum headers cannot be updated after placeholder substitution"
			msg = "AWS SigV4 body checksum headers (Content-MD5 or x-amz-checksum-*) are invalid after placeholder substitution"
			hint = "avoid embedding placeholders inside checksummed SigV4 bodies or " + b.noProxyAdvice()
		}
		b.recordEvent(Event{
			Action:  "blocked_policy",
			VarName: varName,
			Host:    rc.targetHost,
			Method:  req.Method,
			Path:    rc.cleanPath,
			Reason:  reason,
		})
		rc.trace.Blocked = "blocked_policy"
		rc.trace.VarName = varName
		resp := b.sigv4ErrorResponse(http.StatusBadRequest, "withhold_broker_sigv4_unsupported",
			msg,
			varName, rc.targetHost, req.Method, rc.cleanPath,
			hint)
		resp.Request = req
		resp.Close = true
		return nil, resp
	}

	if rc.sigv4ReqPair != nil {
		if err := resignSigV4(outReq, newPrefix, rc.sigv4ReqAuth, rc.sigv4ReqPair); err != nil {
			rc.cancelRun()
			b.recordEvent(Event{
				Action:  "blocked_policy",
				VarName: rc.sigv4ReqPair.secretKey.varName,
				Host:    rc.targetHost,
				Method:  req.Method,
				Path:    rc.cleanPath,
				Reason:  "invalid AWS SigV4 request headers",
			})
			rc.trace.Blocked = "blocked_policy"
			rc.trace.VarName = rc.sigv4ReqPair.secretKey.varName
			resp := b.sigv4ErrorResponse(http.StatusBadRequest, "withhold_broker_sigv4_invalid",
				"AWS SigV4 request could not be re-signed by the withhold proxy",
				rc.sigv4ReqPair.secretKey.varName, rc.targetHost, req.Method, rc.cleanPath,
				"ensure the client sends valid X-Amz-Date and AWS4-HMAC-SHA256 headers, or "+b.noProxyAdvice())
			resp.Request = req
			resp.Close = true
			return nil, resp
		}
	}

	for _, entry := range rc.injected {
		b.recordEvent(Event{
			Action:  "injected",
			VarName: entry.varName,
			Host:    rc.targetHost,
			Method:  req.Method,
			Path:    rc.cleanPath,
		})
	}
	return outReq, nil
}

func (rc *requestContext) cancelRun() {
	if rc.cancel != nil {
		rc.cancel()
	}
}

func stripHopByHop(h http.Header) {
	if h == nil {
		return
	}
	for _, v := range h.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			if token = strings.TrimSpace(token); token != "" {
				h.Del(token)
			}
		}
	}
	for key := range h {
		lower := strings.ToLower(key)
		if lower == "connection" || lower == "keep-alive" || lower == "te" || lower == "trailer" ||
			lower == "transfer-encoding" || lower == "upgrade" || strings.HasPrefix(lower, "proxy-") {
			h.Del(key)
		}
	}
}

func requestWantsClose(r *http.Request) bool {
	if r.Close {
		return true
	}
	if headerHasToken(r.Header, "Connection", "close") {
		return true
	}
	if !r.ProtoAtLeast(1, 1) && !headerHasToken(r.Header, "Connection", "keep-alive") {
		return true
	}
	return false
}

func headerHasToken(h http.Header, key, token string) bool {
	for _, value := range h.Values(key) {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func singleContentEncoding(h http.Header) (string, bool) {
	var tokens []string
	for _, value := range h.Values("Content-Encoding") {
		for _, part := range strings.Split(value, ",") {
			part = strings.ToLower(strings.TrimSpace(part))
			if part != "" {
				tokens = append(tokens, part)
			}
		}
	}
	if len(tokens) == 0 {
		return "", true
	}
	if len(tokens) > 1 {
		return "", false
	}
	switch tokens[0] {
	case "identity":
		return "", true
	case "gzip", "deflate", "br", "zstd":
		return tokens[0], true
	default:
		return "", false
	}
}

func readEncodedRequestBody(body io.Reader, encoding string, maxBody int64) ([]byte, bool, error) {
	var reader io.Reader = body
	var decoder io.Closer
	switch encoding {
	case "gzip":
		gz, err := gzip.NewReader(body)
		if err != nil {
			return nil, false, err
		}
		decoder = gz
		reader = gz
	case "deflate":
		zr, err := zlib.NewReader(body)
		if err != nil {
			return nil, false, err
		}
		decoder = zr
		reader = zr
	case "br":
		reader = brotli.NewReader(body)
	case "zstd":
		zr, err := newZstdReader(body)
		if err != nil {
			return nil, false, err
		}
		decoder = zr
		reader = zr
	default:
		return nil, false, errors.New("unsupported content encoding")
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxBody+1))
	if decoder != nil {
		_ = decoder.Close()
	}
	if int64(len(data)) > maxBody {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	return data, false, nil
}

type compoundBody struct {
	io.Reader
	closers []io.Closer
}

func (c *compoundBody) Close() error {
	var first error
	for _, closer := range c.closers {
		if closer == nil {
			continue
		}
		if err := closer.Close(); err != nil && first == nil {
			first = err
		}
	}
	c.closers = nil
	return first
}

type cancelCloser struct {
	cancel context.CancelFunc
}

func (c cancelCloser) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	return nil
}
