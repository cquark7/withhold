package broker

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"github.com/cquark7/withhold/internal/scrub"
)

func (st *runState) scrubPatternsFor(extra []string) []string {
	if st == nil {
		return nil
	}
	if len(extra) == 0 {
		return st.scrubPatterns
	}
	combined := make([]string, 0, len(st.scrubPatterns)+len(extra))
	combined = append(combined, st.scrubPatterns...)
	combined = append(combined, extra...)
	return scrub.UniqueSortedPatterns(combined)
}

func buildScrubPatterns(entries []*secretEntry) []string {
	values := make([]string, 0, len(entries))
	var extras []string
	for _, entry := range entries {
		values = append(values, entry.value)
		extras = append(extras, entry.scrubExtra...)
	}
	return scrub.BuildPatterns(values, extras)
}

func newScrubReplacer(patterns []string) *strings.Replacer {
	if len(patterns) == 0 {
		return nil
	}
	pairs := make([]string, 0, len(patterns)*2)
	for _, pattern := range patterns {
		pairs = append(pairs, pattern, redactedMarker)
	}
	return strings.NewReplacer(pairs...)
}

func scrubWith(replacer *strings.Replacer, s string) (string, bool) {
	if replacer == nil || s == "" {
		return s, false
	}
	out := replacer.Replace(s)
	if out == s {
		return s, false
	}
	return out, true
}

func newJSONResponse(status int, body string) *http.Response {
	header := make(http.Header)
	header.Set("Content-Type", "application/json")
	header.Set("Content-Length", strconv.Itoa(len(body)))
	return &http.Response{
		Status:        strconv.Itoa(status) + " " + http.StatusText(status),
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

type brokerForbiddenBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
	VarName string `json:"var_name"`
	Host    string `json:"host"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Hint    string `json:"hint"`
}

func (b *Broker) forbiddenResponse(code, message, varName, host, method, requestPath, hint string) *http.Response {
	payload := brokerForbiddenBody{
		Error:   code,
		Message: message,
		VarName: b.sanitizeAuditString(varName),
		Host:    b.sanitizeAuditString(host),
		Method:  b.sanitizeAuditString(method),
		Path:    b.sanitizeAuditString(requestPath),
		Hint:    b.sanitizeAuditString(hint),
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return newJSONResponse(http.StatusForbidden, "{\"error\":\"withhold_broker_blocked\",\"message\":\"request blocked\"}\n")
	}
	return newJSONResponse(http.StatusForbidden, string(append(data, '\n')))
}

func (b *Broker) blockedExfilResponse(varName, host, method, requestPath string) *http.Response {
	sanitizedVar := b.sanitizeAuditString(varName)
	sanitizedHost := b.sanitizeAuditString(host)
	hint := fmt.Sprintf("add %q to allow_hosts for %s if this host is expected", sanitizedHost, sanitizedVar)
	return b.forbiddenResponse(
		"withhold_broker_blocked",
		"credential placeholder blocked for unapproved host",
		varName,
		host,
		method,
		requestPath,
		hint,
	)
}

func (b *Broker) cleartextBlockedResponse(varName, host, method, requestPath string) *http.Response {
	sanitizedVar := b.sanitizeAuditString(varName)
	sanitizedHost := b.sanitizeAuditString(host)
	hint := fmt.Sprintf("cleartext HTTP is blocked for non-loopback host %q; use https:// for %s", sanitizedHost, sanitizedVar)
	return b.forbiddenResponse(
		"withhold_broker_blocked",
		"credential placeholder blocked over cleartext HTTP for non-loopback host",
		varName,
		host,
		method,
		requestPath,
		hint,
	)
}

func (b *Broker) policyBlockedResponse(varName, host, method, requestPath string) *http.Response {
	sanitizedVar := b.sanitizeAuditString(varName)
	hint := fmt.Sprintf("adjust allow_methods or allow_paths for %s if this request is expected", sanitizedVar)
	return b.forbiddenResponse(
		"withhold_broker_policy_blocked",
		"credential placeholder blocked by method or path policy",
		varName,
		host,
		method,
		requestPath,
		hint,
	)
}

func (b *Broker) approvalDeniedResponse(varName, host, method, requestPath string) *http.Response {
	sanitizedVar := b.sanitizeAuditString(varName)
	hint := fmt.Sprintf("approval denied or timed out (manual approval requires an interactive TTY prompt); approve the request or remove approve/approve_methods for %s if it should be allowed", sanitizedVar)
	return b.forbiddenResponse(
		"withhold_broker_approval_denied",
		"credential placeholder approval denied or timed out",
		varName,
		host,
		method,
		requestPath,
		hint,
	)
}

func (b *Broker) sigv4ErrorResponse(status int, code, message, varName, host, method, requestPath, hint string) *http.Response {
	payload := brokerForbiddenBody{
		Error:   code,
		Message: message,
		VarName: b.sanitizeAuditString(varName),
		Host:    b.sanitizeAuditString(host),
		Method:  b.sanitizeAuditString(method),
		Path:    b.sanitizeAuditString(requestPath),
		Hint:    b.sanitizeAuditString(hint),
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return newJSONResponse(status, "{\"error\":\"withhold_broker_sigv4_unsupported\"}\n")
	}
	return newJSONResponse(status, string(encoded)+"\n")
}

func (b *Broker) egressBlockedResponse(host, method, requestPath, reason string, allowEgressHint bool) *http.Response {
	sanitizedHost := b.sanitizeAuditString(host)
	message := "egress blocked by SSRF/IMDS protection"
	hint := fmt.Sprintf("blocked unconditionally by SSRF/IMDS/loopback-rebind protection (%s); this target cannot be allowlisted", reason)
	if allowEgressHint {
		message = "egress blocked by strict_egress policy"
		hint = fmt.Sprintf("blocked by strict_egress (%s); add %q to allow_egress in withhold.toml if this host is expected", reason, sanitizedHost)
	}
	return b.forbiddenResponse(
		"withhold_broker_egress_blocked",
		message,
		"",
		host,
		method,
		requestPath,
		hint,
	)
}

func bodyTooLargeResponse() *http.Response {
	resp := newJSONResponse(http.StatusRequestEntityTooLarge, requestBodyTooLargeBody)
	resp.Close = true
	return resp
}

type zstdCloser struct {
	*zstd.Decoder
}

func (z *zstdCloser) Close() error {
	z.Decoder.Close()
	return nil
}

func newZstdReader(r io.Reader) (*zstdCloser, error) {
	decoder, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(16<<20))
	if err != nil {
		return nil, err
	}
	return &zstdCloser{Decoder: decoder}, nil
}

func isZstdFrameMagic(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	if b[0] == 0x28 && b[1] == 0xB5 && b[2] == 0x2F && b[3] == 0xFD {
		return true
	}
	return b[0]&0xF0 == 0x50 && b[1] == 0x2A && b[2] == 0x4D && b[3] == 0x18
}

// overlapScrubReader streams scrubbed bytes while retaining any trailing
// prefix of a pattern so a pattern split across reads is still redacted.
type overlapScrubReader struct {
	src      io.Reader
	replacer *strings.Replacer
	patterns []string
	carry    []byte
	out      []byte
	scratch  []byte
	pending  error
	done     bool
	onRedact func()
	reported bool
}

func newPatternScrubReader(src io.Reader, patterns []string, replacer *strings.Replacer, onRedact func()) *overlapScrubReader {
	return &overlapScrubReader{src: src, patterns: patterns, replacer: replacer, onRedact: onRedact}
}

func (r *overlapScrubReader) Read(p []byte) (int, error) {
	return r.readPattern(p)
}

func (r *overlapScrubReader) readPattern(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(r.out) == 0 {
		if r.pending != nil {
			err := r.pending
			r.pending = nil
			return 0, err
		}
		if r.done {
			return 0, io.EOF
		}
		if r.scratch == nil {
			r.scratch = make([]byte, streamScrubChunkSize)
		}
		n, err := r.src.Read(r.scratch)
		if n > 0 {
			r.processPatternChunk(r.scratch[:n], err != nil)
			if err != nil {
				r.done = true
				if err != io.EOF {
					r.pending = err
				}
			}
		} else if err != nil {
			if err == io.EOF && len(r.carry) > 0 {
				r.processPatternChunk(nil, true)
			}
			r.carry = nil
			r.done = true
			if err != io.EOF {
				r.pending = err
			}
		}
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

func (r *overlapScrubReader) processPatternChunk(chunk []byte, flush bool) {
	if len(chunk) == 0 && len(r.carry) == 0 {
		return
	}
	combined := make([]byte, 0, len(r.carry)+len(chunk))
	combined = append(combined, r.carry...)
	combined = append(combined, chunk...)

	split := len(combined)
	if !flush {
		split = scrub.SplitBoundary(string(combined), r.patterns)
	}
	if split > 0 {
		prefix := combined[:split]
		if r.replacer != nil {
			in := string(prefix)
			replaced := r.replacer.Replace(in)
			if replaced != in && r.onRedact != nil && !r.reported {
				r.reported = true
				r.onRedact()
			}
			r.out = []byte(replaced)
		} else {
			r.out = append(r.out[:0], prefix...)
		}
	}
	if split < len(combined) {
		r.carry = append(r.carry[:0], combined[split:]...)
	} else {
		r.carry = r.carry[:0]
	}
}

func writeJSONToWriter(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func writeResponseToWriter(w http.ResponseWriter, resp *http.Response) {
	if resp == nil {
		return
	}
	defer func() {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}()
	dst := w.Header()
	for key, vals := range resp.Header {
		for _, val := range vals {
			dst.Add(key, val)
		}
	}
	if resp.Close {
		dst.Set("Connection", "close")
	}
	flusher, _ := w.(http.Flusher)
	w.WriteHeader(resp.StatusCode)
	if flusher != nil {
		flusher.Flush()
	}
	if resp.Body != nil && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
		buf := make([]byte, streamScrubChunkSize)
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				if _, writeErr := w.Write(buf[:n]); writeErr != nil {
					break
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
			if err != nil {
				break
			}
		}
	}
}

func (rc *requestContext) scrubResponse(resp *http.Response) *http.Response {
	b := rc.b
	req := rc.req
	noBody := req.Method == http.MethodHead || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified
	respEncoding, respEncodingOK := singleContentEncoding(resp.Header)
	if !noBody && !respEncodingOK {
		_ = resp.Body.Close()
		rc.cancelRun()
		return newJSONResponse(http.StatusBadGateway, unsupportedEncodingBody)
	}

	scrubPatterns := rc.st.scrubPatternsFor(rc.extraScrub)
	scrubber := newScrubReplacer(scrubPatterns)
	var scrubOnce sync.Once
	markScrubbed := func() {
		scrubOnce.Do(func() {
			b.recordEvent(Event{
				Action: "response_scrubbed",
				Host:   rc.targetHost,
				Method: req.Method,
				Path:   rc.cleanPath,
			})
		})
	}

	scrubbedHeader := false
	if newStatus, changed := scrubWith(scrubber, resp.Status); changed {
		resp.Status = newStatus
		scrubbedHeader = true
	}
	for _, vals := range resp.Header {
		for i, val := range vals {
			if newVal, changed := scrubWith(scrubber, val); changed {
				vals[i] = newVal
				scrubbedHeader = true
			}
		}
	}
	if scrubbedHeader {
		markScrubbed()
	}

	if noBody {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		resp.Body = io.NopCloser(strings.NewReader(""))
		rc.cancelRun()
	} else {
		bodyReader, decoder, ok := responseBodyDecoder(resp, respEncoding)
		if !ok {
			_ = resp.Body.Close()
			rc.cancelRun()
			return newJSONResponse(http.StatusBadGateway, unsupportedEncodingBody)
		}
		scrubReader := newPatternScrubReader(bodyReader, scrubPatterns, scrubber, markScrubbed)
		closers := make([]io.Closer, 0, 3)
		if decoder != nil {
			closers = append(closers, decoder)
		}
		closers = append(closers, resp.Body, cancelCloser{cancel: rc.cancel})
		resp.Body = &compoundBody{Reader: scrubReader, closers: closers}
		if respEncoding != "" {
			resp.Header.Del("Content-Encoding")
		}
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		if req == nil || req.ProtoAtLeast(1, 1) {
			resp.Proto = "HTTP/1.1"
			resp.ProtoMajor = 1
			resp.ProtoMinor = 1
			resp.TransferEncoding = []string{"chunked"}
		} else {
			resp.TransferEncoding = nil
		}
	}

	stripHopByHop(resp.Header)
	resp.Header.Del("Trailer")
	resp.Trailer = nil
	resp.Request = req
	resp.Close = resp.ContentLength < 0 && len(resp.TransferEncoding) == 0
	return resp
}

func responseBodyDecoder(resp *http.Response, encoding string) (io.Reader, io.Closer, bool) {
	var bodyReader io.Reader = resp.Body
	var decoder io.Closer
	if encoding == "" {
		return bodyReader, nil, true
	}
	switch encoding {
	case "gzip":
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, nil, false
		}
		decoder = gz
		bodyReader = gz
	case "deflate":
		zr, err := zlib.NewReader(resp.Body)
		if err != nil {
			return nil, nil, false
		}
		decoder = zr
		bodyReader = zr
	case "br":
		bodyReader = brotli.NewReader(resp.Body)
	case "zstd":
		magic := make([]byte, 4)
		n, readErr := io.ReadFull(resp.Body, magic)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return nil, nil, false
		}
		if readErr == io.EOF && n == 0 {
			bodyReader = bytes.NewReader(nil)
		} else if n < len(magic) || !isZstdFrameMagic(magic[:n]) {
			return nil, nil, false
		} else {
			frameReader := io.MultiReader(bytes.NewReader(magic[:n]), resp.Body)
			zr, zrErr := newZstdReader(frameReader)
			if zrErr != nil {
				return nil, nil, false
			}
			decoder = zr
			bodyReader = zr
		}
	default:
		return nil, nil, false
	}
	return bodyReader, decoder, true
}
