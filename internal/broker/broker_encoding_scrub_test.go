package broker

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var contentEncoders = []struct {
	name     string
	encoding string
	encode   func(*testing.T, []byte) []byte
}{
	{"gzip", "gzip", gzipTestBody},
	{"deflate", "deflate", zlibTestBody},
	{"br", "br", brotliTestBody},
	{"zstd", "zstd", zstdTestBody},
}

func TestResponseScrubbing(t *testing.T) {
	t.Parallel()
	const secretVal = "super-secret-token-value-987654321"
	const varName = "OPENAI_API_KEY"

	seen := make(chan string, 4)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		auth := r.Header.Get("Authorization")
		seen <- auth + "\n" + string(body)
		echo := auth + "\n" + string(body)
		w.Header().Set("X-Echo", echo)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, echo)
	}))
	defer upstream.Close()

	b := startSingleSecretTLSBroker(t, varName, secretVal, upstreamTLSConfig(t, upstream))
	placeholder := b.Placeholders()[varName]
	client := newChildClient(t, b)

	t.Run("bearer echo", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, upstream.URL+"/echo", strings.NewReader("payload="+placeholder))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+placeholder)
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
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		gotUpstream := <-seen
		if !strings.Contains(gotUpstream, secretVal) {
			t.Fatalf("upstream did not receive real secret: %q", gotUpstream)
		}
		if strings.Contains(string(body), secretVal) {
			t.Fatalf("response body leaked real secret: %q", body)
		}
		if strings.Contains(resp.Header.Get("X-Echo"), secretVal) {
			t.Fatalf("response header leaked real secret: %q", resp.Header.Get("X-Echo"))
		}
		if !strings.Contains(string(body), redactedMarker) {
			t.Fatalf("response body not redacted: %q", body)
		}
		if !strings.Contains(resp.Header.Get("X-Echo"), redactedMarker) {
			t.Fatalf("response header not redacted: %q", resp.Header.Get("X-Echo"))
		}
	})

	t.Run("basic auth echo", func(t *testing.T) {
		encodedSecret := base64.StdEncoding.EncodeToString([]byte("user:" + secretVal))
		req, err := http.NewRequest(http.MethodPost, upstream.URL+"/echo-basic", strings.NewReader(""))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("user:"+placeholder)))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		<-seen
		if strings.Contains(string(body), secretVal) || strings.Contains(string(body), encodedSecret) {
			t.Fatalf("response body leaked Basic secret: %q", body)
		}
		if strings.Contains(resp.Header.Get("X-Echo"), secretVal) || strings.Contains(resp.Header.Get("X-Echo"), encodedSecret) {
			t.Fatalf("response header leaked Basic secret: %q", resp.Header.Get("X-Echo"))
		}
		if !strings.Contains(string(body), redactedMarker) {
			t.Fatalf("Basic response body not redacted: %q", body)
		}
	})

	stats := b.Stats()
	if stats.Scrubbed < 2 {
		t.Fatalf("Scrubbed = %d, want >= 2", stats.Scrubbed)
	}
	if stats.Blocked != 0 {
		t.Fatalf("Blocked = %d, want 0", stats.Blocked)
	}
	saw := false
	for _, ev := range stats.Events {
		if ev.Action != "response_scrubbed" {
			continue
		}
		saw = true
		if ev.Host != "127.0.0.1" || ev.Method != http.MethodPost {
			t.Fatalf("unexpected scrub event: %+v", ev)
		}
		if strings.Contains(ev.Path, "?") || strings.Contains(ev.Path, secretVal) {
			t.Fatalf("scrub event leaked value: %+v", ev)
		}
	}
	if !saw {
		t.Fatal("missing response_scrubbed event")
	}
}

func TestOversizeRequestRejectedBeforeDial(t *testing.T) {
	t.Parallel()
	const secretVal = "request-too-large-secret-value"
	var hits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    "TOKEN",
			Value:      secretVal,
			AllowHosts: []string{"127.0.0.1"},
		}},
		TempRoot:          t.TempDir(),
		MaxBodyBytes:      16,
		UpstreamTLSConfig: upstreamTLSConfig(t, upstream),
	})
	placeholder := b.Placeholders()["TOKEN"]
	reqBody := strings.Repeat("a", 64) + placeholder
	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/big", strings.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+placeholder)
	resp, err := newChildClient(t, b).Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	gotBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413 (body: %s)", resp.StatusCode, gotBody)
	}
	const wantBody = "{\"error\":\"withhold_broker_body_too_large\",\"message\":\"request body exceeds broker inspection limit\"}\n"
	if string(gotBody) != wantBody {
		t.Fatalf("body = %q, want %q", gotBody, wantBody)
	}
	if !resp.Close {
		t.Fatal("oversize request response did not close the connection")
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream received %d requests, want 0", hits.Load())
	}
	stats := b.Stats()
	if stats.Injected != 0 || stats.Blocked != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestOversizeResponseStreamsAndScrubsOverlap(t *testing.T) {
	t.Parallel()
	const secretVal = "stream-secret-value-ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const maxBody = int64(64)
	responseBody := strings.Repeat("a", 50) + secretVal + strings.Repeat("b", 500)
	wantBody := strings.Repeat("a", 50) + redactedMarker + strings.Repeat("b", 500)

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, responseBody)
	}))
	defer upstream.Close()

	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    "TOKEN",
			Value:      secretVal,
			AllowHosts: []string{"127.0.0.1"},
		}},
		TempRoot:          t.TempDir(),
		MaxBodyBytes:      maxBody,
		UpstreamTLSConfig: upstreamTLSConfig(t, upstream),
	})
	client := newChildClient(t, b)
	resp, err := client.Get(upstream.URL + "/large")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(string(got), secretVal) {
		t.Fatalf("response leaked secret: %q", got)
	}
	if string(got) != wantBody {
		t.Fatalf("body mismatch: got len=%d want len=%d", len(got), len(wantBody))
	}
	if resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("Content-Encoding = %q, want empty", resp.Header.Get("Content-Encoding"))
	}
	if resp.Header.Get("Content-Length") != "" || resp.ContentLength != -1 {
		t.Fatalf("Content-Length header=%q field=%d, want stripped", resp.Header.Get("Content-Length"), resp.ContentLength)
	}
	stats := b.Stats()
	if stats.Scrubbed != 1 {
		t.Fatalf("Scrubbed = %d, want 1", stats.Scrubbed)
	}
	events := 0
	for _, ev := range stats.Events {
		if ev.Action == "response_scrubbed" {
			events++
		}
	}
	if events != 1 {
		t.Fatalf("response_scrubbed events = %d, want 1", events)
	}
}

func TestLargeResponseWithoutSecretsStreamsIntact(t *testing.T) {
	t.Parallel()
	responseBody := strings.Repeat("download-block-", 10000)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, responseBody)
	}))
	defer upstream.Close()

	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    "TOKEN",
			Value:      "unrelated-secret-value-0001",
			AllowHosts: []string{"127.0.0.1"},
		}},
		TempRoot:          t.TempDir(),
		MaxBodyBytes:      128,
		UpstreamTLSConfig: upstreamTLSConfig(t, upstream),
	})
	client := newChildClient(t, b)
	resp, err := client.Get(upstream.URL + "/download")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(got) != responseBody {
		t.Fatalf("large response changed: got len=%d want len=%d", len(got), len(responseBody))
	}
	if resp.Header.Get("Content-Length") != "" || resp.ContentLength != -1 {
		t.Fatalf("streamed response kept Content-Length header=%q field=%d", resp.Header.Get("Content-Length"), resp.ContentLength)
	}
	if stats := b.Stats(); stats.Scrubbed != 0 || stats.Blocked != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestRequestContentEncoding(t *testing.T) {
	t.Parallel()
	const secretVal = "encoded-request-secret-value-1234"
	const varName = "TOKEN"

	for _, tc := range contentEncoders {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu            sync.Mutex
				gotBody       string
				gotEncoding   string
				gotContentLen int64
			)
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				gotBody = string(body)
				gotEncoding = r.Header.Get("Content-Encoding")
				gotContentLen = r.ContentLength
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			}))
			defer upstream.Close()

			b := startSingleSecretTLSBroker(t, varName, secretVal, upstreamTLSConfig(t, upstream))
			placeholder := b.Placeholders()[varName]
			plain := `{"key":"` + placeholder + `","pad":"` + strings.Repeat("x", 100) + `"}`
			wantPlain := `{"key":"` + secretVal + `","pad":"` + strings.Repeat("x", 100) + `"}`
			req, err := http.NewRequest(http.MethodPost, upstream.URL+"/encoded", bytes.NewReader(tc.encode(t, []byte(plain))))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Encoding", tc.encoding)
			req.Header.Set("Content-Type", "application/json")
			doOK(t, newChildClient(t, b), req)

			mu.Lock()
			body, encoding, contentLen := gotBody, gotEncoding, gotContentLen
			mu.Unlock()
			if encoding != "" {
				t.Fatalf("upstream Content-Encoding = %q, want stripped", encoding)
			}
			if body != wantPlain {
				t.Fatalf("upstream body = %q, want %q", body, wantPlain)
			}
			if contentLen != int64(len(wantPlain)) {
				t.Fatalf("upstream ContentLength = %d, want %d", contentLen, len(wantPlain))
			}
		})
	}

	t.Run("unsupported", func(t *testing.T) {
		var hits atomic.Int32
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()
		b := startSingleSecretTLSBroker(t, varName, secretVal, upstreamTLSConfig(t, upstream))
		for _, tc := range []struct {
			name, encoding string
			body           []byte
		}{
			{"unsupported", "compress", []byte("value")},
			{"stacked", "gzip, deflate", gzipTestBody(t, []byte("value"))},
			{"corrupt gzip", "gzip", []byte("not-a-gzip-stream")},
			{"corrupt deflate", "deflate", []byte("not-a-zlib-stream")},
			{"corrupt zstd", "zstd", []byte("not-zstd")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req, err := http.NewRequest(http.MethodPost, upstream.URL+"/unsupported", bytes.NewReader(tc.body))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Encoding", tc.encoding)
				resp, err := newChildClient(t, b).Do(req)
				if err != nil {
					t.Fatalf("Do: %v", err)
				}
				defer resp.Body.Close()
				respBody, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != http.StatusUnsupportedMediaType {
					t.Fatalf("status = %d, want 415 (body: %s)", resp.StatusCode, respBody)
				}
				if !strings.Contains(string(respBody), "withhold_broker_unsupported_encoding") {
					t.Fatalf("unexpected 415 body: %s", respBody)
				}
			})
		}
		if hits.Load() != 0 {
			t.Fatalf("upstream received %d requests, want 0", hits.Load())
		}
	})

	t.Run("decompressed too large", func(t *testing.T) {
		var hits atomic.Int32
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()
		b := startTestBroker(t, Options{
			Secrets: []Secret{{
				VarName:    varName,
				Value:      secretVal,
				AllowHosts: []string{"127.0.0.1"},
			}},
			TempRoot:          t.TempDir(),
			MaxBodyBytes:      64,
			UpstreamTLSConfig: upstreamTLSConfig(t, upstream),
		})
		req, err := http.NewRequest(http.MethodPost, upstream.URL+"/bomb", bytes.NewReader(gzipTestBody(t, make([]byte, 4096))))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Encoding", "gzip")
		resp, err := newChildClient(t, b).Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413 (body: %s)", resp.StatusCode, respBody)
		}
		if !strings.Contains(string(respBody), "withhold_broker_body_too_large") {
			t.Fatalf("unexpected 413 body: %s", respBody)
		}
		if hits.Load() != 0 {
			t.Fatalf("upstream received %d requests, want 0", hits.Load())
		}
	})

	t.Run("decompressed zstd too large", func(t *testing.T) {
		var hits atomic.Int32
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()
		b := startTestBroker(t, Options{
			Secrets: []Secret{{
				VarName:    varName,
				Value:      secretVal,
				AllowHosts: []string{"127.0.0.1"},
			}},
			TempRoot:          t.TempDir(),
			MaxBodyBytes:      64,
			UpstreamTLSConfig: upstreamTLSConfig(t, upstream),
		})
		req, err := http.NewRequest(http.MethodPost, upstream.URL+"/bomb", bytes.NewReader(zstdTestBody(t, make([]byte, 4096))))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Encoding", "zstd")
		resp, err := newChildClient(t, b).Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413 (body: %s)", resp.StatusCode, respBody)
		}
		if !strings.Contains(string(respBody), "withhold_broker_body_too_large") {
			t.Fatalf("unexpected 413 body: %s", respBody)
		}
		if hits.Load() != 0 {
			t.Fatalf("upstream received %d requests, want 0", hits.Load())
		}
	})
}

func TestResponseContentEncoding(t *testing.T) {
	t.Parallel()
	const secretVal = "encoded-response-secret-value-5678"
	const varName = "TOKEN"

	for _, tc := range contentEncoders {
		t.Run(tc.name, func(t *testing.T) {
			payload := []byte("prefix-" + secretVal + "-suffix")
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Encoding", tc.encoding)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(tc.encode(t, payload))
			}))
			defer upstream.Close()
			b := startSingleSecretTLSBroker(t, varName, secretVal, upstreamTLSConfig(t, upstream))
			resp, err := newChildClient(t, b).Get(upstream.URL + "/encoded")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			defer resp.Body.Close()
			got, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body: %s)", resp.StatusCode, got)
			}
			want := "prefix-" + redactedMarker + "-suffix"
			if string(got) != want {
				t.Fatalf("body = %q, want %q", got, want)
			}
			if resp.Header.Get("Content-Encoding") != "" {
				t.Fatalf("Content-Encoding = %q, want stripped", resp.Header.Get("Content-Encoding"))
			}
			if resp.Header.Get("Content-Length") != "" || resp.ContentLength != -1 {
				t.Fatalf("Content-Length header=%q field=%d, want stripped", resp.Header.Get("Content-Length"), resp.ContentLength)
			}
			if stats := b.Stats(); stats.Scrubbed != 1 {
				t.Fatalf("Scrubbed = %d, want 1", stats.Scrubbed)
			}
		})
	}

	t.Run("unsupported and corrupt", func(t *testing.T) {
		validGzip := gzipTestBody(t, []byte("secret-"+secretVal))
		cases := []struct {
			name, encoding string
			body           []byte
		}{
			{"unsupported", "compress", []byte("value-" + secretVal)},
			{"stacked", "gzip, deflate", validGzip},
			{"corrupt header", "gzip", []byte("not-gzip")},
			{"corrupt zstd", "zstd", []byte("not-zstd")},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Encoding", tc.encoding)
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(tc.body)
				}))
				defer upstream.Close()
				b := startSingleSecretTLSBroker(t, varName, secretVal, upstreamTLSConfig(t, upstream))
				resp, err := newChildClient(t, b).Get(upstream.URL + "/bad-encoding")
				if err != nil {
					t.Fatalf("Get: %v", err)
				}
				defer resp.Body.Close()
				got, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != http.StatusBadGateway {
					t.Fatalf("status = %d, want 502 (body: %s)", resp.StatusCode, got)
				}
				if !strings.Contains(string(got), "withhold_broker_unsupported_encoding") {
					t.Fatalf("unexpected 502 body: %s", got)
				}
				if strings.Contains(string(got), secretVal) {
					t.Fatalf("502 body leaked secret: %s", got)
				}
			})
		}
	})

	t.Run("corrupt checksum streams without leaking", func(t *testing.T) {
		validGzip := gzipTestBody(t, []byte("secret-"+secretVal))
		corruptGzip := append([]byte(nil), validGzip...)
		corruptGzip[len(corruptGzip)-1] ^= 0xff
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(corruptGzip)
		}))
		defer upstream.Close()
		b := startSingleSecretTLSBroker(t, varName, secretVal, upstreamTLSConfig(t, upstream))
		resp, err := newChildClient(t, b).Get(upstream.URL + "/corrupt-checksum")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if string(got) != "secret-"+redactedMarker {
			t.Fatalf("corrupt stream body = %q, want scrubbed prefix", got)
		}
		if strings.Contains(string(got), secretVal) {
			t.Fatalf("corrupt stream leaked secret: %s", got)
		}
	})

	t.Run("no-body responses with content encoding", func(t *testing.T) {
		cases := []struct {
			name, method, encoding string
			status                 int
		}{
			{"HEAD zstd", http.MethodHead, "zstd", http.StatusOK},
			{"HEAD unknown", http.MethodHead, "lz4", http.StatusOK},
			{"204 zstd", http.MethodGet, "zstd", http.StatusNoContent},
			{"204 unknown", http.MethodGet, "lz4", http.StatusNoContent},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Encoding", tc.encoding)
					w.WriteHeader(tc.status)
				}))
				defer upstream.Close()
				b := startSingleSecretTLSBroker(t, varName, secretVal, upstreamTLSConfig(t, upstream))
				req, err := http.NewRequest(tc.method, upstream.URL+"/no-body", nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := newChildClient(t, b).Do(req)
				if err != nil {
					t.Fatalf("Do: %v", err)
				}
				defer resp.Body.Close()
				got, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != tc.status {
					t.Fatalf("status = %d, want %d (body: %s)", resp.StatusCode, tc.status, got)
				}
				if strings.Contains(string(got), secretVal) {
					t.Fatalf("no-body response leaked secret: %s", got)
				}
			})
		}
	})

	t.Run("large encoded response streams", func(t *testing.T) {
		responseBody := strings.Repeat("a", 50) + secretVal + strings.Repeat("b", 2000)
		wantBody := strings.Repeat("a", 50) + redactedMarker + strings.Repeat("b", 2000)
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzipTestBody(t, []byte(responseBody)))
		}))
		defer upstream.Close()
		b := startTestBroker(t, Options{
			Secrets: []Secret{{
				VarName:    varName,
				Value:      secretVal,
				AllowHosts: []string{"127.0.0.1"},
			}},
			TempRoot:          t.TempDir(),
			MaxBodyBytes:      64,
			UpstreamTLSConfig: upstreamTLSConfig(t, upstream),
		})
		resp, err := newChildClient(t, b).Get(upstream.URL + "/large-gzip")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if strings.Contains(string(got), secretVal) {
			t.Fatalf("response leaked secret: %q", got)
		}
		if string(got) != wantBody {
			t.Fatalf("body mismatch: got len=%d want len=%d", len(got), len(wantBody))
		}
		if resp.Header.Get("Content-Encoding") != "" {
			t.Fatalf("Content-Encoding = %q, want stripped", resp.Header.Get("Content-Encoding"))
		}
		if resp.Header.Get("Content-Length") != "" || resp.ContentLength != -1 {
			t.Fatalf("Content-Length header=%q field=%d, want stripped", resp.Header.Get("Content-Length"), resp.ContentLength)
		}
		if stats := b.Stats(); stats.Scrubbed != 1 {
			t.Fatalf("Scrubbed = %d, want 1", stats.Scrubbed)
		}
	})
}

func TestAcceptEncodingAlwaysStripped(t *testing.T) {
	t.Parallel()
	const secretVal = "accept-encoding-secret-value"
	var (
		mu   sync.Mutex
		seen []string
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Accept-Encoding"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	b := startSingleSecretTLSBroker(t, "TOKEN", secretVal, upstreamTLSConfig(t, upstream))
	client := newChildClient(t, b)

	req, err := http.NewRequest(http.MethodGet, upstream.URL+"/ae", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept-Encoding", "gzip, br")
	doOK(t, client, req)
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != "" {
		t.Fatalf("upstream saw Accept-Encoding %q, want one stripped request", seen)
	}
}

func TestOverlapScrubReaderAcrossChunkBoundaries(t *testing.T) {
	t.Parallel()
	const secret = "SECRETVALUE123456"
	remote := "abc" + secret + "xyz"
	for _, size := range []int{1, 2, 3, 5, 7} {
		patterns := []string{secret}
		redactions := 0
		src := &chunkedTestReader{data: []byte(remote), size: size}
		reader := newPatternScrubReader(src, patterns, newScrubReplacer(patterns), func() { redactions++ })
		got, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("chunk size %d: read: %v", size, err)
		}
		want := "abc" + redactedMarker + "xyz"
		if string(got) != want {
			t.Fatalf("chunk size %d: got %q, want %q", size, got, want)
		}
		if redactions != 1 {
			t.Fatalf("chunk size %d: redactions = %d, want 1", size, redactions)
		}
	}
}

func TestBrokerStripsResponseTrailersOnCONNECT(t *testing.T) {
	t.Parallel()
	const secret = "trailer-secret-value-99887766"
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Leaked-Trailer")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("a"), 2048))
		w.Header().Set("X-Leaked-Trailer", "Bearer "+secret)
	}))
	defer upstream.Close()

	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    "API_KEY",
			Value:      secret,
			AllowHosts: []string{upstreamURL.Hostname()},
		}},
		MaxBodyBytes:      512,
		TempRoot:          t.TempDir(),
		UpstreamTLSConfig: upstreamTLSConfig(t, upstream),
	})
	client := newChildClient(t, b)
	req, err := http.NewRequest(http.MethodGet, upstream.URL+"/stream-trailer", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+b.Placeholders()["API_KEY"])
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	if got := resp.Trailer.Get("X-Leaked-Trailer"); strings.Contains(got, secret) {
		t.Fatalf("upstream trailer leaked real secret: %q", got)
	}
}

func TestSSEStreamsIncrementallyAndScrubsChunks(t *testing.T) {
	t.Parallel()
	const secretVal = "sse-secret-value-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	for _, useTLS := range []bool{false, true} {
		name := "http"
		if useTLS {
			name = "https"
		}
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				flusher, ok := w.(http.Flusher)
				if !ok {
					http.Error(w, "flusher unsupported", http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				flusher.Flush()
				_, _ = io.WriteString(w, "data: first-token\n\n")
				flusher.Flush()
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				half := len(secretVal) / 2
				_, _ = io.WriteString(w, "data: before-"+secretVal[:half])
				flusher.Flush()
				time.Sleep(10 * time.Millisecond)
				_, _ = io.WriteString(w, secretVal[half:]+"-after\n\n")
				flusher.Flush()
			})

			var upstream *httptest.Server
			const upstreamTimeout = 150 * time.Millisecond
			opts := Options{
				Secrets: []Secret{{
					VarName:    "TOKEN",
					Value:      secretVal,
					AllowHosts: []string{"127.0.0.1"},
				}},
				TempRoot:        t.TempDir(),
				UpstreamTimeout: upstreamTimeout,
			}
			if useTLS {
				upstream = httptest.NewTLSServer(handler)
				opts.UpstreamTLSConfig = upstreamTLSConfig(t, upstream)
			} else {
				upstream = httptest.NewServer(handler)
			}
			defer upstream.Close()
			b := startTestBroker(t, opts)
			req, err := http.NewRequest(http.MethodGet, upstream.URL+"/events", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+b.Placeholders()["TOKEN"])
			resp, err := newChildClient(t, b).Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			defer resp.Body.Close()
			if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
				t.Fatalf("Content-Type = %q, want text/event-stream", ct)
			}
			br := bufio.NewReader(resp.Body)
			type lineResult struct {
				line string
				err  error
			}
			readLine := func() string {
				done := make(chan lineResult, 1)
				go func() {
					line, err := br.ReadString('\n')
					done <- lineResult{line: line, err: err}
				}()
				select {
				case res := <-done:
					if res.err != nil {
						t.Fatalf("read SSE line: %v", res.err)
					}
					return res.line
				case <-time.After(2 * time.Second):
					t.Fatal("timed out waiting for incremental SSE chunk before upstream finished")
					return ""
				}
			}
			if line := readLine(); line != "data: first-token\n" {
				t.Fatalf("first SSE line = %q", line)
			}
			if line := readLine(); line != "\n" {
				t.Fatalf("first SSE terminator = %q", line)
			}
			time.Sleep(2 * upstreamTimeout)
			close(release)
			line := readLine()
			wantLine := "data: before-" + redactedMarker + "-after\n"
			if line != wantLine {
				t.Fatalf("second SSE line = %q, want %q", line, wantLine)
			}
			if line := readLine(); line != "\n" {
				t.Fatalf("second SSE terminator = %q", line)
			}
			if stats := b.Stats(); stats.Scrubbed != 1 {
				t.Fatalf("Scrubbed = %d, want 1", stats.Scrubbed)
			}
		})
	}
}

func TestConnectTunnelNormalizesHTTP10UpstreamForScrubbing(t *testing.T) {
	t.Parallel()
	const secretVal = "sk-http10-secret-value-987654321"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var (
		mu        sync.Mutex
		sawAuth   string
		doneServe = make(chan struct{})
	)
	go func() {
		defer close(doneServe)
		c, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer c.Close()
		req, readErr := http.ReadRequest(bufio.NewReader(c))
		if readErr != nil {
			return
		}
		mu.Lock()
		sawAuth = req.Header.Get("Authorization")
		mu.Unlock()
		body := `{"ok":true,"echo":"` + secretVal + `"}`
		_, _ = fmt.Fprintf(c, "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}()

	b := startTestBroker(t, Options{
		Secrets: []Secret{{
			VarName:    "OPENAI_API_KEY",
			Value:      secretVal,
			AllowHosts: []string{"127.0.0.1"},
		}},
		TempRoot: t.TempDir(),
	})
	ph := b.Placeholders()["OPENAI_API_KEY"]

	conn, br := dialProxyCONNECT(t, b, ln.Addr().String())
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "GET /v1/test HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n\r\n", ln.Addr().String(), ph); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read chunked body (HTTP/1.0 upstream framing): %v", err)
	}
	if resp.ProtoMajor != 1 || resp.ProtoMinor != 1 {
		t.Fatalf("response proto = %s, want HTTP/1.1", resp.Proto)
	}
	if string(body) != `{"ok":true,"echo":"[WITHHELD]"}` {
		t.Fatalf("body = %q, want scrubbed JSON", string(body))
	}
	<-doneServe
	mu.Lock()
	gotAuth := sawAuth
	mu.Unlock()
	if gotAuth != "Bearer "+secretVal {
		t.Fatalf("upstream auth = %q, want injected secret", gotAuth)
	}
}

func TestBrokerScrubsJSONEscapedSecrets(t *testing.T) {
	t.Parallel()
	const secretVal = `sk&live/val"quote<1>`
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Emit both Go HTML-escaped JSON and PHP/JS-style escaped-slash JSON.
		goEncoded, _ := json.Marshal(secretVal)
		phpEncoded := `"` + `sk&live\/val\"quote<1>` + `"`
		_, _ = fmt.Fprintf(w, `{"go":%s,"php":%s}`, goEncoded, phpEncoded)
	}))
	defer upstream.Close()

	b := startSingleSecretTLSBroker(t, "API_KEY", secretVal, upstreamTLSConfig(t, upstream))
	resp, err := newChildClient(t, b).Get(upstream.URL + "/echo")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), "sk&live") || strings.Contains(string(body), `sk\u0026live`) {
		t.Fatalf("JSON-escaped secret leaked in response: %s", body)
	}
	want := fmt.Sprintf(`{"go":"%s","php":"%s"}`, redactedMarker, redactedMarker)
	if string(body) != want {
		t.Fatalf("body = %q, want %q", string(body), want)
	}
}

func TestConnectTunnelExpectContinueAndStatusScrubbing(t *testing.T) {
	t.Parallel()
	const secret = "sk-status-expect-secret-123456"
	var mu sync.Mutex
	var gotBody string
	var gotExpect string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expectHdr := r.Header.Get("Expect")
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotExpect = expectHdr
		gotBody = string(data)
		mu.Unlock()
		// Write a raw HTTP response whose reason phrase echoes the secret.
		if hj, ok := w.(http.Hijacker); ok {
			conn, buf, err := hj.Hijack()
			if err == nil {
				_, _ = io.WriteString(buf, "HTTP/1.1 200 OK "+secret+"\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
				_ = buf.Flush()
				_ = conn.Close()
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	b := startSingleSecretTLSBroker(t, "API_KEY", secret, upstream.Client().Transport.(*http.Transport).TLSClientConfig)
	placeholder := b.Placeholders()["API_KEY"]
	client := newChildClient(t, b)
	client.Timeout = 5 * time.Second

	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/submit", strings.NewReader("token="+placeholder))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Expect", "100-continue")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Expect: 100-continue over CONNECT failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(resp.Status, secret) || !strings.Contains(resp.Status, "[WITHHELD]") {
		t.Fatalf("resp.Status did not scrub secret reason phrase (status code=%d)", resp.StatusCode)
	}
	mu.Lock()
	body, expect := gotBody, gotExpect
	mu.Unlock()
	if body != "token="+secret {
		t.Fatalf("upstream body did not receive injected secret")
	}
	if expect != "" {
		t.Fatalf("upstream received Expect header %q, want stripped", expect)
	}
}
