package broker

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCheckBlockedIP(t *testing.T) {
	t.Parallel()
	blockedCases := []struct {
		name       string
		ip         string
		targetHost string
	}{
		{"AWS/GCP/Azure IMDS", "169.254.169.254", "169.254.169.254"},
		{"ECS metadata", "169.254.170.2", "169.254.170.2"},
		{"Alibaba IMDS", "100.100.100.200", "100.100.100.200"},
		{"IPv4-mapped Alibaba IMDS", "::ffff:100.100.100.200", "::ffff:100.100.100.200"},
		{"IPv4 link-local", "169.254.1.10", "metadata.internal"},
		{"AWS IPv6 IMDS", "fd00:ec2::254", "fd00:ec2::254"},
		{"AWS EKS Pod Identity IPv6", "fd00:ec2::23", "fd00:ec2::23"},
		{"GCP IPv6 metadata", "fd20:ce::254", "fd20:ce::254"},
		{"Oracle IPv6 metadata", "fd00:c1::a9fe:a9fe", "fd00:c1::a9fe:a9fe"},
		{"Akamai/Linode IPv6 metadata", "fd00:a9fe:a9fe::1", "fd00:a9fe:a9fe::1"},
		{"Scaleway IPv6 metadata", "fd00:42::42", "fd00:42::42"},
		{"AWS IPv6 IMDS with zone", "fd00:ec2::254%0", "fd00:ec2::254%0"},
		{"AWS IPv6 IMDS with iface zone", "fd00:ec2::254%eth0", "fd00:ec2::254%eth0"},
		{"IPv6 link-local", "fe80::1", "fe80::1"},
		{"IPv6 link-local with zone", "fe80::1%eth0", "fe80::1%eth0"},
		{"IPv6 link-local multicast", "ff02::1", "ff02::1"},
		{"IPv4-mapped IMDS", "::ffff:169.254.169.254", "::ffff:169.254.169.254"},
		{"IPv4 unspecified", "0.0.0.0", "0.0.0.0"},
		{"IPv6 unspecified", "::", "::"},
		{"IPv6 unspecified with zone", "::%0", "::%0"},
		{"DNS rebind to IPv4 loopback", "127.0.0.1", "rebind.evil.example"},
		{"DNS rebind to IPv4 loopback subnet", "127.0.0.42", "rebind.evil.example"},
		{"DNS rebind to IPv6 loopback", "::1", "rebind.evil.example"},
		{"DNS rebind to mapped loopback", "::ffff:127.0.0.1", "rebind.evil.example"},
	}
	for _, tc := range blockedCases {
		t.Run("block/"+tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.ip)
			if _, blocked := checkBlockedIP(addr, tc.targetHost); !blocked {
				t.Fatalf("checkBlockedIP(%s, %q) = allowed, want blocked", tc.ip, tc.targetHost)
			}
		})
	}

	allowedCases := []struct {
		name       string
		ip         string
		targetHost string
	}{
		{"literal localhost IPv4", "127.0.0.1", "localhost"},
		{"literal localhost IPv6", "::1", "localhost"},
		{"literal 127.0.0.1", "127.0.0.1", "127.0.0.1"},
		{"literal ::1", "::1", "::1"},
		{"RFC1918 10/8", "10.20.30.40", "internal.corp.local"},
		{"RFC1918 172.16/12", "172.18.0.5", "docker-api.internal"},
		{"RFC1918 192.168/16", "192.168.1.50", "router.lan"},
		{"Tailscale CGNAT 100.64/10", "100.64.0.12", "api.tailnet.ts.net"},
		{"public IPv4", "93.184.216.34", "example.com"},
		{"public IPv6", "2606:2800:220:1:248:1893:25c8:1946", "example.com"},
	}
	for _, tc := range allowedCases {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.ip)
			if reason, blocked := checkBlockedIP(addr, tc.targetHost); blocked {
				t.Fatalf("checkBlockedIP(%s, %q) = blocked (%s), want allowed", tc.ip, tc.targetHost, reason)
			}
		})
	}

	// Literal targets carrying IPv6 zone IDs are always blocked by checkBlockedLiteralTarget.
	for _, literal := range []string{"fd00:ec2::254%0", "fd00:ec2::254%250", "::%0", "fe80::1%eth0", "::1%lo0", "2001:db8::1%eth0"} {
		if _, blocked := checkBlockedLiteralTarget(literal); !blocked {
			t.Fatalf("checkBlockedLiteralTarget(%q) = allowed, want blocked", literal)
		}
	}
}

func TestBrokerBlocksIMDSAndDNSRebindingToLoopback(t *testing.T) {
	t.Parallel()
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, upstreamPort, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	b, err := Start(Options{
		Secrets: []Secret{{
			VarName:    "API_KEY",
			Value:      "real-secret-value-1234",
			AllowHosts: []string{"127.0.0.1", "localhost"},
		}},
		LookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
			switch host {
			case "rebind.evil.test":
				return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
			case "mixed-imds.evil.test":
				return []net.IPAddr{
					{IP: net.ParseIP("93.184.216.34")},
					{IP: net.ParseIP("169.254.169.254")},
				}, nil
			default:
				return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = b.Close() }()

	client := newChildClient(t, b)

	// 1. Literal 127.0.0.1 and localhost pass through normally.
	resp, err := client.Get(upstream.URL + "/health")
	if err != nil {
		t.Fatalf("literal loopback GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || upstreamHits.Load() != 1 {
		t.Fatalf("literal loopback status=%d hits=%d, want 200 and 1", resp.StatusCode, upstreamHits.Load())
	}

	// 2. Non-loopback hostname DNS-rebinding to 127.0.0.1 is blocked with 403 and zero upstream hits.
	resp, err = client.Get("http://rebind.evil.test:" + upstreamPort + "/steal")
	if err != nil {
		t.Fatalf("rebind GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("rebind status = %d, want 403; body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "withhold_broker_egress_blocked") {
		t.Fatalf("rebind body = %s, want withhold_broker_egress_blocked", body)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("upstream received request from DNS-rebound host (hits=%d)", upstreamHits.Load())
	}

	// 3. Mixed DNS response containing IMDS IP fails closed before dialing any IP.
	resp, err = client.Get("http://mixed-imds.evil.test:80/latest/meta-data/")
	if err != nil {
		t.Fatalf("mixed-imds GET: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "withhold_broker_egress_blocked") {
		t.Fatalf("mixed-imds status=%d body=%s", resp.StatusCode, body)
	}

	// 4. Literal IMDS IPv4 and IPv6 (including scoped IPv6 zone IDs) fail closed
	// on both HTTP and HTTPS CONNECT and never suggest allow_egress.
	for _, target := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://169.254.170.2/v2/credentials",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://[fd00:ec2::254%250]/latest/meta-data/",
		"http://[::%250]/",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
	} {
		resp, err = client.Get(target)
		if err != nil {
			t.Fatalf("IMDS GET %s: %v", target, err)
		}
		body, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "withhold_broker_egress_blocked") {
			t.Fatalf("IMDS %s: status=%d body=%s", target, resp.StatusCode, body)
		}
		if strings.Contains(string(body), "allow_egress") {
			t.Fatalf("IMDS %s 403 hint must not suggest allow_egress: %s", target, body)
		}
	}
	for _, httpsTarget := range []string{
		"https://169.254.169.254/latest/meta-data/",
		"https://[fd00:ec2::254]/latest/meta-data/",
	} {
		_, err = client.Get(httpsTarget)
		if err == nil || !strings.Contains(err.Error(), "Forbidden") {
			t.Fatalf("HTTPS CONNECT %s err = %v, want Forbidden", httpsTarget, err)
		}
	}
	// Raw CONNECT with percent-encoded IPv6 zone IDs directly exercises handleConnect.
	proxyURL, err := url.Parse(b.ProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	proxyAuth := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.String()))
	for _, connectTarget := range []string{
		"[fd00:ec2::254%250]:443",
		"[::%250]:443",
	} {
		conn, dialErr := net.Dial("tcp", proxyURL.Host)
		if dialErr != nil {
			t.Fatalf("dial proxy for CONNECT %s: %v", connectTarget, dialErr)
		}
		_, _ = io.WriteString(conn, "CONNECT "+connectTarget+" HTTP/1.1\r\nHost: "+connectTarget+"\r\nProxy-Authorization: Basic "+proxyAuth+"\r\n\r\n")
		connectResp, readErr := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if readErr != nil {
			_ = conn.Close()
			t.Fatalf("read CONNECT %s response: %v", connectTarget, readErr)
		}
		connectBody, _ := io.ReadAll(connectResp.Body)
		_ = connectResp.Body.Close()
		_ = conn.Close()
		if connectResp.StatusCode != http.StatusForbidden || !strings.Contains(string(connectBody), "withhold_broker_egress_blocked") {
			t.Fatalf("CONNECT %s status=%d body=%s", connectTarget, connectResp.StatusCode, connectBody)
		}
		if strings.Contains(string(connectBody), "allow_egress") {
			t.Fatalf("CONNECT %s 403 hint must not suggest allow_egress: %s", connectTarget, connectBody)
		}
	}

	// Verify audit stats recorded blocked_egress events.
	stats := b.Stats()
	egressBlocks := 0
	for _, ev := range stats.Events {
		if ev.Action == "blocked_egress" {
			egressBlocks++
		}
	}
	if egressBlocks < 6 {
		t.Fatalf("blocked_egress audit events = %d, want >= 6 (events=%+v)", egressBlocks, stats.Events)
	}
}

func TestBrokerStrictEgressHTTPAndHTTPSConnect(t *testing.T) {
	t.Parallel()
	var allowedHits, deniedHits atomic.Int32
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "allowed-ok")
	}))
	defer allowedSrv.Close()

	deniedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deniedHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "denied-should-not-happen")
	}))
	defer deniedSrv.Close()

	// StrictEgress broker with ZERO secrets and allow_egress = ["127.0.0.1"].
	b, err := Start(Options{
		StrictEgress: true,
		AllowEgress:  []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("Start strict_egress with 0 secrets: %v", err)
	}
	defer func() { _ = b.Close() }()

	client := newChildClient(t, b)

	// Allowed host succeeds.
	resp, err := client.Get(allowedSrv.URL + "/ok")
	if err != nil {
		t.Fatalf("allowed GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || allowedHits.Load() != 1 {
		t.Fatalf("allowed GET status=%d hits=%d", resp.StatusCode, allowedHits.Load())
	}

	// Unapproved host over plain HTTP is blocked with 403 (even with no secret in request!).
	_, deniedPort, _ := net.SplitHostPort(deniedSrv.Listener.Addr().String())
	resp, err = client.Get("http://localhost:" + deniedPort + "/exfil")
	if err != nil {
		t.Fatalf("denied HTTP GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("denied HTTP status = %d, want 403; body=%s", resp.StatusCode, body)
	}
	var payload brokerForbiddenBody
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("unmarshal 403 body: %v (%s)", err, body)
	}
	if payload.Error != "withhold_broker_egress_blocked" || payload.Host != "localhost" {
		t.Fatalf("unexpected 403 payload: %+v", payload)
	}
	if !strings.Contains(payload.Hint, "allow_egress") {
		t.Fatalf("strict_egress 403 hint should suggest allow_egress: %+v", payload)
	}
	if deniedHits.Load() != 0 {
		t.Fatalf("denied upstream received traffic (%d hits)", deniedHits.Load())
	}

	// IMDS under strict_egress is attributed to SSRF/IMDS protection, NOT allow_egress.
	resp, err = client.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		t.Fatalf("IMDS under strict_egress GET: %v", err)
	}
	imdsBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || strings.Contains(string(imdsBody), "allow_egress") || !strings.Contains(string(imdsBody), "cannot be allowlisted") {
		t.Fatalf("IMDS under strict_egress status=%d body=%s", resp.StatusCode, imdsBody)
	}

	// Unapproved host over HTTPS CONNECT is rejected before tunneling (403 Forbidden).
	_, err = client.Get("https://evil.example.test/exfil")
	if err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("HTTPS CONNECT to unapproved host err = %v, want Forbidden", err)
	}
}
