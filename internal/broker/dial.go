package broker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/cquark7/withhold/internal/policy"
)

var cloudMetadataAddrs = []netip.Addr{
	netip.MustParseAddr("100.100.100.200"),    // Alibaba Cloud IMDS
	netip.MustParseAddr("fd00:ec2::254"),      // AWS IPv6 IMDS
	netip.MustParseAddr("fd00:ec2::23"),       // AWS EKS Pod Identity (IPv6)
	netip.MustParseAddr("fd20:ce::254"),       // GCP IPv6 metadata
	netip.MustParseAddr("fd00:c1::a9fe:a9fe"), // Oracle Cloud IPv6 metadata
	netip.MustParseAddr("fd00:a9fe:a9fe::1"),  // Akamai / Linode IPv6 metadata
	netip.MustParseAddr("fd00:42::42"),        // Scaleway IPv6 metadata
}

// blockedDialError indicates that safeDialContext refused to dial a target
// because its IP or resolved DNS address violates SSRF/IMDS/loopback-rebind
// invariants.
type blockedDialError struct {
	Host   string
	Reason string
}

func (e *blockedDialError) Error() string {
	return fmt.Sprintf("broker: blocked dial to %s (%s)", e.Host, e.Reason)
}

// checkBlockedIP reports whether ip is refused when connecting to targetHost.
//
// Always blocked:
//   - Unspecified addresses (0.0.0.0, ::)
//   - Link-local unicast (169.254.0.0/16 including cloud IMDS 169.254.169.254
//     and ECS 169.254.170.2, plus fe80::/10)
//   - Link-local multicast (224.0.0.0/24, ff02::/16, ff12::/16)
//   - Non-link-local cloud metadata endpoints (Alibaba 100.100.100.200, AWS
//     fd00:ec2::254 / fd00:ec2::23, GCP fd20:ce::254, Oracle
//     fd00:c1::a9fe:a9fe, Akamai/Linode fd00:a9fe:a9fe::1, Scaleway
//     fd00:42::42)
//   - Loopback (127.0.0.0/8, ::1) when targetHost is NOT literally a loopback
//     host (prevents public-hostname DNS rebinding to localhost services)
//
// Explicitly allowed:
//   - Literal localhost / 127.0.0.1 / ::1
//   - RFC1918 private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
//     and CGNAT (100.64.0.0/10, e.g. Tailscale, excluding 100.100.100.200)
//     so VPNs and internal APIs work.
func checkBlockedIP(ip netip.Addr, targetHost string) (string, bool) {
	if !ip.IsValid() {
		return "invalid IP address", true
	}
	unmapped := ip.Unmap().WithZone("")
	if unmapped.IsUnspecified() {
		return "unspecified address is blocked", true
	}
	if unmapped.IsLinkLocalUnicast() || slices.Contains(cloudMetadataAddrs, unmapped) {
		return "cloud metadata or link-local address is blocked", true
	}
	if unmapped.IsLinkLocalMulticast() {
		return "link-local multicast address is blocked", true
	}
	if unmapped.IsLoopback() && !policy.IsLoopbackHost(targetHost) {
		return "DNS rebinding to loopback address is blocked", true
	}
	return "", false
}

// checkBlockedLiteralTarget inspects a target hostname before TLS tunneling.
// If host is a literal IP that violates SSRF/IMDS rules (or carries a scoped
// IPv6 zone identifier), it returns the block reason so CONNECT/HTTP can fail
// closed with 403 before MITM/dial.
func checkBlockedLiteralTarget(host string) (string, bool) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	if reason, blocked := checkBlockedIP(addr, host); blocked {
		return reason, true
	}
	if addr.Zone() != "" {
		return "scoped IPv6 zone identifier is blocked", true
	}
	return "", false
}

func makeSafeDialContext(dialer *net.Dialer, lookup func(context.Context, string) ([]net.IPAddr, error)) func(context.Context, string, string) (net.Conn, error) {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		targetHost := normalizeTargetHost(host)
		if targetHost == "" {
			return nil, errors.New("broker: empty dial host")
		}

		if ip, parseErr := netip.ParseAddr(targetHost); parseErr == nil {
			if reason, blocked := checkBlockedIP(ip, targetHost); blocked {
				return nil, &blockedDialError{Host: targetHost, Reason: reason}
			}
			if ip.Zone() != "" {
				return nil, &blockedDialError{Host: targetHost, Reason: "scoped IPv6 zone identifier is blocked"}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().WithZone("").String(), port))
		}

		addrs, err := lookup(ctx, targetHost)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("broker: no IP addresses resolved for %s", targetHost)
		}

		validated := make([]string, 0, len(addrs))
		for _, ipAddr := range addrs {
			parsed, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok {
				return nil, &blockedDialError{Host: targetHost, Reason: "invalid resolved IP address"}
			}
			if reason, blocked := checkBlockedIP(parsed, targetHost); blocked {
				return nil, &blockedDialError{Host: targetHost, Reason: reason}
			}
			destIP := parsed.Unmap().String()
			if ipAddr.Zone != "" && strings.Contains(destIP, ":") {
				destIP += "%" + ipAddr.Zone
			}
			validated = append(validated, destIP)
		}

		var lastErr error
		for _, destIP := range validated {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(destIP, port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}
