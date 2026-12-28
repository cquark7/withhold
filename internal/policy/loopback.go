package policy

import (
	"net/netip"
	"strings"
)

// IsLoopbackHost reports whether host names the local loopback interface.
//
// It is the single source of truth for loopback classification across config
// validation, secret stores, and the local proxy. Classification ignores
// surrounding whitespace, IPv6 brackets, and one trailing DNS dot, and matches
// case-insensitively. Per RFC 6761, localhost and any *.localhost name are
// loopback, as are IPv4 127.0.0.0/8, IPv6 ::1, and IPv4-mapped IPv6 loopback
// addresses.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	h = strings.TrimSuffix(h, ".")
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if h == "" {
		return false
	}
	lower := strings.ToLower(h)
	if lower == "localhost" || (strings.HasSuffix(lower, ".localhost") && len(lower) > len(".localhost")) {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}
