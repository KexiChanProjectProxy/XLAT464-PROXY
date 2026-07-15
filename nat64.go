package main

import (
	"fmt"
	"net/netip"
)

// wellKnownPrefix is the NAT64 Well-Known Prefix (RFC 6052 §2.1, RFC 8880).
var wellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

// nonGlobalIPv4Ranges enumerates the IPv4 ranges that MUST NOT be embedded in
// the Well-Known Prefix (RFC 6052 §3.1: non-global addresses such as those in
// RFC 1918 and RFC 5735 §3, plus the CGNAT range of RFC 6598).
var nonGlobalIPv4Ranges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network" (RFC 791)
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT (RFC 6598)
	netip.MustParsePrefix("127.0.0.0/8"),     // loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // link-local
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),     // multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, incl. 255.255.255.255
}

// isGlobalIPv4 reports whether v4 is a globally routable IPv4 address, i.e. it
// falls outside every non-global range listed above.
func isGlobalIPv4(v4 netip.Addr) bool {
	if !v4.Is4() {
		return false
	}
	for _, p := range nonGlobalIPv4Ranges {
		if p.Contains(v4) {
			return false
		}
	}
	return true
}

// embedIPv4 synthesizes an IPv6 address by embedding v4 into prefix per
// RFC 6052 §2.2. Supported prefix lengths: 32, 40, 48, 56, 64 and 96. Bits of
// prefix beyond its length are masked out, and the "u" octet (byte 8) is zero
// for prefix lengths ≤ 64, as required by the RFC.
func embedIPv4(prefix netip.Prefix, v4 netip.Addr) (netip.Addr, error) {
	if !v4.Is4() {
		return netip.Addr{}, fmt.Errorf("embedIPv4: %v is not an IPv4 address", v4)
	}
	if !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
		return netip.Addr{}, fmt.Errorf("embedIPv4: %v is not an IPv6 prefix", prefix)
	}
	plen := prefix.Bits()
	p16 := prefix.Masked().Addr().As16()
	v := v4.As4()

	var out [16]byte
	copy(out[:], p16[:])
	switch plen {
	case 96:
		copy(out[12:], v[:])
	case 32, 40, 48, 56, 64:
		n := (64 - plen) / 8 // number of v4 bytes before the "u" octet (byte 8)
		copy(out[plen/8:], v[:n])
		copy(out[9:], v[n:])
		// out[8] (the "u" octet) stays zero from the masked prefix.
	default:
		return netip.Addr{}, fmt.Errorf("embedIPv4: unsupported NAT64 prefix length %d (want one of 32/40/48/56/64/96)", plen)
	}
	return netip.AddrFrom16(out), nil
}
