package main

import (
	"net/netip"
	"testing"
)

// TestEmbedIPv4 checks the RFC 6052 §2.2 address-embedding layout for every
// standardized prefix length. Expected values are derived by hand from the
// RFC's bit layout, with v4 = 192.0.2.33 (c0 00 02 21).
func TestEmbedIPv4(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
		v4     string
		want   string
	}{
		// /96: v4 in bytes 12-15 → groups 7-8 = c000:0221
		{"wkp /96", "64:ff9b::/96", "192.0.2.33", "64:ff9b::c000:221"},
		// /32: v4 in bytes 4-7 → 2001:db8:c000:221::
		{"/32", "2001:db8::/32", "192.0.2.33", "2001:db8:c000:221::"},
		// /40: v4[0:3] in bytes 5-7, u=0, v4[3] in byte 9
		// → aac0:0002:0021:0000...
		{"/40", "2001:db8:aa00::/40", "192.0.2.33", "2001:db8:aac0:2:21::"},
		// /48: v4[0:2] in bytes 6-7, u=0, v4[2:4] in bytes 9-10
		// → c000:0002:2100:0000...
		{"/48", "2001:db8:aa00::/48", "192.0.2.33", "2001:db8:aa00:c000:2:2100::"},
		// /56: v4[0] in byte 7, u=0, v4[1:4] in bytes 9-11
		// → 00c0:0000:0221:0000...
		{"/56", "2001:db8:aa00::/56", "192.0.2.33", "2001:db8:aa00:c0:0:221::"},
		// /64: u=0, v4 in bytes 9-12 → 00c0:0002:2100:0000...
		{"/64", "2001:db8::/64", "192.0.2.33", "2001:db8::c0:2:2100:0"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prefix := netip.MustParsePrefix(tc.prefix)
			v4 := netip.MustParseAddr(tc.v4)
			got, err := embedIPv4(prefix, v4)
			if err != nil {
				t.Fatalf("embedIPv4: %v", err)
			}
			if got.String() != tc.want {
				t.Fatalf("embedIPv4(%v, %v) = %v, want %v", prefix, v4, got, tc.want)
			}
		})
	}
}

func TestEmbedIPv4MasksPrefixHostBits(t *testing.T) {
	// Host bits set in the prefix must be masked out before embedding.
	prefix := netip.MustParsePrefix("64:ff9b::dead:beef/96")
	v4 := netip.MustParseAddr("192.0.2.33")
	got, err := embedIPv4(prefix, v4)
	if err != nil {
		t.Fatalf("embedIPv4: %v", err)
	}
	if want := "64:ff9b::c000:221"; got.String() != want {
		t.Fatalf("embedIPv4 = %v, want %v", got, want)
	}
}

func TestEmbedIPv4Errors(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.33")
	if _, err := embedIPv4(netip.MustParsePrefix("64:ff9b::/128"), v4); err == nil {
		t.Fatal("expected error for /128 prefix")
	}
	if _, err := embedIPv4(netip.MustParsePrefix("64:ff9b::/24"), v4); err == nil {
		t.Fatal("expected error for /24 prefix")
	}
	v6 := netip.MustParseAddr("2001:db8::1")
	if _, err := embedIPv4(wellKnownPrefix, v6); err == nil {
		t.Fatal("expected error for IPv6 address as v4 input")
	}
	// IPv4-in-IPv6 prefix must be rejected.
	if _, err := embedIPv4(netip.MustParsePrefix("::ffff:192.0.2.0/120"), v4); err == nil {
		t.Fatal("expected error for 4-in-6 prefix")
	}
}

func TestIsGlobalIPv4(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"93.184.216.34", true},
		{"0.0.0.0", false},
		{"10.0.0.1", false},
		{"100.64.0.1", false},      // CGNAT
		{"100.127.255.254", false}, // CGNAT upper end
		{"127.0.0.1", false},
		{"169.254.1.1", false},
		{"172.16.0.1", false},
		{"172.31.255.255", false},
		{"192.0.2.1", false}, // TEST-NET-1
		{"192.168.1.1", false},
		{"198.18.0.1", false},   // benchmarking
		{"198.51.100.1", false}, // TEST-NET-2
		{"203.0.113.1", false},  // TEST-NET-3
		{"224.0.0.1", false},    // multicast
		{"239.255.255.255", false},
		{"240.0.0.1", false}, // reserved
		{"255.255.255.255", false},
	}
	for _, tc := range tests {
		if got := isGlobalIPv4(netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Errorf("isGlobalIPv4(%v) = %v, want %v", tc.addr, got, tc.want)
		}
	}
	// Boundary sanity: just outside CGNAT range is global.
	if !isGlobalIPv4(netip.MustParseAddr("100.128.0.0")) {
		t.Error("100.128.0.0 should be global (above CGNAT range)")
	}
}
