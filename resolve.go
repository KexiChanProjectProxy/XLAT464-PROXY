package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

// ipv4Resolver resolves hostnames to IPv4 addresses only (DNS A records),
// which is exactly what a 464XLAT egress needs: any destination that cannot
// produce an IPv4 address must be rejected before dialing.
type ipv4Resolver interface {
	LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error)
}

// systemResolver performs A-record-only lookups. On an IPv6-only host behind
// DNS64, A queries pass through the recursive resolver unmodified, so results
// are genuine IPv4 addresses rather than synthesized AAAA ones.
type systemResolver struct {
	res *net.Resolver
}

func (r systemResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := r.res.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil, fmt.Errorf("A lookup for %q: %w", host, err)
	}
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok && a.Is4() {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("A lookup for %q returned no IPv4 addresses", host)
	}
	return addrs, nil
}

// newResolver returns the system resolver, or one pinned to dnsAddr
// (host or host:port, IPv4 or bracketed IPv6) when a server is given.
func newResolver(dnsAddr string) systemResolver {
	if dnsAddr == "" {
		return systemResolver{res: net.DefaultResolver}
	}
	if _, _, err := net.SplitHostPort(dnsAddr); err != nil {
		dnsAddr = net.JoinHostPort(dnsAddr, "53")
	}
	return systemResolver{res: &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, dnsAddr)
		},
	}}
}
