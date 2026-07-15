package main

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

// SOCKS5 protocol constants (RFC 1928, RFC 1929).
const (
	socksVersion5  = 0x05
	methodUserPass = 0x02
	methodNoAccept = 0xFF

	authVersion1 = 0x01

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSucceeded          = 0x00
	repGeneralFailure     = 0x01
	repHostUnreachable    = 0x04
	repCommandUnsupported = 0x07
	repAtypUnsupported    = 0x08
)

// dialer abstracts outbound dialing so tests can substitute a fake.
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// server is a SOCKS5 proxy whose egress is forced through NAT64 (464XLAT):
// destinations must be IPv4 literals or domains that resolve to IPv4, and are
// dialed as IPv4-embedded IPv6 addresses over the "tcp6" network only — there
// is no IPv4 fallback path.
type server struct {
	users            map[string]string
	resolver         ipv4Resolver
	dialer           dialer
	nat64Prefix      netip.Prefix
	enforceWKPGlobal bool
	handshakeTimeout time.Duration
	dialTimeout      time.Duration
	idleTimeout      time.Duration
	maxConns         chan struct{}
	active           sync.WaitGroup
	activeConns      map[net.Conn]struct{}
	connsMu          sync.Mutex
	log              *slog.Logger
}

// serveConn handles one SOCKS5 client connection through its full lifecycle.
func (s *server) serveConn(ctx context.Context, c net.Conn) {
	baseConn := c
	s.connsMu.Lock()
	if s.activeConns != nil {
		s.activeConns[baseConn] = struct{}{}
	}
	s.connsMu.Unlock()
	defer func() {
		_ = c.Close()
		s.active.Done()
		if s.maxConns != nil {
			<-s.maxConns
		}
		s.connsMu.Lock()
		if s.activeConns != nil {
			delete(s.activeConns, baseConn)
		}
		s.connsMu.Unlock()
	}()
	log := s.log.With("client", c.RemoteAddr().String())

	// Bound the whole greeting/auth/request phase against slow clients.
	if err := c.SetDeadline(time.Now().Add(s.handshakeTimeout)); err != nil {
		log.Debug("set deadline", "err", err)
		return
	}

	user, err := s.negotiate(c)
	if err != nil {
		log.Debug("negotiation failed", "err", err)
		return
	}
	log = log.With("user", user)

	req, err := readRequest(c)
	if err != nil {
		log.Debug("malformed request", "err", err)
		writeReply(c, repGeneralFailure, nil)
		return
	}
	if req.cmd != cmdConnect {
		log.Warn("unsupported command", "cmd", req.cmd, "dest", req.addrString())
		writeReply(c, repCommandUnsupported, nil)
		return
	}

	targets, rep, err := s.resolveTargets(ctx, req)
	if err != nil {
		log.Info("target rejected", "dest", req.addrString(), "reason", err)
		writeReply(c, rep, nil)
		return
	}

	upstream, err := s.dialNAT64(ctx, targets, req.port)
	if err != nil {
		log.Info("dial failed", "dest", req.addrString(), "err", err)
		writeReply(c, repHostUnreachable, nil)
		return
	}
	defer upstream.Close()

	if err := writeReply(c, repSucceeded, upstream.LocalAddr()); err != nil {
		log.Debug("reply failed", "err", err)
		return
	}

	// Handshake done: drop deadlines for the (potentially long-lived) relay.
	_ = c.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})

	// Wrap both sides with idle tracking now that the handshake is finished.
	c = newIdleConn(c, s.idleTimeout)
	upstream = newIdleConn(upstream, s.idleTimeout)

	log.Info("connected", "dest", req.addrString(), "egress", upstream.RemoteAddr().String())
	tx, rx := relay(c, upstream)
	log.Info("closed", "dest", req.addrString(), "tx_bytes", tx, "rx_bytes", rx)
}

// negotiate handles the method-selection greeting, selects username/password
// auth (0x02), and runs the RFC 1929 subnegotiation. Clients that do not
// offer 0x02 are refused with 0xFF.
func (s *server) negotiate(c net.Conn) (string, error) {
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return "", fmt.Errorf("read greeting: %w", err)
	}
	if head[0] != socksVersion5 {
		return "", fmt.Errorf("unsupported SOCKS version %d", head[0])
	}
	n := int(head[1])
	if n == 0 {
		return "", errors.New("client offered no auth methods")
	}
	methods := hsBufPool.Get().([]byte)
	methods = methods[:n]
	defer func() { hsBufPool.Put(methods[:cap(methods)]) }()
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", fmt.Errorf("read methods: %w", err)
	}
	if !slices.Contains(methods, methodUserPass) {
		_, _ = c.Write([]byte{socksVersion5, methodNoAccept})
		return "", errors.New("client does not offer username/password authentication")
	}
	if _, err := c.Write([]byte{socksVersion5, methodUserPass}); err != nil {
		return "", err
	}
	return s.authenticate(c)
}

// authenticate runs the RFC 1929 username/password subnegotiation.
func (s *server) authenticate(c net.Conn) (string, error) {
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return "", fmt.Errorf("read auth header: %w", err)
	}
	if head[0] != authVersion1 {
		return "", fmt.Errorf("unsupported auth subnegotiation version %d", head[0])
	}
	ulen := int(head[1])
	rest := hsBufPool.Get().([]byte)
	rest = rest[:ulen+1]
	defer func() { hsBufPool.Put(rest[:cap(rest)]) }()
	if _, err := io.ReadFull(c, rest); err != nil {
		return "", fmt.Errorf("read credentials: %w", err)
	}
	uname := string(rest[:ulen])
	plen := int(rest[ulen])
	pass := hsBufPool.Get().([]byte)
	pass = pass[:plen]
	defer func() { hsBufPool.Put(pass[:cap(pass)]) }()
	if _, err := io.ReadFull(c, pass); err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}

	expected, ok := s.users[uname]
	if !ok || subtle.ConstantTimeCompare([]byte(expected), pass) != 1 {
		s.log.Warn("authentication failed", "client", c.RemoteAddr().String(), "user", uname)
		_, _ = c.Write([]byte{authVersion1, 0x01})
		return "", errors.New("invalid credentials")
	}
	if _, err := c.Write([]byte{authVersion1, 0x00}); err != nil {
		return "", err
	}
	return uname, nil
}

// request is a parsed SOCKS5 client request.
type request struct {
	cmd  byte
	atyp byte
	addr string // IPv4/IPv6 literal or domain name
	port uint16
}

func (r request) addrString() string {
	return net.JoinHostPort(r.addr, strconv.Itoa(int(r.port)))
}

// readRequest parses VER/CMD/RSV/ATYP/DST.ADDR/DST.PORT. The address bytes of
// every known ATYP are consumed even when the caller will reject by policy,
// so the rejection reason can be logged precisely.
func readRequest(c net.Conn) (request, error) {
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return request{}, fmt.Errorf("read request header: %w", err)
	}
	if head[0] != socksVersion5 {
		return request{}, fmt.Errorf("unsupported SOCKS version %d", head[0])
	}
	req := request{cmd: head[1], atyp: head[3]}
	switch req.atyp {
	case atypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return request{}, fmt.Errorf("read IPv4 address: %w", err)
		}
		req.addr = netip.AddrFrom4(b).String()
	case atypDomain:
		var lb [1]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return request{}, fmt.Errorf("read domain length: %w", err)
		}
		if lb[0] == 0 {
			return request{}, errors.New("empty domain name")
		}
		d := hsBufPool.Get().([]byte)
		d = d[:lb[0]]
		defer func() { hsBufPool.Put(d[:cap(d)]) }()
		if _, err := io.ReadFull(c, d); err != nil {
			return request{}, fmt.Errorf("read domain name: %w", err)
		}
		req.addr = string(d)
	case atypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return request{}, fmt.Errorf("read IPv6 address: %w", err)
		}
		req.addr = netip.AddrFrom16(b).String()
	default:
		return request{}, fmt.Errorf("unknown address type %d", req.atyp)
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return request{}, fmt.Errorf("read port: %w", err)
	}
	req.port = binary.BigEndian.Uint16(pb[:])
	return req, nil
}

// resolveTargets validates the request destination under the 464XLAT egress
// policy and returns candidate IPv4 addresses in dial order. The byte return
// value is the SOCKS5 reply code to use when the error is non-nil.
func (s *server) resolveTargets(ctx context.Context, req request) ([]netip.Addr, byte, error) {
	switch req.atyp {
	case atypIPv6:
		return nil, repAtypUnsupported, errors.New("IPv6 destination rejected: egress is 464XLAT, IPv4 destinations only")
	case atypIPv4:
		v4, err := netip.ParseAddr(req.addr)
		if err != nil || !v4.Is4() {
			return nil, repGeneralFailure, fmt.Errorf("bad IPv4 address %q", req.addr)
		}
		if s.enforceWKPGlobal && !isGlobalIPv4(v4) {
			return nil, repHostUnreachable, fmt.Errorf("non-global IPv4 %v cannot be embedded in the well-known prefix (RFC 6052 §3.1)", v4)
		}
		return []netip.Addr{v4}, 0, nil
	case atypDomain:
		rctx, cancel := context.WithTimeout(ctx, s.dialTimeout)
		defer cancel()
		addrs, err := s.resolver.LookupIPv4(rctx, req.addr)
		if err != nil {
			return nil, repHostUnreachable, err
		}
		if s.enforceWKPGlobal {
			j := 0
			for _, a := range addrs {
				if isGlobalIPv4(a) {
					addrs[j] = a
					j++
				}
			}
			addrs = addrs[:j]
			if len(addrs) == 0 {
				return nil, repHostUnreachable, fmt.Errorf("domain %q resolves only to non-global IPv4 addresses", req.addr)
			}
		}
		return addrs, 0, nil
	}
	return nil, repAtypUnsupported, fmt.Errorf("unsupported address type %d", req.atyp)
}

// dialNAT64 embeds each candidate IPv4 into the NAT64 prefix and dials it over
// "tcp6", trying addresses in order until one connects.
func (s *server) dialNAT64(ctx context.Context, addrs []netip.Addr, port uint16) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, s.dialTimeout)
	defer cancel()
	portStr := strconv.Itoa(int(port))
	var lastErr error
	for _, v4 := range addrs {
		v6, err := embedIPv4(s.nat64Prefix, v4)
		if err != nil {
			return nil, err
		}
		target := net.JoinHostPort(v6.String(), portStr)
		conn, err := s.dialer.DialContext(dctx, "tcp6", target)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("all %d candidate address(es) failed: %w", len(addrs), lastErr)
}

// closeAllConns forcibly closes every tracked active connection. It is used
// during shutdown so that in-flight relays are interrupted immediately rather
// than waiting for idle timeouts or graceful EOFs.
func (s *server) closeAllConns() {
	s.connsMu.Lock()
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.connsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// writeReply sends a SOCKS5 reply. When local is a *net.TCPAddr it is reported
// as BND.ADDR/BND.PORT; otherwise zero placeholders are sent, which clients
// must ignore on failure replies anyway.
func writeReply(c net.Conn, rep byte, local net.Addr) error {
	b := replyBufPool.Get().([]byte)
	b = b[:0]
	b = append(b, socksVersion5, rep, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0)
	if ta, ok := local.(*net.TCPAddr); ok {
		if ip4 := ta.IP.To4(); ip4 != nil {
			copy(b[4:8], ip4)
		} else if ip16 := ta.IP.To16(); ip16 != nil {
			b = b[:4]
			b[3] = atypIPv6
			b = append(b, ip16...)
			b = append(b, 0, 0)
		}
		binary.BigEndian.PutUint16(b[len(b)-2:], uint16(ta.Port))
	}
	_, err := c.Write(b)
	replyBufPool.Put(b[:0])
	return err
}

// relay copies bidirectionally between a and b until both directions finish,
// propagating half-closes so a client that shuts down its write side (e.g.
// HTTP/1.1) still receives the peer's remaining response. It returns the byte
// counts a→b and b→a.
func relay(a, b net.Conn) (aToB, bToA int64) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := relayBufPool.Get().([]byte)
		defer relayBufPool.Put(buf)
		aToB, _ = io.CopyBuffer(b, a, buf)
		closeWrite(b)
	}()
	go func() {
		defer wg.Done()
		buf := relayBufPool.Get().([]byte)
		defer relayBufPool.Put(buf)
		bToA, _ = io.CopyBuffer(a, b, buf)
		closeWrite(a)
	}()
	wg.Wait()
	return aToB, bToA
}

// closeWrite signals EOF to the peer without closing our read side; for
// non-TCP connections (tests) a full close is the best available equivalent.
func closeWrite(c net.Conn) {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}
