package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"
)

// fakeResolver maps hostnames to canned A records; unknown hosts fail.
type fakeResolver struct {
	m map[string][]netip.Addr
}

func (f fakeResolver) LookupIPv4(_ context.Context, host string) ([]netip.Addr, error) {
	if a, ok := f.m[host]; ok {
		return a, nil
	}
	return nil, fmt.Errorf("no such host %q", host)
}

// fakeDialer records the dialed network/address and returns one side of a
// net.Pipe; peer is the other side, for the test to drive as "upstream".
type fakeDialer struct {
	network string
	address string
	peer    net.Conn
}

func (f *fakeDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	f.network, f.address = network, address
	a, b := net.Pipe()
	f.peer = b
	return a, nil
}

func newTestServer(resolver ipv4Resolver, d *fakeDialer) *server {
	return &server{
		users:            map[string]string{"alice": "s3cret"},
		resolver:         resolver,
		dialer:           d,
		nat64Prefix:      netip.MustParsePrefix("64:ff9b::/96"),
		enforceWKPGlobal: true,
		handshakeTimeout: 5 * time.Second,
		dialTimeout:      5 * time.Second,
		log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

// runSession starts serveConn on one end of a pipe and returns the client end.
func runSession(t *testing.T, s *server) net.Conn {
	t.Helper()
	client, srv := net.Pipe()
	s.active.Add(1)
	go s.serveConn(context.Background(), srv)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// --- raw SOCKS5 client helpers (byte-level, no library) ---

func doGreeting(t *testing.T, c net.Conn, methods ...byte) byte {
	t.Helper()
	buf := []byte{socksVersion5, byte(len(methods))}
	buf = append(buf, methods...)
	if _, err := c.Write(buf); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatalf("read method selection: %v", err)
	}
	if resp[0] != socksVersion5 {
		t.Fatalf("bad reply version %d", resp[0])
	}
	return resp[1]
}

func doAuth(t *testing.T, c net.Conn, user, pass string) byte {
	t.Helper()
	req := []byte{authVersion1, byte(len(user))}
	req = append(req, user...)
	req = append(req, byte(len(pass)))
	req = append(req, pass...)
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatalf("read auth status: %v", err)
	}
	if resp[0] != authVersion1 {
		t.Fatalf("bad auth version %d", resp[0])
	}
	return resp[1]
}

func handshake(t *testing.T, c net.Conn, user, pass string) {
	t.Helper()
	if sel := doGreeting(t, c, 0x00, methodUserPass); sel != methodUserPass {
		t.Fatalf("method selection = %#x, want %#x", sel, methodUserPass)
	}
	if st := doAuth(t, c, user, pass); st != 0x00 {
		t.Fatalf("auth status = %#x, want success", st)
	}
}

func sendRequest(t *testing.T, c net.Conn, cmd, atyp byte, addr string, port uint16) {
	t.Helper()
	req := []byte{socksVersion5, cmd, 0x00, atyp}
	switch atyp {
	case atypIPv4:
		req = append(req, net.ParseIP(addr).To4()...)
	case atypIPv6:
		req = append(req, net.ParseIP(addr).To16()...)
	case atypDomain:
		req = append(req, byte(len(addr)))
		req = append(req, addr...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	req = append(req, p[:]...)
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write request: %v", err)
	}
}

// readReply reads a full SOCKS5 reply and returns the REP field.
func readReply(t *testing.T, c net.Conn) byte {
	t.Helper()
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatalf("read reply head: %v", err)
	}
	if head[0] != socksVersion5 {
		t.Fatalf("bad reply version %d", head[0])
	}
	var skip int
	switch head[3] {
	case atypIPv4:
		skip = 4
	case atypIPv6:
		skip = 16
	case atypDomain:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			t.Fatalf("read reply domain len: %v", err)
		}
		skip = int(lb[0])
	default:
		t.Fatalf("bad reply atyp %d", head[3])
	}
	rest := make([]byte, skip+2)
	if _, err := io.ReadFull(c, rest); err != nil {
		t.Fatalf("read reply rest: %v", err)
	}
	return head[1]
}

// --- tests ---

func TestConnectDomainSuccess(t *testing.T) {
	d := &fakeDialer{}
	resolver := fakeResolver{m: map[string][]netip.Addr{
		"example.com": {netip.MustParseAddr("93.184.216.34")},
	}}
	s := newTestServer(resolver, d)
	c := runSession(t, s)

	handshake(t, c, "alice", "s3cret")
	sendRequest(t, c, cmdConnect, atypDomain, "example.com", 80)
	if rep := readReply(t, c); rep != repSucceeded {
		t.Fatalf("REP = %#x, want success", rep)
	}

	// Egress must be tcp6 to the NAT64-embedded address: 93.184.216.34
	// = 5d b8 d8 22 → 64:ff9b::5db8:d822.
	if d.network != "tcp6" {
		t.Fatalf("dialed network = %q, want tcp6", d.network)
	}
	if want := "[64:ff9b::5db8:d822]:80"; d.address != want {
		t.Fatalf("dialed address = %q, want %q", d.address, want)
	}

	// End-to-end relay: client → upstream → back.
	go func() {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(d.peer, buf); err != nil {
			return
		}
		_, _ = d.peer.Write([]byte("pong"))
	}()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	if string(got) != "pong" {
		t.Fatalf("relay round-trip = %q, want %q", got, "pong")
	}
}

func TestConnectIPv4LiteralSuccess(t *testing.T) {
	d := &fakeDialer{}
	s := newTestServer(fakeResolver{m: map[string][]netip.Addr{}}, d)
	c := runSession(t, s)

	handshake(t, c, "alice", "s3cret")
	sendRequest(t, c, cmdConnect, atypIPv4, "8.8.8.8", 53)
	if rep := readReply(t, c); rep != repSucceeded {
		t.Fatalf("REP = %#x, want success", rep)
	}
	if want := "[64:ff9b::808:808]:53"; d.address != want {
		t.Fatalf("dialed address = %q, want %q", d.address, want)
	}
}

func TestAuthFailureBadPassword(t *testing.T) {
	d := &fakeDialer{}
	s := newTestServer(fakeResolver{}, d)
	c := runSession(t, s)

	if sel := doGreeting(t, c, methodUserPass); sel != methodUserPass {
		t.Fatalf("method selection = %#x", sel)
	}
	if st := doAuth(t, c, "alice", "wrong"); st != 0x01 {
		t.Fatalf("auth status = %#x, want 0x01 failure", st)
	}
	// Server must close the connection after auth failure.
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err != io.EOF {
		t.Fatalf("expected EOF after auth failure, got %v", err)
	}
}

func TestNoAcceptableMethods(t *testing.T) {
	d := &fakeDialer{}
	s := newTestServer(fakeResolver{}, d)
	c := runSession(t, s)

	// Client offers only no-auth; server must refuse with 0xFF.
	if sel := doGreeting(t, c, 0x00); sel != methodNoAccept {
		t.Fatalf("method selection = %#x, want 0xFF", sel)
	}
}

func TestRejectIPv6Literal(t *testing.T) {
	d := &fakeDialer{}
	s := newTestServer(fakeResolver{}, d)
	c := runSession(t, s)

	handshake(t, c, "alice", "s3cret")
	sendRequest(t, c, cmdConnect, atypIPv6, "2001:db8::1", 80)
	if rep := readReply(t, c); rep != repAtypUnsupported {
		t.Fatalf("REP = %#x, want %#x (address type not supported)", rep, repAtypUnsupported)
	}
	if d.network != "" {
		t.Fatal("dialer must not be called for IPv6 destinations")
	}
}

func TestRejectDomainWithoutARecord(t *testing.T) {
	d := &fakeDialer{}
	// Resolver knows nothing → simulates an AAAA-only / unresolvable domain.
	s := newTestServer(fakeResolver{m: map[string][]netip.Addr{}}, d)
	c := runSession(t, s)

	handshake(t, c, "alice", "s3cret")
	sendRequest(t, c, cmdConnect, atypDomain, "ipv6-only.example", 443)
	if rep := readReply(t, c); rep != repHostUnreachable {
		t.Fatalf("REP = %#x, want %#x (host unreachable)", rep, repHostUnreachable)
	}
	if d.network != "" {
		t.Fatal("dialer must not be called when resolution fails")
	}
}

func TestRejectNonGlobalIPv4WithWKP(t *testing.T) {
	d := &fakeDialer{}
	s := newTestServer(fakeResolver{}, d)
	c := runSession(t, s)

	handshake(t, c, "alice", "s3cret")
	sendRequest(t, c, cmdConnect, atypIPv4, "10.0.0.1", 80)
	if rep := readReply(t, c); rep != repHostUnreachable {
		t.Fatalf("REP = %#x, want %#x", rep, repHostUnreachable)
	}
	if d.network != "" {
		t.Fatal("dialer must not be called for non-global IPv4 under WKP")
	}
}

func TestAllowPrivateIPv4WithCustomPrefix(t *testing.T) {
	d := &fakeDialer{}
	s := newTestServer(fakeResolver{}, d)
	s.nat64Prefix = netip.MustParsePrefix("2001:db8::/64")
	s.enforceWKPGlobal = false
	c := runSession(t, s)

	handshake(t, c, "alice", "s3cret")
	sendRequest(t, c, cmdConnect, atypIPv4, "10.0.0.1", 80)
	if rep := readReply(t, c); rep != repSucceeded {
		t.Fatalf("REP = %#x, want success", rep)
	}
	// 10.0.0.1 embedded at bytes 9-12 of a /64 → 2001:db8::a:0:100:0
	if want := "[2001:db8::a:0:100:0]:80"; d.address != want {
		t.Fatalf("dialed address = %q, want %q", d.address, want)
	}
}

func TestRejectUnsupportedCommand(t *testing.T) {
	d := &fakeDialer{}
	s := newTestServer(fakeResolver{}, d)
	c := runSession(t, s)

	handshake(t, c, "alice", "s3cret")
	sendRequest(t, c, 0x02 /* BIND */, atypIPv4, "8.8.8.8", 80)
	if rep := readReply(t, c); rep != repCommandUnsupported {
		t.Fatalf("REP = %#x, want %#x (command not supported)", rep, repCommandUnsupported)
	}
}

func TestParseUsers(t *testing.T) {
	u, err := parseUsers("alice:s3cret, bob:p:a:s:s")
	if err != nil {
		t.Fatalf("parseUsers: %v", err)
	}
	if len(u) != 2 || u["alice"] != "s3cret" || u["bob"] != "p:a:s:s" {
		t.Fatalf("parseUsers = %v", u)
	}
	// Empty input yields an empty map; main() refuses to start on it.
	if u, err := parseUsers(""); err != nil || len(u) != 0 {
		t.Fatalf("parseUsers(\"\") = %v, %v", u, err)
	}
	for _, bad := range []string{"alice", "alice:", ":secret"} {
		if _, err := parseUsers(bad); err == nil {
			t.Fatalf("parseUsers(%q) should fail", bad)
		}
	}
}

// writeOnlyConn records every Write and ignores all other net.Conn methods.
type writeOnlyConn struct {
	buf *bytes.Buffer
}

func (w *writeOnlyConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (w *writeOnlyConn) Write(p []byte) (int, error)      { return w.buf.Write(p) }
func (w *writeOnlyConn) Close() error                     { return nil }
func (w *writeOnlyConn) LocalAddr() net.Addr              { return nil }
func (w *writeOnlyConn) RemoteAddr() net.Addr             { return nil }
func (w *writeOnlyConn) SetDeadline(time.Time) error      { return nil }
func (w *writeOnlyConn) SetReadDeadline(time.Time) error  { return nil }
func (w *writeOnlyConn) SetWriteDeadline(time.Time) error { return nil }

func TestWriteReplyIPv6BNDADDR(t *testing.T) {
	var buf bytes.Buffer
	local := &net.TCPAddr{
		IP:   net.ParseIP("2001:db8::1"),
		Port: 12345,
	}
	if err := writeReply(&writeOnlyConn{buf: &buf}, repSucceeded, local); err != nil {
		t.Fatalf("writeReply: %v", err)
	}
	got := buf.Bytes()
	want := []byte{
		socksVersion5, repSucceeded, 0x00, atypIPv6,
		// 2001:db8::1
		0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
		0x30, 0x39, // 12345
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("reply = %#x\nwant %#x", got, want)
	}
}

func TestWriteReplyIPv4BNDADDR(t *testing.T) {
	var buf bytes.Buffer
	local := &net.TCPAddr{
		IP:   net.ParseIP("192.0.2.1"),
		Port: 54321,
	}
	if err := writeReply(&writeOnlyConn{buf: &buf}, repSucceeded, local); err != nil {
		t.Fatalf("writeReply: %v", err)
	}
	got := buf.Bytes()
	want := []byte{
		socksVersion5, repSucceeded, 0x00, atypIPv4,
		192, 0, 2, 1,
		0xd4, 0x31, // 54321
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("reply = %#x\nwant %#x", got, want)
	}
}
