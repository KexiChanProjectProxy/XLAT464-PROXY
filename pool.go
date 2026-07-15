package main

import (
	"net"
	"sync"
	"time"
)

// relayBufPool holds 32 KiB buffers used by io.CopyBuffer in the relay stage.
// Reusing these buffers avoids per-connection allocations for the data plane.
var relayBufPool = sync.Pool{
	New: func() any { return make([]byte, 32*1024) },
}

// hsBufPool holds small reusable buffers for the SOCKS5 handshake. All
// variable-length handshake fields (method list, username+plen, password,
// domain name) are <= 255 bytes, so a 256-byte pool is sufficient.
var hsBufPool = sync.Pool{
	New: func() any { return make([]byte, 256) },
}

// replyBufPool holds buffers for SOCKS5 reply messages. The largest reply is
// an IPv6 BND.ADDR reply (VER+REP+RSV+ATYP+16+PORT = 22 bytes), so the pool
// uses a 22-byte backing array that is reset to zero length before each use.
var replyBufPool = sync.Pool{
	New: func() any { return make([]byte, 0, 22) },
}

// idleConn wraps a net.Conn and closes it when no read or write has occurred
// for the configured timeout. It resets an internal timer on every successful
// Read/Write. A zero or negative timeout disables the wrapper.
type idleConn struct {
	net.Conn
	timeout time.Duration
	timer   *time.Timer
	mu      sync.Mutex
	closed  bool
}

func newIdleConn(c net.Conn, timeout time.Duration) net.Conn {
	if timeout <= 0 {
		return c
	}
	ic := &idleConn{Conn: c, timeout: timeout}
	ic.timer = time.AfterFunc(timeout, func() { _ = ic.Close() })
	return ic
}

func (ic *idleConn) Read(p []byte) (int, error) {
	n, err := ic.Conn.Read(p)
	if n > 0 {
		ic.reset()
	}
	return n, err
}

func (ic *idleConn) Write(p []byte) (int, error) {
	n, err := ic.Conn.Write(p)
	if n > 0 {
		ic.reset()
	}
	return n, err
}

// CloseWrite delegates to the underlying TCP connection if available so that
// relay can propagate half-closes. For non-TCP connections it falls back to a
// full Close.
func (ic *idleConn) CloseWrite() error {
	if tc, ok := ic.Conn.(*net.TCPConn); ok {
		return tc.CloseWrite()
	}
	return ic.Close()
}

// Close stops the idle timer and closes the underlying connection.
func (ic *idleConn) Close() error {
	ic.mu.Lock()
	if !ic.closed {
		ic.closed = true
		ic.timer.Stop()
	}
	ic.mu.Unlock()
	return ic.Conn.Close()
}

func (ic *idleConn) reset() {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.closed {
		return
	}
	ic.timer.Reset(ic.timeout)
}
