package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	var (
		listenAddr  = flag.String("listen", envOr("XLAT_PROXY_LISTEN", ":1080"), "SOCKS5 listen address")
		usersFlag   = flag.String("users", os.Getenv("XLAT_PROXY_USERS"), "comma-separated user:pass pairs (env XLAT_PROXY_USERS)")
		prefixFlag  = flag.String("nat64-prefix", envOr("XLAT_PROXY_NAT64_PREFIX", "64:ff9b::/96"), "NAT64 prefix for egress (RFC 6052)")
		dnsAddr     = flag.String("dns", os.Getenv("XLAT_PROXY_DNS"), "upstream DNS server for A lookups (host or host:port; default: system resolver)")
		dialTimeout = flag.Duration("dial-timeout", 10*time.Second, "outbound dial/resolve timeout")
		hsTimeout   = flag.Duration("handshake-timeout", 10*time.Second, "SOCKS5 greeting/auth/request timeout")
		idleTimeout = flag.Duration("idle-timeout", 5*time.Minute, "relay idle timeout (0 disables)")
		maxConns    = flag.Int("max-conns", 0, "maximum concurrent connections, 0 means unlimited")
		logLevel    = flag.String("log-level", envOr("XLAT_PROXY_LOG_LEVEL", "info"), "log level: debug, info, warn, error")
	)
	flag.Parse()

	log := newLogger(*logLevel)

	users, err := parseUsers(*usersFlag)
	if err != nil {
		log.Error("invalid -users", "err", err)
		os.Exit(2)
	}
	if len(users) == 0 {
		// Fail closed: never start as an open proxy by accident.
		log.Error("no credentials configured, refusing to start (set -users or XLAT_PROXY_USERS)")
		os.Exit(2)
	}

	prefix, err := netip.ParsePrefix(*prefixFlag)
	if err != nil || prefix.Addr().Is4() {
		log.Error("invalid -nat64-prefix", "prefix", *prefixFlag, "err", err)
		os.Exit(2)
	}
	prefix = prefix.Masked()
	enforceWKP := prefix == wellKnownPrefix

	srv := &server{
		users:            users,
		resolver:         newResolver(*dnsAddr),
		dialer:           &net.Dialer{},
		nat64Prefix:      prefix,
		enforceWKPGlobal: enforceWKP,
		handshakeTimeout: *hsTimeout,
		dialTimeout:      *dialTimeout,
		idleTimeout:      *idleTimeout,
		activeConns:      make(map[net.Conn]struct{}),
		log:              log,
	}
	if *maxConns > 0 {
		srv.maxConns = make(chan struct{}, *maxConns)
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Error("listen failed", "addr", *listenAddr, "err", err)
		os.Exit(1)
	}
	log.Info("xlat-proxy listening",
		"addr", ln.Addr().String(),
		"nat64_prefix", prefix.String(),
		"enforce_global_ipv4", enforceWKP,
		"users", len(users),
		"max_conns", *maxConns,
		"idle_timeout", *idleTimeout,
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		srv.closeAllConns()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Warn("accept failed", "err", err)
			continue
		}
		if srv.maxConns != nil {
			select {
			case srv.maxConns <- struct{}{}:
			default:
				log.Warn("connection limit reached, rejecting", "client", conn.RemoteAddr())
				_ = conn.Close()
				continue
			}
		}
		srv.active.Add(1)
		go srv.serveConn(ctx, conn)
	}
}

// parseUsers parses "user:pass,user2:pass2" into a lookup map. The password
// may contain ':' (split happens on the first one); ',' is not supported.
func parseUsers(s string) (map[string]string, error) {
	users := make(map[string]string)
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		u, p, ok := strings.Cut(pair, ":")
		if !ok || u == "" || p == "" {
			return nil, fmt.Errorf("invalid entry %q (want user:pass)", pair)
		}
		users[u] = p
	}
	return users, nil
}

func newLogger(level string) *slog.Logger {
	var lv slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
