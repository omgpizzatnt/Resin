package netutil

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Resinat/Resin/internal/node"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

var lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

func dialOutboundWithIPMode(
	ctx context.Context,
	outbound adapter.Outbound,
	network string,
	addr string,
	ipMode string,
) (net.Conn, error) {
	mode := strings.ToLower(strings.TrimSpace(ipMode))
	if mode == "" || mode == "auto" {
		return outbound.DialContext(ctx, network, M.ParseSocksaddr(addr))
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
	}

	if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
		parsed = parsed.Unmap()
		if mode == "only_v4" && !parsed.Is4() {
			return nil, fmt.Errorf("only_v4: target %s is not IPv4", addr)
		}
		if mode == "only_v6" && !parsed.Is6() {
			return nil, fmt.Errorf("only_v6: target %s is not IPv6", addr)
		}
		return outbound.DialContext(ctx, network, M.ParseSocksaddr(addr))
	}

	var families []string
	switch mode {
	case "prefer_v4":
		families = []string{"ip4", "ip6"}
	case "prefer_v6":
		families = []string{"ip6", "ip4"}
	case "only_v4":
		families = []string{"ip4"}
	case "only_v6":
		families = []string{"ip6"}
	default:
		return outbound.DialContext(ctx, network, M.ParseSocksaddr(addr))
	}

	var lastErr error
	for _, fam := range families {
		ips, resolveErr := lookupNetIP(ctx, fam, host)
		if resolveErr != nil || len(ips) == 0 {
			if resolveErr != nil {
				lastErr = fmt.Errorf("resolve %s (%s): %w", host, fam, resolveErr)
			} else {
				lastErr = fmt.Errorf("resolve %s (%s): no addresses", host, fam)
			}
			continue
		}
		dialNet := "tcp4"
		if fam == "ip6" {
			dialNet = "tcp6"
		}
		target := net.JoinHostPort(ips[0].Unmap().String(), port)
		conn, dialErr := outbound.DialContext(ctx, dialNet, M.ParseSocksaddr(target))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = fmt.Errorf("dial %s (%s via %s): %w", host, target, dialNet, dialErr)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no usable address for %s under mode %s", host, mode)
	}
	return nil, lastErr
}

const defaultOutboundUserAgent = "Resin/1.0"

type ConnLifecycleOp uint8

const (
	ConnLifecycleOpen ConnLifecycleOp = iota
	ConnLifecycleClose
)

// OutboundHTTPOptions controls outbound-backed HTTP execution behavior.
type OutboundHTTPOptions struct {
	// RequireStatusOK enforces HTTP 200 status; otherwise any status is accepted.
	RequireStatusOK bool
	// UserAgent overrides the request User-Agent when non-empty.
	UserAgent string
	// OnConnLifecycle is called with open/close lifecycle events to track connection
	// lifecycle for metrics. Set by probe callers to count outbound connections;
	// left nil for download callers (GeoIP, subscription) to exclude from stats.
	OnConnLifecycle func(op ConnLifecycleOp)
	// MaxBodyBytes bounds the response body; a larger body fails the request.
	// Zero means unlimited.
	MaxBodyBytes int64
	// IPMode controls target IP family selection ("auto", "prefer_v4",
	// "prefer_v6", "only_v4", "only_v6"). When non-auto, hostnames are resolved
	// to an IP literal before calling outbound.DialContext so remote proxies
	// connect over the chosen IP family while keeping Host/TLS SNI intact.
	IPMode string
}

// OutboundHTTPResult retains the actual connection's relay on success and failure.
type OutboundHTTPResult struct {
	Body    []byte
	Latency time.Duration
	Relay   node.RelayInfo
}

// HTTPGetViaOutbound executes an HTTP GET through the provided outbound.
// Timeout and cancellation are controlled solely by ctx.
func HTTPGetViaOutbound(
	ctx context.Context,
	outbound adapter.Outbound,
	url string,
	opts OutboundHTTPOptions,
) (result OutboundHTTPResult, err error) {
	if outbound == nil {
		return result, fmt.Errorf("outbound fetch: outbound is nil")
	}
	var relay atomic.Pointer[node.RelayInfo]
	var latency atomic.Int64
	defer func() {
		result.Latency = time.Duration(latency.Load())
		if info := relay.Load(); info != nil {
			result.Relay = *info
			err = info.WrapError(err)
		}
	}()

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialOutboundWithIPMode(WithoutHTTPTrace(ctx), outbound, network, addr, opts.IPMode)
			if err != nil {
				return nil, err
			}
			// Target TLS setup precedes GotConn and may fail. Retain the actual
			// proxy connection's identity as soon as its dial has completed.
			info := node.RelayInfoFromConn(conn)
			relay.Store(&info)
			if opts.OnConnLifecycle != nil {
				opts.OnConnLifecycle(ConnLifecycleOpen)
				return &connCloseHook{Conn: conn, onClose: func() { opts.OnConnLifecycle(ConnLifecycleClose) }}, nil
			}
			return conn, nil
		},
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
	}

	client := &http.Client{
		Transport: transport,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return result, err
	}

	userAgent := opts.UserAgent
	if userAgent == "" {
		userAgent = defaultOutboundUserAgent
	}
	req.Header.Set("User-Agent", userAgent)

	var start atomic.Pointer[time.Time]
	trace := &httptrace.ClientTrace{
		GetConn: func(string) { relay.Store(nil) },
		GotConn: func(conn httptrace.GotConnInfo) {
			info := node.RelayInfoFromConn(conn.Conn)
			relay.Store(&info)
		},
		TLSHandshakeStart: func() { now := time.Now(); start.Store(&now) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if began := start.Load(); err == nil && began != nil {
				latency.Store(int64(time.Since(*began)))
			}
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(ctx, trace))

	resp, err := client.Do(req)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()

	if opts.RequireStatusOK && resp.StatusCode != http.StatusOK {
		return result, fmt.Errorf("outbound fetch: unexpected status %d from %s", resp.StatusCode, url)
	}

	var reader io.Reader = resp.Body
	if opts.MaxBodyBytes > 0 {
		reader = io.LimitReader(resp.Body, opts.MaxBodyBytes+1)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		return result, err
	}
	if opts.MaxBodyBytes > 0 && int64(len(body)) > opts.MaxBodyBytes {
		return result, fmt.Errorf("outbound fetch: response body exceeds %d bytes from %s", opts.MaxBodyBytes, url)
	}

	result.Body = body
	return result, nil
}

// connCloseHook wraps a net.Conn and calls onClose exactly once on Close.
type connCloseHook struct {
	net.Conn
	onClose   func()
	closeOnce sync.Once
	closeErr  error
}

func (c *connCloseHook) Upstream() any { return c.Conn }

func (c *connCloseHook) Close() error {
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}
