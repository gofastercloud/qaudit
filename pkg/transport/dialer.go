// Package transport provides ultra-fast socket dialing, proxy tunneling,
// per-IP rate limiting, UDP batch I/O, and clean instant RST/FIN teardown.
package transport

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Dialer abstracts TCP and UDP connection establishment and teardown.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	DialUDP(ctx context.Context, address string) (net.PacketConn, net.Addr, error)
	CloseConn(conn net.Conn, gentle bool) error
}

// DialOptions tunes UltraFastDialer socket options and timeouts.
type DialOptions struct {
	Timeout         time.Duration
	KeepAlive       time.Duration
	Gentle          bool
	MaxConnsPerIP   int
	ProxyURL        string
	SyncNT          int
	DisableQuickACK bool
}

// DefaultDialOptions returns safe high-speed defaults.
func DefaultDialOptions() DialOptions {
	return DialOptions{
		Timeout:       3 * time.Second,
		KeepAlive:     -1,
		MaxConnsPerIP: DefaultMaxConnsPerIP,
		SyncNT:        1,
	}
}

// UltraFastDialer configures Linux high-throughput TCP options (IP_BIND_ADDRESS_NO_PORT,
// TCP_NODELAY, TCP_QUICKACK, TCP_SYNCNT=1) and supports per-IP concurrency limits
// plus optional SOCKS5/HTTP-CONNECT proxy tunneling.
type UltraFastDialer struct {
	opts    DialOptions
	limiter *IPLimiter
	proxy   *ProxyDialer
}

// NewUltraFastDialer creates a Dialer honoring opts.
func NewUltraFastDialer(opts DialOptions) (*UltraFastDialer, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.MaxConnsPerIP <= 0 {
		if opts.Gentle {
			opts.MaxConnsPerIP = GentleMaxConnsPerIP
		} else {
			opts.MaxConnsPerIP = DefaultMaxConnsPerIP
		}
	}
	if opts.SyncNT <= 0 {
		opts.SyncNT = 1
	}

	var pd *ProxyDialer
	if opts.ProxyURL != "" {
		var err error
		pd, err = NewProxyDialer(opts.ProxyURL, opts.Timeout)
		if err != nil {
			return nil, err
		}
	}

	return &UltraFastDialer{
		opts:    opts,
		limiter: NewIPLimiter(opts.MaxConnsPerIP),
		proxy:   pd,
	}, nil
}

// DialContext opens a TCP (or proxied) connection with per-IP concurrency control
// and low-latency socket tuning.
func (d *UltraFastDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(address)
	release, err := d.limiter.Acquire(ctx, host)
	if err != nil {
		return nil, err
	}

	var conn net.Conn
	if d.proxy != nil {
		conn, err = d.proxy.DialContext(ctx, network, address)
	} else {
		nd := &net.Dialer{
			Timeout:   d.opts.Timeout,
			KeepAlive: d.opts.KeepAlive,
			Control:   d.controlFn(),
		}
		nd.SetMultipathTCP(false)
		conn, err = nd.DialContext(ctx, network, address)
	}
	if err != nil {
		release()
		return nil, err
	}

	return &trackedConn{
		Conn:    conn,
		release: release,
		gentle:  d.opts.Gentle,
	}, nil
}

// DialUDP opens a connected or unconnected UDP socket suitable for QUIC/DTLS/IKEv2
// while enforcing per-IP concurrency limits via IPLimiter.
func (d *UltraFastDialer) DialUDP(ctx context.Context, address string) (net.PacketConn, net.Addr, error) {
	raddr, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, nil, err
	}
	var host string
	if raddr.IP != nil {
		host = raddr.IP.String()
	} else {
		host, _, _ = net.SplitHostPort(address)
	}
	var release func()
	if d.limiter != nil {
		release, err = d.limiter.Acquire(ctx, host)
		if err != nil {
			return nil, nil, err
		}
	}

	var lc net.ListenConfig
	network := "udp4"
	if raddr.IP != nil && raddr.IP.To4() == nil {
		network = "udp6"
	}
	pc, err := lc.ListenPacket(ctx, network, ":0")
	if err != nil {
		if release != nil {
			release()
		}
		return nil, nil, err
	}
	return &limitedPacketConn{
		PacketConn: pc,
		release:    release,
	}, raddr, nil
}

// CloseConn terminates conn immediately with RST (SO_LINGER=0) unless gentle=true.
func (d *UltraFastDialer) CloseConn(conn net.Conn, gentle bool) error {
	return InstantTeardown(conn, gentle || d.opts.Gentle)
}

// InstantTeardown closes conn immediately via SO_LINGER=0 (RST) when gentle is false,
// or via normal FIN when gentle is true.
func InstantTeardown(conn net.Conn, gentle bool) error {
	if conn == nil {
		return nil
	}
	if !gentle {
		type lingerer interface {
			SetLinger(sec int) error
		}
		if tc, ok := unwrapTCPConn(conn); ok {
			_ = tc.SetLinger(0)
		} else if lg, ok := conn.(lingerer); ok {
			_ = lg.SetLinger(0)
		}
	}
	return conn.Close()
}

func unwrapTCPConn(conn net.Conn) (*net.TCPConn, bool) {
	if tc, ok := conn.(*net.TCPConn); ok {
		return tc, true
	}
	if tracked, ok := conn.(*trackedConn); ok {
		tc, ok := tracked.Conn.(*net.TCPConn)
		return tc, ok
	}
	return nil, false
}

type trackedConn struct {
	net.Conn
	release func()
	gentle  bool
	closed  atomic.Bool
}

func (c *trackedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		if c.release != nil {
			c.release()
		}
	}
	return c.Conn.Close()
}

// Unwrap returns the underlying net.Conn for socket option calls.
func (c *trackedConn) Unwrap() net.Conn {
	return c.Conn
}

type limitedPacketConn struct {
	net.PacketConn
	release func()
	once    sync.Once
}

func (c *limitedPacketConn) Close() error {
	c.once.Do(func() {
		if c.release != nil {
			c.release()
		}
	})
	return c.PacketConn.Close()
}

// Unwrap returns the underlying net.PacketConn.
func (c *limitedPacketConn) Unwrap() net.PacketConn {
	return c.PacketConn
}
