package transport

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ProxyDialer dials target endpoints through an upstream SOCKS5 or HTTP CONNECT proxy.
type ProxyDialer struct {
	proxyURL *url.URL
	timeout  time.Duration
}

// NewProxyDialer validates rawURL (socks5://, http://, https://) and returns a ProxyDialer.
func NewProxyDialer(rawURL string, timeout time.Duration) (*ProxyDialer, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h", "http", "https":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("proxy URL missing host")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &ProxyDialer{proxyURL: u, timeout: timeout}, nil
}

// DialContext tunnels a connection to address via the configured proxy.
func (p *ProxyDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	nd := &net.Dialer{Timeout: p.timeout}
	nd.SetMultipathTCP(false)
	conn, err := nd.DialContext(ctx, "tcp", p.proxyURL.Host)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %s: %w", p.proxyURL.Host, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	switch strings.ToLower(p.proxyURL.Scheme) {
	case "socks5", "socks5h":
		if err := p.handshakeSOCKS5(conn, address); err != nil {
			_ = conn.Close()
			return nil, err
		}
	case "http", "https":
		wrapped, err := p.handshakeHTTPConnect(conn, address)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = wrapped
	}
	return conn, nil
}

func (p *ProxyDialer) handshakeSOCKS5(conn net.Conn, address string) error {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid target address %q: %w", address, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("invalid target port %q", portStr)
	}

	hasAuth := p.proxyURL.User != nil
	if hasAuth {
		_, err = conn.Write([]byte{0x05, 0x02, 0x00, 0x02})
	} else {
		_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	}
	if err != nil {
		return fmt.Errorf("socks5 greeting: %w", err)
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return fmt.Errorf("socks5 method reply: %w", err)
	}
	if methodResp[0] != 0x05 {
		return fmt.Errorf("socks5 bad version %d", methodResp[0])
	}
	if methodResp[1] == 0x02 {
		if !hasAuth {
			return fmt.Errorf("socks5 requires username/password")
		}
		user := p.proxyURL.User.Username()
		pass, _ := p.proxyURL.User.Password()
		authReq := make([]byte, 0, 3+len(user)+len(pass))
		authReq = append(authReq, 0x01, byte(len(user)))
		authReq = append(authReq, user...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, pass...)
		if _, err := conn.Write(authReq); err != nil {
			return fmt.Errorf("socks5 auth write: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return fmt.Errorf("socks5 auth reply: %w", err)
		}
		if authResp[1] != 0x00 {
			return fmt.Errorf("socks5 auth failed: status %d", authResp[1])
		}
	} else if methodResp[1] != 0x00 {
		return fmt.Errorf("socks5 no acceptable auth method (%d)", methodResp[1])
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fmt.Errorf("socks5 hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(portNum>>8), byte(portNum))

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 connect write: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks5 connect reply: %w", err)
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect rejected: reply code 0x%02x", hdr[1])
	}

	var skipLen int
	switch hdr[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return err
		}
		skipLen = int(l[0]) + 2
	default:
		return fmt.Errorf("socks5 unknown address type 0x%02x", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skipLen)); err != nil {
		return err
	}
	return nil
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

func (p *ProxyDialer) handshakeHTTPConnect(conn net.Conn, address string) (net.Conn, error) {
	var b strings.Builder
	b.WriteString("CONNECT ")
	b.WriteString(address)
	b.WriteString(" HTTP/1.1\r\nHost: ")
	b.WriteString(address)
	b.WriteString("\r\n")
	if p.proxyURL.User != nil {
		user := p.proxyURL.User.Username()
		pass, _ := p.proxyURL.User.Password()
		tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		b.WriteString("Proxy-Authorization: Basic ")
		b.WriteString(tok)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")

	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, fmt.Errorf("http connect write: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("http connect response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http connect rejected: %s", resp.Status)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{
			Conn: conn,
			r:    io.MultiReader(io.LimitReader(br, int64(br.Buffered())), conn),
		}, nil
	}
	return conn, nil
}
