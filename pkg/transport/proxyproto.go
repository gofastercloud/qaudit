package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
)

var proxyV2Sig = [12]byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

const (
	proxyV2CmdLocal byte = 0x20
	proxyV2CmdProxy byte = 0x21

	proxyV2FamTCP4 byte = 0x11
	proxyV2FamTCP6 byte = 0x21

	pp2TypeAuthority byte = 0x02
)

var errProxyBufTooSmall = errors.New("proxyv2: destination buffer too small")

// NewHardenedListenConfig returns a net.ListenConfig with Multipath TCP disabled
// (CVE-2026-98432 / CVE-2026-97524 mitigation).
func NewHardenedListenConfig() *net.ListenConfig {
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	return &lc
}

// ParseAddrKeepZone parses ip (unmapping IPv4-in-IPv6 only) while preserving
// IPv6 link-local %zone identifiers (e.g. fe80::1%eth0).
func ParseAddrKeepZone(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return addr, err
	}
	if addr.Is4In6() {
		return addr.Unmap(), nil
	}
	return addr, nil
}

// FormatHostPortPreserveZone formats addr + port keeping any IPv6 %zone enclosed in [].
func FormatHostPortPreserveZone(addr netip.Addr, port uint16) string {
	ap := netip.AddrPortFrom(addr, port)
	return ap.String()
}

// EncodeProxyV2 encodes a binary HAProxy PROXY protocol v2 header into dst with zero heap allocations
// when cap(dst) >= 52 + len(authoritySNI)+3. Returns the populated slice of dst.
func EncodeProxyV2(dst []byte, localMode bool, srcAddr, dstAddr netip.AddrPort, authoritySNI string) ([]byte, error) {
	tlvLen := 0
	if authoritySNI != "" {
		if len(authoritySNI) > 255 {
			authoritySNI = authoritySNI[:255]
		}
		tlvLen = 3 + len(authoritySNI)
	}

	sIP := srcAddr.Addr()
	if sIP.Is4In6() {
		sIP = sIP.Unmap()
	}
	dIP := dstAddr.Addr()
	if dIP.Is4In6() {
		dIP = dIP.Unmap()
	}

	isV4 := sIP.Is4() && dIP.Is4()
	if localMode && !sIP.IsValid() {
		isV4 = !dIP.IsValid() || dIP.Is4()
	}

	var addrLen int
	var fam byte
	if isV4 {
		addrLen = 12
		fam = proxyV2FamTCP4
	} else {
		addrLen = 36
		fam = proxyV2FamTCP6
	}

	totalLen := 16 + addrLen + tlvLen
	if cap(dst) < totalLen {
		return nil, errProxyBufTooSmall
	}
	buf := dst[:totalLen]
	copy(buf[0:12], proxyV2Sig[:])
	if localMode {
		buf[12] = proxyV2CmdLocal
	} else {
		buf[12] = proxyV2CmdProxy
	}
	buf[13] = fam
	binary.BigEndian.PutUint16(buf[14:16], uint16(addrLen+tlvLen))

	off := 16
	if isV4 {
		var s4, d4 [4]byte
		if sIP.IsValid() {
			s4 = sIP.As4()
		}
		if dIP.IsValid() {
			d4 = dIP.As4()
		}
		copy(buf[off:off+4], s4[:])
		copy(buf[off+4:off+8], d4[:])
		binary.BigEndian.PutUint16(buf[off+8:off+10], srcAddr.Port())
		binary.BigEndian.PutUint16(buf[off+10:off+12], dstAddr.Port())
		off += 12
	} else {
		var s16, d16 [16]byte
		if sIP.IsValid() {
			s16 = sIP.As16()
		}
		if dIP.IsValid() {
			d16 = dIP.As16()
		}
		copy(buf[off:off+16], s16[:])
		copy(buf[off+16:off+32], d16[:])
		binary.BigEndian.PutUint16(buf[off+32:off+34], srcAddr.Port())
		binary.BigEndian.PutUint16(buf[off+34:off+36], dstAddr.Port())
		off += 36
	}

	if tlvLen > 0 {
		buf[off] = pp2TypeAuthority
		binary.BigEndian.PutUint16(buf[off+1:off+3], uint16(len(authoritySNI)))
		copy(buf[off+3:], authoritySNI)
	}
	return buf, nil
}

// ProxyProtoDialer decorates a transport.Dialer to prepend a coalesced PROXY v2 header
// on the first outbound write of each TCP connection when explicitly enabled.
type ProxyProtoDialer struct {
	Base         Dialer
	LocalMode    bool
	AuthoritySNI string
}

// DialContext opens the underlying TCP connection and returns a connection whose first Write
// coalesces the binary PROXY v2 header + initial probe payload cleanly.
func (d *ProxyProtoDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := d.Base.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	var srcAP, dstAP netip.AddrPort
	if la, ok := c.LocalAddr().(*net.TCPAddr); ok && la != nil {
		if ip, ok := netip.AddrFromSlice(la.IP); ok {
			srcAP = netip.AddrPortFrom(ip.Unmap(), uint16(la.Port))
		}
	}
	if ra, ok := c.RemoteAddr().(*net.TCPAddr); ok && ra != nil {
		if ip, ok := netip.AddrFromSlice(ra.IP); ok {
			dstAP = netip.AddrPortFrom(ip.Unmap(), uint16(ra.Port))
		}
	}
	var hdrScratch [320]byte
	hdr, err := EncodeProxyV2(hdrScratch[:], d.LocalMode, srcAP, dstAP, d.AuthoritySNI)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return &proxyProtoConn{Conn: c, hdr: append([]byte(nil), hdr...)}, nil
}

func (d *ProxyProtoDialer) DialUDP(ctx context.Context, address string) (net.PacketConn, net.Addr, error) {
	return d.Base.DialUDP(ctx, address)
}

func (d *ProxyProtoDialer) CloseConn(conn net.Conn, gentle bool) error {
	return d.Base.CloseConn(conn, gentle)
}

type proxyProtoConn struct {
	net.Conn
	hdr      []byte
	sentHdr  bool
	coalesce [2048]byte
}

func (p *proxyProtoConn) Write(b []byte) (int, error) {
	if p.sentHdr {
		return p.Conn.Write(b)
	}
	p.sentHdr = true
	if len(p.hdr)+len(b) <= len(p.coalesce) {
		n := copy(p.coalesce[:], p.hdr)
		copy(p.coalesce[n:], b)
		if _, err := p.Conn.Write(p.coalesce[:n+len(b)]); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	bufs := net.Buffers{p.hdr, b}
	if _, err := bufs.WriteTo(p.Conn); err != nil {
		return 0, err
	}
	return len(b), nil
}
