//go:build linux

package afxdp

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"

	goafxdp "github.com/atoonk/go-afxdp"
)

// Scanner wraps an AF_XDP Fleet for Tier-0 zero-copy stateless SYN scanning.
type Scanner struct {
	iface   string
	fleet   *goafxdp.Fleet
	k0, k1  uint64
}

// OpenScanner attaches an AF_XDP fleet to iface filtering TCP traffic on srcPort.
// Returns an error if CAP_NET_RAW or driver/kernel support is unavailable so callers
// can transparently fall back to unprivileged sockets.
func OpenScanner(iface string, srcPort uint16, k0, k1 uint64) (*Scanner, error) {
	if iface == "" {
		return nil, fmt.Errorf("afxdp: interface name required")
	}
	fleet, err := goafxdp.Open(iface,
		goafxdp.WithFilter(goafxdp.MatchTCPPort(srcPort)),
		goafxdp.WithNeedWakeup(),
	)
	if err != nil {
		return nil, err
	}
	return &Scanner{
		iface: iface,
		fleet: fleet,
		k0:    k0,
		k1:    k1,
	}, nil
}

// Close detaches the XDP program and frees UMEM rings.
func (s *Scanner) Close() error {
	if s == nil || s.fleet == nil {
		return nil
	}
	return s.fleet.Close()
}

// BuildIPv4TCPSYNPacket constructs a raw Ethernet+IPv4+TCP SYN frame with a stateless
// SipHash-2-4 SeqNum cookie and valid IP/TCP checksums for AF_XDP TX rings.
func BuildIPv4TCPSYNPacket(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP netip.Addr, srcPort, dstPort uint16, k0, k1 uint64) []byte {
	pkt := make([]byte, 14+20+20) // Eth + IPv4 + TCP
	copy(pkt[0:6], dstMAC)
	copy(pkt[6:12], srcMAC)
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)

	// IPv4 header
	ip := pkt[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 40)
	ip[8] = 64 // TTL
	ip[9] = 6  // TCP
	s4 := srcIP.As4()
	d4 := dstIP.As4()
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])
	binary.BigEndian.PutUint16(ip[10:12], inetChecksum(ip))

	// TCP header
	tcp := pkt[34:54]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	seq := ComputeSYNCookie(k0, k1, srcIP, dstIP, srcPort, dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 0x50 // 20-byte header
	tcp[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum4(s4, d4, tcp))

	return pkt
}

func inetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func tcpChecksum4(src, dst [4]byte, tcp []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src[0:2])) + uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2])) + uint32(binary.BigEndian.Uint16(dst[2:4]))
	sum += 6 // TCP proto
	sum += uint32(len(tcp))
	for i := 0; i+1 < len(tcp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcp[i : i+2]))
	}
	if len(tcp)%2 == 1 {
		sum += uint32(tcp[len(tcp)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
