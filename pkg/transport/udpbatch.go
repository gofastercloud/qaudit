package transport

import (
	"net"

	"golang.org/x/net/ipv4"
)

// UDPBatchConn sends and receives UDP packets using sendmmsg/recvmmsg where
// available via x/net/ipv4.PacketConn, falling back to standard PacketConn I/O.
type UDPBatchConn struct {
	raw net.PacketConn
	p4  *ipv4.PacketConn
}

// NewUDPBatchConn wraps raw in a batch-capable UDP helper.
func NewUDPBatchConn(raw net.PacketConn) *UDPBatchConn {
	var p4 *ipv4.PacketConn
	if uc, ok := raw.(*net.UDPConn); ok {
		p4 = ipv4.NewPacketConn(uc)
	}
	return &UDPBatchConn{raw: raw, p4: p4}
}

// WriteBatch transmits multiple datagrams to addr using sendmmsg when possible.
func (u *UDPBatchConn) WriteBatch(addr net.Addr, payloads [][]byte) (int, error) {
	if len(payloads) == 0 {
		return 0, nil
	}
	sent := 0
	if u.p4 != nil {
		msgs := make([]ipv4.Message, len(payloads))
		for i, p := range payloads {
			msgs[i] = ipv4.Message{
				Buffers: [][]byte{p},
				Addr:    addr,
			}
		}
		for sent < len(msgs) {
			n, err := u.p4.WriteBatch(msgs[sent:], 0)
			if err != nil || n <= 0 {
				break
			}
			sent += n
		}
		if sent == len(msgs) {
			return sent, nil
		}
	}
	for _, p := range payloads[sent:] {
		if _, err := u.raw.WriteTo(p, addr); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

// ReadBatch reads up to len(dsts) datagrams using recvmmsg when possible.
func (u *UDPBatchConn) ReadBatch(dsts [][]byte) (int, []int, net.Addr, error) {
	if len(dsts) == 0 {
		return 0, nil, nil, nil
	}
	if u.p4 != nil {
		msgs := make([]ipv4.Message, len(dsts))
		for i, buf := range dsts {
			msgs[i] = ipv4.Message{Buffers: [][]byte{buf}}
		}
		n, err := u.p4.ReadBatch(msgs, 0)
		if err == nil && n > 0 {
			sizes := make([]int, n)
			for i := 0; i < n; i++ {
				sizes[i] = msgs[i].N
			}
			return n, sizes, msgs[0].Addr, nil
		}
	}
	n, addr, err := u.raw.ReadFrom(dsts[0])
	if err != nil {
		return 0, nil, nil, err
	}
	return 1, []int{n}, addr, nil
}
