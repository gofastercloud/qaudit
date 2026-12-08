package afxdp

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
)

// SipHash24 computes a 64-bit SipHash-2-4 tag over msg using key (k0, k1).
func SipHash24(k0, k1 uint64, msg []byte) uint64 {
	v0 := uint64(0x736f6d6570736575) ^ k0
	v1 := uint64(0x646f72616e646f6d) ^ k1
	v2 := uint64(0x6c7967656e657261) ^ k0
	v3 := uint64(0x7465646279746573) ^ k1

	sipRound := func() {
		v0 += v1
		v1 = bits.RotateLeft64(v1, 13)
		v1 ^= v0
		v0 = bits.RotateLeft64(v0, 32)
		v2 += v3
		v3 = bits.RotateLeft64(v3, 16)
		v3 ^= v2
		v0 += v3
		v3 = bits.RotateLeft64(v3, 21)
		v3 ^= v0
		v2 += v1
		v1 = bits.RotateLeft64(v1, 17)
		v1 ^= v2
		v2 = bits.RotateLeft64(v2, 32)
	}

	b := uint64(len(msg)) << 56
	nBlocks := len(msg) / 8
	for i := 0; i < nBlocks; i++ {
		m := binary.LittleEndian.Uint64(msg[i*8:])
		v3 ^= m
		sipRound()
		sipRound()
		v0 ^= m
	}

	rem := msg[nBlocks*8:]
	for i := 0; i < len(rem); i++ {
		b |= uint64(rem[i]) << (8 * i)
	}
	v3 ^= b
	sipRound()
	sipRound()
	v0 ^= b
	v2 ^= 0xff
	sipRound()
	sipRound()
	sipRound()
	sipRound()
	return v0 ^ v1 ^ v2 ^ v3
}

// ComputeSYNCookie generates a stateless 32-bit TCP SeqNum cookie for (src, dst).
func ComputeSYNCookie(k0, k1 uint64, srcIP, dstIP netip.Addr, srcPort, dstPort uint16) uint32 {
	var buf [36]byte
	s16 := srcIP.As16()
	d16 := dstIP.As16()
	copy(buf[0:16], s16[:])
	copy(buf[16:32], d16[:])
	binary.BigEndian.PutUint16(buf[32:34], srcPort)
	binary.BigEndian.PutUint16(buf[34:36], dstPort)
	return uint32(SipHash24(k0, k1, buf[:]))
}

// VerifySYNCookie checks whether ackNum == cookie + 1 for a received SYN-ACK.
func VerifySYNCookie(k0, k1 uint64, srcIP, dstIP netip.Addr, srcPort, dstPort uint16, ackNum uint32) bool {
	return ackNum == ComputeSYNCookie(k0, k1, srcIP, dstIP, srcPort, dstPort)+1
}

// IsMiddleboxRSTOrZeroWin implements the Stanford LZR heuristic:
// a SYN-ACK carrying TCP window == 0 (or RST) is classified as a middlebox
// tarpit/spoof and filtered out immediately before L7 handshaking.
func IsMiddleboxRSTOrZeroWin(tcpFlags uint8, windowSize uint16) bool {
	const (
		flagRST = 0x04
		flagSYN = 0x02
		flagACK = 0x10
	)
	if (tcpFlags & flagRST) != 0 {
		return true
	}
	if (tcpFlags&(flagSYN|flagACK)) == (flagSYN|flagACK) && windowSize == 0 {
		return true
	}
	return false
}
