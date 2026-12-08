package afxdp

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
)

func TestBlackRockBijection(t *testing.T) {
	const N = 10000
	br := NewBlackRock(N, 0xdeadbeefcafebabe)
	seen := make([]bool, N)
	for i := uint64(0); i < N; i++ {
		v := br.Permute(i)
		if v >= N {
			t.Fatalf("Permute(%d)=%d out of range [0,%d)", i, v, N)
		}
		if seen[v] {
			t.Fatalf("collision at %d -> %d", i, v)
		}
		seen[v] = true
	}
}

func TestSipHashSYNCookieAndLZRFilter(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("198.51.100.20")
	k0, k1 := uint64(0x0123456789abcdef), uint64(0xfedcba9876543210)

	seq := ComputeSYNCookie(k0, k1, src, dst, 40000, 443)
	if !VerifySYNCookie(k0, k1, src, dst, 40000, 443, seq+1) {
		t.Fatalf("expected VerifySYNCookie to accept seq+1")
	}
	if VerifySYNCookie(k0, k1, src, dst, 40000, 443, seq+2) {
		t.Fatalf("expected VerifySYNCookie to reject wrong ack")
	}

	if !IsMiddleboxRSTOrZeroWin(0x12, 0) {
		t.Fatalf("expected SYN-ACK with win=0 to trigger Stanford LZR middlebox filter")
	}
	if !IsMiddleboxRSTOrZeroWin(0x04, 65535) {
		t.Fatalf("expected RST to trigger filter")
	}
	if IsMiddleboxRSTOrZeroWin(0x12, 64240) {
		t.Fatalf("valid SYN-ACK with non-zero window should not trigger filter")
	}

	pkt := BuildIPv4TCPSYNPacket(
		net.HardwareAddr{0, 1, 2, 3, 4, 5},
		net.HardwareAddr{6, 7, 8, 9, 10, 11},
		src, dst, 40000, 443, k0, k1,
	)
	if len(pkt) != 54 {
		t.Fatalf("expected 54B Eth+IPv4+TCP SYN packet, got %d", len(pkt))
	}
	if gotSeq := binary.BigEndian.Uint32(pkt[38:42]); gotSeq != seq {
		t.Fatalf("SYN packet seq mismatch: got %x want %x", gotSeq, seq)
	}
}
