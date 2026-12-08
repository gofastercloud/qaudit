package iobuf

import (
	"bytes"
	"runtime"
	"testing"
	"time"
)

func TestSlabPoolAndWipe(t *testing.T) {
	sp := NewSlabPool()
	s := sp.Get4K()
	if len(s.Bytes()) != SlabSize4K {
		t.Fatalf("expected 4096 bytes, got %d", len(s.Bytes()))
	}
	copy(s.Bytes(), []byte("secret-key-material"))
	s.Release(true)

	s2 := sp.Get4K()
	defer s2.Release(false)
	if bytes.Contains(s2.Bytes()[:32], []byte("secret-key-material")) {
		t.Fatalf("expected wiped slab contents")
	}

	s16 := sp.Get(10000)
	if len(s16.Bytes()) != SlabSize16K {
		t.Fatalf("expected 16K tier, got %d", len(s16.Bytes()))
	}
	s16.Release(false)

	s64 := sp.Get(50000)
	if len(s64.Bytes()) != SlabSize64K {
		t.Fatalf("expected 64K tier, got %d", len(s64.Bytes()))
	}
	s64.Release(false)
}

func TestKeyRingRFC10024SizesAndZeroize(t *testing.T) {
	kr, err := NewKeyRing(128, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	kr.WaitReady()
	if kr.ReadyCount() != 128 {
		t.Fatalf("expected 128 ready slots, got %d", kr.ReadyCount())
	}

	slot := kr.Next()
	if len(slot.X25519MLKEM768Share) != 1216 {
		t.Fatalf("0x11EC share must be 1216B, got %d", len(slot.X25519MLKEM768Share))
	}
	if !bytes.Equal(slot.X25519MLKEM768Share[:1184], slot.MLKEM768EK[:]) {
		t.Fatalf("0x11EC must start with 1184B ML-KEM-768 ek")
	}
	if !bytes.Equal(slot.X25519MLKEM768Share[1184:], slot.X25519Pub[:]) {
		t.Fatalf("0x11EC must end with 32B X25519 pub")
	}
	if !bytes.Equal(slot.SecP256r1MLKEM768Share[:65], slot.P256Pub[:]) ||
		!bytes.Equal(slot.SecP256r1MLKEM768Share[65:], slot.MLKEM768EK[:]) {
		t.Fatalf("0x11EB must be 65B P-256 || 1184B ML-KEM-768")
	}
	if !bytes.Equal(slot.SecP384r1MLKEM1024Share[:97], slot.P384Pub[:]) ||
		!bytes.Equal(slot.SecP384r1MLKEM1024Share[97:], slot.MLKEM1024EK[:]) {
		t.Fatalf("0x11ED must be 97B P-384 || 1568B ML-KEM-1024")
	}

	kr.Close()
	for _, b := range slot.x25519Priv {
		if b != 0 {
			t.Fatalf("expected erased secret key material on Close")
		}
	}
}

func BenchmarkSlabCheckoutRelease(b *testing.B) {
	sp := NewSlabPool()
	// Warm pool
	warm := sp.Get4K()
	warm.Release(false)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		s := sp.Get4K()
		s.Release(false)
	}
}

func BenchmarkKeyRingNext(b *testing.B) {
	kr, err := NewKeyRing(256, time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	defer kr.Close()
	kr.WaitReady()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		slot := kr.Next()
		runtime.KeepAlive(slot)
	}
}
