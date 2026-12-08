// Package iobuf provides zero-allocation byte slab pools and a rotating
// pre-computed ephemeral ML-KEM/ECDH key-share ring buffer.
package iobuf

import "sync"

const (
	SlabSize4K  = 4096
	SlabSize16K = 16384
	SlabSize64K = 65536
)

// Slab is a reusable pooled byte buffer backed by a fixed-size array.
type Slab struct {
	Buf  []byte
	pool *sync.Pool
	cap  int
}

// Bytes returns the underlying slice reset to full capacity.
func (s *Slab) Bytes() []byte {
	return s.Buf[:cap(s.Buf)]
}

// Slice returns a sub-slice of length n (clamped to capacity).
func (s *Slab) Slice(n int) []byte {
	if n < 0 {
		n = 0
	}
	if n > cap(s.Buf) {
		n = cap(s.Buf)
	}
	return s.Buf[:n]
}

// Release returns the slab to its originating pool.
// If wipe is true, the buffer contents are zeroed before pooling.
func (s *Slab) Release(wipe bool) {
	if s == nil || s.pool == nil {
		return
	}
	if wipe {
		clear(s.Buf[:cap(s.Buf)])
	}
	s.Buf = s.Buf[:cap(s.Buf)]
	s.pool.Put(s)
}

// SlabPool manages tiered sync.Pool byte slabs (4 KiB, 16 KiB, 64 KiB).
type SlabPool struct {
	p4k  sync.Pool
	p16k sync.Pool
	p64k sync.Pool
}

// NewSlabPool initializes a tiered SlabPool.
func NewSlabPool() *SlabPool {
	sp := &SlabPool{}
	sp.p4k.New = func() any {
		return &Slab{Buf: make([]byte, SlabSize4K), pool: &sp.p4k, cap: SlabSize4K}
	}
	sp.p16k.New = func() any {
		return &Slab{Buf: make([]byte, SlabSize16K), pool: &sp.p16k, cap: SlabSize16K}
	}
	sp.p64k.New = func() any {
		return &Slab{Buf: make([]byte, SlabSize64K), pool: &sp.p64k, cap: SlabSize64K}
	}
	return sp
}

// DefaultSlabs is the shared package-level SlabPool.
var DefaultSlabs = NewSlabPool()

// Get4K checks out a 4 KiB slab with zero allocations on a warm pool.
func (sp *SlabPool) Get4K() *Slab {
	return sp.p4k.Get().(*Slab)
}

// Get16K checks out a 16 KiB slab with zero allocations on a warm pool.
func (sp *SlabPool) Get16K() *Slab {
	return sp.p16k.Get().(*Slab)
}

// Get64K checks out a 64 KiB slab with zero allocations on a warm pool.
func (sp *SlabPool) Get64K() *Slab {
	return sp.p64k.Get().(*Slab)
}

// Get checks out the smallest slab tier that fits minSize (or allocates if > 64 KiB).
func (sp *SlabPool) Get(minSize int) *Slab {
	switch {
	case minSize <= SlabSize4K:
		return sp.Get4K()
	case minSize <= SlabSize16K:
		return sp.Get16K()
	case minSize <= SlabSize64K:
		return sp.Get64K()
	default:
		return &Slab{Buf: make([]byte, minSize), cap: minSize}
	}
}
