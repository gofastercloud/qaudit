//go:build linux

// Package uring provides batched L7 socket writes using Linux io_uring (gouring)
// with automatic fallback to standard net.Conn.Write when io_uring is unsupported
// or blocked by container seccomp filters.
package uring

import (
	"errors"
	"net"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/v3danth/gouring"
)

// SendRequest pairs a connected socket with its outgoing L7 payload.
type SendRequest struct {
	Conn    net.Conn
	Payload []byte
}

// BatchSender batches socket sends through io_uring when supported,
// falling back transparently to net.Conn.Write otherwise.
type BatchSender struct {
	mu         sync.Mutex
	ring       *gouring.Ring
	usingUring bool
	maxBatch   uint32
}

// NewBatchSender initializes an io_uring BatchSender (up to 1024 entries),
// gracefully falling back to plain socket writes if ErrUnsupported or ErrOldKernel.
func NewBatchSender(entries uint32) *BatchSender {
	if entries == 0 {
		entries = 1024
	}
	ring, err := gouring.New(entries)
	if err != nil {
		if errors.Is(err, gouring.ErrUnsupported) || errors.Is(err, gouring.ErrOldKernel) {
			return &BatchSender{usingUring: false}
		}
		return &BatchSender{usingUring: false}
	}
	return &BatchSender{
		ring:       ring,
		usingUring: true,
		maxBatch:   entries,
	}
}

// UsingUring reports whether io_uring is active.
func (b *BatchSender) UsingUring() bool {
	return b != nil && b.usingUring
}

// Close releases the underlying io_uring ring if active.
func (b *BatchSender) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ring != nil {
		err := b.ring.Close()
		b.ring = nil
		b.usingUring = false
		return err
	}
	return nil
}

// SendBatch sends all requests in as few syscalls as possible (<=1 submit per 1024 requests on Linux >= 5.11),
// returning per-request errors in matching slice indices.
func (b *BatchSender) SendBatch(reqs []SendRequest) []error {
	errs := make([]error, len(reqs))
	if len(reqs) == 0 {
		return errs
	}

	b.mu.Lock()
	if !b.usingUring || b.ring == nil {
		b.mu.Unlock()
		writeFallbackAll(reqs, errs)
		return errs
	}

	var fallbackIdxs []int
	queued := 0
	for i, r := range reqs {
		fd, ok := extractFD(r.Conn)
		if !ok || uint32(queued) >= b.maxBatch {
			fallbackIdxs = append(fallbackIdxs, i)
			continue
		}
		if err := b.ring.Send(fd, r.Payload, uint64(i)); err != nil {
			fallbackIdxs = append(fallbackIdxs, i)
			continue
		}
		queued++
	}

	// Track partial writes / EAGAIN so any incomplete send falls back to blocking Conn.Write.
	type partialWrite struct {
		idx    int
		offset int
	}
	var partials []partialWrite
	handleCQE := func(tag uint64, res int32) {
		idx := int(tag)
		if idx < 0 || idx >= len(reqs) {
			return
		}
		if res < 0 {
			errno := syscall.Errno(-res)
			if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
				partials = append(partials, partialWrite{idx: idx, offset: 0})
				return
			}
			errs[idx] = errno
			return
		}
		if int(res) < len(reqs[idx].Payload) {
			partials = append(partials, partialWrite{idx: idx, offset: int(res)})
		}
	}

	if queued > 0 {
		err := b.ring.Submit(uint32(queued), handleCQE)
		if err != nil {
			// Per gouring docs, any Submit error leaves the ring unusable; close and fall back.
			_ = b.ring.Close()
			b.ring = nil
			b.usingUring = false
			b.mu.Unlock()
			writeFallbackAll(reqs, errs)
			return errs
		}
		b.ring.Reap(handleCQE)
	}
	runtime.KeepAlive(reqs)
	b.mu.Unlock()

	for _, idx := range fallbackIdxs {
		if reqs[idx].Conn != nil {
			_ = reqs[idx].Conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, errs[idx] = reqs[idx].Conn.Write(reqs[idx].Payload)
		}
	}
	for _, p := range partials {
		if reqs[p.idx].Conn != nil && p.offset < len(reqs[p.idx].Payload) {
			_ = reqs[p.idx].Conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, errs[p.idx] = reqs[p.idx].Conn.Write(reqs[p.idx].Payload[p.offset:])
		}
	}
	return errs
}

func writeFallbackAll(reqs []SendRequest, errs []error) {
	for i, r := range reqs {
		if r.Conn == nil {
			continue
		}
		_ = r.Conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, errs[i] = r.Conn.Write(r.Payload)
	}
}

func extractFD(c net.Conn) (int, bool) {
	if c == nil {
		return 0, false
	}
	type unwrapper interface{ Unwrap() net.Conn }
	for {
		if u, ok := c.(unwrapper); ok {
			c = u.Unwrap()
			continue
		}
		break
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return 0, false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var fd int
	var got bool
	_ = raw.Control(func(u uintptr) {
		fd = int(u)
		got = true
	})
	return fd, got
}
