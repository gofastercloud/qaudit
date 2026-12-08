package transport

import (
	"context"
	"sync"
)

const (
	// DefaultMaxConnsPerIP caps concurrent connections per target IP to avoid target DoS.
	DefaultMaxConnsPerIP = 16
	// GentleMaxConnsPerIP restricts concurrency for legacy/OT targets under --gentle.
	GentleMaxConnsPerIP = 2
)

// IPLimiter enforces a per-IP token bucket / concurrency cap across parallel probes.
type IPLimiter struct {
	maxPerIP int
	mu       sync.Mutex
	buckets  map[string]chan struct{}
}

// NewIPLimiter constructs an IPLimiter with maxPerIP concurrent slots per IP.
func NewIPLimiter(maxPerIP int) *IPLimiter {
	if maxPerIP <= 0 {
		maxPerIP = DefaultMaxConnsPerIP
	}
	return &IPLimiter{
		maxPerIP: maxPerIP,
		buckets:  make(map[string]chan struct{}),
	}
}

// Acquire blocks until a slot for ip is available or ctx is cancelled.
func (l *IPLimiter) Acquire(ctx context.Context, ip string) (func(), error) {
	if ip == "" {
		ip = "_default"
	}
	l.mu.Lock()
	ch, ok := l.buckets[ip]
	if !ok {
		ch = make(chan struct{}, l.maxPerIP)
		l.buckets[ip] = ch
	}
	l.mu.Unlock()

	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
