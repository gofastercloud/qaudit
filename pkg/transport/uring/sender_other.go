//go:build !linux

package uring

import "net"

// SendRequest pairs a connected socket with its outgoing L7 payload.
type SendRequest struct {
	Conn    net.Conn
	Payload []byte
}

// BatchSender falls back to standard net.Conn.Write on non-Linux systems.
type BatchSender struct{}

// NewBatchSender creates a standard-write BatchSender.
func NewBatchSender(_ uint32) *BatchSender { return &BatchSender{} }

// UsingUring always returns false on non-Linux platforms.
func (b *BatchSender) UsingUring() bool { return false }

// Close is a no-op.
func (b *BatchSender) Close() error { return nil }

// SendBatch writes each request via net.Conn.Write.
func (b *BatchSender) SendBatch(reqs []SendRequest) []error {
	errs := make([]error, len(reqs))
	for i, r := range reqs {
		if r.Conn != nil {
			_, errs[i] = r.Conn.Write(r.Payload)
		}
	}
	return errs
}
