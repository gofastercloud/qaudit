package quicdtls

import (
	"errors"

	"github.com/gofastercloud/qaudit/pkg/model"
)

// ErrAntiAmplificationExceeded is returned when an unvalidated QUIC server
// sends more than 3x the bytes sent by the client (RFC 9000 Section 8.1).
var ErrAntiAmplificationExceeded = errors.New("quic: 3x anti-amplification budget exceeded")

// AntiAmplificationBudget tracks the RFC 9000 Section 8.1 3x anti-amplification
// limit prior to address validation.
type AntiAmplificationBudget struct {
	ClientBytesSent     int64 `json:"client_bytes_sent"`
	ServerBytesReceived int64 `json:"server_bytes_received"`
	MaxServerAllowed    int64 `json:"max_server_allowed"`
	Exceeded            bool  `json:"exceeded"`
}

// NewAntiAmplificationBudget constructs a zeroed 3x anti-amplification budget tracker.
func NewAntiAmplificationBudget() *AntiAmplificationBudget {
	return &AntiAmplificationBudget{}
}

// RecordSent records client Initial bytes sent to the server and updates the 3x allowance.
func (b *AntiAmplificationBudget) RecordSent(n int) {
	if b == nil || n <= 0 {
		return
	}
	b.ClientBytesSent += int64(n)
	b.MaxServerAllowed = 3 * b.ClientBytesSent
}

// RecordReceived records server bytes received and returns ErrAntiAmplificationExceeded
// if cumulative server bytes exceed 3x ClientBytesSent.
func (b *AntiAmplificationBudget) RecordReceived(n int) error {
	if b == nil || n <= 0 {
		return nil
	}
	b.ServerBytesReceived += int64(n)
	if b.ServerBytesReceived > b.MaxServerAllowed {
		b.Exceeded = true
		return ErrAntiAmplificationExceeded
	}
	return nil
}

// Remaining returns the remaining server byte allowance under the 3x anti-amplification limit.
func (b *AntiAmplificationBudget) Remaining() int64 {
	if b == nil {
		return 0
	}
	rem := b.MaxServerAllowed - b.ServerBytesReceived
	if rem < 0 {
		return 0
	}
	return rem
}

// WithinBudget reports whether server bytes received remain within the 3x limit.
func (b *AntiAmplificationBudget) WithinBudget() bool {
	if b == nil {
		return true
	}
	return !b.Exceeded && b.ServerBytesReceived <= b.MaxServerAllowed
}

// QUICProbeResult wraps model.QUICTranscript with RFC 9000 anti-amplification budget telemetry.
type QUICProbeResult struct {
	Transcript *model.QUICTranscript    `json:"transcript"`
	Budget     *AntiAmplificationBudget `json:"anti_amplification_budget,omitempty"`
}
