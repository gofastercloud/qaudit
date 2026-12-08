//go:build !linux

package afxdp

import (
	"errors"
	"net"
	"net/netip"
)

var ErrUnsupportedPlatform = errors.New("afxdp: only supported on Linux")

// Scanner stub for non-Linux platforms.
type Scanner struct{}

// OpenScanner returns ErrUnsupportedPlatform on non-Linux OSes.
func OpenScanner(_ string, _ uint16, _, _ uint64) (*Scanner, error) {
	return nil, ErrUnsupportedPlatform
}

// Close is a no-op on non-Linux platforms.
func (s *Scanner) Close() error { return nil }

// BuildIPv4TCPSYNPacket stub for cross-platform compilation.
func BuildIPv4TCPSYNPacket(_, _ net.HardwareAddr, _, _ netip.Addr, _, _ uint16, _, _ uint64) []byte {
	return nil
}
