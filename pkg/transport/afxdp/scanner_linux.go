//go:build linux

package afxdp

import (
	"fmt"

	goafxdp "github.com/atoonk/go-afxdp"
)

// Scanner wraps an AF_XDP Fleet for Tier-0 zero-copy stateless SYN scanning.
type Scanner struct {
	iface  string
	fleet  *goafxdp.Fleet
	k0, k1 uint64
}

// OpenScanner attaches an AF_XDP fleet to iface filtering TCP traffic on srcPort.
// Returns an error if CAP_NET_RAW or driver/kernel support is unavailable so callers
// can transparently fall back to unprivileged sockets.
func OpenScanner(iface string, srcPort uint16, k0, k1 uint64) (*Scanner, error) {
	if iface == "" {
		return nil, fmt.Errorf("afxdp: interface name required")
	}
	fleet, err := goafxdp.Open(iface,
		goafxdp.WithFilter(goafxdp.MatchTCPPort(srcPort)),
		goafxdp.WithNeedWakeup(),
	)
	if err != nil {
		return nil, err
	}
	return &Scanner{
		iface: iface,
		fleet: fleet,
		k0:    k0,
		k1:    k1,
	}, nil
}

// Close detaches the XDP program and frees UMEM rings.
func (s *Scanner) Close() error {
	if s == nil || s.fleet == nil {
		return nil
	}
	return s.fleet.Close()
}
