//go:build !linux

package transport

import (
	"net"
	"syscall"
)

func (d *UltraFastDialer) controlFn() func(network, address string, c syscall.RawConn) error {
	return nil
}

// RearmQuickACK is a no-op on non-Linux targets.
func RearmQuickACK(conn net.Conn) {}
