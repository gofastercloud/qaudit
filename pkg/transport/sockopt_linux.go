//go:build linux

package transport

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func (d *UltraFastDialer) controlFn() func(network, address string, c syscall.RawConn) error {
	syncnt := d.opts.SyncNT
	disableQuickACK := d.opts.DisableQuickACK
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			// Avoid ephemeral port exhaustion across dual-stack / multi-target scans.
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BIND_ADDRESS_NO_PORT, 1)
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
			if !disableQuickACK {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_QUICKACK, 1)
			}
			if syncnt > 0 {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_SYNCNT, syncnt)
			}
		}); err != nil {
			return err
		}
		return sockErr
	}
}

// RearmQuickACK re-enables TCP_QUICKACK after a multi-segment Read to prevent
// Linux 40 ms delayed-ACK stalls.
func RearmQuickACK(conn net.Conn) {
	tc, ok := unwrapTCPConn(conn)
	if !ok {
		return
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_QUICKACK, 1)
	})
}
