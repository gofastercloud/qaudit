//go:build linux

package tlsraw

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func mssControlFn(mss int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, mss)
		})
	}
}
