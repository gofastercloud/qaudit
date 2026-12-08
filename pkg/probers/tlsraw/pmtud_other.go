//go:build !linux

package tlsraw

import "syscall"

func mssControlFn(_ int) func(network, address string, c syscall.RawConn) error {
	return nil
}
