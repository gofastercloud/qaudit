//go:build !linux

package preflight

import "runtime"

func checkPlatform() Report {
	return Report{
		OS:       runtime.GOOS,
		Warnings: []string{"non-Linux OS: AF_XDP and io_uring disabled; using standard socket fallback"},
	}
}
