package tlsraw

import (
	"context"
	"errors"
	"net"
	"syscall"

	"github.com/gofastercloud/qaudit/pkg/model"
)

type dialError struct {
	err error
}

func (e *dialError) Error() string { return e.err.Error() }
func (e *dialError) Unwrap() error { return e.err }

type starttlsUpgradeError struct {
	err error
}

func (e *starttlsUpgradeError) Error() string { return e.err.Error() }
func (e *starttlsUpgradeError) Unwrap() error { return e.err }

// ClassifyDialError classifies a TCP dial failure for a target into a
// ProbeStatus. On SMTP port 25, timeouts and network/permission/refusal
// errors characteristic of cloud/serverless egress filtering are classified
// as ProbeStatusEgressBlocked rather than ProbeStatusUnreachable.
func ClassifyDialError(target model.Target, err error) model.ProbeStatus {
	if err == nil {
		return model.ProbeStatusOK
	}
	if target.Port == 25 && isEgressBlockedError(err) {
		return model.ProbeStatusEgressBlocked
	}
	return model.ProbeStatusUnreachable
}

func isEgressBlockedError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET)
}

func classifyFailedProbe(target model.Target, startTLSSucceeded bool, errs []error) (model.ProbeStatus, bool) {
	if !startTLSSucceeded {
		for _, err := range errs {
			var stlsErr *starttlsUpgradeError
			if errors.As(err, &stlsErr) {
				return model.ProbeStatusStartTLSUnavailable, true
			}
		}
	}
	for _, err := range errs {
		var dErr *dialError
		if errors.As(err, &dErr) {
			return ClassifyDialError(target, dErr.err), true
		}
	}
	return "", false
}
