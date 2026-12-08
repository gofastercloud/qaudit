package tlsraw

import "bytes"

var (
	downgradeSentinelTLS12 = []byte{0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01} // "DOWNGRD\x01"
	downgradeSentinelTLS11 = []byte{0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00} // "DOWNGRD\x00"
)

// CheckDowngradeSentinel inspects ServerHello.random[24:32] per RFC 8446 section 4.1.3.
// When supportsTLS13 is true and a TLS 1.2 or <=1.1 ServerHello lacks the mandatory DOWNGRD sentinel,
// missingSentinel is true. When TLS 1.3 probes failed/timed out yet TLS 1.2 returned DOWNGRD\x01,
// activeDowngrade is true (indicating an active TLS 1.3->1.2 stripping middlebox).
func CheckDowngradeSentinel(supportsTLS13, tls13ProbeFailed bool, resp *ServerResponse) (missingSentinel, activeDowngrade bool) {
	if resp == nil || resp.AlertReceived || resp.CipherSuite == 0 {
		return false, false
	}
	tail := resp.ServerRandom[24:32]
	switch resp.NegotiatedVersion {
	case VersionTLS12:
		has := bytes.Equal(tail, downgradeSentinelTLS12)
		if supportsTLS13 && !has {
			missingSentinel = true
		}
		if tls13ProbeFailed && has {
			activeDowngrade = true
		}
	case VersionTLS11, VersionTLS10:
		has := bytes.Equal(tail, downgradeSentinelTLS11)
		if supportsTLS13 && !has {
			missingSentinel = true
		}
		if tls13ProbeFailed && has {
			activeDowngrade = true
		}
	}
	return missingSentinel, activeDowngrade
}
