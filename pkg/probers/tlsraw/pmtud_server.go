package tlsraw

import (
	"context"
	"crypto/rand"
	"net"
	"time"
)

// ProbeConstrainedMSS checks for SERVER_PQC_FLIGHT_PMTUD_BLACKHOLE by advertising
// a constrained TCP_MAXSEG (1360 for IPv4, 1220 for IPv6) while negotiating a
// large PQC group (0x11ED / 0x11EC).
func ProbeConstrainedMSS(ctx context.Context, addr, sni string, isIPv6 bool, keyShare []byte, timeout time.Duration) (blackholed bool, err error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	mss := 1360
	if isIPv6 {
		mss = 1220
	}
	nd := &net.Dialer{
		Timeout: timeout,
		Control: mssControlFn(mss),
	}
	conn, err := nd.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	buf := make([]byte, 4096)
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	if len(keyShare) < TemplateSecP384r1MLKEM1024.KeyShareSize {
		keyShare = make([]byte, TemplateSecP384r1MLKEM1024.KeyShareSize)
	}
	n, err := TemplateSecP384r1MLKEM1024.PatchClientHello(buf, rnd, sni, keyShare)
	if err != nil {
		return false, err
	}
	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(buf[:n]); err != nil {
		return false, err
	}
	resp, rerr := ReadServerHandshake(conn, deadline)
	if rerr != nil || resp == nil || resp.CipherSuite == 0 {
		return true, rerr
	}
	return false, nil
}
