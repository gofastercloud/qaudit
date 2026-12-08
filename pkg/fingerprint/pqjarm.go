package fingerprint

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/gofastercloud/qaudit/pkg/iobuf"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

// ComputePQJARM executes the 3-probe PQ-JARM fingerprint hashing ServerHello
// extension order, HelloRetryRequest cookie/group layout, and 0x11EC/0x11EB/0x11ED/0x6399
// selection behavior.
func ComputePQJARM(ctx context.Context, dialer transport.Dialer, target model.Target, kr *iobuf.KeyRing, timeout time.Duration) string {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	if target.IP == "" && target.FQDN != "" {
		addr = net.JoinHostPort(target.FQDN, fmt.Sprintf("%d", target.Port))
	}
	sni := target.SNI
	if sni == "" {
		sni = target.FQDN
	}

	probes := []struct {
		tpl     *tlsraw.ClientHelloTemplate
		shareFn func(*iobuf.KeySlot) []byte
	}{
		{tlsraw.TemplateX25519MLKEM768, func(k *iobuf.KeySlot) []byte { return k.X25519MLKEM768Share[:] }},
		{tlsraw.TemplateSecP256r1MLKEM768, func(k *iobuf.KeySlot) []byte { return k.SecP256r1MLKEM768Share[:] }},
		{tlsraw.TemplateDraftKyber, func(k *iobuf.KeySlot) []byte { return k.X25519MLKEM768Share[:] }},
	}

	resps := make([]*tlsraw.ServerResponse, len(probes))
	var wg sync.WaitGroup
	for i, pr := range probes {
		i, pr := i, pr
		wg.Add(1)
		go func() {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			conn, err := dialer.DialContext(pCtx, "tcp", addr)
			if err != nil {
				return
			}
			defer func() { _ = dialer.CloseConn(conn, false) }()

			buf := make([]byte, 4096)
			var rnd [32]byte
			_, _ = rand.Read(rnd[:])
			var share []byte
			if kr != nil {
				share = pr.shareFn(kr.Next())
			} else {
				share = make([]byte, pr.tpl.KeyShareSize)
			}
			n, err := pr.tpl.PatchClientHello(buf, rnd, sni, share)
			if err != nil {
				return
			}
			deadline := time.Now().Add(timeout)
			_ = conn.SetWriteDeadline(deadline)
			if _, err := conn.Write(buf[:n]); err != nil {
				return
			}
			r, err := tlsraw.ReadServerHandshake(conn, deadline)
			if err == nil {
				resps[i] = r
			}
		}()
	}
	wg.Wait()

	return FormatPQJARM(resps)
}

// FormatPQJARM produces a deterministic 32-char PQ-JARM digest from the 3 probe responses.
func FormatPQJARM(resps []*tlsraw.ServerResponse) string {
	var parts []string
	for _, r := range resps {
		if r == nil {
			parts = append(parts, "none")
			continue
		}
		var exts []string
		for _, e := range r.Extensions {
			exts = append(exts, fmt.Sprintf("%04x", e))
		}
		cookieLen := len(r.ExtensionData[tlsraw.ExtCookie])
		parts = append(parts, fmt.Sprintf("v=%04x;c=%04x;g=%04x;hrr=%t;ck=%d;al=%d;ad=%d;ex=%s",
			r.NegotiatedVersion, r.CipherSuite, r.KeyShareGroup, r.IsHelloRetryRequest,
			cookieLen, r.AlertLevel, r.AlertDesc, strings.Join(exts, "-")))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])[:32]
}
