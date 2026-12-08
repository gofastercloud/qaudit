package fingerprint

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

// ProbeAlertVectors sends intentionally malformed key_share lengths to observe
// stack-specific AlertLevel, AlertDesc, and TCP close behavior.
func ProbeAlertVectors(ctx context.Context, dialer transport.Dialer, target model.Target, timeout time.Duration) []model.AlertVector {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	if target.IP == "" && target.FQDN != "" {
		addr = net.JoinHostPort(target.FQDN, fmt.Sprintf("%d", target.Port))
	}
	sni := target.SNI
	if sni == "" {
		sni = target.FQDN
	}

	malformedTemplates := []struct {
		name string
		tpl  *tlsraw.ClientHelloTemplate
	}{
		{
			name: "short_x25519_keyshare",
			tpl: tlsraw.BuildTemplate(tlsraw.TemplateConfig{
				Name:              "bad_ks_len",
				MaxVersion:        tlsraw.VersionTLS13,
				CipherSuites:      []uint16{0x1302, 0x1301},
				SupportedVersions: []uint16{tlsraw.VersionTLS13},
				SupportedGroups:   []uint16{tlsraw.GroupX25519},
				SignatureSchemes:  []uint16{tlsraw.SigECDSASecp256r1SHA256, tlsraw.SigRSAPSSSHA256},
				IncludePSKModes:   true,
				IncludeKeyShare:   true,
				KeyShareGroup:     tlsraw.GroupX25519,
				KeyShareSize:      1, // malformed: X25519 must be 32B
			}),
		},
		{
			name: "empty_supported_versions_tls13",
			tpl: tlsraw.BuildTemplate(tlsraw.TemplateConfig{
				Name:             "bad_sv",
				MaxVersion:       tlsraw.VersionTLS13,
				CipherSuites:     []uint16{0x1302},
				SupportedGroups:  []uint16{tlsraw.GroupX25519},
				SignatureSchemes: []uint16{tlsraw.SigECDSASecp256r1SHA256},
			}),
		},
	}

	var out []model.AlertVector
	for _, mt := range malformedTemplates {
		pCtx, cancel := context.WithTimeout(ctx, timeout)
		conn, err := dialer.DialContext(pCtx, "tcp", addr)
		cancel()
		if err != nil {
			continue
		}
		func() {
			defer func() { _ = dialer.CloseConn(conn, false) }()
			buf := make([]byte, 2048)
			var rnd [32]byte
			_, _ = rand.Read(rnd[:])
			ks := make([]byte, mt.tpl.KeyShareSize)
			n, err := mt.tpl.PatchClientHello(buf, rnd, sni, ks)
			if err != nil {
				return
			}
			deadline := time.Now().Add(timeout)
			_ = conn.SetWriteDeadline(deadline)
			if _, err := conn.Write(buf[:n]); err != nil {
				return
			}
			resp, _ := tlsraw.ReadServerHandshake(conn, deadline)
			if resp != nil {
				av := model.AlertVector{
					ProbeName:    mt.name,
					AlertLevel:   resp.AlertLevel,
					AlertDesc:    resp.AlertDesc,
					TCPCloseMode: resp.TCPCloseMode,
				}
				if resp.AlertReceived {
					av.AlertName = tlsraw.AlertDescriptionName(resp.AlertDesc)
				}
				out = append(out, av)
			}
		}()
	}
	return out
}
