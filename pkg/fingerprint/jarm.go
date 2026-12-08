// Package fingerprint provides permissive cryptographic stack fingerprinting:
// JARM (BSD-3-Clause), PQ-JARM, Alert Differential Vectors, SSH HASSH (BSD-3-Clause),
// native ServerHello structural hashes, and embedded library attribution.
// Non-commercial FoxIO JA4+ (JA4S/JA4X/JA4T/JA4SSH) is isolated behind
// the `ja4plus_noncommercial` build tag and disabled in default Apache-2.0 builds.
package fingerprint

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

type jarmProbeSpec struct {
	name      string
	maxVer    uint16
	ciphers   []uint16
	versions  []uint16
	alpn      []string
	extOrder  string
}

var jarmSpecs = [10]jarmProbeSpec{
	{"tls12_forward", tlsraw.VersionTLS12, []uint16{0x0016, 0x0033, 0x0067, 0xC09E, 0xC0A2, 0x009E, 0x0039, 0x006B, 0xC09F, 0xC0A3, 0x009F, 0x0045, 0x00BE, 0x0088, 0x00C4, 0x009A, 0xC008, 0xC009, 0xC023, 0xC0AC, 0xC0AE, 0xC02B, 0xC00A, 0xC024, 0xC0AD, 0xC0AF, 0xC02C, 0xC072, 0xC073, 0xC074, 0xC075, 0xCCA9, 0xCCA8, 0xC012, 0xC013, 0xC027, 0xC02F, 0xC014, 0xC028, 0xC030, 0x002F, 0x003C, 0x009C, 0x0035, 0x003D, 0x009D, 0x000A}, []uint16{tlsraw.VersionTLS12}, []string{"h2", "http/1.1"}, "forward"},
	{"tls12_reverse", tlsraw.VersionTLS12, []uint16{0x000A, 0x009D, 0x003D, 0x0035, 0x009C, 0x003C, 0x002F, 0xC030, 0xC028, 0xC014, 0xC02F, 0xC027, 0xC013, 0xCCA8, 0xCCA9, 0xC02C, 0xC02B, 0xC00A, 0xC009}, []uint16{tlsraw.VersionTLS12}, []string{"h2", "http/1.1"}, "reverse"},
	{"tls12_top_half", tlsraw.VersionTLS12, []uint16{0x0016, 0x0033, 0x0067, 0xC09E, 0xC0A2, 0x009E, 0x0039, 0x006B, 0xC09F, 0xC0A3, 0x009F, 0xC02B, 0xC02C, 0xCCA9, 0xCCA8, 0xC02F, 0xC030}, []uint16{tlsraw.VersionTLS12}, []string{"h2", "http/1.1"}, "top"},
	{"tls12_bottom_half", tlsraw.VersionTLS12, []uint16{0xC013, 0xC014, 0xC027, 0xC028, 0x002F, 0x0035, 0x003C, 0x003D, 0x009C, 0x009D, 0x000A}, []uint16{tlsraw.VersionTLS12}, nil, "bottom"},
	{"tls12_middle", tlsraw.VersionTLS12, []uint16{0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F}, []uint16{tlsraw.VersionTLS12}, []string{"http/1.1"}, "mid"},
	{"tls11_forward", tlsraw.VersionTLS11, []uint16{0xC013, 0xC014, 0x002F, 0x0035, 0x000A}, []uint16{tlsraw.VersionTLS11}, []string{"http/1.1"}, "forward"},
	{"tls13_forward", tlsraw.VersionTLS13, []uint16{0x1301, 0x1302, 0x1303, 0x1304, 0xC02B, 0xC02F, 0xC02C, 0xC030}, []uint16{tlsraw.VersionTLS13, tlsraw.VersionTLS12}, []string{"h2", "http/1.1"}, "forward"},
	{"tls13_reverse", tlsraw.VersionTLS13, []uint16{0x1304, 0x1303, 0x1302, 0x1301, 0xC030, 0xC02C, 0xC02F, 0xC02B}, []uint16{tlsraw.VersionTLS13, tlsraw.VersionTLS12}, []string{"h2", "http/1.1"}, "reverse"},
	{"tls13_invalid", tlsraw.VersionTLS13, []uint16{0x1301, 0x1302, 0x1303}, []uint16{tlsraw.VersionTLS13}, nil, "rare"},
	{"tls13_h2", tlsraw.VersionTLS13, []uint16{0x1302, 0x1303, 0x1301, 0xCCA9, 0xCCA8, 0xC02C, 0xC030}, []uint16{tlsraw.VersionTLS13, tlsraw.VersionTLS12}, []string{"h2"}, "h2"},
}

// ComputeJARM executes Salesforce's 10-probe JARM fingerprinting algorithm concurrently
// (BSD-3-Clause) and returns the 62-character JARM string.
func ComputeJARM(ctx context.Context, dialer transport.Dialer, target model.Target, timeout time.Duration) (string, error) {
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

	results := make([]*tlsraw.ServerResponse, 10)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			spec := jarmSpecs[i]
			tpl := tlsraw.BuildTemplate(tlsraw.TemplateConfig{
				Name:              "jarm_" + spec.name,
				MaxVersion:        spec.maxVer,
				CipherSuites:      spec.ciphers,
				SupportedVersions: spec.versions,
				SupportedGroups:   []uint16{tlsraw.GroupX25519, tlsraw.GroupSecp256r1, tlsraw.GroupSecp384r1},
				SignatureSchemes:  []uint16{tlsraw.SigECDSASecp256r1SHA256, tlsraw.SigECDSASecp384r1SHA384, tlsraw.SigRSAPSSSHA256, 0x0401},
				ALPN:              spec.alpn,
				IncludePSKModes:   spec.maxVer == tlsraw.VersionTLS13,
				IncludeKeyShare:   spec.maxVer == tlsraw.VersionTLS13,
				KeyShareGroup:     tlsraw.GroupX25519,
				KeyShareSize:      32,
				IncludeRenegInfo:  true,
			})
			pCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			conn, err := dialer.DialContext(pCtx, "tcp", addr)
			if err != nil {
				return
			}
			defer func() { _ = dialer.CloseConn(conn, false) }()

			buf := make([]byte, 2048)
			var rnd [32]byte
			_, _ = rand.Read(rnd[:])
			var ks [32]byte
			_, _ = rand.Read(ks[:])
			n, err := tpl.PatchClientHello(buf, rnd, sni, ks[:])
			if err != nil {
				return
			}
			deadline := time.Now().Add(timeout)
			_ = conn.SetWriteDeadline(deadline)
			if _, err := conn.Write(buf[:n]); err != nil {
				return
			}
			resp, err := tlsraw.ReadServerHandshake(conn, deadline)
			if err == nil {
				results[i] = resp
			}
		}()
	}
	wg.Wait()

	return FormatJARM(results), nil
}

// FormatJARM formats 10 ServerResponses into the canonical 62-character JARM hash.
func FormatJARM(responses []*tlsraw.ServerResponse) string {
	var fuzzy strings.Builder
	var extParts []string
	anyValid := false

	for i := 0; i < 10; i++ {
		var r *tlsraw.ServerResponse
		if i < len(responses) {
			r = responses[i]
		}
		if r == nil || r.AlertReceived || r.CipherSuite == 0 {
			fuzzy.WriteString("|||")
			extParts = append(extParts, "")
			continue
		}
		anyValid = true
		fuzzy.WriteString(jarmCipherCode(r.CipherSuite))
		fuzzy.WriteString(jarmVersionChar(r.NegotiatedVersion))

		var exts []string
		for _, e := range r.Extensions {
			exts = append(exts, fmt.Sprintf("%04x", e))
		}
		extParts = append(extParts, r.ALPN+"|"+strings.Join(exts, "-"))
	}

	if !anyValid {
		return strings.Repeat("0", 62)
	}

	extSum := sha256.Sum256([]byte(strings.Join(extParts, ",")))
	extHex := hex.EncodeToString(extSum[:])[:32]
	out := fuzzy.String() + extHex
	if len(out) < 62 {
		out += strings.Repeat("0", 62-len(out))
	}
	return out[:62]
}

func jarmCipherCode(cs uint16) string {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], cs)
	return hex.EncodeToString(b[:])[:2]
}

func jarmVersionChar(v uint16) string {
	switch v {
	case tlsraw.VersionSSLv3:
		return "0"
	case tlsraw.VersionTLS10:
		return "a"
	case tlsraw.VersionTLS11:
		return "b"
	case tlsraw.VersionTLS12:
		return "c"
	case tlsraw.VersionTLS13:
		return "d"
	default:
		return "0"
	}
}
