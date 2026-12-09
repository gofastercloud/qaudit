package personas

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/internal/forge/oracle"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
)

// startPersona69StartTLSSMTP boots a live non-authenticating SMTP server that
// upgrades via STARTTLS to TLS 1.3 serving a 250-day cert chained to a P-256 CA.
func startPersona69StartTLSSMTP(ctx context.Context, lc *net.ListenConfig, bindIP string) (BoundPersona, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return BoundPersona{}, err
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(6901),
		Subject:               pkix.Name{CommonName: "ext-starttls-p256-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return BoundPersona{}, err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return BoundPersona{}, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(6902),
		Subject:      pkix.Name{CommonName: "smtp.forge.local"},
		DNSNames:     []string{"smtp.forge.local"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(250 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		return BoundPersona{}, err
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
		}},
	}

	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return BoundPersona{}, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = conn.Write([]byte("220 smtp.forge.local ESMTP Forge\r\n"))
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					up := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
						_, _ = conn.Write([]byte("250-smtp.forge.local\r\n250 STARTTLS\r\n"))
					case up == "STARTTLS":
						_, _ = conn.Write([]byte("220 2.0.0 Ready to start TLS\r\n"))
						tc := tls.Server(conn, tlsCfg)
						_ = tc.Handshake()
						_ = tc.Close()
						return
					default:
						_, _ = conn.Write([]byte("250 OK\r\n"))
					}
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return BoundPersona{
		Spec: oracle.PersonaSpec{
			Index:         69,
			Name:          "ext-starttls-smtp",
			IP:            host,
			ListenAddr:    ln.Addr().String(),
			Transport:     model.TransportTLS,
			Port:          uint16(port),
			SNI:           "smtp.forge.local",
			ExpectedRules: []string{"CABF-SC081-VALIDITY", "CHROME-P256-CA"},
		},
		Target: model.Target{
			IP:        host,
			FQDN:      "smtp.forge.local",
			Port:      uint16(port),
			Transport: model.TransportTLS,
			StartTLS:  "smtp",
			SNI:       "smtp.forge.local",
		},
		CloseFn: ln.Close,
	}, nil
}

// startPersona70DTLS12Cookie boots a live UDP DTLS 1.2 responder that enforces
// a HelloVerifyRequest cookie exchange before emitting a DTLS 1.2 ServerHello.
func startPersona70DTLS12Cookie(ctx context.Context, lc *net.ListenConfig, bindIP string) (BoundPersona, error) {
	pc, err := lc.ListenPacket(ctx, "udp4", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return BoundPersona{}, err
	}
	cookie := []byte{0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe}

	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			// DTLS record header (13B) + handshake header (12B) + version (2B) + random (32B) + sidLen (1B) + cookieLen (1B)
			if n < 61 || buf[0] != tlsraw.RecordHandshake || buf[13] != tlsraw.HandshakeClientHello {
				continue
			}
			sidLen := int(buf[59])
			cookieOff := 60 + sidLen
			if cookieOff >= n {
				continue
			}
			cLen := int(buf[cookieOff])
			if cLen == 0 {
				// Reply with DTLS HelloVerifyRequest (type 3)
				hvrBody := make([]byte, 0, 3+len(cookie))
				hvrBody = append(hvrBody, 0xfe, 0xfd, byte(len(cookie)))
				hvrBody = append(hvrBody, cookie...)
				_, _ = pc.WriteTo(wrapDTLSHandshakeRecord(3, 0, hvrBody), raddr)
				continue
			}
			// Reply with DTLS 1.2 ServerHello (type 2, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xC02F)
			shBody := make([]byte, 0, 40)
			shBody = append(shBody, 0xfe, 0xfd) // DTLS 1.2
			shBody = append(shBody, make([]byte, 32)...)
			shBody = append(shBody, 0)          // session_id len
			shBody = append(shBody, 0xc0, 0x2f) // cipher suite
			shBody = append(shBody, 0)          // compression
			_, _ = pc.WriteTo(wrapDTLSHandshakeRecord(tlsraw.HandshakeServerHello, 1, shBody), raddr)
		}
	}()

	host, portStr, _ := net.SplitHostPort(pc.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)
	return BoundPersona{
		Spec: oracle.PersonaSpec{
			Index:      70,
			Name:       "ext-dtls12-cookie",
			IP:         host,
			ListenAddr: pc.LocalAddr().String(),
			Transport:  model.TransportDTLS,
			Port:       uint16(port),
		},
		Target: model.Target{
			IP:        host,
			Port:      uint16(port),
			Transport: model.TransportDTLS,
		},
		CloseFn: pc.Close,
	}, nil
}

func wrapDTLSHandshakeRecord(hsType byte, msgSeq uint16, body []byte) []byte {
	hsLen := len(body)
	hs := make([]byte, 12+hsLen)
	hs[0] = hsType
	hs[1], hs[2], hs[3] = byte(hsLen>>16), byte(hsLen>>8), byte(hsLen)
	binary.BigEndian.PutUint16(hs[4:6], msgSeq)
	// fragment_offset = 0 (bytes 6..8)
	hs[9], hs[10], hs[11] = byte(hsLen>>16), byte(hsLen>>8), byte(hsLen)
	copy(hs[12:], body)

	rec := make([]byte, 13+len(hs))
	rec[0] = tlsraw.RecordHandshake
	rec[1], rec[2] = 0xfe, 0xfd // DTLS 1.2
	binary.BigEndian.PutUint16(rec[11:13], uint16(len(hs)))
	copy(rec[13:], hs)
	return rec
}

// startPersona71LegacyTLS10CBC boots a raw TLS responder that negotiates
// deprecated TLS 1.0 (0x0301) with weak CBC suite TLS_RSA_WITH_AES_128_CBC_SHA (0x002F).
func startPersona71LegacyTLS10CBC(ctx context.Context, lc *net.ListenConfig, bindIP string) (BoundPersona, error) {
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return BoundPersona{}, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil || n < 11 {
					return
				}
				sh := BuildSyntheticServerHelloRecord(tlsraw.VersionTLS10, 0x002F, 0, nil, false)
				done := []byte{tlsraw.RecordHandshake, 0x03, 0x01, 0, 4, 14, 0, 0, 0}
				_, _ = conn.Write(append(sh, done...))
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return BoundPersona{
		Spec: oracle.PersonaSpec{
			Index:         71,
			Name:          "ext-legacy-tls10-cbc",
			IP:            host,
			ListenAddr:    ln.Addr().String(),
			Transport:     model.TransportTLS,
			Port:          uint16(port),
			SNI:           "legacy-tls10.forge.local",
			ExpectedRules: []string{"TLS-DEPRECATED-PROTOCOL-TLS10", "TLS-WEAK-CIPHER-SUITES"},
		},
		Target: model.Target{
			IP:        host,
			FQDN:      "legacy-tls10.forge.local",
			Port:      uint16(port),
			Transport: model.TransportTLS,
			SNI:       "legacy-tls10.forge.local",
		},
		CloseFn: ln.Close,
	}, nil
}
