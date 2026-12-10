package lab

import (
	"bufio"
	"context"
	"crypto/fips140"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"time"
)

func (l *Lab) startSMTPStartTLS(ctx context.Context, bindAddr string, certs *labCerts) (uint16, error) {
	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{certs.p384Gateway},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},
	}

	return l.serveTCP(ctx, bindAddr, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		br := bufio.NewReader(c)
		if _, err := io.WriteString(c, "220 mail.lab.local ESMTP\r\n"); err != nil {
			return
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			upper := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				if _, err := io.WriteString(c, "250-mail.lab.local\r\n250 STARTTLS\r\n"); err != nil {
					return
				}
			case upper == "STARTTLS":
				if _, err := io.WriteString(c, "220 2.0.0 Ready to start TLS\r\n"); err != nil {
					return
				}
				hsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				fips140.WithoutEnforcement(func() {
					tc := tls.Server(c, tlsCfg)
					_ = tc.HandshakeContext(hsCtx)
					_ = tc.Close()
				})
				return
			case upper == "QUIT":
				_, _ = io.WriteString(c, "221 Bye\r\n")
				return
			default:
				if _, err := io.WriteString(c, "502 Command not implemented\r\n"); err != nil {
					return
				}
			}
		}
	})
}

func (l *Lab) startLDAPStartTLS(ctx context.Context, bindAddr string, certs *labCerts) (uint16, error) {
	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS12,
		Certificates:     []tls.Certificate{certs.p256StartTLS},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}

	return l.serveTCP(ctx, bindAddr, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		if err != nil || n == 0 {
			return
		}
		// RFC 4511 LDAPMessage { msgID 1, extendedResp [APPLICATION 24] { resultCode 0 } }.
		resp := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
		if _, err := c.Write(resp); err != nil {
			return
		}
		hsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		fips140.WithoutEnforcement(func() {
			tc := tls.Server(c, tlsCfg)
			_ = tc.HandshakeContext(hsCtx)
			_ = tc.Close()
		})
	})
}
