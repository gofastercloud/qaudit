package lab

import (
	"context"
	"crypto/fips140"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"time"
)

func (l *Lab) startIEEE20305MTLS(ctx context.Context, bindAddr string, certs *labCerts) (uint16, error) {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        certs.ieeeClientCAs,
		Certificates:     []tls.Certificate{certs.ieeeLeaf},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
	return l.serveTLSConn(ctx, bindAddr, cfg)
}

func (l *Lab) startGatewayPQCTLS13(ctx context.Context, bindAddr string, certs *labCerts) (uint16, error) {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{certs.p384Gateway},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},
	}
	return l.serveTLSConn(ctx, bindAddr, cfg)
}

func (l *Lab) serveTLSConn(ctx context.Context, bindAddr string, cfg *tls.Config) (uint16, error) {
	return l.serveTCP(ctx, bindAddr, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		hsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		fips140.WithoutEnforcement(func() {
			tc := tls.Server(c, cfg)
			_ = tc.HandshakeContext(hsCtx)
			_ = tc.Close()
		})
	})
}

func (l *Lab) startLegacyTLS10Expiring(ctx context.Context, bindAddr string, certs *labCerts) (uint16, error) {
	return l.serveTCP(ctx, bindAddr, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		var hdr [5]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		if hdr[0] != 0x16 {
			// Ignore non-handshake records such as SSLv2 probes.
			return
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen < 4 || recLen > 16384 {
			return
		}
		body := make([]byte, recLen)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		if body[0] != 0x01 || len(body) < 42 {
			return
		}

		maxVer := clientHelloMaxVersion(body)
		if maxVer == 0x0300 {
			// Reject SSL 3.0 with handshake_failure alert.
			_, _ = c.Write([]byte{0x15, 0x03, 0x00, 0x00, 0x02, 0x02, 0x28})
			return
		}

		respVer := uint16(0x0301) // TLS 1.0 by default
		if maxVer == 0x0302 {
			respVer = 0x0302 // TLS 1.1 when ClientHello offers TLS 1.1 as max version
		}
		flight := buildLegacyServerFlight(respVer, 0x002F, certs.expiringRSADER)
		_, _ = c.Write(flight)
	})
}

func clientHelloMaxVersion(hs []byte) uint16 {
	legacyVer := binary.BigEndian.Uint16(hs[4:6])
	pos := 4 + 2 + 32
	if pos >= len(hs) {
		return legacyVer
	}
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return legacyVer
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(hs) {
		return legacyVer
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return legacyVer
	}
	extLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+extLen > len(hs) {
		return legacyVer
	}
	exts := hs[pos : pos+extLen]
	for len(exts) >= 4 {
		eType := binary.BigEndian.Uint16(exts[0:2])
		eLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if eLen > len(exts) {
			break
		}
		if eType == 0x002b && eLen >= 3 { // supported_versions
			listLen := int(exts[0])
			var maxSV uint16
			for i := 1; i+1 <= listLen && i+1 < eLen; i += 2 {
				v := binary.BigEndian.Uint16(exts[i : i+2])
				if v > maxSV {
					maxSV = v
				}
			}
			if maxSV > 0 {
				return maxSV
			}
		}
		exts = exts[eLen:]
	}
	return legacyVer
}

func buildLegacyServerFlight(ver, cipherSuite uint16, certDER []byte) []byte {
	shBody := make([]byte, 2+32+1+2+1)
	binary.BigEndian.PutUint16(shBody[0:2], ver)
	shBody[34] = 0 // session_id len
	binary.BigEndian.PutUint16(shBody[35:37], cipherSuite)
	shBody[37] = 0 // null compression

	shMsg := make([]byte, 4+len(shBody))
	shMsg[0] = 0x02
	shMsg[1] = byte(len(shBody) >> 16)
	shMsg[2] = byte(len(shBody) >> 8)
	shMsg[3] = byte(len(shBody))
	copy(shMsg[4:], shBody)

	certEntryLen := 3 + len(certDER)
	certBody := make([]byte, 3+certEntryLen)
	certBody[0] = byte(certEntryLen >> 16)
	certBody[1] = byte(certEntryLen >> 8)
	certBody[2] = byte(certEntryLen)
	certBody[3] = byte(len(certDER) >> 16)
	certBody[4] = byte(len(certDER) >> 8)
	certBody[5] = byte(len(certDER))
	copy(certBody[6:], certDER)

	certMsg := make([]byte, 4+len(certBody))
	certMsg[0] = 0x0b
	certMsg[1] = byte(len(certBody) >> 16)
	certMsg[2] = byte(len(certBody) >> 8)
	certMsg[3] = byte(len(certBody))
	copy(certMsg[4:], certBody)

	shdMsg := []byte{0x0e, 0x00, 0x00, 0x00}

	flight := append(shMsg, certMsg...)
	flight = append(flight, shdMsg...)

	rec := make([]byte, 5+len(flight))
	rec[0] = 0x16
	binary.BigEndian.PutUint16(rec[1:3], ver)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(flight)))
	copy(rec[5:], flight)
	return rec
}
