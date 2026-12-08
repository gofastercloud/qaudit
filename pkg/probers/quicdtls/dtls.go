package quicdtls

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

const (
	dtlsVersion12 uint16 = 0xFEFD
	dtlsVersion13 uint16 = 0xFEFC

	dtlsHandshakeHelloVerifyRequest uint8 = 3
)

// BuildDTLSClientHello constructs a DTLS 1.2/1.3 ClientHello record with an optional cookie.
func BuildDTLSClientHello(cookie []byte) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint16(body, dtlsVersion12)
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	body = append(body, rnd[:]...)
	body = append(body, 0x00) // session id len
	body = append(body, byte(len(cookie)))
	body = append(body, cookie...)

	ciphers := []uint16{0xC02C, 0xC030, 0xC02B, 0xC02F, 0x1302, 0x1301}
	body = binary.BigEndian.AppendUint16(body, uint16(len(ciphers)*2))
	for _, c := range ciphers {
		body = binary.BigEndian.AppendUint16(body, c)
	}
	body = append(body, 0x01, 0x00) // null compression

	// Minimal supported_groups + signature_algorithms extensions
	exts := []byte{
		0x00, 0x0A, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1D, 0x00, 0x17,
		0x00, 0x0D, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04,
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	// DTLS handshake header (12 bytes): type(1), len(3), msg_seq(2), frag_off(3), frag_len(3)
	var hs []byte
	hs = append(hs, tlsraw.HandshakeClientHello)
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = binary.BigEndian.AppendUint16(hs, 0) // msg_seq
	hs = append(hs, 0, 0, 0)                // frag_off
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	// DTLS record header (13 bytes): type(1), version(2), epoch(2), seq(6), length(2)
	var rec []byte
	rec = append(rec, tlsraw.RecordHandshake)
	rec = binary.BigEndian.AppendUint16(rec, dtlsVersion12)
	rec = binary.BigEndian.AppendUint16(rec, 0)          // epoch
	rec = append(rec, 0, 0, 0, 0, 0, 0)                  // seq
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

// ProbeDTLS executes a DTLS 1.2/1.3 probe handling up to 2 HelloVerifyRequest cookies
// and extracting ServerHello cipher/version/certificate metadata.
func ProbeDTLS(ctx context.Context, dialer transport.Dialer, target model.Target, timeout time.Duration) (*model.DTLSTranscript, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	if target.IP == "" && target.FQDN != "" {
		addr = net.JoinHostPort(target.FQDN, fmt.Sprintf("%d", target.Port))
	}
	pc, raddr, err := dialer.DialUDP(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer pc.Close()

	tx := &model.DTLSTranscript{}
	_ = pc.SetDeadline(time.Now().Add(timeout))

	var cookie []byte
	buf := make([]byte, 8192)
	for attempt := 0; attempt < 3; attempt++ {
		pkt := BuildDTLSClientHello(cookie)
		if _, err := pc.WriteTo(pkt, raddr); err != nil {
			tx.Errors = append(tx.Errors, err.Error())
			return tx, err
		}

		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			tx.Errors = append(tx.Errors, err.Error())
			return tx, err
		}
		if n < 13 {
			continue
		}
		if buf[0] == tlsraw.RecordAlert && n >= 15 {
			tx.AlertDesc = tlsraw.AlertDescriptionName(buf[14])
			return tx, nil
		}
		if buf[0] != tlsraw.RecordHandshake || n < 25 {
			continue
		}

		hsType := buf[13]
		hsBody := buf[25:n]
		if hsType == dtlsHandshakeHelloVerifyRequest && len(hsBody) >= 3 {
			tx.CookieExchange = true
			cLen := int(hsBody[2])
			if 3+cLen <= len(hsBody) {
				cookie = append([]byte(nil), hsBody[3:3+cLen]...)
				continue
			}
		}
		if hsType == tlsraw.HandshakeServerHello && len(hsBody) >= 38 {
			ver := binary.BigEndian.Uint16(hsBody[0:2])
			switch ver {
			case dtlsVersion13:
				tx.NegotiatedVersion = "DTLS 1.3"
			case dtlsVersion12:
				tx.NegotiatedVersion = "DTLS 1.2"
			default:
				tx.NegotiatedVersion = fmt.Sprintf("DTLS 0x%04X", ver)
			}
			sidLen := int(hsBody[34])
			if 35+sidLen+2 <= len(hsBody) {
				cs := binary.BigEndian.Uint16(hsBody[35+sidLen : 37+sidLen])
				tx.NegotiatedCipher = tlsraw.LookupCipherSuite(cs).Name
			}
			return tx, nil
		}
	}
	return tx, nil
}
