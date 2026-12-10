package quicdtls

import (
	"bytes"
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

	dtlsExtSupportedGroups    uint16 = 0x000A
	dtlsExtSignatureAlgs      uint16 = 0x000D
	dtlsExtCookie             uint16 = 0x002C
	dtlsExtSupportedVersions  uint16 = 0x002B
	dtlsExtKeyShare           uint16 = 0x0033
	dtlsDefaultMTU                   = 1200
	dtlsRecordHeaderLen              = 13
	dtlsHandshakeHeaderLen           = 12
	dtlsMaxHandshakeReasmSize        = 64 * 1024
)

// RFC 8446 / RFC 9147 Section 4.1.3 HelloRetryRequest magic ServerHello.random.
var hrrMagicRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// DTLSProbeResult wraps model.DTLSTranscript with fragmentation and cookie-exchange telemetry.
type DTLSProbeResult struct {
	Transcript              *model.DTLSTranscript `json:"transcript"`
	FragmentsSent           int                   `json:"fragments_sent"`
	ServerFragmentsReceived int                   `json:"server_fragments_received"`
	FragmentedClientHello   bool                  `json:"fragmented_client_hello,omitempty"`
	HelloVerifyRequest      bool                  `json:"hello_verify_request,omitempty"`
	HelloRetryRequest       bool                  `json:"hello_retry_request,omitempty"`
}

// BuildDTLSClientHello constructs a single unfragmented DTLS 1.2/1.3 ClientHello
// record with an optional DTLS 1.2 cookie.
func BuildDTLSClientHello(cookie []byte) []byte {
	body := buildDTLSClientHelloBody(cookie, nil, nil)
	frags := FragmentDTLSHandshake(tlsraw.HandshakeClientHello, 0, body, 65535, 0)
	return frags[0]
}

// BuildDTLSClientHelloFragments constructs one or more DTLS 1.2/1.3 ClientHello
// records carrying a PQC X25519MLKEM768 key_share, fragmented to fit maxMTU with
// proper DTLS message_seq, fragment_offset, and fragment_length headers.
func BuildDTLSClientHelloFragments(cookie, hrrCookie []byte, msgSeq uint16, keyShare []byte, maxMTU int) ([][]byte, error) {
	if len(keyShare) == 0 {
		keyShare = make([]byte, 1216)
		_, _ = rand.Read(keyShare)
	}
	body := buildDTLSClientHelloBody(cookie, hrrCookie, keyShare)
	return FragmentDTLSHandshake(tlsraw.HandshakeClientHello, msgSeq, body, maxMTU, uint64(msgSeq)*16), nil
}

// FragmentDTLSHandshake splits a DTLS handshake message body into MTU-bounded
// DTLS records with proper 13-byte record headers and 12-byte handshake headers.
func FragmentDTLSHandshake(msgType uint8, msgSeq uint16, body []byte, maxMTU int, startRecSeq uint64) [][]byte {
	if maxMTU <= 0 {
		maxMTU = dtlsDefaultMTU
	}
	maxFrag := maxMTU - dtlsRecordHeaderLen - dtlsHandshakeHeaderLen
	if maxFrag < 64 {
		maxFrag = 64
	}

	totalLen := len(body)
	var records [][]byte
	recSeq := startRecSeq
	for off := 0; off < totalLen || len(records) == 0; {
		end := min(totalLen, off+maxFrag)
		frag := body[off:end]
		fragLen := len(frag)

		var hs []byte
		hs = append(hs, msgType)
		hs = append(hs, byte(totalLen>>16), byte(totalLen>>8), byte(totalLen))
		hs = binary.BigEndian.AppendUint16(hs, msgSeq)
		hs = append(hs, byte(off>>16), byte(off>>8), byte(off))
		hs = append(hs, byte(fragLen>>16), byte(fragLen>>8), byte(fragLen))
		hs = append(hs, frag...)

		var rec []byte
		rec = append(rec, tlsraw.RecordHandshake)
		rec = binary.BigEndian.AppendUint16(rec, dtlsVersion12)
		rec = binary.BigEndian.AppendUint16(rec, 0) // epoch 0
		rec = append(rec,
			byte(recSeq>>40), byte(recSeq>>32), byte(recSeq>>24),
			byte(recSeq>>16), byte(recSeq>>8), byte(recSeq),
		)
		rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
		rec = append(rec, hs...)

		records = append(records, rec)
		recSeq++
		off = end
		if totalLen == 0 {
			break
		}
	}
	return records
}

func buildDTLSClientHelloBody(cookie, hrrCookie, keyShare []byte) []byte {
	var body []byte
	body = binary.BigEndian.AppendUint16(body, dtlsVersion12)
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	body = append(body, rnd[:]...)
	body = append(body, 0x00) // session id len
	body = append(body, byte(len(cookie)))
	body = append(body, cookie...)

	ciphers := []uint16{0x1302, 0x1301, 0xC02C, 0xC030, 0xC02B, 0xC02F}
	body = binary.BigEndian.AppendUint16(body, uint16(len(ciphers)*2))
	for _, c := range ciphers {
		body = binary.BigEndian.AppendUint16(body, c)
	}
	body = append(body, 0x01, 0x00) // null compression

	var exts []byte
	// supported_groups: X25519MLKEM768 (0x11EC), X25519 (0x001D), secp256r1 (0x0017)
	exts = append(exts, 0x00, 0x0A, 0x00, 0x08, 0x00, 0x06, 0x11, 0xEC, 0x00, 0x1D, 0x00, 0x17)
	// signature_algorithms
	exts = append(exts, 0x00, 0x0D, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04)
	// supported_versions: DTLS 1.3 (0xFEFC), DTLS 1.2 (0xFEFD)
	exts = append(exts, 0x00, 0x2B, 0x00, 0x05, 0x04, 0xFE, 0xFC, 0xFE, 0xFD)

	if len(keyShare) > 0 {
		ksEntryLen := 4 + len(keyShare)
		ksExtLen := 2 + ksEntryLen
		exts = binary.BigEndian.AppendUint16(exts, dtlsExtKeyShare)
		exts = binary.BigEndian.AppendUint16(exts, uint16(ksExtLen))
		exts = binary.BigEndian.AppendUint16(exts, uint16(ksEntryLen))
		exts = binary.BigEndian.AppendUint16(exts, tlsraw.GroupX25519MLKEM768)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(keyShare)))
		exts = append(exts, keyShare...)
	}

	if len(hrrCookie) > 0 {
		exts = binary.BigEndian.AppendUint16(exts, dtlsExtCookie)
		exts = binary.BigEndian.AppendUint16(exts, uint16(2+len(hrrCookie)))
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(hrrCookie)))
		exts = append(exts, hrrCookie...)
	}

	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	return body
}

// dtlsHandshakeReassembler reassembles fragmented DTLS server handshake messages.
type dtlsHandshakeReassembler struct {
	msgType  uint8
	msgSeq   uint16
	totalLen int
	active   bool
	reasm    *IntervalReassembler
}

func (r *dtlsHandshakeReassembler) add(msgType uint8, msgSeq uint16, totalLen, fragOff int, fragData []byte) ([]byte, bool) {
	if totalLen < 0 || totalLen > dtlsMaxHandshakeReasmSize || fragOff+len(fragData) > totalLen {
		return nil, false
	}
	if !r.active || r.msgSeq != msgSeq || r.msgType != msgType || r.totalLen != totalLen {
		r.msgType = msgType
		r.msgSeq = msgSeq
		r.totalLen = totalLen
		r.active = true
		r.reasm = NewIntervalReassembler()
	}
	if totalLen == 0 {
		return nil, true
	}
	if err := r.reasm.Add(uint64(fragOff), fragData); err != nil {
		return nil, false
	}
	full, err := r.reasm.ReassembleStrict()
	if err == nil && len(full) == r.totalLen {
		return full, true
	}
	return nil, false
}

// ProbeDTLS executes a DTLS 1.2/1.3 probe handling HelloVerifyRequest and
// HelloRetryRequest cookie exchanges and fragmented PQC ClientHello/ServerHello messages.
func ProbeDTLS(ctx context.Context, dialer transport.Dialer, target model.Target, timeout time.Duration) (*model.DTLSTranscript, error) {
	res, err := ProbeDTLSWithMTU(ctx, dialer, target, dtlsDefaultMTU, timeout)
	if res == nil {
		return nil, err
	}
	return res.Transcript, err
}

// ProbeDTLSWithMTU executes a DTLS 1.2/1.3 probe with explicit MTU fragmentation
// for PQC ClientHello and returns full fragmentation and cookie-exchange telemetry.
func ProbeDTLSWithMTU(ctx context.Context, dialer transport.Dialer, target model.Target, maxMTU int, timeout time.Duration) (*DTLSProbeResult, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if maxMTU <= 0 {
		maxMTU = dtlsDefaultMTU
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
	res := &DTLSProbeResult{Transcript: tx}
	_ = pc.SetDeadline(time.Now().Add(timeout))

	keyShare := make([]byte, 1216)
	_, _ = rand.Read(keyShare)

	var cookie []byte
	var hrrCookie []byte
	var msgSeq uint16
	buf := make([]byte, 8192)

	for attempt := 0; attempt < 3; attempt++ {
		frags, ferr := BuildDTLSClientHelloFragments(cookie, hrrCookie, msgSeq, keyShare, maxMTU)
		if ferr != nil {
			tx.Errors = append(tx.Errors, ferr.Error())
			return res, ferr
		}
		if len(frags) > 1 {
			res.FragmentedClientHello = true
		}
		for _, pkt := range frags {
			if _, err := pc.WriteTo(pkt, raddr); err != nil {
				tx.Errors = append(tx.Errors, err.Error())
				return res, err
			}
			res.FragmentsSent++
		}

		var srvReasm dtlsHandshakeReassembler
		retryNeeded := false
		for reads := 0; reads < 16; reads++ {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				tx.Errors = append(tx.Errors, err.Error())
				return res, err
			}
			off := 0
			for off+dtlsRecordHeaderLen <= n {
				recType := buf[off]
				recLen := int(binary.BigEndian.Uint16(buf[off+11 : off+13]))
				if off+dtlsRecordHeaderLen+recLen > n {
					break
				}
				recPayload := buf[off+dtlsRecordHeaderLen : off+dtlsRecordHeaderLen+recLen]
				off += dtlsRecordHeaderLen + recLen

				if recType == tlsraw.RecordAlert && len(recPayload) >= 2 {
					tx.AlertDesc = tlsraw.AlertDescriptionName(recPayload[1])
					return res, nil
				}
				if recType != tlsraw.RecordHandshake || len(recPayload) < dtlsHandshakeHeaderLen {
					continue
				}
				res.ServerFragmentsReceived++
				hsType := recPayload[0]
				totalLen := int(recPayload[1])<<16 | int(recPayload[2])<<8 | int(recPayload[3])
				srvSeq := binary.BigEndian.Uint16(recPayload[4:6])
				fragOff := int(recPayload[6])<<16 | int(recPayload[7])<<8 | int(recPayload[8])
				fragLen := int(recPayload[9])<<16 | int(recPayload[10])<<8 | int(recPayload[11])
				if dtlsHandshakeHeaderLen+fragLen > len(recPayload) {
					continue
				}

				var hsBody []byte
				var done bool
				if totalLen == 0 && fragOff == 0 && fragLen == 0 && len(recPayload) > dtlsHandshakeHeaderLen {
					hsBody = recPayload[dtlsHandshakeHeaderLen:]
					done = true
				} else {
					hsBody, done = srvReasm.add(hsType, srvSeq, totalLen, fragOff, recPayload[dtlsHandshakeHeaderLen:dtlsHandshakeHeaderLen+fragLen])
				}
				if !done {
					continue
				}

				if hsType == dtlsHandshakeHelloVerifyRequest && len(hsBody) >= 3 {
					tx.CookieExchange = true
					res.HelloVerifyRequest = true
					cLen := int(hsBody[2])
					if 3+cLen <= len(hsBody) {
						cookie = append([]byte(nil), hsBody[3:3+cLen]...)
						msgSeq++
						retryNeeded = true
						break
					}
				}
				if hsType == tlsraw.HandshakeServerHello && len(hsBody) >= 38 {
					if bytes.Equal(hsBody[2:34], hrrMagicRandom[:]) {
						tx.CookieExchange = true
						res.HelloRetryRequest = true
						if extracted := extractDTLSServerHelloCookie(hsBody); len(extracted) > 0 {
							hrrCookie = extracted
						}
						msgSeq++
						retryNeeded = true
						break
					}
					parseDTLSServerHello(hsBody, tx)
					return res, nil
				}
			}
			if retryNeeded {
				break
			}
		}
	}
	return res, nil
}

func parseDTLSServerHello(hsBody []byte, tx *model.DTLSTranscript) {
	ver := binary.BigEndian.Uint16(hsBody[0:2])
	if sv := extractDTLSServerHelloSupportedVersion(hsBody); sv != 0 {
		ver = sv
	}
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
}

func extractDTLSServerHelloCookie(hsBody []byte) []byte {
	return walkDTLSServerHelloExt(hsBody, dtlsExtCookie, func(val []byte) []byte {
		if len(val) < 2 {
			return nil
		}
		cLen := int(binary.BigEndian.Uint16(val[0:2]))
		if 2+cLen > len(val) {
			return nil
		}
		return append([]byte(nil), val[2:2+cLen]...)
	})
}

func extractDTLSServerHelloSupportedVersion(hsBody []byte) uint16 {
	val := walkDTLSServerHelloExt(hsBody, dtlsExtSupportedVersions, func(v []byte) []byte {
		if len(v) < 2 {
			return nil
		}
		return v[:2]
	})
	if len(val) == 2 {
		return binary.BigEndian.Uint16(val)
	}
	return 0
}

func walkDTLSServerHelloExt(hsBody []byte, wantType uint16, fn func([]byte) []byte) []byte {
	if len(hsBody) < 38 {
		return nil
	}
	sidLen := int(hsBody[34])
	extLenOff := 35 + sidLen + 2 + 1
	if extLenOff+2 > len(hsBody) {
		return nil
	}
	extTotal := int(binary.BigEndian.Uint16(hsBody[extLenOff : extLenOff+2]))
	off := extLenOff + 2
	end := min(len(hsBody), off+extTotal)
	for off+4 <= end {
		eType := binary.BigEndian.Uint16(hsBody[off : off+2])
		eLen := int(binary.BigEndian.Uint16(hsBody[off+2 : off+4]))
		off += 4
		if off+eLen > end {
			break
		}
		if eType == wantType {
			return fn(hsBody[off : off+eLen])
		}
		off += eLen
	}
	return nil
}
