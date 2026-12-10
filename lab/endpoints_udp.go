package lab

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"sync"

	"github.com/gofastercloud/qaudit/pkg/probers/quicdtls"
)

const (
	ikeVersion20 uint8 = 0x20
	ikeVersion10 uint8 = 0x10

	ikeExchangeSAInit     uint8 = 34
	ikeExchangeV1AggrMode uint8 = 4

	ikePayloadNone   uint8 = 0
	ikePayloadSA     uint8 = 33
	ikePayloadNotify uint8 = 41

	ikeNotifyNoProposalChosen uint16 = 14
	ikeNotifyFragSupported    uint16 = 16430
	ikeNotifyIntermSupported  uint16 = 16438

	ikeTxEncr   uint8 = 1
	ikeTxPRF    uint8 = 2
	ikeTxInteg  uint8 = 3
	ikeTxKE     uint8 = 4
	ikeTxADDKE1 uint8 = 6
)

func (l *Lab) startIKEv2PQC(ctx context.Context, bindAddr string) (uint16, error) {
	return l.listenUDP(ctx, bindAddr, func(pc net.PacketConn, addr net.Addr, pkt []byte) {
		natt, raw := stripNonESP(pkt)
		if len(raw) < 28 {
			return
		}
		ver := raw[17]
		exch := raw[18]
		if ver == ikeVersion10 {
			// Do not respond to IKEv1 Aggressive Mode.
			return
		}
		if ver != ikeVersion20 || exch != ikeExchangeSAInit {
			return
		}

		initSPI := raw[0:8]
		respSPI := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}

		if ikeRequestHasWeakProposal(raw) {
			nNoProp := buildIKENotifyPayload(ikePayloadNone, ikeNotifyNoProposalChosen)
			resp := wrapIKEPacket(natt, initSPI, respSPI, ikePayloadNotify, ikeVersion20, ikeExchangeSAInit, 0x20, 0, nNoProp)
			_, _ = pc.WriteTo(resp, addr)
			return
		}

		txs := [][]byte{
			buildIKETransform(ikeTxEncr, 20, []byte{0x80, 0x0e, 0x01, 0x00}), // AES-GCM-256
			buildIKETransform(ikeTxPRF, 6, nil),                              // PRF_HMAC_SHA2_384
			buildIKETransform(ikeTxKE, 20, nil),                              // ECP-384
			buildIKETransform(ikeTxADDKE1, 37, nil),                          // ML-KEM-1024
		}
		prop := buildIKEProposal(1, 1, txs)
		sa := buildIKEGenericPayload(ikePayloadNotify, prop)
		nFrag := buildIKENotifyPayload(ikePayloadNotify, ikeNotifyFragSupported)
		nInter := buildIKENotifyPayload(ikePayloadNone, ikeNotifyIntermSupported)
		body := append(append(sa, nFrag...), nInter...)

		resp := wrapIKEPacket(natt, initSPI, respSPI, ikePayloadSA, ikeVersion20, ikeExchangeSAInit, 0x20, 0, body)
		_, _ = pc.WriteTo(resp, addr)
	})
}

func (l *Lab) startIKEv2Classical(ctx context.Context, bindAddr string) (uint16, error) {
	return l.listenUDP(ctx, bindAddr, func(pc net.PacketConn, addr net.Addr, pkt []byte) {
		natt, raw := stripNonESP(pkt)
		if len(raw) < 28 {
			return
		}
		initSPI := raw[0:8]
		respSPI := []byte{0x21, 0x31, 0x41, 0x51, 0x61, 0x71, 0x81, 0x91}
		ver := raw[17]
		exch := raw[18]

		if ver == ikeVersion10 && exch == ikeExchangeV1AggrMode {
			resp := wrapIKEPacket(natt, initSPI, respSPI, ikePayloadNone, ikeVersion10, ikeExchangeV1AggrMode, 0, 0, nil)
			_, _ = pc.WriteTo(resp, addr)
			return
		}
		if ver != ikeVersion20 || exch != ikeExchangeSAInit {
			return
		}

		var txs [][]byte
		if ikeRequestHasWeakProposal(raw) {
			txs = [][]byte{
				buildIKETransform(ikeTxEncr, 3, nil),  // 3DES
				buildIKETransform(ikeTxPRF, 2, nil),   // HMAC-SHA1
				buildIKETransform(ikeTxInteg, 2, nil), // HMAC-SHA1-96
				buildIKETransform(ikeTxKE, 2, nil),    // MODP-1024
			}
		} else {
			txs = [][]byte{
				buildIKETransform(ikeTxEncr, 12, []byte{0x80, 0x0e, 0x00, 0x80}), // AES-CBC-128
				buildIKETransform(ikeTxPRF, 5, nil),                              // PRF_HMAC_SHA2_256
				buildIKETransform(ikeTxKE, 19, nil),                              // ECP-256
				buildIKETransform(ikeTxKE, 14, nil),                              // MODP-2048
			}
		}
		prop := buildIKEProposal(1, 1, txs)
		sa := buildIKEGenericPayload(ikePayloadNone, prop)
		resp := wrapIKEPacket(natt, initSPI, respSPI, ikePayloadSA, ikeVersion20, ikeExchangeSAInit, 0x20, 0, sa)
		_, _ = pc.WriteTo(resp, addr)
	})
}

func stripNonESP(pkt []byte) (bool, []byte) {
	if len(pkt) >= 32 && pkt[0] == 0 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 0 {
		return true, pkt[4:]
	}
	return false, pkt
}

func ikeRequestHasWeakProposal(pkt []byte) bool {
	if len(pkt) < 28 || pkt[16] != ikePayloadSA {
		return false
	}
	totalLen := int(binary.BigEndian.Uint32(pkt[24:28]))
	if totalLen < 28 || totalLen > len(pkt) {
		totalLen = len(pkt)
	}
	if 28+4 > totalLen {
		return false
	}
	saLen := int(binary.BigEndian.Uint16(pkt[30:32]))
	if saLen < 12 || 28+saLen > totalLen {
		return false
	}
	body := pkt[32 : 28+saLen]
	if len(body) < 8 {
		return false
	}
	spiSize := int(body[6])
	numTx := int(body[7])
	tOff := 8 + spiSize
	for i := 0; i < numTx && tOff+8 <= len(body); i++ {
		tLen := int(binary.BigEndian.Uint16(body[tOff+2 : tOff+4]))
		if tLen < 8 || tOff+tLen > len(body) {
			break
		}
		tType := body[tOff+4]
		tID := binary.BigEndian.Uint16(body[tOff+6 : tOff+8])
		if tType == ikeTxEncr && tID == 3 {
			return true
		}
		if tType == ikeTxKE && (tID == 1 || tID == 2 || tID == 5) {
			return true
		}
		tOff += tLen
	}
	return false
}

func buildIKETransform(tType uint8, tID uint16, attr []byte) []byte {
	total := 8 + len(attr)
	b := make([]byte, total)
	b[0] = 3 // more=3 (may be patched to 0 for last transform)
	binary.BigEndian.PutUint16(b[2:4], uint16(total))
	b[4] = tType
	binary.BigEndian.PutUint16(b[6:8], tID)
	copy(b[8:], attr)
	return b
}

func buildIKEProposal(num uint8, protoID uint8, transforms [][]byte) []byte {
	var txBytes []byte
	for i, t := range transforms {
		cp := append([]byte(nil), t...)
		if i == len(transforms)-1 {
			cp[0] = 0
		}
		txBytes = append(txBytes, cp...)
	}
	total := 8 + len(txBytes)
	b := make([]byte, total)
	b[0] = 0
	binary.BigEndian.PutUint16(b[2:4], uint16(total))
	b[4] = num
	b[5] = protoID
	b[6] = 0
	b[7] = byte(len(transforms))
	copy(b[8:], txBytes)
	return b
}

func buildIKEGenericPayload(nextPayload uint8, body []byte) []byte {
	b := make([]byte, 4+len(body))
	b[0] = nextPayload
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	copy(b[4:], body)
	return b
}

func buildIKENotifyPayload(nextPayload uint8, notifyType uint16) []byte {
	body := make([]byte, 4)
	body[0] = 1
	binary.BigEndian.PutUint16(body[2:4], notifyType)
	return buildIKEGenericPayload(nextPayload, body)
}

func wrapIKEPacket(natt bool, initSPI, respSPI []byte, nextPayload, version, exchange, flags uint8, msgID uint32, body []byte) []byte {
	hdr := make([]byte, 28)
	copy(hdr[0:8], initSPI)
	copy(hdr[8:16], respSPI)
	hdr[16] = nextPayload
	hdr[17] = version
	hdr[18] = exchange
	hdr[19] = flags
	binary.BigEndian.PutUint32(hdr[20:24], msgID)
	binary.BigEndian.PutUint32(hdr[24:28], uint32(28+len(body)))
	pkt := append(hdr, body...)
	if natt {
		return append([]byte{0, 0, 0, 0}, pkt...)
	}
	return pkt
}

func (l *Lab) startDTLS(ctx context.Context, bindAddr string) (uint16, error) {
	return l.listenUDP(ctx, bindAddr, func(pc net.PacketConn, addr net.Addr, pkt []byte) {
		if len(pkt) < 26 || pkt[0] != 0x16 {
			return
		}
		// ClientHello cookie length is at record(13) + hs(12) + version(2) + random(32) + sidLen(1) = 60.
		if len(pkt) > 60 && pkt[60] == 0 {
			cookie := []byte("qaudit-dtls")
			hvrBody := make([]byte, 3+len(cookie))
			hvrBody[0], hvrBody[1] = 0xfe, 0xfd
			hvrBody[2] = byte(len(cookie))
			copy(hvrBody[3:], cookie)

			rec := make([]byte, 13+12+len(hvrBody))
			rec[0] = 0x16
			rec[1], rec[2] = 0xfe, 0xfd
			binary.BigEndian.PutUint16(rec[11:13], uint16(12+len(hvrBody)))
			rec[13] = 3 // HelloVerifyRequest
			rec[16] = byte(len(hvrBody))
			rec[24] = byte(len(hvrBody))
			copy(rec[25:], hvrBody)
			_, _ = pc.WriteTo(rec, addr)
			return
		}

		// DTLS 1.2 ServerHello with TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xC02F).
		sh := make([]byte, 13+12+38)
		sh[0] = 0x16
		sh[1], sh[2] = 0xfe, 0xfd
		binary.BigEndian.PutUint16(sh[11:13], 12+38)
		sh[13] = 0x02 // ServerHello
		sh[16] = 38
		sh[24] = 38
		sh[25], sh[26] = 0xfe, 0xfd
		binary.BigEndian.PutUint16(sh[60:62], 0xC02F)
		_, _ = pc.WriteTo(sh, addr)
	})
}

func (l *Lab) startWireGuardStealth(ctx context.Context, bindAddr string) (uint16, error) {
	return l.listenUDP(ctx, bindAddr, func(_ net.PacketConn, _ net.Addr, _ []byte) {
		l.droppedPackets.Add(1)
	})
}

func (l *Lab) startQUICPQC(ctx context.Context, bindAddr string) (uint16, error) {
	var seenMu sync.Mutex
	seen := make(map[string]bool)
	serverHello := buildQUICPQCServerHello()

	return l.listenUDP(ctx, bindAddr, func(pc net.PacketConn, addr net.Addr, pkt []byte) {
		if len(pkt) < 16 || pkt[0]&0x80 == 0 {
			return
		}
		version := binary.BigEndian.Uint32(pkt[1:5])
		if version != quicdtls.QUICVersion1 && version != quicdtls.QUICVersion2 {
			return
		}
		pktType := (pkt[0] >> 4) & 0x03
		isV1Initial := version == quicdtls.QUICVersion1 && pktType == 0x00
		isV2Initial := version == quicdtls.QUICVersion2 && pktType == 0x01
		if !isV1Initial && !isV2Initial {
			return
		}
		dlen := int(pkt[5])
		if dlen == 0 || 6+dlen > len(pkt) {
			return
		}
		dcid := pkt[6 : 6+dlen]

		key := string(pkt[1:5]) + ":" + string(dcid)
		seenMu.Lock()
		if seen[key] {
			seenMu.Unlock()
			return
		}
		if len(seen) > 256 {
			clear(seen)
		}
		seen[key] = true
		seenMu.Unlock()

		scid := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02}
		dgrams, err := quicdtls.BuildVersionedServerInitialDatagrams(version, dcid, scid, serverHello, 1200, false)
		if err != nil {
			return
		}
		for _, d := range dgrams {
			_, _ = pc.WriteTo(d, addr)
		}
	})
}

func buildQUICPQCServerHello() []byte {
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])

	var exts []byte
	// supported_versions (0x002b): TLS 1.3 (0x0304)
	exts = binary.BigEndian.AppendUint16(exts, 0x002b)
	exts = binary.BigEndian.AppendUint16(exts, 2)
	exts = binary.BigEndian.AppendUint16(exts, 0x0304)

	// key_share (0x0033): X25519MLKEM768 (0x11EC), 1120-byte share
	share := make([]byte, 1120)
	_, _ = rand.Read(share)
	exts = binary.BigEndian.AppendUint16(exts, 0x0033)
	exts = binary.BigEndian.AppendUint16(exts, uint16(4+len(share)))
	exts = binary.BigEndian.AppendUint16(exts, 0x11EC)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(share)))
	exts = append(exts, share...)

	var body []byte
	body = binary.BigEndian.AppendUint16(body, 0x0303) // legacy_version
	body = append(body, rnd[:]...)
	body = append(body, 0x00)                          // legacy_session_id_echo len
	body = binary.BigEndian.AppendUint16(body, 0x1302) // TLS_AES_256_GCM_SHA384
	body = append(body, 0x00)                          // compression_method
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	msg := make([]byte, 4+len(body))
	msg[0] = 0x02 // ServerHello
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg
}
