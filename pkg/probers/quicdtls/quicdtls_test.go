package quicdtls

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"encoding/binary"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

func buildMockServerQUICInitial(t *testing.T, dcid []byte, cryptoPayload []byte) []byte {
	t.Helper()
	sec, err := deriveInitialSecrets(dcid, false)
	if err != nil {
		t.Fatal(err)
	}
	var frame []byte
	frame = append(frame, 0x06)
	frame = appendVarInt(frame, 0)
	frame = appendVarInt(frame, uint64(len(cryptoPayload)))
	frame = append(frame, cryptoPayload...)
	for len(frame) < 32 {
		frame = append(frame, 0x00)
	}

	var hpBlock cipher.Block
	var aeadForLen cipher.AEAD
	fips140.WithoutEnforcement(func() {
		b, _ := aes.NewCipher(sec.key)
		aeadForLen, _ = cipher.NewGCM(b)
		hpBlock, _ = aes.NewCipher(sec.hp)
	})
	var hdr []byte
	hdr = append(hdr, 0xC1)
	hdr = binary.BigEndian.AppendUint32(hdr, QUICVersion1)
	hdr = append(hdr, 0x00, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00) // token len = 0
	hdr = appendVarInt2B(hdr, uint64(2+len(frame)+aeadForLen.Overhead()))
	pnOff := len(hdr)
	hdr = binary.BigEndian.AppendUint16(hdr, 0)

	var ct []byte
	fips140.WithoutEnforcement(func() {
		ct = aeadForLen.Seal(nil, sec.iv, frame, hdr)
	})
	pkt := append(hdr, ct...)

	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOff] ^= mask[1]
	pkt[pnOff+1] ^= mask[2]
	return pkt
}

func TestQUICInitialBuildAndMultiDatagramReassembly(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	scid := []byte{8, 7, 6, 5, 4, 3, 2, 1}

	var rnd [32]byte
	recBuf := make([]byte, 4096)
	n, err := tlsraw.TemplateX25519MLKEM768.PatchClientHello(recBuf, rnd, "quic.example.com", make([]byte, 1216))
	if err != nil {
		t.Fatal(err)
	}

	dgrams, err := BuildInitialDatagrams(dcid, scid, recBuf[5:n], 1200)
	if err != nil {
		t.Fatal(err)
	}
	if len(dgrams) < 2 {
		t.Fatalf("expected multi-datagram split for 0x11EC QUIC Initial (>1200B), got %d", len(dgrams))
	}
	if len(dgrams[0]) < 1200 {
		t.Fatalf("RFC 9000 requires first Initial datagram >= 1200B, got %d", len(dgrams[0]))
	}

	// Test out-of-order fragment reassembly
	assembled, err := ReassembleCryptoFrames([]CryptoFragment{
		{Offset: 5, Data: []byte("world")},
		{Offset: 0, Data: []byte("hello")},
	})
	if err != nil || !bytes.Equal(assembled, []byte("helloworld")) {
		t.Fatalf("reassembly mismatch: %q err=%v", string(assembled), err)
	}
}

func TestProbeQUICAndDTLSAgainstMocks(t *testing.T) {
	// Mock DTLS server sending HelloVerifyRequest then ServerHello
	dtlsSrv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dtlsSrv.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := dtlsSrv.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 26 {
				continue
			}
			// Check cookie len at offset 25 + 2 + 32 + 1 = 60
			if n > 60 && buf[60] == 0 {
				// Send HelloVerifyRequest with cookie "abc"
				hvr := []byte{
					tlsraw.RecordHandshake, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 18,
					dtlsHandshakeHelloVerifyRequest, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 6,
					0xfe, 0xfd, 3, 'a', 'b', 'c',
				}
				_, _ = dtlsSrv.WriteTo(hvr, addr)
			} else {
				// Send DTLS ServerHello
				sh := make([]byte, 13+12+38)
				sh[0] = tlsraw.RecordHandshake
				sh[1], sh[2] = 0xfe, 0xfd
				binary.BigEndian.PutUint16(sh[11:13], 12+38)
				sh[13] = tlsraw.HandshakeServerHello
				sh[25], sh[26] = 0xfe, 0xfd
				binary.BigEndian.PutUint16(sh[60:62], 0xC02C)
				_, _ = dtlsSrv.WriteTo(sh, addr)
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(dtlsSrv.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)
	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())

	dtx, err := ProbeDTLS(context.Background(), dialer, model.Target{
		IP: host, Port: uint16(port), Transport: model.TransportDTLS,
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !dtx.CookieExchange || dtx.NegotiatedVersion != "DTLS 1.2" {
		t.Fatalf("unexpected DTLS transcript: %+v", dtx)
	}

	// Verify mock server QUIC Initial packet decrypts cleanly
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	pkt := buildMockServerQUICInitial(t, dcid, []byte("mock-server-hello"))
	frags, retry, err := DecryptServerInitialPacket(pkt, dcid)
	if err != nil || retry || len(frags) != 1 || string(frags[0].Data) != "mock-server-hello" {
		t.Fatalf("DecryptServerInitialPacket failed: frags=%+v retry=%v err=%v", frags, retry, err)
	}

	// RFC 9369 QUIC v2 ChaosProbe round-trip + shuffled 4-fragment IntervalReassembler
	scid := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	payload := []byte("quicv2-hello-shuffled-frames-and-chaos")
	dgramsV2, err := BuildVersionedInitialDatagrams(QUICVersion2, dcid, scid, payload, 1200, true)
	if err != nil || len(dgramsV2) != 3 {
		t.Fatalf("BuildVersionedInitialDatagrams QUICv2 chaos failed: len=%d err=%v", len(dgramsV2), err)
	}
	reasm := NewIntervalReassembler()
	for i := len(dgramsV2) - 1; i >= 0; i-- {
		ver, fr, rty, derr := DecryptInitialPacketVersioned(dgramsV2[i], dcid, true)
		if derr != nil || rty || ver != QUICVersion2 {
			t.Fatalf("DecryptInitialPacketVersioned v2[%d] failed: ver=0x%08x retry=%v err=%v", i, ver, rty, derr)
		}
		for _, f := range fr {
			if err := reasm.Add(f.Offset, f.Data); err != nil {
				t.Fatal(err)
			}
		}
	}
	merged, err := reasm.ReassembleStrict()
	if err != nil || !bytes.Equal(merged, payload) {
		t.Fatalf("IntervalReassembler mismatch: got=%q want=%q err=%v", merged, payload, err)
	}
}

func FuzzQUICCryptoFrameReassembler(f *testing.F) {
	f.Add(uint64(0), []byte("hello"), uint64(5), []byte("world"))
	f.Fuzz(func(t *testing.T, off1 uint64, d1 []byte, off2 uint64, d2 []byte) {
		_, _ = ReassembleCryptoFrames([]CryptoFragment{
			{Offset: off1 % 4096, Data: d1},
			{Offset: off2 % 4096, Data: d2},
		})
	})
}

func TestAntiAmplificationBudgetAndQUICMultiPacketLoopback(t *testing.T) {
	// 1. Unit test AntiAmplificationBudget 3x enforcement
	b := NewAntiAmplificationBudget()
	b.RecordSent(1200)
	if b.MaxServerAllowed != 3600 || b.Remaining() != 3600 || !b.WithinBudget() {
		t.Fatalf("unexpected initial budget: %+v", b)
	}
	if err := b.RecordReceived(3600); err != nil {
		t.Fatalf("expected 3600B within 3x budget, got %v", err)
	}
	if b.Remaining() != 0 || !b.WithinBudget() {
		t.Fatalf("expected 0 remaining but within budget: %+v", b)
	}
	if err := b.RecordReceived(1); err == nil || !b.Exceeded || b.WithinBudget() {
		t.Fatalf("expected ErrAntiAmplificationExceeded on 3601st byte, got err=%v budget=%+v", err, b)
	}

	// 2. Verify BuildInitialDatagrams pads every Initial datagram to >= 1200B
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	scid := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	var rnd [32]byte
	recBuf := make([]byte, 4096)
	n, err := tlsraw.TemplateX25519MLKEM768.PatchClientHello(recBuf, rnd, "quic.local", make([]byte, 1216))
	if err != nil {
		t.Fatal(err)
	}
	dgrams, err := BuildInitialDatagrams(dcid, scid, recBuf[5:n], 1200)
	if err != nil || len(dgrams) < 2 {
		t.Fatalf("expected >=2 Initial datagrams, got %d err=%v", len(dgrams), err)
	}
	for i, dg := range dgrams {
		if len(dg) < 1200 {
			t.Fatalf("datagram %d length %d < 1200B minimum", i, len(dg))
		}
	}

	// 3. Loopback UDP server reassembling client PQC CRYPTO frames and replying with
	// a multi-packet QUIC ServerHello
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Build a minimal TLS 1.3 ServerHello (AES_256_GCM_SHA384 + X25519MLKEM768 key_share + ALPN h3)
	var shBody []byte
	shBody = binary.BigEndian.AppendUint16(shBody, 0x0303)
	shBody = append(shBody, make([]byte, 32)...) // random
	shBody = append(shBody, 0x00)                // session_id len
	shBody = binary.BigEndian.AppendUint16(shBody, 0x1302)
	shBody = append(shBody, 0x00) // compression
	var shExts []byte
	shExts = append(shExts, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)             // supported_versions TLS 1.3
	shExts = append(shExts, 0x00, 0x33, 0x00, 0x04, 0x11, 0xEC, 0x00, 0x00) // key_share X25519MLKEM768
	shBody = binary.BigEndian.AppendUint16(shBody, uint16(len(shExts)))
	shBody = append(shBody, shExts...)
	var shMsg []byte
	shMsg = append(shMsg, tlsraw.HandshakeServerHello)
	shMsg = append(shMsg, byte(len(shBody)>>16), byte(len(shBody)>>8), byte(len(shBody)))
	shMsg = append(shMsg, shBody...)

	go func() {
		buf := make([]byte, 4096)
		reasm := NewIntervalReassembler()
		var clientDCID []byte
		for {
			rn, addr, rerr := srv.ReadFrom(buf)
			if rerr != nil {
				return
			}
			ver, frags, _, derr := DecryptInitialPacketVersioned(buf[:rn], nil, true)
			if derr != nil || ver != QUICVersion1 {
				continue
			}
			if len(clientDCID) == 0 && rn > 6 {
				dlen := int(buf[5])
				if 6+dlen <= rn {
					clientDCID = append([]byte(nil), buf[6:6+dlen]...)
				}
			}
			for _, f := range frags {
				_ = reasm.Add(f.Offset, f.Data)
			}
			if _, ok := reasm.ContiguousFromZero(); ok && len(clientDCID) > 0 {
				mid := len(shMsg) / 2
				p1 := buildMockServerQUICInitialAt(t, clientDCID, 0, shMsg[:mid])
				p2 := buildMockServerQUICInitialAt(t, clientDCID, uint64(mid), shMsg[mid:])
				_, _ = srv.WriteTo(p2, addr) // out-of-order delivery
				_, _ = srv.WriteTo(p1, addr)
				return
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(srv.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)
	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	res, err := ProbeQUICWithBudget(context.Background(), dialer, model.Target{
		IP: host, Port: uint16(port), Transport: model.TransportQUIC,
	}, nil, 1500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Transcript.MultiDatagramPQC {
		t.Fatalf("expected MultiDatagramPQC=true")
	}
	if res.Transcript.NegotiatedGroupID != tlsraw.GroupX25519MLKEM768 {
		t.Fatalf("expected X25519MLKEM768 (0x11EC), got 0x%04X", res.Transcript.NegotiatedGroupID)
	}
	if !res.Budget.WithinBudget() || res.Budget.ClientBytesSent < 2400 {
		t.Fatalf("unexpected budget state: %+v", res.Budget)
	}
}

func buildMockServerQUICInitialAt(t *testing.T, dcid []byte, offset uint64, cryptoPayload []byte) []byte {
	t.Helper()
	sec, err := deriveInitialSecrets(dcid, false)
	if err != nil {
		t.Fatal(err)
	}
	var frame []byte
	frame = append(frame, 0x06)
	frame = appendVarInt(frame, offset)
	frame = appendVarInt(frame, uint64(len(cryptoPayload)))
	frame = append(frame, cryptoPayload...)
	for len(frame) < 32 {
		frame = append(frame, 0x00)
	}
	var hpBlock cipher.Block
	var aead cipher.AEAD
	fips140.WithoutEnforcement(func() {
		b, _ := aes.NewCipher(sec.key)
		aead, _ = cipher.NewGCM(b)
		hpBlock, _ = aes.NewCipher(sec.hp)
	})
	var hdr []byte
	hdr = append(hdr, 0xC1)
	hdr = binary.BigEndian.AppendUint32(hdr, QUICVersion1)
	hdr = append(hdr, 0x00, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00)
	hdr = appendVarInt2B(hdr, uint64(2+len(frame)+aead.Overhead()))
	pnOff := len(hdr)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(offset))
	nonce := make([]byte, 12)
	copy(nonce, sec.iv)
	var pnBytes [12]byte
	binary.BigEndian.PutUint64(pnBytes[4:], offset)
	for i := range nonce {
		nonce[i] ^= pnBytes[i]
	}
	var ct []byte
	fips140.WithoutEnforcement(func() {
		ct = aead.Seal(nil, nonce, frame, hdr)
	})
	pkt := append(hdr, ct...)
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOff] ^= mask[1]
	pkt[pnOff+1] ^= mask[2]
	return pkt
}

func TestDTLSFragmentedPQCHelloAndHRRCookieExchange(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	go func() {
		buf := make([]byte, 4096)
		var reasm dtlsHandshakeReassembler
		for {
			n, addr, rerr := srv.ReadFrom(buf)
			if rerr != nil || n < dtlsRecordHeaderLen+dtlsHandshakeHeaderLen {
				return
			}
			hs := buf[dtlsRecordHeaderLen:n]
			hsType := hs[0]
			totalLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			msgSeq := binary.BigEndian.Uint16(hs[4:6])
			fragOff := int(hs[6])<<16 | int(hs[7])<<8 | int(hs[8])
			fragLen := int(hs[9])<<16 | int(hs[10])<<8 | int(hs[11])
			if dtlsHandshakeHeaderLen+fragLen > len(hs) {
				continue
			}
			body, done := reasm.add(hsType, msgSeq, totalLen, fragOff, hs[dtlsHandshakeHeaderLen:dtlsHandshakeHeaderLen+fragLen])
			if !done {
				continue
			}
			if msgSeq == 0 {
				// Send DTLS 1.3 HelloRetryRequest with cookie extension (0x002C)
				var hrr []byte
				hrr = binary.BigEndian.AppendUint16(hrr, dtlsVersion12)
				hrr = append(hrr, hrrMagicRandom[:]...)
				hrr = append(hrr, 0x00) // session id len
				hrr = binary.BigEndian.AppendUint16(hrr, 0x1302)
				hrr = append(hrr, 0x00) // comp
				cookieExt := []byte{0x00, 0x2C, 0x00, 0x06, 0x00, 0x04, 'c', 'o', 'o', 'k'}
				hrr = binary.BigEndian.AppendUint16(hrr, uint16(len(cookieExt)))
				hrr = append(hrr, cookieExt...)
				for _, rec := range FragmentDTLSHandshake(tlsraw.HandshakeServerHello, 0, hrr, 512, 0) {
					_, _ = srv.WriteTo(rec, addr)
				}
			} else if bytes.Contains(body, []byte("cook")) {
				// Send fragmented DTLS 1.3 ServerHello (split into 2 fragments)
				var sh []byte
				sh = binary.BigEndian.AppendUint16(sh, dtlsVersion12)
				sh = append(sh, make([]byte, 32)...) // random
				sh = append(sh, 0x00)                // session id len
				sh = binary.BigEndian.AppendUint16(sh, 0x1302)
				sh = append(sh, 0x00) // comp
				svExt := []byte{0x00, 0x2B, 0x00, 0x02, 0xFE, 0xFC}
				sh = binary.BigEndian.AppendUint16(sh, uint16(len(svExt)))
				sh = append(sh, svExt...)
				// Force 2 fragments using maxMTU = 64 -> maxFrag = 64
				mid := len(sh) / 2
				f1 := FragmentDTLSHandshake(tlsraw.HandshakeServerHello, 1, sh, 64, 1)
				if len(f1) == 1 && mid > 0 {
					// Build explicit 2-fragment ServerHello
					var r1, r2 []byte
					r1 = append(r1, tlsraw.RecordHandshake, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1)
					r1 = binary.BigEndian.AppendUint16(r1, uint16(12+mid))
					r1 = append(r1, tlsraw.HandshakeServerHello, 0, 0, byte(len(sh)), 0, 1, 0, 0, 0, 0, 0, byte(mid))
					r1 = append(r1, sh[:mid]...)
					rem := len(sh) - mid
					r2 = append(r2, tlsraw.RecordHandshake, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 2)
					r2 = binary.BigEndian.AppendUint16(r2, uint16(12+rem))
					r2 = append(r2, tlsraw.HandshakeServerHello, 0, 0, byte(len(sh)), 0, 1, 0, 0, byte(mid), 0, 0, byte(rem))
					r2 = append(r2, sh[mid:]...)
					_, _ = srv.WriteTo(r2, addr)
					_, _ = srv.WriteTo(r1, addr)
				} else {
					for _, rec := range f1 {
						_, _ = srv.WriteTo(rec, addr)
					}
				}
				return
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(srv.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)
	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	res, err := ProbeDTLSWithMTU(context.Background(), dialer, model.Target{
		IP: host, Port: uint16(port), Transport: model.TransportDTLS,
	}, 512, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !res.FragmentedClientHello || res.FragmentsSent < 4 {
		t.Fatalf("expected fragmented PQC ClientHello, got %+v", res)
	}
	if !res.HelloRetryRequest || !res.Transcript.CookieExchange {
		t.Fatalf("expected DTLS 1.3 HRR cookie exchange, got %+v", res)
	}
	if res.Transcript.NegotiatedVersion != "DTLS 1.3" {
		t.Fatalf("expected DTLS 1.3, got %q", res.Transcript.NegotiatedVersion)
	}
}
