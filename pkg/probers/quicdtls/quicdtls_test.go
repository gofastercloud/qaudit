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
