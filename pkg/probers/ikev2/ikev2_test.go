package ikev2

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

func TestIKEv2MockPQCAndVID(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := srv.ReadFrom(buf)
			if err != nil || n < 28 {
				return
			}
			initSPI := buf[0:8]
			respSPI := []byte{1, 2, 3, 4, 5, 6, 7, 8}
			if buf[17] == ikeVersion10 {
				// Echo IKEv1 Aggressive Mode response
				resp := wrapIKEHeader(false, initSPI, respSPI, payloadNone, ikeVersion10, exchangeIKEv1AggrMode, 0, 0, nil)
				_, _ = srv.WriteTo(resp, addr)
				continue
			}

			txs := [][]byte{
				buildTransform(txTypeEncr, 20, nil),
				buildTransform(txTypeKE, keECP384, nil),
				buildTransform(txTypeADDKE1, keMLKEM1024, nil),
			}
			prop := buildProposal(1, 1, nil, txs)
			sa := buildGenericPayload(payloadNotify, prop)
			nFrag := buildNotifyPayload(payloadNotify, notifyIKEv2FragSupported)
			nInter := buildNotifyPayload(payloadVendor, notifyIntermediateSupported)
			vid := buildGenericPayload(payloadNone, []byte("FortiGate-VID"))
			body := append(append(append(sa, nFrag...), nInter...), vid...)

			resp := wrapIKEHeader(false, initSPI, respSPI, payloadSA, ikeVersion20, exchangeIKESAInit, 0x20, 0, body)
			_, _ = srv.WriteTo(resp, addr)
		}
	}()

	host, portStr, _ := net.SplitHostPort(srv.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)
	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	p := NewProber(dialer, time.Second)

	tx, err := p.Probe(context.Background(), model.Target{
		IP: host, Port: uint16(port), Transport: model.TransportIKEv2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !tx.FragmentationSupported || !tx.IntermediateSupported || len(tx.ADDKEMLKEMSupported) == 0 {
		t.Fatalf("expected RFC 7383 + RFC 9370 ADDKE ML-KEM support, got %+v", tx)
	}
	if !tx.IKEv1AggressiveMode {
		t.Fatalf("expected IKEv1AggressiveMode detection")
	}
	wantVID := hex.EncodeToString([]byte("FortiGate-VID"))
	if len(tx.VendorIDs) == 0 || tx.VendorIDs[0] != wantVID {
		t.Fatalf("expected VendorID %q, got %v", wantVID, tx.VendorIDs)
	}
}

func FuzzIKEv2TransformParser(f *testing.F) {
	f.Add(BuildIKESAInitPacket(false, true))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseIKEv2Response(data, false)
	})
}

func TestIKEv2TCP4500FramingAndPPKLoopback(t *testing.T) {
	// 1. Verify BuildIKESAInitPacket(..., true) includes USE_PPK (16436)
	initPkt := BuildIKESAInitPacket(false, true)
	parsedInit, err := ParseIKEv2AuditResponse(initPkt, false)
	if err != nil {
		t.Fatal(err)
	}
	if !parsedInit.PPKSupported || !parsedInit.Transcript.FragmentationSupported || !parsedInit.Transcript.IntermediateSupported {
		t.Fatalf("expected USE_PPK + FRAG + INTERMEDIATE in IKE_SA_INIT request, got %+v %+v", parsedInit, parsedInit.Transcript)
	}

	// 2. Verify FrameTCP4500 / ReadTCP4500Frame round-trip
	framed := FrameTCP4500(initPkt)
	if len(framed) != 6+len(initPkt) {
		t.Fatalf("unexpected TCP/4500 framed length: got %d want %d", len(framed), 6+len(initPkt))
	}
	unframed, err := ReadTCP4500Frame(bytes.NewReader(framed))
	if err != nil || !bytes.Equal(unframed, initPkt) {
		t.Fatalf("ReadTCP4500Frame mismatch: err=%v", err)
	}

	// 3. Live loopback TCP/4500 server responding to PQC+PPK and weak classical sweeps
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for {
			req, rerr := ReadTCP4500Frame(c)
			if rerr != nil || len(req) < 28 {
				return
			}
			initSPI := req[0:8]
			respSPI := []byte{9, 8, 7, 6, 5, 4, 3, 2}
			parsedReq, _ := ParseIKEv2AuditResponse(req, false)
			var body []byte
			if parsedReq != nil && parsedReq.PPKSupported {
				txs := [][]byte{
					buildTransform(txTypeEncr, 20, nil),
					buildTransform(txTypeKE, keECP256, nil),
					buildTransform(txTypeADDKE1, keMLKEM768, nil),
				}
				prop := buildProposal(1, 1, nil, txs)
				sa := buildGenericPayload(payloadNotify, prop)
				nFrag := buildNotifyPayload(payloadNotify, notifyIKEv2FragSupported)
				nInter := buildNotifyPayload(payloadNotify, notifyIntermediateSupported)
				nPPK := buildNotifyPayload(payloadNone, notifyUsePPK)
				body = append(append(append(sa, nFrag...), nInter...), nPPK...)
			} else {
				txs := [][]byte{
					buildTransform(txTypeEncr, 3, nil),
					buildTransform(txTypeKE, keMODP1024, nil),
				}
				prop := buildProposal(1, 1, nil, txs)
				body = buildGenericPayload(payloadNone, prop)
			}
			resp := wrapIKEHeader(false, initSPI, respSPI, payloadSA, ikeVersion20, exchangeIKESAInit, 0x20, 0, body)
			_, _ = c.Write(FrameTCP4500(resp))
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	p := NewProber(dialer, 2*time.Second)

	res, err := p.ProbeTCP(context.Background(), model.Target{
		IP: host, Port: uint16(port), Transport: model.TransportIKEv2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.TCP4500Used || !res.PPKSupported {
		t.Fatalf("expected TCP4500Used=true and PPKSupported=true, got %+v", res)
	}
	if !res.Transcript.FragmentationSupported || !res.Transcript.IntermediateSupported {
		t.Fatalf("expected FragmentationSupported & IntermediateSupported, got %+v", res.Transcript)
	}
	if !slices.Contains(res.Transcript.ADDKEMLKEMSupported, "ADDKE-ML-KEM-768") {
		t.Fatalf("expected ADDKE-ML-KEM-768, got %v", res.Transcript.ADDKEMLKEMSupported)
	}
	if !slices.Contains(res.Transcript.WeakAlgorithms, "DH_GROUP_2") || !slices.Contains(res.Transcript.WeakAlgorithms, "ENCR_3DES") {
		t.Fatalf("expected weak classical algorithms from sweep, got %v", res.Transcript.WeakAlgorithms)
	}
}

func TestIKEv2ADDKEAllMLKEMIDsAndWeakDHGroups(t *testing.T) {
	txs := [][]byte{
		buildTransform(txTypeEncr, 3, nil),        // ENCR_3DES
		buildTransform(txTypePRF, 2, nil),         // PRF_HMAC_SHA1
		buildTransform(txTypeInteg, 2, nil),       // AUTH_HMAC_SHA1_96
		buildTransform(txTypeKE, keMODP768, nil),  // DH Group 1
		buildTransform(txTypeKE, keMODP1024, nil), // DH Group 2
		buildTransform(txTypeADDKE1, keMLKEM512, nil),
		buildTransform(9, keMLKEM768, nil), // RFC 9370 ADDKE4 (Transform Type 9)
		buildTransform(txTypeADDKE7, keMLKEM1024, nil),
	}
	prop := buildProposal(1, 1, nil, txs)
	sa := buildGenericPayload(payloadNotify, prop)
	nFrag := buildNotifyPayload(payloadNone, notifyIKEv2FragSupported)
	body := append(sa, nFrag...)
	pkt := wrapIKEHeader(false, make([]byte, 8), []byte{1, 2, 3, 4, 5, 6, 7, 8}, payloadSA, ikeVersion20, exchangeIKESAInit, 0x20, 0, body)

	tx, err := ParseIKEv2Response(pkt, false)
	if err != nil {
		t.Fatal(err)
	}
	if !tx.FragmentationSupported {
		t.Fatalf("expected FragmentationSupported=true")
	}
	for _, want := range []string{"ADDKE-ML-KEM-512", "ADDKE-ML-KEM-768", "ADDKE-ML-KEM-1024"} {
		if !slices.Contains(tx.ADDKEMLKEMSupported, want) {
			t.Fatalf("missing %s in ADDKEMLKEMSupported=%v", want, tx.ADDKEMLKEMSupported)
		}
	}
	for _, want := range []string{"MODP-768(DH1)", "MODP-1024(DH2)"} {
		if !slices.Contains(tx.ClassicalAcceptedGroups, want) {
			t.Fatalf("missing %s in ClassicalAcceptedGroups=%v", want, tx.ClassicalAcceptedGroups)
		}
	}
	for _, want := range []string{"ENCR_3DES", "PRF_WEAK_2", "INTEG_WEAK_2", "DH_GROUP_1", "DH_GROUP_2"} {
		if !slices.Contains(tx.WeakAlgorithms, want) {
			t.Fatalf("missing %s in WeakAlgorithms=%v", want, tx.WeakAlgorithms)
		}
	}
}

func TestIKEv2LoopbackNegotiatedTransformsAndDHGroups(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := srv.ReadFrom(buf)
			if err != nil || n < 28 {
				return
			}
			initSPI := buf[0:8]
			respSPI := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44}
			if buf[17] == ikeVersion10 {
				continue
			}

			txs := [][]byte{
				buildTransform(txTypeEncr, 20, []byte{0x80, 0x0e, 0x01, 0x00}), // ENCR_AES_GCM_16-256
				buildTransform(txTypePRF, 5, nil),                              // PRF_HMAC_SHA2_256
				buildTransform(txTypeInteg, 12, nil),                           // AUTH_HMAC_SHA2_256_128
				buildTransform(txTypeKE, keMODP2048, nil),                      // DH14
				buildTransform(txTypeKE, keECP256, nil),                        // DH19
				buildTransform(txTypeKE, keCurve25519, nil),                    // DH31
				buildTransform(txTypeADDKE1, keMLKEM768, nil),                  // ML-KEM-768
			}
			prop := buildProposal(1, 1, nil, txs)
			sa := buildGenericPayload(payloadNone, prop)
			resp := wrapIKEHeader(false, initSPI, respSPI, payloadSA, ikeVersion20, exchangeIKESAInit, 0x20, 0, sa)
			_, _ = srv.WriteTo(resp, addr)
		}
	}()

	host, portStr, _ := net.SplitHostPort(srv.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)
	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	p := NewProber(dialer, 2*time.Second)

	tx, err := p.Probe(context.Background(), model.Target{
		IP: host, Port: uint16(port), Transport: model.TransportIKEv2,
	})
	if err != nil {
		t.Fatal(err)
	}

	if tx.SelectedProposal != "proposal-1" {
		t.Fatalf("expected SelectedProposal=proposal-1, got %q", tx.SelectedProposal)
	}
	if !slices.Contains(tx.EncryptionAlgorithms, "ENCR_AES_GCM_16-256") {
		t.Fatalf("expected ENCR_AES_GCM_16-256 in EncryptionAlgorithms=%v", tx.EncryptionAlgorithms)
	}
	if !slices.Contains(tx.PRFAlgorithms, "PRF_HMAC_SHA2_256") {
		t.Fatalf("expected PRF_HMAC_SHA2_256 in PRFAlgorithms=%v", tx.PRFAlgorithms)
	}
	if !slices.Contains(tx.IntegrityAlgorithms, "AUTH_HMAC_SHA2_256_128") {
		t.Fatalf("expected AUTH_HMAC_SHA2_256_128 in IntegrityAlgorithms=%v", tx.IntegrityAlgorithms)
	}
	for _, want := range []string{"MODP-2048 (DH14)", "ECP-256 (DH19)", "Curve25519 (DH31)", "ML-KEM-768"} {
		if !slices.Contains(tx.DHGroups, want) {
			t.Fatalf("missing %q in DHGroups=%v", want, tx.DHGroups)
		}
	}
	for _, want := range []string{"MODP-2048(DH14)", "ECP-256(DH19)", "Curve25519(DH31)"} {
		if !slices.Contains(tx.ClassicalAcceptedGroups, want) {
			t.Fatalf("missing %q in ClassicalAcceptedGroups=%v", want, tx.ClassicalAcceptedGroups)
		}
	}
	if !slices.Contains(tx.ADDKEMLKEMSupported, "ADDKE-ML-KEM-768") {
		t.Fatalf("expected ADDKE-ML-KEM-768 in ADDKEMLKEMSupported=%v", tx.ADDKEMLKEMSupported)
	}
}

func TestIKEv2SilentUDPListenerBoundedTimeout(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(srv.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)
	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	p := NewProber(dialer, 150*time.Millisecond)

	start := time.Now()
	tx, err := p.Probe(context.Background(), model.Target{
		IP: host, Port: uint16(port), Transport: model.TransportIKEv2,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected nil error with recorded timeout in transcript, got %v", err)
	}
	if tx == nil || len(tx.Errors) == 0 {
		t.Fatalf("expected timeout error recorded in transcript, got %+v", tx)
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("silent UDP listener took too long: %v (expected bounded ~150ms)", elapsed)
	}

	// Also verify context cancellation unblocks immediately even with larger prober timeout.
	pLong := NewProber(dialer, 5*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start = time.Now()
	_, _ = pLong.Probe(ctx, model.Target{
		IP: host, Port: uint16(port), Transport: model.TransportIKEv2,
	})
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("ctx.Deadline was not honored promptly: %v", elapsed)
	}
}

func TestIKEv2TransformNameFallbacksAndKeyLengths(t *testing.T) {
	txs := [][]byte{
		buildTransform(txTypeEncr, 12, []byte{0x80, 0x0e, 0x00, 0x80}), // ENCR_AES_CBC-128
		buildTransform(txTypeEncr, 28, nil),                            // ENCR_CHACHA20_POLY1305
		buildTransform(txTypeEncr, 99, nil),                            // ENCR_99
		buildTransform(txTypePRF, 7, nil),                              // PRF_HMAC_SHA2_512
		buildTransform(txTypePRF, 99, nil),                             // PRF_99
		buildTransform(txTypeInteg, 14, nil),                           // AUTH_HMAC_SHA2_512_256
		buildTransform(txTypeInteg, 99, nil),                           // INTEG_99
		buildTransform(txTypeKE, keMODP4096, nil),                      // MODP-4096 (DH16)
		buildTransform(txTypeKE, 999, nil),                             // DH-999
	}
	prop := buildProposal(1, 1, nil, txs)
	sa := buildGenericPayload(payloadNone, prop)
	pkt := wrapIKEHeader(false, make([]byte, 8), []byte{1, 2, 3, 4, 5, 6, 7, 8}, payloadSA, ikeVersion20, exchangeIKESAInit, 0x20, 0, sa)

	tx, err := ParseIKEv2Response(pkt, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ENCR_AES_CBC-128", "ENCR_CHACHA20_POLY1305", "ENCR_99"} {
		if !slices.Contains(tx.EncryptionAlgorithms, want) {
			t.Fatalf("missing %q in EncryptionAlgorithms=%v", want, tx.EncryptionAlgorithms)
		}
	}
	for _, want := range []string{"PRF_HMAC_SHA2_512", "PRF_99"} {
		if !slices.Contains(tx.PRFAlgorithms, want) {
			t.Fatalf("missing %q in PRFAlgorithms=%v", want, tx.PRFAlgorithms)
		}
	}
	for _, want := range []string{"AUTH_HMAC_SHA2_512_256", "INTEG_99"} {
		if !slices.Contains(tx.IntegrityAlgorithms, want) {
			t.Fatalf("missing %q in IntegrityAlgorithms=%v", want, tx.IntegrityAlgorithms)
		}
	}
	for _, want := range []string{"MODP-4096 (DH16)", "DH-999"} {
		if !slices.Contains(tx.DHGroups, want) {
			t.Fatalf("missing %q in DHGroups=%v", want, tx.DHGroups)
		}
	}
}
