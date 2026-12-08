package ikev2

import (
	"context"
	"encoding/hex"
	"net"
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
