package tlsraw

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

func keyShareSizeForGroup(g uint16) int {
	switch g {
	case GroupMLKEM512:
		return 800
	case GroupMLKEM768:
		return 1184
	case GroupMLKEM1024:
		return 1568
	case GroupX25519MLKEM768, GroupX25519Kyber768Draft00:
		return 1120
	case GroupSecP256r1MLKEM768:
		return 1153
	case GroupSecP384r1MLKEM1024:
		return 1665
	default:
		return 32
	}
}

func clientHelloKeyShareGroup(buf []byte) uint16 {
	// Parse TLS record (5B) + Handshake header (4B) + Version(2B) + Random(32B)
	if len(buf) < 44 {
		return 0
	}
	off := 43
	if off >= len(buf) {
		return 0
	}
	sessLen := int(buf[off])
	off += 1 + sessLen
	if off+2 > len(buf) {
		return 0
	}
	csLen := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2 + csLen
	if off >= len(buf) {
		return 0
	}
	compLen := int(buf[off])
	off += 1 + compLen
	if off+2 > len(buf) {
		return 0
	}
	extTotal := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2
	end := off + extTotal
	if end > len(buf) {
		end = len(buf)
	}
	for off+4 <= end {
		extType := binary.BigEndian.Uint16(buf[off : off+2])
		extLen := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
		off += 4
		if off+extLen > end {
			break
		}
		if extType == ExtKeyShare && extLen >= 4 {
			// ClientHello KeyShare: 2-byte list len, then 2-byte group ID.
			return binary.BigEndian.Uint16(buf[off+2 : off+4])
		}
		off += extLen
	}
	return 0
}

func TestLoopbackPureMLKEMAndHybridNamedGroups(t *testing.T) {
	pureCases := []struct {
		name      string
		group     uint16
		wantName  string
		wantReady bool
	}{
		{"ML-KEM-512", GroupMLKEM512, "MLKEM512", false},
		{"ML-KEM-768", GroupMLKEM768, "MLKEM768", false},
		{"ML-KEM-1024", GroupMLKEM1024, "MLKEM1024", true},
	}

	dialer, err := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range pureCases {
		t.Run("Pure_"+tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						buf := make([]byte, 4096)
						n, err := conn.Read(buf)
						if err != nil || n < 5 {
							return
						}
						ksGroup := clientHelloKeyShareGroup(buf[:n])
						if ksGroup == GroupMLKEM768 {
							// Respond with the pure ML-KEM group under test.
							_, _ = conn.Write(buildRawServerHelloRecord(VersionTLS13, 0x1302, tc.group, keyShareSizeForGroup(tc.group)))
							return
						}
						// Classical fallback for non-pure-MLKEM probes so pure ML-KEM is isolated.
						_, _ = conn.Write(buildRawServerHelloRecord(VersionTLS13, 0x1302, GroupX25519, 32))
					}(c)
				}
			}()

			host, portStr, _ := net.SplitHostPort(ln.Addr().String())
			port, _ := strconv.Atoi(portStr)
			prober := NewProber(dialer, ProbeOptions{
				Timeout:       500 * time.Millisecond,
				SkipClassical: true,
				SkipSNICheck:  true,
				SkipMiddlebox: true,
			})
			tx, err := prober.Probe(context.Background(), model.Target{
				IP: host, FQDN: "pure-mlkem.local", Port: uint16(port), Transport: model.TransportTLS,
			})
			if err != nil {
				t.Fatalf("Probe(%s) error = %v", tc.name, err)
			}
			if !slices.Contains(tx.PureMLKEMGroups, tc.wantName) {
				t.Fatalf("expected PureMLKEMGroups to contain %s, got %v", tc.wantName, tx.PureMLKEMGroups)
			}

			bom := model.BuildCycloneDX("0.4.3-test", model.ScanResult{
				Target:     model.Target{IP: host, FQDN: "pure-mlkem.local", Port: uint16(port), Transport: model.TransportTLS},
				Transcript: model.ProtocolTranscript{TLS: tx},
			})
			if bom.Components == nil {
				t.Fatal("expected BOM components")
			}
			wantRef := "alg:" + tc.wantName
			found := false
			for _, comp := range *bom.Components {
				if comp.BOMRef == wantRef {
					found = true
					if comp.CryptoProperties == nil || comp.CryptoProperties.AlgorithmProperties == nil ||
						comp.CryptoProperties.AlgorithmProperties.AlgorithmFamily != "ML-KEM" {
						t.Fatalf("expected AlgorithmFamily=ML-KEM for %s, got %+v", wantRef, comp.CryptoProperties)
					}
				}
			}
			if !found {
				t.Fatalf("expected %s component in CBOM", wantRef)
			}
		})
	}

	t.Run("AllFourHybridAndDraftGroups", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					buf := make([]byte, 4096)
					n, err := conn.Read(buf)
					if err != nil || n < 5 {
						return
					}
					ksGroup := clientHelloKeyShareGroup(buf[:n])
					switch ksGroup {
					case GroupX25519MLKEM768, GroupSecP256r1MLKEM768, GroupSecP384r1MLKEM1024, GroupX25519Kyber768Draft00:
						_, _ = conn.Write(buildRawServerHelloRecord(VersionTLS13, 0x1302, ksGroup, keyShareSizeForGroup(ksGroup)))
					default:
						_, _ = conn.Write(buildRawServerHelloRecord(VersionTLS13, 0x1302, GroupX25519, 32))
					}
				}(c)
			}
		}()

		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		prober := NewProber(dialer, ProbeOptions{
			Timeout:       500 * time.Millisecond,
			SkipClassical: true,
			SkipSNICheck:  true,
			SkipMiddlebox: true,
		})
		tx, err := prober.Probe(context.Background(), model.Target{
			IP: host, FQDN: "hybrids.local", Port: uint16(port), Transport: model.TransportTLS,
		})
		if err != nil {
			t.Fatalf("Probe(hybrids) error = %v", err)
		}
		for _, want := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"} {
			if !slices.Contains(tx.PQCSupportedGroups, want) {
				t.Fatalf("missing %s in PQCSupportedGroups=%v", want, tx.PQCSupportedGroups)
			}
		}
		if !tx.DraftKyberSupported {
			t.Fatal("expected DraftKyberSupported=true when 0x6399 accepted")
		}
		if tx.ObsoleteDraftKyberOnly {
			t.Fatal("expected ObsoleteDraftKyberOnly=false when RFC 10024 hybrids also supported")
		}
	})

	t.Run("MLDSAExt50LoopbackMiddleboxDrop", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					buf := make([]byte, 4096)
					n, err := conn.Read(buf)
					if err != nil || n < 5 {
						return
					}
					// Drop ClientHellos containing signature_algorithms_cert (0x0032) + ML-DSA-44 (0x0904).
					if bytes.Contains(buf[:n], []byte{0x00, 0x32}) && bytes.Contains(buf[:n], []byte{0x09, 0x04}) {
						if tc, ok := conn.(*net.TCPConn); ok {
							_ = tc.SetLinger(0)
						}
						return
					}
					_, _ = conn.Write(buildRawServerHelloRecord(VersionTLS13, 0x1302, GroupX25519, 32))
				}(c)
			}
		}()

		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		prober := NewProber(dialer, ProbeOptions{
			Timeout:       500 * time.Millisecond,
			SkipClassical: true,
			SkipSNICheck:  true,
		})
		tx, err := prober.Probe(context.Background(), model.Target{
			IP: host, FQDN: "ext50.local", Port: uint16(port), Transport: model.TransportTLS,
		})
		if err != nil {
			t.Fatalf("Probe(ext50) error = %v", err)
		}
		if !tx.MLDSAExt50MiddleboxDrop {
			t.Fatalf("expected MLDSAExt50MiddleboxDrop=true, got false (tx=%+v)", tx)
		}
	})
}
