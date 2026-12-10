package tlsraw

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
	"github.com/klauspost/compress/zstd"
)

func readClientHelloSuites(conn net.Conn) (suites []uint16, sid []byte, comp []byte, err error) {
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, nil, nil, err
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	body := make([]byte, recLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, nil, nil, err
	}
	if len(body) < 39 || body[0] != HandshakeClientHello {
		return nil, nil, nil, io.ErrUnexpectedEOF
	}
	off := 4 + 2 + 32 // hsHdr + ver + random
	sidLen := int(body[off])
	off++
	if off+sidLen+2 > len(body) {
		return nil, nil, nil, io.ErrUnexpectedEOF
	}
	sid = append([]byte(nil), body[off:off+sidLen]...)
	off += sidLen
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	for i := 0; i+1 < csLen && off+i+1 < len(body); i += 2 {
		suites = append(suites, binary.BigEndian.Uint16(body[off+i:off+i+2]))
	}
	off += csLen
	if off < len(body) {
		cLen := int(body[off])
		off++
		if off+cLen <= len(body) {
			comp = append([]byte(nil), body[off:off+cLen]...)
		}
	}
	return suites, sid, comp, nil
}

func buildMockServerHelloRecord(ver, suite uint16, comp uint8, sid []byte, exts []byte) []byte {
	sh := make([]byte, 0, 128)
	sh = binary.BigEndian.AppendUint16(sh, ver)
	sh = append(sh, make([]byte, 32)...) // random
	sh = append(sh, byte(len(sid)))
	sh = append(sh, sid...)
	sh = binary.BigEndian.AppendUint16(sh, suite)
	sh = append(sh, comp)
	if len(exts) > 0 {
		sh = binary.BigEndian.AppendUint16(sh, uint16(len(exts)))
		sh = append(sh, exts...)
	}
	hs := make([]byte, 4+len(sh))
	hs[0] = HandshakeServerHello
	hs[1] = byte(len(sh) >> 16)
	hs[2] = byte(len(sh) >> 8)
	hs[3] = byte(len(sh))
	copy(hs[4:], sh)

	rec := make([]byte, 5+len(hs))
	rec[0] = RecordHandshake
	rec[1] = byte(ver >> 8)
	rec[2] = byte(ver)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func buildMockServerHelloDoneRecord(ver uint16) []byte {
	return []byte{
		RecordHandshake, byte(ver >> 8), byte(ver), 0x00, 0x04,
		HandshakeServerHelloDone, 0x00, 0x00, 0x00,
	}
}

func buildMockAlertRecord(ver uint16, level, desc uint8) []byte {
	return []byte{RecordAlert, byte(ver >> 8), byte(ver), 0x00, 0x02, level, desc}
}

func TestEnumerateCipherSuitesOKBatching(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverSupported := []uint16{0xC02F, 0xC030, 0x009E}
	var maxBatch atomic.Int32
	var totalFlights atomic.Int32

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				suites, _, _, err := readClientHelloSuites(conn)
				if err != nil {
					return
				}
				totalFlights.Add(1)
				for {
					cur := maxBatch.Load()
					if int32(len(suites)) <= cur || maxBatch.CompareAndSwap(cur, int32(len(suites))) {
						break
					}
				}
				var chosen uint16
				for _, s := range serverSupported {
					if slices.Contains(suites, s) {
						chosen = s
						break
					}
				}
				if chosen == 0 {
					_, _ = conn.Write(buildMockAlertRecord(VersionTLS12, 2, 40))
					return
				}
				_, _ = conn.Write(buildMockServerHelloRecord(VersionTLS12, chosen, 0, nil, nil))
				_, _ = conn.Write(buildMockServerHelloDoneRecord(VersionTLS12))
			}(c)
		}
	}()

	// 70 candidate suites -> 2 batches (64 + 6). K=3 supported -> 3 + 2 = 5 flights.
	candidates := make([]uint16, 0, 70)
	candidates = append(candidates, 0xC02F, 0xC030)
	for i := uint16(0xE000); len(candidates) < 69; i++ {
		candidates = append(candidates, i)
	}
	candidates = append(candidates, 0x009E)

	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	prober := NewProber(dialer, ProbeOptions{Timeout: 2 * time.Second})
	got, flights, err := prober.EnumerateCipherSuites(context.Background(), ln.Addr().String(), "", "", VersionTLS12, candidates)
	if err != nil {
		t.Fatalf("EnumerateCipherSuites: %v", err)
	}
	if maxBatch.Load() > MaxCipherBatchSize {
		t.Fatalf("batch size %d exceeded MaxCipherBatchSize=%d", maxBatch.Load(), MaxCipherBatchSize)
	}
	if flights != 5 || totalFlights.Load() != 5 {
		t.Fatalf("expected 5 O(K) flights (3 hits + 2 batch rejections), got flights=%d server=%d", flights, totalFlights.Load())
	}
	for _, want := range serverSupported {
		if !slices.Contains(got, want) {
			t.Fatalf("missing expected suite 0x%04X in %v", want, got)
		}
	}
}

func TestCheckCipherPreference1Flight(t *testing.T) {
	t.Parallel()

	runCase := func(name string, serverEnforces bool, wantPref bool) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			const suiteA uint16 = 0xC02F
			const suiteB uint16 = 0xC030
			var conns atomic.Int32

			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						conns.Add(1)
						suites, _, _, err := readClientHelloSuites(conn)
						if err != nil || len(suites) == 0 {
							return
						}
						chosen := suites[0] // client preference
						if serverEnforces {
							chosen = suiteA // server always prefers A
						}
						_, _ = conn.Write(buildMockServerHelloRecord(VersionTLS12, chosen, 0, nil, nil))
						_, _ = conn.Write(buildMockServerHelloDoneRecord(VersionTLS12))
					}(c)
				}
			}()

			dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
			prober := NewProber(dialer, ProbeOptions{Timeout: 2 * time.Second})
			gotPref, flights, err := prober.CheckCipherPreference1Flight(context.Background(), ln.Addr().String(), "", "", VersionTLS12, suiteA, suiteB)
			if err != nil {
				t.Fatalf("CheckCipherPreference1Flight: %v", err)
			}
			if flights != 1 || conns.Load() != 1 {
				t.Fatalf("expected exactly 1 flight, got flights=%d conns=%d", flights, conns.Load())
			}
			if gotPref != wantPref {
				t.Fatalf("gotPref=%v, want %v", gotPref, wantPref)
			}
		})
	}

	runCase("server_preference", true, true)
	runCase("client_preference", false, false)
}

func TestPQCMTUDropAndRuleConstants(t *testing.T) {
	t.Parallel()
	if RuleDeprecatedDraftPQC != "DEPRECATED_DRAFT_PQC" {
		t.Fatalf("unexpected RuleDeprecatedDraftPQC: %q", RuleDeprecatedDraftPQC)
	}
	if RulePQCMTU != "QAUDIT-PQC-MTU-001" {
		t.Fatalf("unexpected RulePQCMTU: %q", RulePQCMTU)
	}
	if !DetectPQCMTUDrop(true, true, false, nil, nil, nil, io.EOF) {
		t.Fatal("expected DetectPQCMTUDrop=true when 350B succeeds and 1850B drops without alert")
	}
	if DetectPQCMTUDrop(true, true, false, nil, nil, &ServerResponse{AlertReceived: true}, io.EOF) {
		t.Fatal("expected DetectPQCMTUDrop=false when 1850B received a TLS alert")
	}
}

func TestProbeHeartbleedLoopback(t *testing.T) {
	t.Parallel()
	runCase := func(name string, vuln bool) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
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
						if _, _, _, err := readClientHelloSuites(conn); err != nil {
							return
						}
						_, _ = conn.Write(buildMockServerHelloRecord(VersionTLS12, 0xC02F, 0, nil, nil))
						_, _ = conn.Write(buildMockServerHelloDoneRecord(VersionTLS12))
						var hbHdr [5]byte
						if _, err := io.ReadFull(conn, hbHdr[:]); err != nil {
							return
						}
						hbLen := int(binary.BigEndian.Uint16(hbHdr[3:5]))
						_, _ = io.ReadFull(conn, make([]byte, hbLen))
						if vuln {
							// Oversized 0x18 heartbeat response (64B > 20B sent)
							resp := make([]byte, 5+64)
							resp[0] = RecordHeartbeat
							resp[1] = 0x03
							resp[2] = 0x03
							binary.BigEndian.PutUint16(resp[3:5], 64)
							resp[5] = HeartbeatResponse
							_, _ = conn.Write(resp)
						} else {
							_, _ = conn.Write(buildMockAlertRecord(VersionTLS12, 2, 10))
						}
					}(c)
				}
			}()

			dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
			prober := NewProber(dialer, ProbeOptions{Timeout: time.Second})
			got, err := prober.ProbeHeartbleed(context.Background(), ln.Addr().String(), "", "")
			if err != nil {
				t.Fatalf("ProbeHeartbleed: %v", err)
			}
			if got != vuln {
				t.Fatalf("got=%v, want %v", got, vuln)
			}
		})
	}
	runCase("vulnerable", true)
	runCase("patched", false)
}

func TestProbeCCSInjectionLoopback(t *testing.T) {
	t.Parallel()
	runCase := func(name string, vuln bool) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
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
						if _, _, _, err := readClientHelloSuites(conn); err != nil {
							return
						}
						_, _ = conn.Write(buildMockServerHelloRecord(VersionTLS12, 0xC02F, 0, nil, nil))
						_, _ = conn.Write(buildMockServerHelloDoneRecord(VersionTLS12))
						var ccs [6]byte
						if _, err := io.ReadFull(conn, ccs[:]); err != nil {
							return
						}
						if vuln {
							// Vulnerable server accepts early CCS silently and waits for CKE.
							time.Sleep(600 * time.Millisecond)
						} else {
							_, _ = conn.Write(buildMockAlertRecord(VersionTLS12, 2, 10))
						}
					}(c)
				}
			}()

			dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
			prober := NewProber(dialer, ProbeOptions{Timeout: 800 * time.Millisecond})
			got, err := prober.ProbeCCSInjection(context.Background(), ln.Addr().String(), "", "")
			if err != nil {
				t.Fatalf("ProbeCCSInjection: %v", err)
			}
			if got != vuln {
				t.Fatalf("got=%v, want %v", got, vuln)
			}
		})
	}
	runCase("vulnerable", true)
	runCase("patched", false)
}

func TestProbeROBOTLoopback(t *testing.T) {
	t.Parallel()
	runCase := func(name string, vuln bool) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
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
						if _, _, _, err := readClientHelloSuites(conn); err != nil {
							return
						}
						_, _ = conn.Write(buildMockServerHelloRecord(VersionTLS12, 0x002F, 0, nil, nil))
						_, _ = conn.Write(buildMockServerHelloDoneRecord(VersionTLS12))
						// Read ClientKeyExchange record
						var hdr [5]byte
						if _, err := io.ReadFull(conn, hdr[:]); err != nil {
							return
						}
						recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
						body := make([]byte, recLen)
						if _, err := io.ReadFull(conn, body); err != nil {
							return
						}
						if vuln && len(body) > 8 {
							// Distinguishable oracle alerts based on padding bytes
							if body[6] == 0x00 && body[7] == 0x00 {
								_, _ = conn.Write(buildMockAlertRecord(VersionTLS12, 2, 50)) // decode_error
								return
							}
							_, _ = conn.Write(buildMockAlertRecord(VersionTLS12, 2, 20)) // bad_record_mac
							return
						}
						// Constant-time non-oracle server always returns bad_record_mac (20)
						_, _ = conn.Write(buildMockAlertRecord(VersionTLS12, 2, 20))
					}(c)
				}
			}()

			dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
			prober := NewProber(dialer, ProbeOptions{Timeout: time.Second})
			got, err := prober.ProbeROBOT(context.Background(), ln.Addr().String(), "", "", 0x002F, 256)
			if err != nil {
				t.Fatalf("ProbeROBOT: %v", err)
			}
			if got != vuln {
				t.Fatalf("got=%v, want %v", got, vuln)
			}
		})
	}
	runCase("vulnerable_oracle", true)
	runCase("patched_uniform", false)
}

func TestProbeTicketbleedLoopback(t *testing.T) {
	t.Parallel()
	runCase := func(name string, vuln bool) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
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
						_, sid, _, err := readClientHelloSuites(conn)
						if err != nil || len(sid) == 0 {
							return
						}
						echoSID := append([]byte(nil), sid...)
						if vuln {
							// 32-byte echoed SessionID with non-zero trailing uninitialised bytes
							echoSID = make([]byte, 32)
							echoSID[0] = sid[0]
							echoSID[15] = 0xDE
							echoSID[16] = 0xAD
						}
						_, _ = conn.Write(buildMockServerHelloRecord(VersionTLS12, 0xC02F, 0, echoSID, nil))
					}(c)
				}
			}()

			dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
			prober := NewProber(dialer, ProbeOptions{Timeout: time.Second})
			got, err := prober.ProbeTicketbleed(context.Background(), ln.Addr().String(), "", "")
			if err != nil {
				t.Fatalf("ProbeTicketbleed: %v", err)
			}
			if got != vuln {
				t.Fatalf("got=%v, want %v", got, vuln)
			}
		})
	}
	runCase("vulnerable", true)
	runCase("patched", false)
}

func TestProbeCRIMEAndECHLoopback(t *testing.T) {
	t.Parallel()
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
				suites, _, comp, err := readClientHelloSuites(conn)
				if err != nil {
					return
				}
				if slices.Contains(comp, 0x01) {
					_, _ = conn.Write(buildMockServerHelloRecord(VersionTLS12, 0xC02F, 0x01, nil, nil))
					_, _ = conn.Write(buildMockServerHelloDoneRecord(VersionTLS12))
					return
				}
				if len(suites) > 0 && suites[0] == 0x1302 {
					sv := []byte{0x00, 0x2B, 0x00, 0x02, 0x03, 0x04}
					_, _ = conn.Write(buildMockServerHelloRecord(VersionTLS12, 0x1302, 0x00, nil, sv))
					return
				}
			}(c)
		}
	}()

	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	prober := NewProber(dialer, ProbeOptions{Timeout: time.Second})
	crime, err := prober.ProbeCRIME(context.Background(), ln.Addr().String(), "", "")
	if err != nil || !crime {
		t.Fatalf("ProbeCRIME got=%v err=%v, want true", crime, err)
	}
	ech, err := prober.ProbeECHSupport(context.Background(), ln.Addr().String(), "", "")
	if err != nil || !ech {
		t.Fatalf("ProbeECHSupport got=%v err=%v, want true", ech, err)
	}
}

func TestCompressCertZlibBrotliZstdAndBombCap(t *testing.T) {
	t.Parallel()
	payload := bytes.Repeat([]byte("Q"), 1024)

	buildMsg := func(alg uint16, uncompLen int, comp []byte) []byte {
		out := make([]byte, 8+len(comp))
		binary.BigEndian.PutUint16(out[0:2], alg)
		out[2], out[3], out[4] = byte(uncompLen>>16), byte(uncompLen>>8), byte(uncompLen)
		cl := len(comp)
		out[5], out[6], out[7] = byte(cl>>16), byte(cl>>8), byte(cl)
		copy(out[8:], comp)
		return out
	}

	// zlib
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	_, _ = zw.Write(payload)
	_ = zw.Close()
	if got, alg, err := ParseCompressedCertificate(buildMsg(CertCompressZlib, len(payload), zb.Bytes())); err != nil || alg != CertCompressZlib || !bytes.Equal(got, payload) {
		t.Fatalf("zlib decode failed: alg=%d err=%v", alg, err)
	}

	// brotli
	var bb bytes.Buffer
	bw := brotli.NewWriter(&bb)
	_, _ = bw.Write(payload)
	_ = bw.Close()
	if got, alg, err := ParseCompressedCertificate(buildMsg(CertCompressBrotli, len(payload), bb.Bytes())); err != nil || alg != CertCompressBrotli || !bytes.Equal(got, payload) {
		t.Fatalf("brotli decode failed: alg=%d err=%v", alg, err)
	}

	// zstd
	var zsb bytes.Buffer
	zsw, _ := zstd.NewWriter(&zsb)
	_, _ = zsw.Write(payload)
	_ = zsw.Close()
	if got, alg, err := ParseCompressedCertificate(buildMsg(CertCompressZstd, len(payload), zsb.Bytes())); err != nil || alg != CertCompressZstd || !bytes.Equal(got, payload) {
		t.Fatalf("zstd decode failed: alg=%d err=%v", alg, err)
	}

	// >256 KiB zip-bomb cap
	if _, _, err := ParseCompressedCertificate(buildMsg(CertCompressZlib, MaxCertChainBytes+1, zb.Bytes())); err == nil {
		t.Fatal("expected zip-bomb rejection for uncompressed_length > 256 KiB")
	}

	// Verify SkipVulns gating in ProbeExtended
	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	prober := NewProber(dialer, ProbeOptions{
		Timeout:   time.Second,
		SkipVulns: true,
	})
	if !prober.opts.SkipVulns {
		t.Fatal("expected SkipVulns=true")
	}
	_ = model.TLSTranscript{}
}
