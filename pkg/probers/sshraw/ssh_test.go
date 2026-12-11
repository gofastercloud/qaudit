package sshraw

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

func buildMockKexInitPayload(kex, hostKey, enc, mac, comp string) []byte {
	var p []byte
	p = append(p, sshMsgKexInit)
	p = append(p, make([]byte, 16)...)
	writeList := func(s string) {
		p = binary.BigEndian.AppendUint32(p, uint32(len(s)))
		p = append(p, s...)
	}
	writeList(kex)
	writeList(hostKey)
	writeList(enc)
	writeList(enc)
	writeList(mac)
	writeList(mac)
	writeList(comp)
	writeList(comp)
	writeList("")
	writeList("")
	p = append(p, 0x00)
	p = binary.BigEndian.AppendUint32(p, 0)
	return p
}

func TestTerrapinAndPQCClassification(t *testing.T) {
	// 1. OpenSSH 9.5 Terrapin Vulnerable (chacha20 without strict-kex)
	txVuln, err := ParseKexInitPayload(buildMockKexInitPayload(
		"curve25519-sha256,sntrup761x25519-sha512@openssh.com",
		"ssh-ed25519,ssh-rsa",
		"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"hmac-sha2-256-etm@openssh.com",
		"none",
	))
	if err != nil {
		t.Fatal(err)
	}
	if txVuln.Terrapin != model.TerrapinVulnerable {
		t.Fatalf("expected TerrapinVulnerable, got %s", txVuln.Terrapin)
	}

	// 2. OpenSSH 10.6 Mitigated + ML-KEM + ML-DSA host key
	txMit, err := ParseKexInitPayload(buildMockKexInitPayload(
		"mlkem768x25519-sha256,curve25519-sha256,kex-strict-s-v00@openssh.com",
		"ssh-mldsa44-ed25519,ssh-ed25519",
		"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"hmac-sha2-256-etm@openssh.com",
		"none",
	))
	if err != nil {
		t.Fatal(err)
	}
	if txMit.Terrapin != model.TerrapinMitigated || !txMit.StrictKexSupported {
		t.Fatalf("expected TerrapinMitigated, got %+v", txMit)
	}
	if len(txMit.PQCKex) != 1 || len(txMit.PQCHostKeys) != 1 {
		t.Fatalf("expected PQC KEX & ML-DSA host key, got kex=%v hk=%v", txMit.PQCKex, txMit.PQCHostKeys)
	}

	// 3. CBC + EtM without strict-kex -> Terrapin Vulnerable
	txCBC, err := ParseKexInitPayload(buildMockKexInitPayload(
		"ecdh-sha2-nistp256",
		"ssh-ed25519",
		"aes128-cbc",
		"hmac-sha2-256-etm@openssh.com",
		"none",
	))
	if err != nil || txCBC.Terrapin != model.TerrapinVulnerable {
		t.Fatalf("expected CBC-EtM TerrapinVulnerable, got %+v err=%v", txCBC, err)
	}

	// 4. Simulated Cisco IOS XE mlkem1024nistp384-sha384 without mlkem768x25519-sha256
	txCisco, err := ParseKexInitPayload(buildMockKexInitPayload(
		"mlkem1024nistp384-sha384,ecdh-sha2-nistp384,kex-strict-s-v00@openssh.com",
		"rsa-sha2-512",
		"aes256-gcm@openssh.com",
		"hmac-sha2-256",
		"none",
	))
	if err != nil || !txCisco.VendorNonIntersection {
		t.Fatalf("expected VendorNonIntersection warning for mlkem1024nistp384-sha384 only, got %+v", txCisco)
	}
}

func TestSSHProberLiveMock(t *testing.T) {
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
		_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_10.6\r\n")
		br := bufio.NewReader(c)
		_, _ = br.ReadString('\n')

		payload := buildMockKexInitPayload(
			"mlkem768x25519-sha256,kex-strict-s-v00@openssh.com",
			"ssh-mldsa44-ed25519,ssh-ed25519",
			"chacha20-poly1305@openssh.com",
			"hmac-sha2-256-etm@openssh.com",
			"none",
		)
		padLen := 6
		pktLen := 1 + len(payload) + padLen
		pkt := make([]byte, 0, 4+pktLen)
		pkt = binary.BigEndian.AppendUint32(pkt, uint32(pktLen))
		pkt = append(pkt, byte(padLen))
		pkt = append(pkt, payload...)
		pkt = append(pkt, make([]byte, padLen)...)
		_, _ = c.Write(pkt)
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	p := NewProber(dialer, 2*time.Second, false)

	tx, err := p.Probe(context.Background(), model.Target{
		IP: host, Port: uint16(port), Transport: model.TransportSSH,
	})
	if err != nil {
		t.Fatal(err)
	}
	if tx.Banner != "SSH-2.0-OpenSSH_10.6" || tx.Terrapin != model.TerrapinMitigated {
		t.Fatalf("unexpected live mock SSH transcript: %+v", tx)
	}
}

func FuzzSSHKexInitParser(f *testing.F) {
	f.Add(buildMockKexInitPayload("mlkem768x25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com", "hmac-sha2-256", "none"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseKexInitPayload(data)
	})
}

func TestSSHKEXPostureCompositeKeysObsoleteDraftsAndSSHv1(t *testing.T) {
	// 1. PQStrict (including pseudo-algorithms kex-strict-s-v00@openssh.com and ext-info-s)
	txStrict, err := ParseKexInitPayload(buildMockKexInitPayload(
		"mlkem768x25519-sha256,sntrup761x25519-sha512,kex-strict-s-v00@openssh.com,ext-info-s",
		"ssh-mldsa44-ed25519,ssh-mldsa65-ed25519,ssh-mldsa87-p384",
		"aes256-gcm@openssh.com",
		"hmac-sha2-256-etm@openssh.com",
		"none",
	))
	if err != nil {
		t.Fatal(err)
	}
	resStrict := ClassifyAuditResult(txStrict)
	if resStrict.KEXPosture != KEXPosturePQStrict {
		t.Fatalf("expected PQStrict, got %s", resStrict.KEXPosture)
	}
	wantComposite := []string{"ssh-mldsa44-ed25519", "ssh-mldsa65-ed25519", "ssh-mldsa87-p384"}
	if !slices.Equal(resStrict.CompositePQCHostKeys, wantComposite) {
		t.Fatalf("CompositePQCHostKeys = %v, want %v", resStrict.CompositePQCHostKeys, wantComposite)
	}
	if resStrict.HasObsoleteOpenSSHPQ || len(resStrict.ObsoleteOpenSSHAlgorithms) != 0 {
		t.Fatalf("expected no obsolete OpenSSH PQ algorithms, got %v", resStrict.ObsoleteOpenSSHAlgorithms)
	}
	if txStrict.Terrapin != model.TerrapinMitigated {
		t.Fatalf("expected TerrapinMitigated, got %s", txStrict.Terrapin)
	}

	// 2. HybridPermissive + obsolete @openssh.com PQ draft identifiers + TerrapinNotAffected
	txHybrid, err := ParseKexInitPayload(buildMockKexInitPayload(
		"mlkem768x25519-sha256@openssh.com,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
		"ssh-ed25519",
		"aes256-gcm@openssh.com",
		"hmac-sha2-256",
		"none",
	))
	if err != nil {
		t.Fatal(err)
	}
	resHybrid := ClassifyAuditResult(txHybrid)
	if resHybrid.KEXPosture != KEXPostureHybridPermissive {
		t.Fatalf("expected HybridPermissive, got %s", resHybrid.KEXPosture)
	}
	if !resHybrid.HasObsoleteOpenSSHPQ || len(resHybrid.ObsoleteOpenSSHAlgorithms) != 2 {
		t.Fatalf("expected 2 obsolete OpenSSH PQ algorithms, got %v", resHybrid.ObsoleteOpenSSHAlgorithms)
	}
	if txHybrid.Terrapin != model.TerrapinNotAffected {
		t.Fatalf("expected TerrapinNotAffected for AES-GCM without strict-kex, got %s", txHybrid.Terrapin)
	}

	// 3. ClassicalOnly
	txClassical, err := ParseKexInitPayload(buildMockKexInitPayload(
		"curve25519-sha256,ecdh-sha2-nistp256",
		"ssh-ed25519",
		"aes256-gcm@openssh.com",
		"hmac-sha2-256",
		"none",
	))
	if err != nil {
		t.Fatal(err)
	}
	resClassical := ClassifyAuditResult(txClassical)
	if resClassical.KEXPosture != KEXPostureClassicalOnly {
		t.Fatalf("expected ClassicalOnly, got %s", resClassical.KEXPosture)
	}

	// 4. LegacySSHv1 live loopback test (SSH-1.5-)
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
		_, _ = io.WriteString(c, "SSH-1.5-OpenSSH_1.2\r\n")
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	p := NewProber(dialer, time.Second, false)
	auditRes, err := p.ProbeAudit(context.Background(), model.Target{
		IP: host, Port: uint16(port), Transport: model.TransportSSH,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !auditRes.LegacySSHv1 || !auditRes.Transcript.SSH1Supported {
		t.Fatalf("expected LegacySSHv1=true for SSH-1.5 banner, got %+v", auditRes)
	}
}

func TestNegotiateFirstMatchAndClientKexInit(t *testing.T) {
	// Verify client SSH_MSG_KEXINIT includes all required PQC, classical KEX, and host-key algorithms.
	clientTx, err := ParseKexInitPayload(buildClientKexInitPayload())
	if err != nil {
		t.Fatalf("ParseKexInitPayload(client) failed: %v", err)
	}
	wantClientKex := []string{
		"mlkem768x25519-sha256",
		"sntrup761x25519-sha512",
		"sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group14-sha256",
		"diffie-hellman-group16-sha512",
		"diffie-hellman-group-exchange-sha256",
	}
	for _, alg := range wantClientKex {
		if !slices.Contains(clientTx.KexAlgorithms, alg) {
			t.Errorf("client KEXINIT missing KEX algorithm %q", alg)
		}
	}
	wantClientHostKeys := []string{
		"ssh-ed25519",
		"ecdsa-sha2-nistp256",
		"ecdsa-sha2-nistp384",
		"rsa-sha2-512",
		"rsa-sha2-256",
		"ssh-rsa",
	}
	for _, hk := range wantClientHostKeys {
		if !slices.Contains(clientTx.HostKeyAlgorithms, hk) {
			t.Errorf("client KEXINIT missing host-key algorithm %q", hk)
		}
	}

	// Verify RFC 4253 section 7.1 first-match semantics and pseudo-algorithm skipping.
	cases := []struct {
		name   string
		client []string
		server []string
		want   string
	}{
		{
			name:   "client preference wins over server order",
			client: []string{"mlkem768x25519-sha256", "curve25519-sha256"},
			server: []string{"curve25519-sha256", "mlkem768x25519-sha256"},
			want:   "mlkem768x25519-sha256",
		},
		{
			name:   "skips pseudo-algorithms",
			client: []string{"ext-info-c", "kex-strict-c-v00@openssh.com", "ext-info-s", "kex-strict-s-v00@openssh.com", "ecdh-sha2-nistp256"},
			server: []string{"ext-info-c", "kex-strict-c-v00@openssh.com", "ext-info-s", "kex-strict-s-v00@openssh.com", "ecdh-sha2-nistp256"},
			want:   "ecdh-sha2-nistp256",
		},
		{
			name:   "no intersection returns empty",
			client: []string{"mlkem768x25519-sha256"},
			server: []string{"diffie-hellman-group14-sha256"},
			want:   "",
		},
		{
			name:   "only pseudo-algorithms overlap returns empty",
			client: []string{"ext-info-c", "kex-strict-c-v00@openssh.com"},
			server: []string{"ext-info-c", "kex-strict-c-v00@openssh.com"},
			want:   "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := negotiateFirstMatch(tc.client, tc.server)
			if got != tc.want {
				t.Fatalf("negotiateFirstMatch() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSSHLoopbackKEXAndHostKeyNegotiationPassive(t *testing.T) {
	const sshMsgUserAuthRequest uint8 = 50

	cases := []struct {
		name          string
		serverKex     string
		serverHostKey string
		wantKex       string
		wantHostKey   string
		wantPQCKex    []string
	}{
		{
			name:          "PQC mlkem768x25519-sha256",
			serverKex:     "curve25519-sha256,mlkem768x25519-sha256,kex-strict-s-v00@openssh.com",
			serverHostKey: "rsa-sha2-512,ssh-ed25519",
			wantKex:       "mlkem768x25519-sha256",
			wantHostKey:   "ssh-ed25519",
			wantPQCKex:    []string{"mlkem768x25519-sha256"},
		},
		{
			name:          "PQC sntrup761x25519-sha512",
			serverKex:     "sntrup761x25519-sha512,curve25519-sha256",
			serverHostKey: "ssh-ed25519",
			wantKex:       "sntrup761x25519-sha512",
			wantHostKey:   "ssh-ed25519",
			wantPQCKex:    []string{"sntrup761x25519-sha512"},
		},
		{
			name:          "PQC sntrup761x25519-sha512@openssh.com",
			serverKex:     "sntrup761x25519-sha512@openssh.com,curve25519-sha256",
			serverHostKey: "ecdsa-sha2-nistp256,rsa-sha2-512",
			wantKex:       "sntrup761x25519-sha512@openssh.com",
			wantHostKey:   "ecdsa-sha2-nistp256",
			wantPQCKex:    []string{"sntrup761x25519-sha512@openssh.com"},
		},
		{
			name:          "Classical curve25519-sha256",
			serverKex:     "ecdh-sha2-nistp256,curve25519-sha256",
			serverHostKey: "rsa-sha2-512,ecdsa-sha2-nistp256",
			wantKex:       "curve25519-sha256",
			wantHostKey:   "ecdsa-sha2-nistp256",
		},
		{
			name:          "Classical ecdh-sha2-nistp256",
			serverKex:     "diffie-hellman-group14-sha256,ecdh-sha2-nistp256",
			serverHostKey: "ssh-rsa,rsa-sha2-512",
			wantKex:       "ecdh-sha2-nistp256",
			wantHostKey:   "rsa-sha2-512",
		},
		{
			name:          "Classical diffie-hellman-group14-sha256 skipping pseudo-algorithms",
			serverKex:     "ext-info-c,kex-strict-c-v00@openssh.com,ext-info-s,kex-strict-s-v00@openssh.com,diffie-hellman-group14-sha256",
			serverHostKey: "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512",
			wantKex:       "diffie-hellman-group14-sha256",
			wantHostKey:   "ssh-ed25519",
		},
	}

	dialer, err := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	if err != nil {
		t.Fatal(err)
	}
	prober := NewProber(dialer, 2*time.Second, false)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			type serverObs struct {
				sawKexInit  bool
				sawUserAuth bool
				msgTypes    []uint8
			}
			obsCh := make(chan serverObs, 1)

			go func() {
				var obs serverObs
				defer func() { obsCh <- obs }()

				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))

				_, _ = io.WriteString(c, "SSH-2.0-LoopbackTest_1.0\r\n")
				br := bufio.NewReader(c)
				if _, err := br.ReadString('\n'); err != nil {
					return
				}

				payload := buildMockKexInitPayload(
					tc.serverKex,
					tc.serverHostKey,
					"aes256-gcm@openssh.com",
					"hmac-sha2-256-etm@openssh.com",
					"none",
				)
				if _, err := c.Write(frameClearSSHPacket(payload)); err != nil {
					return
				}

				// Read all packets sent by client until EOF (or timeout) to verify passive inspection.
				for {
					pkt, err := readClearSSHPacket(br)
					if err != nil || len(pkt) == 0 {
						break
					}
					obs.msgTypes = append(obs.msgTypes, pkt[0])
					if pkt[0] == sshMsgKexInit {
						obs.sawKexInit = true
						// Close after observing client KEXINIT when curve25519-sha256 is not
						// negotiated for EXT_INFO, or allow one extra read for KEX_ECDH_INIT.
						if !slices.Contains(clientKexAlgorithms, "curve25519-sha256") {
							break
						}
					}
					if pkt[0] == sshMsgUserAuthRequest {
						obs.sawUserAuth = true
					}
					if pkt[0] == sshMsgKexECDHInit {
						// Stop immediately after pre-auth KEX_ECDH_INIT probe without completing KEX.
						break
					}
				}
			}()

			host, portStr, _ := net.SplitHostPort(ln.Addr().String())
			port, _ := strconv.Atoi(portStr)
			tx, err := prober.Probe(context.Background(), model.Target{
				IP:        host,
				Port:      uint16(port),
				Transport: model.TransportSSH,
			})
			if err != nil {
				t.Fatalf("Probe failed: %v", err)
			}

			obs := <-obsCh
			if !obs.sawKexInit {
				t.Fatalf("expected server to receive client SSH_MSG_KEXINIT, saw msgTypes=%v", obs.msgTypes)
			}
			if obs.sawUserAuth {
				t.Fatalf("passive inspection violated: server received SSH_MSG_USERAUTH_REQUEST (50), msgTypes=%v", obs.msgTypes)
			}

			if tx.NegotiatedKex != tc.wantKex {
				t.Fatalf("NegotiatedKex = %q, want %q", tx.NegotiatedKex, tc.wantKex)
			}
			if tx.NegotiatedHostKey != tc.wantHostKey {
				t.Fatalf("NegotiatedHostKey = %q, want %q", tx.NegotiatedHostKey, tc.wantHostKey)
			}
			if !slices.Equal(tx.PQCKex, tc.wantPQCKex) {
				t.Fatalf("PQCKex = %v, want %v", tx.PQCKex, tc.wantPQCKex)
			}
			if len(tx.HostKeyAlgorithms) == 0 {
				t.Fatalf("expected HostKeyAlgorithms to be populated")
			}
		})
	}
}
