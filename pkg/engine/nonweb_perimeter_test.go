package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

func TestTargetsFromEntityProfile(t *testing.T) {
	t.Run("defaults_and_include_port_25", func(t *testing.T) {
		p := EntityProfile{
			Domain:     "example.com",
			WebHosts:   []string{"www.example.com"},
			SSHHosts:   []string{"bastion.example.com"},
			MXHosts:    []string{"mx.example.com"},
			IKEv2Hosts: []string{"vpn.example.com"},
		}
		got := TargetsFromEntityProfile(p)
		// 1 web (443) + 1 ssh (22) + 2 mx (587, 465) + 2 ikev2 (500, 4500) = 6
		if len(got) != 6 {
			t.Fatalf("got %d targets, want 6: %+v", len(got), got)
		}

		assertTarget := func(idx int, fqdn string, port uint16, tr model.TransportKind, stls, sni, role string) {
			t.Helper()
			tgt := got[idx]
			if tgt.FQDN != fqdn || tgt.Port != port || tgt.Transport != tr || tgt.StartTLS != stls || tgt.SNI != sni || tgt.ParentFQDN != "example.com" {
				t.Errorf("target[%d] = %+v, want fqdn=%s port=%d tr=%s stls=%s sni=%s parent=example.com",
					idx, tgt, fqdn, port, tr, stls, sni)
			}
			if role != "" && tgt.Tags["service_role"] != role {
				t.Errorf("target[%d] service_role = %q, want %q", idx, tgt.Tags["service_role"], role)
			}
		}

		assertTarget(0, "www.example.com", 443, model.TransportTLS, "", "www.example.com", "")
		assertTarget(1, "bastion.example.com", 22, model.TransportSSH, "", "", "ssh")
		assertTarget(2, "mx.example.com", 587, model.TransportTLS, "smtp", "mx.example.com", "smtp")
		assertTarget(3, "mx.example.com", 465, model.TransportTLS, "", "mx.example.com", "smtps")
		assertTarget(4, "vpn.example.com", 500, model.TransportIKEv2, "", "", "ikev2")
		assertTarget(5, "vpn.example.com", 4500, model.TransportIKEv2, "", "", "ikev2")

		p.IncludePort25 = true
		gotWith25 := TargetsFromEntityProfile(p)
		if len(gotWith25) != 7 {
			t.Fatalf("with IncludePort25 got %d targets, want 7", len(gotWith25))
		}
		if gotWith25[4].Port != 25 || gotWith25[4].StartTLS != "smtp" || gotWith25[4].Transport != model.TransportTLS {
			t.Fatalf("expected port 25 smtp STARTTLS at index 4, got %+v", gotWith25[4])
		}
	})

	t.Run("explicit_host_port_ip_and_dedup", func(t *testing.T) {
		p := EntityProfile{
			Domain:     "corp.example.com",
			WebHosts:   []string{"192.0.2.10:8443", "192.0.2.10:8443"},
			SSHHosts:   []string{"192.0.2.22:2222"},
			MXHosts:    []string{"mail.corp.example.com:25", "mail.corp.example.com:465", "mail.corp.example.com:587"},
			IKEv2Hosts: []string{"192.0.2.50:4500"},
			ExtraTargets: []model.Target{
				{FQDN: "mail.corp.example.com", Port: 587, Transport: model.TransportTLS, StartTLS: "smtp"}, // duplicate
				{IP: "192.0.2.99", Port: 993, Transport: model.TransportTLS},
			},
		}
		got := TargetsFromEntityProfile(p)
		// 1 web + 1 ssh + 3 mx + 1 ikev2 + 1 extra (deduped 587) = 7
		if len(got) != 7 {
			t.Fatalf("got %d targets, want 7: %+v", len(got), got)
		}
		if got[0].IP != "192.0.2.10" || got[0].FQDN != "" || got[0].Port != 8443 || got[0].SNI != "" {
			t.Errorf("web IP target = %+v", got[0])
		}
		if got[1].IP != "192.0.2.22" || got[1].Port != 2222 || got[1].Transport != model.TransportSSH {
			t.Errorf("ssh IP target = %+v", got[1])
		}
		if got[2].Port != 25 || got[2].StartTLS != "smtp" {
			t.Errorf("mx:25 target = %+v", got[2])
		}
		if got[3].Port != 465 || got[3].StartTLS != "" {
			t.Errorf("mx:465 target = %+v", got[3])
		}
		if got[4].Port != 587 || got[4].StartTLS != "smtp" {
			t.Errorf("mx:587 target = %+v", got[4])
		}
		if got[5].IP != "192.0.2.50" || got[5].Port != 4500 || got[5].Transport != model.TransportIKEv2 {
			t.Errorf("ikev2 target = %+v", got[5])
		}
		if got[6].IP != "192.0.2.99" || got[6].Port != 993 {
			t.Errorf("extra target = %+v", got[6])
		}
	})

	t.Run("expand_smtps_and_submission_schemes", func(t *testing.T) {
		tgts, err := ExpandTargets(context.Background(), []string{
			"smtps://127.0.0.1",
			"submission://127.0.0.1",
		}, nil, nil)
		if err != nil {
			t.Fatalf("ExpandTargets error = %v", err)
		}
		if len(tgts) != 2 {
			t.Fatalf("got %d targets, want 2", len(tgts))
		}
		if tgts[0].Port != 465 || tgts[0].Transport != model.TransportTLS || tgts[0].StartTLS != "" {
			t.Errorf("smtps:// target = %+v", tgts[0])
		}
		if tgts[1].Port != 587 || tgts[1].Transport != model.TransportTLS || tgts[1].StartTLS != "smtp" {
			t.Errorf("submission:// target = %+v", tgts[1])
		}
	})
}

type egressBlockedPort25Dialer struct {
	base transport.Dialer
}

func (d *egressBlockedPort25Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if _, portStr, err := net.SplitHostPort(address); err == nil && portStr == "25" {
		return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ENETUNREACH}
	}
	return d.base.DialContext(ctx, network, address)
}

func (d *egressBlockedPort25Dialer) DialUDP(ctx context.Context, address string) (net.PacketConn, net.Addr, error) {
	return d.base.DialUDP(ctx, address)
}

func (d *egressBlockedPort25Dialer) CloseConn(conn net.Conn, gentle bool) error {
	return d.base.CloseConn(conn, gentle)
}

func TestNonWebPerimeter_LoopbackToCycloneDX17(t *testing.T) {
	cert := generateTestLeafCert(t, "mail.loopback.test")
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	// 1. Loopback SSH mock listener
	var userAuthSeen atomic.Bool
	sshLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()
	go serveMockSSHLoopback(sshLn, &userAuthSeen)

	// 2. Loopback SMTP STARTTLS mock listener
	smtpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer smtpLn.Close()
	go serveMockSMTPSTARTTLSLoopback(smtpLn, tlsCfg)

	// 3. Loopback implicit SMTPS mock listener
	smtpsLn, err := tls.Listen("tcp4", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer smtpsLn.Close()
	go serveMockSMTPSLoopback(smtpsLn)

	// 4. Loopback IKEv2 UDP mock listener
	ikePC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ikePC.Close()
	go serveMockIKEv2Loopback(ikePC)

	sshAddr := sshLn.Addr().String()
	smtpAddr := smtpLn.Addr().String()
	smtpsAddr := smtpsLn.Addr().String()
	ikeAddr := ikePC.LocalAddr().String()

	profile := EntityProfile{
		Domain:     "loopback.test",
		SSHHosts:   []string{sshAddr},
		MXHosts:    []string{smtpAddr, smtpsAddr, "127.0.0.1:25"},
		IKEv2Hosts: []string{ikeAddr},
	}
	targets := TargetsFromEntityProfile(profile)
	// Fix up MX starttls for ephemeral loopback ports:
	// smtpAddr is SMTP STARTTLS, smtpsAddr is implicit SMTPS, 127.0.0.1:25 is blocked SMTP STARTTLS.
	for i := range targets {
		addr := net.JoinHostPort(targets[i].IP, strconv.Itoa(int(targets[i].Port)))
		if addr == smtpAddr {
			targets[i].StartTLS = "smtp"
			targets[i].Tags = map[string]string{"service_role": "smtp"}
		} else if addr == smtpsAddr {
			targets[i].StartTLS = ""
			targets[i].Tags = map[string]string{"service_role": "smtps"}
		}
	}

	baseDialer, err := transport.NewUltraFastDialer(transport.DialOptions{
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner, err := NewScanner(Config{
		Timeout:         2 * time.Second,
		Concurrency:     4,
		Offline:         true,
		SkipFingerprint: true,
		SkipClassical:   true,
		SkipVulns:       true,
		Dialer:          &egressBlockedPort25Dialer{base: baseDialer},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var results []model.ScanResult
	for res := range scanner.ScanAll(ctx, targets) {
		results = append(results, res)
	}
	if len(results) != 5 {
		t.Fatalf("got %d scan results, want 5", len(results))
	}
	if userAuthSeen.Load() {
		t.Fatal("SSH prober must never send SSH_MSG_USERAUTH_REQUEST")
	}

	byAddr := make(map[string]model.ScanResult, len(results))
	for _, r := range results {
		byAddr[net.JoinHostPort(r.Target.IP, strconv.Itoa(int(r.Target.Port)))] = r
	}

	if r := byAddr[sshAddr]; r.ProbeStatus != model.ProbeStatusOK || r.Transcript.SSH == nil || r.Transcript.SSH.NegotiatedKex != "mlkem768x25519-sha256" {
		t.Fatalf("unexpected SSH result: status=%q tx=%+v", r.ProbeStatus, r.Transcript.SSH)
	}
	if r := byAddr[smtpAddr]; r.ProbeStatus != model.ProbeStatusOK || r.Transcript.TLS == nil || !r.Transcript.TLS.StartTLSSucceeded {
		t.Fatalf("unexpected SMTP STARTTLS result: status=%q tx=%+v", r.ProbeStatus, r.Transcript.TLS)
	}
	if r := byAddr[smtpsAddr]; r.ProbeStatus != model.ProbeStatusOK || r.Transcript.TLS == nil || r.Transcript.TLS.NegotiatedVersion == "" {
		t.Fatalf("unexpected SMTPS result: status=%q tx=%+v", r.ProbeStatus, r.Transcript.TLS)
	}
	if r := byAddr[ikeAddr]; r.ProbeStatus != model.ProbeStatusOK || r.Transcript.IKEv2 == nil || len(r.Transcript.IKEv2.ADDKEMLKEMSupported) == 0 {
		t.Fatalf("unexpected IKEv2 result: status=%q tx=%+v", r.ProbeStatus, r.Transcript.IKEv2)
	}
	blocked := byAddr["127.0.0.1:25"]
	if blocked.ProbeStatus != model.ProbeStatusEgressBlocked {
		t.Fatalf("blocked port 25 ProbeStatus = %q, want %q", blocked.ProbeStatus, model.ProbeStatusEgressBlocked)
	}
	for _, f := range blocked.Findings {
		if f.RuleID == "TLS-STARTTLS-FAILED" {
			t.Fatalf("blocked port 25 must not emit TLS-STARTTLS-FAILED finding: %+v", f)
		}
	}

	opts := governance.CBOMOptions{
		ToolVersion: "test",
		TLP:         cdx.TLPClassificationClear,
	}
	var cbomBuf bytes.Buffer
	if err := governance.WriteCycloneDX17(&cbomBuf, opts, results...); err != nil {
		t.Fatalf("WriteCycloneDX17 error = %v", err)
	}
	if err := governance.ValidateCycloneDX17JSON(cbomBuf.Bytes()); err != nil {
		t.Fatalf("ValidateCycloneDX17JSON failed:\n%v", err)
	}

	bom := governance.BuildCycloneDX17(opts, results...)
	if bom.Components == nil {
		t.Fatal("expected non-nil BOM components")
	}

	var sawSSH, sawTLS, sawIKE, sawBlocked, sawCert, sawAlgo bool
	for _, c := range *bom.Components {
		if c.CryptoProperties == nil {
			continue
		}
		switch c.CryptoProperties.AssetType {
		case cdx.CryptoAssetTypeProtocol:
			if c.CryptoProperties.ProtocolProperties == nil {
				continue
			}
			switch c.CryptoProperties.ProtocolProperties.Type {
			case cdx.CryptoProtocolTypeSSH:
				sawSSH = true
			case cdx.CryptoProtocolTypeTLS:
				sawTLS = true
			case cdx.CryptoProtocolTypeIKE:
				sawIKE = true
			}
			if c.Properties != nil {
				var isBlocked, hasLegacy bool
				for _, p := range *c.Properties {
					if p.Name == "qaudit:probe:status" && p.Value == "egress_blocked" {
						isBlocked = true
					}
					if p.Name == "qaudit:transport:legacy_or_cleartext" {
						hasLegacy = true
					}
				}
				if isBlocked {
					sawBlocked = true
					if hasLegacy {
						t.Fatalf("egress_blocked component %s must not be flagged legacy_or_cleartext", c.BOMRef)
					}
				}
			}
		case cdx.CryptoAssetTypeCertificate:
			sawCert = true
		case cdx.CryptoAssetTypeAlgorithm:
			sawAlgo = true
		}
	}

	if !sawSSH || !sawTLS || !sawIKE || !sawBlocked || !sawCert || !sawAlgo {
		t.Fatalf("missing expected CBOM components: ssh=%v tls=%v ike=%v blocked=%v cert=%v algo=%v",
			sawSSH, sawTLS, sawIKE, sawBlocked, sawCert, sawAlgo)
	}
}

func generateTestLeafCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func serveMockSSHLoopback(ln net.Listener, userAuthSeen *atomic.Bool) {
	kexPayload := buildTestSSHKexInitPayload(
		"mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,kex-strict-s-v00@openssh.com",
		"ssh-ed25519",
		"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
		"hmac-sha2-256-etm@openssh.com",
		"none",
	)
	pkt := frameTestSSHPacket(kexPayload)

	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.9_test\r\n")
			br := bufio.NewReader(conn)
			_, _ = br.ReadString('\n')
			_, _ = conn.Write(pkt)
			// Read any remaining client packets to assert zero SSH_MSG_USERAUTH_REQUEST (50).
			var hdr [5]byte
			for {
				if _, err := io.ReadFull(br, hdr[:]); err != nil {
					return
				}
				l := binary.BigEndian.Uint32(hdr[0:4])
				if l < 2 || l > 35000 {
					return
				}
				body := make([]byte, l-1)
				if _, err := io.ReadFull(br, body); err != nil {
					return
				}
				if len(body) > 0 && body[0] == 50 {
					userAuthSeen.Store(true)
				}
			}
		}(c)
	}
}

func buildTestSSHKexInitPayload(kex, hostKey, enc, mac, comp string) []byte {
	var p []byte
	p = append(p, 20) // SSH_MSG_KEXINIT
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

func frameTestSSHPacket(payload []byte) []byte {
	const blockSize = 8
	padLen := blockSize - ((len(payload) + 5) % blockSize)
	if padLen < 4 {
		padLen += blockSize
	}
	pktLen := 1 + len(payload) + padLen
	out := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(out[0:4], uint32(pktLen))
	out[4] = byte(padLen)
	copy(out[5:], payload)
	return out
}

func serveMockSMTPSTARTTLSLoopback(ln net.Listener, tlsCfg *tls.Config) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = io.WriteString(conn, "220 mail.loopback.test ESMTP\r\n")
			br := bufio.NewReader(conn)
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				upper := strings.ToUpper(strings.TrimSpace(line))
				switch {
				case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
					_, _ = io.WriteString(conn, "250-mail.loopback.test\r\n250 STARTTLS\r\n")
				case upper == "STARTTLS":
					_, _ = io.WriteString(conn, "220 Ready to start TLS\r\n")
					tconn := tls.Server(conn, tlsCfg)
					_ = tconn.Handshake()
					_ = tconn.Close()
					return
				case upper == "QUIT":
					_, _ = io.WriteString(conn, "221 Bye\r\n")
					return
				default:
					_, _ = io.WriteString(conn, "250 OK\r\n")
				}
			}
		}(c)
	}
}

func serveMockSMTPSLoopback(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if tc, ok := conn.(*tls.Conn); ok {
				_ = tc.Handshake()
			}
		}(c)
	}
}

func serveMockIKEv2Loopback(pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil || n < 28 {
			return
		}
		// Ignore IKEv1 packets
		if buf[17] == 0x10 {
			continue
		}
		initSPI := buf[0:8]
		respSPI := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}

		txs := [][]byte{
			buildIKEv2TestTransform(1, 20, []byte{0x80, 0x0e, 0x01, 0x00}), // ENCR_AES_GCM_16 (256-bit)
			buildIKEv2TestTransform(2, 5, nil),                             // PRF_HMAC_SHA2_256
			buildIKEv2TestTransform(3, 12, nil),                            // AUTH_HMAC_SHA2_256_128
			buildIKEv2TestTransform(4, 19, nil),                            // DH19 (ECP-256)
			buildIKEv2TestTransform(6, 36, nil),                            // ADDKE1 ML-KEM-768
		}
		prop := buildIKEv2TestProposal(1, 1, txs)
		sa := make([]byte, 4+len(prop))
		sa[0] = 0 // next payload: None
		binary.BigEndian.PutUint16(sa[2:4], uint16(len(sa)))
		copy(sa[4:], prop)

		resp := make([]byte, 28+len(sa))
		copy(resp[0:8], initSPI)
		copy(resp[8:16], respSPI)
		resp[16] = 33   // SA payload
		resp[17] = 0x20 // IKEv2
		resp[18] = 34   // IKE_SA_INIT
		resp[19] = 0x20 // Response
		binary.BigEndian.PutUint32(resp[24:28], uint32(len(resp)))
		copy(resp[28:], sa)
		_, _ = pc.WriteTo(resp, addr)
	}
}

func buildIKEv2TestTransform(tType uint8, tID uint16, attr []byte) []byte {
	t := make([]byte, 8+len(attr))
	t[0] = 3 // more transforms (caller fixes last)
	binary.BigEndian.PutUint16(t[2:4], uint16(len(t)))
	t[4] = tType
	binary.BigEndian.PutUint16(t[6:8], tID)
	copy(t[8:], attr)
	return t
}

func buildIKEv2TestProposal(num, proto uint8, txs [][]byte) []byte {
	var body []byte
	for i, tx := range txs {
		cp := append([]byte(nil), tx...)
		if i == len(txs)-1 {
			cp[0] = 0 // last transform
		} else {
			cp[0] = 3
		}
		body = append(body, cp...)
	}
	prop := make([]byte, 8+len(body))
	prop[0] = 0 // last proposal
	binary.BigEndian.PutUint16(prop[2:4], uint16(len(prop)))
	prop[4] = num
	prop[5] = proto
	prop[6] = 0 // spi size
	prop[7] = byte(len(txs))
	copy(prop[8:], body)
	return prop
}
