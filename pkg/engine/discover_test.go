package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
)

func TestDefaultDiscoverPortsExcludesWireGuard(t *testing.T) {
	if len(DefaultDiscoverPorts) == 0 {
		t.Fatal("DefaultDiscoverPorts must not be empty")
	}
	foundLDAP := false
	for _, p := range DefaultDiscoverPorts {
		if p.Port == 51820 {
			t.Fatalf("DefaultDiscoverPorts must NEVER include WireGuard UDP/51820: %+v", p)
		}
		if p.Port == 389 && p.Transport == model.TransportTLS && p.StartTLS == "ldap" && p.Hint == "ldap" {
			foundLDAP = true
		}
	}
	if !foundLDAP {
		t.Fatal("DefaultDiscoverPorts must include TCP/389 LDAP StartTLS")
	}
}

func TestDiscoverServicesMockTCPAndUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Mock SSH server
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()
	go func() {
		for {
			c, err := sshLn.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			_ = c.Close()
		}
	}()

	// 2. Mock SMTP server
	smtpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer smtpLn.Close()
	go func() {
		for {
			c, err := smtpLn.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("220 mail.example.test ESMTP Postfix\r\n"))
			_ = c.Close()
		}
	}()

	// 3. Mock HTTPS Cisco AnyConnect SSL-VPN server
	tlsCert := mustSelfSignedCert(t)
	vpnLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer vpnLn.Close()
	go func() {
		for {
			c, err := vpnLn.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 512)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte("HTTP/1.1 302 Found\r\nLocation: /+CSCOE+/logon.html\r\nX-Aggregate-Auth: 1\r\nContent-Length: 0\r\n\r\n"))
			_ = c.Close()
		}
	}()

	// 4. Closed port
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint16(closedLn.Addr().(*net.TCPAddr).Port)
	_ = closedLn.Close()

	// 5. Mock UDP IKEv2 server
	ikePC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ikePC.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := ikePC.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 28 {
				continue
			}
			// Build minimal valid IKEv2 IKE_SA_INIT response (28-byte header, next payload = 0).
			resp := make([]byte, 28)
			copy(resp[0:8], buf[0:8])                        // Initiator SPI
			copy(resp[8:16], []byte{1, 2, 3, 4, 5, 6, 7, 8}) // Responder SPI
			resp[16] = 0                                     // NextPayload: None
			resp[17] = 0x20                                  // IKEv2 2.0
			resp[18] = 34                                    // IKE_SA_INIT
			resp[19] = 0x20                                  // Response flag
			binary.BigEndian.PutUint32(resp[24:28], 28)      // Length
			_, _ = ikePC.WriteTo(resp, raddr)
		}
	}()

	// 6. Mock UDP DTLS server
	dtlsPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dtlsPC.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := dtlsPC.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 13 {
				continue
			}
			// Minimal DTLS 1.2 Handshake record header (type=22, version=0xfe 0xfd).
			resp := make([]byte, 16)
			resp[0] = 22
			resp[1] = 0xfe
			resp[2] = 0xfd
			_, _ = dtlsPC.WriteTo(resp, raddr)
		}
	}()

	// 6b. Mock TCP LDAP StartTLS server
	ldapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ldapLn.Close()
	go func() {
		for {
			c, err := ldapLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	sshPort := uint16(sshLn.Addr().(*net.TCPAddr).Port)
	smtpPort := uint16(smtpLn.Addr().(*net.TCPAddr).Port)
	ldapPort := uint16(ldapLn.Addr().(*net.TCPAddr).Port)
	vpnPort := uint16(vpnLn.Addr().(*net.TCPAddr).Port)
	ikePort := uint16(ikePC.LocalAddr().(*net.UDPAddr).Port)
	dtlsPort := uint16(dtlsPC.LocalAddr().(*net.UDPAddr).Port)

	targets, err := DiscoverServices(ctx, nil, "vpn.example.test", DiscoverOptions{
		Timeout:  500 * time.Millisecond,
		Gentle:   true,
		PinnedIP: "127.0.0.1",
		Ports: []DiscoverPort{
			{Port: vpnPort, Transport: model.TransportTLS},
			{Port: closedPort, Transport: model.TransportTLS},
			{Port: smtpPort, Transport: model.TransportTLS, StartTLS: "smtp"},
			{Port: ldapPort, Transport: model.TransportTLS, StartTLS: "ldap", Hint: "ldap"},
			{Port: sshPort, Transport: model.TransportSSH},
			{Port: ikePort, Transport: model.TransportIKEv2},
			{Port: dtlsPort, Transport: model.TransportDTLS},
		},
	})
	if err != nil {
		t.Fatalf("DiscoverServices failed: %v", err)
	}
	if len(targets) != 6 {
		t.Fatalf("expected 6 discovered targets, got %d: %+v", len(targets), targets)
	}

	byPort := make(map[uint16]model.Target, len(targets))
	for i, tgt := range targets {
		if tgt.IP != "127.0.0.1" || tgt.FQDN != "vpn.example.test" {
			t.Fatalf("unexpected IP/FQDN on target %d: %+v", i, tgt)
		}
		if i > 0 && targets[i-1].Port > tgt.Port {
			t.Fatalf("targets not sorted by port asc: %+v", targets)
		}
		byPort[tgt.Port] = tgt
	}

	if byPort[sshPort].Transport != model.TransportSSH || byPort[sshPort].Tags["discovered_hint"] != "ssh" {
		t.Fatalf("unexpected SSH target: %+v", byPort[sshPort])
	}
	if byPort[smtpPort].StartTLS != "smtp" || byPort[smtpPort].Tags["discovered_hint"] != "smtp" {
		t.Fatalf("unexpected SMTP target: %+v", byPort[smtpPort])
	}
	if byPort[ldapPort].Transport != model.TransportTLS || byPort[ldapPort].StartTLS != "ldap" || byPort[ldapPort].Tags["discovered_hint"] != "ldap" {
		t.Fatalf("unexpected LDAP target: %+v", byPort[ldapPort])
	}
	if byPort[vpnPort].Tags["discovered_hint"] != "vpn-ssl:Cisco AnyConnect" {
		t.Fatalf("unexpected SSL-VPN target: %+v", byPort[vpnPort])
	}
	if byPort[ikePort].Transport != model.TransportIKEv2 || byPort[ikePort].Tags["discovered_hint"] != "vpn-ikev2" {
		t.Fatalf("unexpected IKEv2 target: %+v", byPort[ikePort])
	}
	if byPort[dtlsPort].Transport != model.TransportDTLS || byPort[dtlsPort].Tags["discovered_hint"] != "vpn-ssl:dtls" {
		t.Fatalf("unexpected DTLS target: %+v", byPort[dtlsPort])
	}
}

func mustSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vpn.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"vpn.example.test"},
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
