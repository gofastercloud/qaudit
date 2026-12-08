package sshraw

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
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
