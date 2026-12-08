package starttls

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func testUpgrader(t *testing.T, proto string, serverFn func(net.Conn)) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		serverFn(c)
		done <- nil
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	upgraded, err := Upgrade(conn, proto, "mail.example.com", 2*time.Second)
	if err != nil {
		t.Fatalf("%s Upgrade failed: %v", proto, err)
	}

	var marker [4]byte
	if _, err := io.ReadFull(upgraded, marker[:]); err != nil {
		t.Fatalf("%s post-upgrade read failed: %v", proto, err)
	}
	if string(marker[:]) != "TLS!" {
		t.Fatalf("%s unexpected post-upgrade bytes: %q", proto, string(marker[:]))
	}
	<-done
}

func TestAllNineSTARTTLSUpgraders(t *testing.T) {
	if len(SupportedProtocols) != 9 {
		t.Fatalf("expected 9 STARTTLS protocols, got %d", len(SupportedProtocols))
	}

	testUpgrader(t, "smtp", func(c net.Conn) {
		br := bufio.NewReader(c)
		_, _ = io.WriteString(c, "220 smtp.example.com ESMTP\r\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(c, "250-smtp.example.com\r\n250 STARTTLS\r\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(c, "220 Ready to start TLS\r\n")
		_, _ = io.WriteString(c, "TLS!")
	})

	testUpgrader(t, "imap", func(c net.Conn) {
		br := bufio.NewReader(c)
		_, _ = io.WriteString(c, "* OK IMAP4rev1 ready\r\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(c, "a001 OK Begin TLS negotiation now\r\n")
		_, _ = io.WriteString(c, "TLS!")
	})

	testUpgrader(t, "pop3", func(c net.Conn) {
		br := bufio.NewReader(c)
		_, _ = io.WriteString(c, "+OK POP3 server ready\r\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(c, "+OK Begin TLS negotiation\r\n")
		_, _ = io.WriteString(c, "TLS!")
	})

	testUpgrader(t, "ftp", func(c net.Conn) {
		br := bufio.NewReader(c)
		_, _ = io.WriteString(c, "220 FTP server ready\r\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(c, "234 AUTH TLS OK\r\n")
		_, _ = io.WriteString(c, "TLS!")
	})

	testUpgrader(t, "ldap", func(c net.Conn) {
		buf := make([]byte, 256)
		_, _ = c.Read(buf)
		// LDAPMessage { msgID 1, extendedResp [APPLICATION 24] { resultCode 0 } }
		resp := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
		_, _ = c.Write(resp)
		_, _ = io.WriteString(c, "TLS!")
	})

	testUpgrader(t, "xmpp", func(c net.Conn) {
		buf := make([]byte, 1024)
		_, _ = c.Read(buf)
		_, _ = io.WriteString(c, "<stream:stream><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>")
		n, _ := c.Read(buf)
		if strings.Contains(string(buf[:n]), "starttls") {
			_, _ = io.WriteString(c, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
			_, _ = io.WriteString(c, "TLS!")
		}
	})

	testUpgrader(t, "postgres", func(c net.Conn) {
		var req [8]byte
		_, _ = io.ReadFull(c, req[:])
		_, _ = io.WriteString(c, "S")
		_, _ = io.WriteString(c, "TLS!")
	})

	testUpgrader(t, "mysql", func(c net.Conn) {
		// Minimal MySQL greeting packet
		pkt := make([]byte, 16)
		pkt[0] = 12
		pkt[4] = 10
		_, _ = c.Write(pkt)
		var sslReq [36]byte
		_, _ = io.ReadFull(c, sslReq[:])
		_, _ = io.WriteString(c, "TLS!")
	})

	testUpgrader(t, "rdp", func(c net.Conn) {
		var req [19]byte
		_, _ = io.ReadFull(c, req[:])
		resp := []byte{
			0x03, 0x00, 0x00, 0x13,
			0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
			0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00,
		}
		_, _ = c.Write(resp)
		_, _ = io.WriteString(c, "TLS!")
	})

	if DefaultPort("postgres") != 5432 || InferProtocol(587) != "smtp" {
		t.Fatalf("unexpected port mapping")
	}
	_ = binary.BigEndian
}
