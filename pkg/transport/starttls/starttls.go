// Package starttls implements opportunistic non-authenticating STARTTLS
// protocol upgraders for SMTP, IMAP, POP3, FTP, LDAP, XMPP, PostgreSQL, MySQL, and RDP.
package starttls

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// SupportedProtocols lists the 9 supported STARTTLS protocol identifiers.
var SupportedProtocols = []string{
	"smtp", "imap", "pop3", "ftp", "ldap", "xmpp", "postgres", "mysql", "rdp",
}

// DefaultPort returns the canonical port for a STARTTLS protocol name.
func DefaultPort(proto string) uint16 {
	switch strings.ToLower(proto) {
	case "smtp":
		return 25
	case "imap":
		return 143
	case "pop3":
		return 110
	case "ftp":
		return 21
	case "ldap":
		return 389
	case "xmpp":
		return 5222
	case "postgres":
		return 5432
	case "mysql":
		return 3306
	case "rdp":
		return 3389
	default:
		return 0
	}
}

// InferProtocol maps common ports to STARTTLS protocol names, if applicable.
func InferProtocol(port uint16) string {
	switch port {
	case 25, 587:
		return "smtp"
	case 143:
		return "imap"
	case 110:
		return "pop3"
	case 21:
		return "ftp"
	case 389:
		return "ldap"
	case 5222:
		return "xmpp"
	case 5432:
		return "postgres"
	case 3306:
		return "mysql"
	case 3389:
		return "rdp"
	default:
		return ""
	}
}

// Upgrade negotiates a plaintext-to-TLS transition on conn without authenticating.
// Any buffered bytes from the underlying stream are returned via a wrapped Conn if needed.
func Upgrade(conn net.Conn, proto, serverName string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	switch strings.ToLower(proto) {
	case "smtp":
		return upgradeSMTP(conn)
	case "imap":
		return upgradeIMAP(conn)
	case "pop3":
		return upgradePOP3(conn)
	case "ftp":
		return upgradeFTP(conn)
	case "ldap":
		return upgradeLDAP(conn)
	case "xmpp":
		return upgradeXMPP(conn, serverName)
	case "postgres":
		return upgradePostgres(conn)
	case "mysql":
		return upgradeMySQL(conn)
	case "rdp":
		return upgradeRDP(conn)
	default:
		return nil, fmt.Errorf("unsupported starttls protocol %q", proto)
	}
}

func upgradeSMTP(conn net.Conn) (net.Conn, error) {
	br := bufio.NewReader(conn)
	if _, err := readSMTPReply(br, "220"); err != nil {
		return nil, fmt.Errorf("smtp banner: %w", err)
	}
	if _, err := io.WriteString(conn, "EHLO qaudit.local\r\n"); err != nil {
		return nil, err
	}
	if _, err := readSMTPReply(br, "250"); err != nil {
		return nil, fmt.Errorf("smtp ehlo: %w", err)
	}
	if _, err := io.WriteString(conn, "STARTTLS\r\n"); err != nil {
		return nil, err
	}
	if _, err := readSMTPReply(br, "220"); err != nil {
		return nil, fmt.Errorf("smtp starttls: %w", err)
	}
	return wrapBufferedConn(conn, br), nil
}

func readSMTPReply(br *bufio.Reader, wantCode string) (string, error) {
	var full strings.Builder
	for i := 0; i < 64; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", err
		}
		full.WriteString(line)
		if len(line) >= 4 && line[3] == ' ' {
			if !strings.HasPrefix(line, wantCode) {
				return "", fmt.Errorf("unexpected SMTP reply: %s", strings.TrimSpace(line))
			}
			return full.String(), nil
		}
	}
	return "", fmt.Errorf("smtp multiline reply exceeded limit")
}

func upgradeIMAP(conn net.Conn) (net.Conn, error) {
	br := bufio.NewReader(conn)
	greeting, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("imap greeting: %w", err)
	}
	if !strings.HasPrefix(greeting, "* OK") && !strings.HasPrefix(greeting, "* PREAUTH") {
		return nil, fmt.Errorf("unexpected imap greeting: %s", strings.TrimSpace(greeting))
	}
	if _, err := io.WriteString(conn, "a001 STARTTLS\r\n"); err != nil {
		return nil, err
	}
	for i := 0; i < 16; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("imap starttls reply: %w", err)
		}
		if strings.HasPrefix(line, "a001 OK") {
			return wrapBufferedConn(conn, br), nil
		}
		if strings.HasPrefix(line, "a001 NO") || strings.HasPrefix(line, "a001 BAD") {
			return nil, fmt.Errorf("imap starttls rejected: %s", strings.TrimSpace(line))
		}
	}
	return nil, fmt.Errorf("imap starttls timeout")
}

func upgradePOP3(conn net.Conn) (net.Conn, error) {
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("pop3 greeting: %w", err)
	}
	if !strings.HasPrefix(line, "+OK") {
		return nil, fmt.Errorf("unexpected pop3 greeting: %s", strings.TrimSpace(line))
	}
	if _, err := io.WriteString(conn, "STLS\r\n"); err != nil {
		return nil, err
	}
	reply, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("pop3 stls reply: %w", err)
	}
	if !strings.HasPrefix(reply, "+OK") {
		return nil, fmt.Errorf("pop3 stls rejected: %s", strings.TrimSpace(reply))
	}
	return wrapBufferedConn(conn, br), nil
}

func upgradeFTP(conn net.Conn) (net.Conn, error) {
	br := bufio.NewReader(conn)
	if _, err := readSMTPReply(br, "220"); err != nil {
		return nil, fmt.Errorf("ftp banner: %w", err)
	}
	if _, err := io.WriteString(conn, "AUTH TLS\r\n"); err != nil {
		return nil, err
	}
	if _, err := readSMTPReply(br, "234"); err != nil {
		return nil, fmt.Errorf("ftp auth tls: %w", err)
	}
	return wrapBufferedConn(conn, br), nil
}

// upgradeLDAP sends an RFC 4511 ExtendedRequest for StartTLS OID 1.3.6.1.4.1.1466.20037.
func upgradeLDAP(conn net.Conn) (net.Conn, error) {
	// LDAPMessage { messageID 1, extendedReq [APPLICATION 23] { requestName [0] "1.3.6.1.4.1.1466.20037" } }
	oid := []byte("1.3.6.1.4.1.1466.20037")
	req := make([]byte, 0, 16+len(oid))
	// Inner [0] IMPLICIT LDAPOID: tag 0x80, len
	inner := append([]byte{0x80, byte(len(oid))}, oid...)
	// APPLICATION 23 CONSTRUCTED: tag 0x77
	extReq := append([]byte{0x77, byte(len(inner))}, inner...)
	// messageID INTEGER 1: 0x02 0x01 0x01
	body := append([]byte{0x02, 0x01, 0x01}, extReq...)
	// SEQUENCE: 0x30
	req = append(req, 0x30, byte(len(body)))
	req = append(req, body...)

	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("ldap starttls write: %w", err)
	}

	br := bufio.NewReader(conn)
	tag, err := br.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("ldap starttls read tag: %w", err)
	}
	if tag != 0x30 {
		return nil, fmt.Errorf("ldap starttls unexpected tag 0x%02x", tag)
	}
	lenByte, err := br.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("ldap starttls read len: %w", err)
	}
	var msgLen int
	if lenByte&0x80 == 0 {
		msgLen = int(lenByte)
	} else {
		nBytes := int(lenByte & 0x7f)
		if nBytes == 0 || nBytes > 2 {
			return nil, fmt.Errorf("ldap starttls invalid BER length octets %d", nBytes)
		}
		var lb [2]byte
		if _, err := io.ReadFull(br, lb[:nBytes]); err != nil {
			return nil, fmt.Errorf("ldap starttls read long len: %w", err)
		}
		for i := 0; i < nBytes; i++ {
			msgLen = (msgLen << 8) | int(lb[i])
		}
	}
	if msgLen <= 0 || msgLen > 4096 {
		return nil, fmt.Errorf("ldap starttls invalid message length %d", msgLen)
	}
	resp := make([]byte, msgLen)
	if _, err := io.ReadFull(br, resp); err != nil {
		return nil, fmt.Errorf("ldap starttls read body: %w", err)
	}
	// Check for ExtendedResponse tag 0x78 and resultCode ENUMERATED 0 (0x0a 0x01 0x00).
	if !bytes.Contains(resp, []byte{0x78}) || !bytes.Contains(resp, []byte{0x0a, 0x01, 0x00}) {
		return nil, fmt.Errorf("ldap starttls rejected")
	}
	return wrapBufferedConn(conn, br), nil
}

func upgradeXMPP(conn net.Conn, serverName string) (net.Conn, error) {
	if serverName == "" {
		serverName = "localhost"
	}
	openStream := fmt.Sprintf("<?xml version='1.0'?><stream:stream to='%s' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>", serverName)
	if _, err := io.WriteString(conn, openStream); err != nil {
		return nil, fmt.Errorf("xmpp stream open: %w", err)
	}

	br := bufio.NewReader(conn)
	var acc strings.Builder
	for i := 0; i < 4096; i++ {
		b, err := br.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("xmpp features read: %w", err)
		}
		acc.WriteByte(b)
		if b == '>' && strings.Contains(acc.String(), "</stream:features>") {
			break
		}
	}

	if _, err := io.WriteString(conn, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"); err != nil {
		return nil, fmt.Errorf("xmpp starttls write: %w", err)
	}

	acc.Reset()
	for i := 0; i < 1024; i++ {
		b, err := br.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("xmpp proceed read: %w", err)
		}
		acc.WriteByte(b)
		if b == '>' {
			s := acc.String()
			if strings.Contains(s, "<proceed") {
				return wrapBufferedConn(conn, br), nil
			}
			if strings.Contains(s, "<failure") {
				return nil, fmt.Errorf("xmpp starttls failure: %s", s)
			}
		}
	}
	return nil, fmt.Errorf("xmpp starttls missing proceed")
}

func upgradePostgres(conn net.Conn) (net.Conn, error) {
	// SSLRequest: Int32(8), Int32(80877103) = 0x04d2162f
	sslReq := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
	if _, err := conn.Write(sslReq); err != nil {
		return nil, fmt.Errorf("postgres sslrequest: %w", err)
	}
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return nil, fmt.Errorf("postgres sslreply: %w", err)
	}
	if reply[0] != 'S' {
		return nil, fmt.Errorf("postgres SSL refused (%q)", reply[0])
	}
	return conn, nil
}

func upgradeMySQL(conn net.Conn) (net.Conn, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, fmt.Errorf("mysql greeting header: %w", err)
	}
	pktLen := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if pktLen <= 0 || pktLen > 16384 {
		return nil, fmt.Errorf("mysql invalid greeting length %d", pktLen)
	}
	payload := make([]byte, pktLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, fmt.Errorf("mysql greeting payload: %w", err)
	}

	// Send 32-byte SSLRequest packet (sequence id 1):
	// client capabilities: CLIENT_LONG_PASSWORD|CLIENT_PROTOCOL_41|CLIENT_SSL (0x00000800)|CLIENT_SECURE_CONNECTION
	var sslPkt [36]byte
	sslPkt[0] = 32 // payload len
	sslPkt[3] = 1  // seq id
	caps := uint32(0x00000001 | 0x00000200 | 0x00000800 | 0x00008000)
	binary.LittleEndian.PutUint32(sslPkt[4:8], caps)
	binary.LittleEndian.PutUint32(sslPkt[8:12], 16777216) // max packet size
	sslPkt[12] = 45                                       // utf8mb4
	if _, err := conn.Write(sslPkt[:]); err != nil {
		return nil, fmt.Errorf("mysql sslrequest write: %w", err)
	}
	return conn, nil
}

func upgradeRDP(conn net.Conn) (net.Conn, error) {
	// TPKT (4B) + X.224 Connection Request (7B) + RDP Negotiation Request (8B, PROTOCOL_SSL=0x00000001)
	rdpReq := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT v3, len=19
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR
		0x01, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, // RDP_NEG_REQ: PROTOCOL_SSL
	}
	if _, err := conn.Write(rdpReq); err != nil {
		return nil, fmt.Errorf("rdp neg req: %w", err)
	}
	var tpkt [4]byte
	if _, err := io.ReadFull(conn, tpkt[:]); err != nil {
		return nil, fmt.Errorf("rdp neg resp tpkt: %w", err)
	}
	totalLen := int(binary.BigEndian.Uint16(tpkt[2:4]))
	if totalLen < 11 || totalLen > 1024 {
		return nil, fmt.Errorf("rdp invalid response length %d", totalLen)
	}
	body := make([]byte, totalLen-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, fmt.Errorf("rdp neg resp body: %w", err)
	}
	// X.224 Connection Confirm = 0xD0 at body[1], RDP_NEG_RSP type = 0x02 at body[7]
	if len(body) < 15 || body[1] != 0xd0 || body[7] != 0x02 {
		return nil, fmt.Errorf("rdp TLS negotiation rejected")
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func wrapBufferedConn(conn net.Conn, br *bufio.Reader) net.Conn {
	if br.Buffered() == 0 {
		return conn
	}
	return &bufferedConn{Conn: conn, r: br}
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *bufferedConn) Unwrap() net.Conn {
	return b.Conn
}
