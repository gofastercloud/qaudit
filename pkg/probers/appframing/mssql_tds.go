// Package appframing implements non-authenticating cryptographic framers for
// MSSQL TDS 7.x/8.0, Oracle TCPS, MongoDB, OpenVPN, NTS-KE, RadSec, SNMP TLSTM,
// DoQ/DoH, and SMB over QUIC.
package appframing

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

const (
	tdsPacketPrelogin uint8 = 0x12
	tdsPacketReply    uint8 = 0x04

	tdsEncryptOff    uint8 = 0x00
	tdsEncryptOn     uint8 = 0x01
	tdsEncryptNotSup uint8 = 0x02
	tdsEncryptReq    uint8 = 0x03
)

// TDSResult captures MSSQL TDS 8.0 / TDS 7.x PRELOGIN encryption capabilities.
type TDSResult struct {
	Mode              string // "TDS8.0-DirectTLS" | "TDS7.x-PRELOGIN"
	EncryptionFlag    uint8
	EncryptionAllowed bool
	CleartextPermitted bool
}

// ProbeTDS7Prelogin sends a non-authenticating TDS 7.x PRELOGIN packet and parses
// the server's ENCRYPTION option byte before wrapping or closing.
func ProbeTDS7Prelogin(conn net.Conn, timeout time.Duration) (*TDSResult, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	pkt := BuildTDS7PreloginPacket(tdsEncryptOn)
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	payload, pktType, err := ReadTDSPacket(conn)
	if err != nil {
		return nil, err
	}
	if pktType != tdsPacketReply {
		return nil, errors.New("tds: unexpected reply packet type")
	}

	encFlag := parseTDS7EncryptionOption(payload)
	return &TDSResult{
		Mode:               "TDS7.x-PRELOGIN",
		EncryptionFlag:     encFlag,
		EncryptionAllowed:  encFlag == tdsEncryptOn || encFlag == tdsEncryptReq,
		CleartextPermitted: encFlag == tdsEncryptOff || encFlag == tdsEncryptNotSup,
	}, nil
}

// BuildTDS7PreloginPacket constructs an 8-byte TDS header + minimal PRELOGIN payload
// with VERSION (0x00) and ENCRYPTION (0x01) options.
func BuildTDS7PreloginPacket(encReq uint8) []byte {
	// Option tokens: [type(1), offset(2), len(2)] x 2 + 0xFF terminator (11 bytes)
	// Data: 6 bytes version + 1 byte encryption
	hdrLen := 8
	optLen := 11
	body := make([]byte, optLen+7)
	// VERSION: off=11, len=6
	body[0] = 0x00
	binary.BigEndian.PutUint16(body[1:3], uint16(optLen))
	binary.BigEndian.PutUint16(body[3:5], 6)
	// ENCRYPTION: off=17, len=1
	body[5] = 0x01
	binary.BigEndian.PutUint16(body[6:8], uint16(optLen+6))
	binary.BigEndian.PutUint16(body[8:10], 1)
	body[10] = 0xFF
	body[optLen+6] = encReq

	pkt := make([]byte, hdrLen+len(body))
	pkt[0] = tdsPacketPrelogin
	pkt[1] = 0x01 // EOM
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[6] = 0x01 // PacketID
	copy(pkt[hdrLen:], body)
	return pkt
}

// ReadTDSPacket reads one bounded TDS packet (<= 64 KiB).
func ReadTDSPacket(r io.Reader) ([]byte, uint8, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, 0, err
	}
	total := int(binary.BigEndian.Uint16(hdr[2:4]))
	if total < 8 || total > 65536 {
		return nil, hdr[0], errors.New("tds: invalid packet length")
	}
	payload := make([]byte, total-8)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, hdr[0], err
	}
	return payload, hdr[0], nil
}

func parseTDS7EncryptionOption(payload []byte) uint8 {
	off := 0
	for off+5 <= len(payload) {
		tok := payload[off]
		if tok == 0xFF {
			break
		}
		valOff := int(binary.BigEndian.Uint16(payload[off+1 : off+3]))
		valLen := int(binary.BigEndian.Uint16(payload[off+3 : off+5]))
		if tok == 0x01 && valLen >= 1 && valOff < len(payload) {
			return payload[valOff]
		}
		off += 5
	}
	return tdsEncryptNotSup
}

// TDS7TLSConn wraps a net.Conn to encapsulate outbound/inbound TLS handshake bytes
// inside TDS 7.x PRELOGIN (0x12) packets cleanly (used by FuzzTDS7PreloginTLSStream).
type TDS7TLSConn struct {
	net.Conn
	readBuf bytes.Buffer
}

// NewTDS7TLSConn wraps conn for TDS 7.x encapsulated TLS negotiation.
func NewTDS7TLSConn(conn net.Conn) *TDS7TLSConn {
	return &TDS7TLSConn{Conn: conn}
}

func (c *TDS7TLSConn) Read(p []byte) (int, error) {
	if c.readBuf.Len() == 0 {
		payload, _, err := ReadTDSPacket(c.Conn)
		if err != nil {
			return 0, err
		}
		c.readBuf.Write(payload)
	}
	return c.readBuf.Read(p)
}

func (c *TDS7TLSConn) Write(p []byte) (int, error) {
	if len(p) > 32768 {
		p = p[:32768]
	}
	pkt := make([]byte, 8+len(p))
	pkt[0] = tdsPacketPrelogin
	pkt[1] = 0x01
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[6] = 0x01
	copy(pkt[8:], p)
	if _, err := c.Conn.Write(pkt); err != nil {
		return 0, err
	}
	return len(p), nil
}
