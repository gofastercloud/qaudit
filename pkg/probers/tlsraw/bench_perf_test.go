package tlsraw

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

type sliceConn struct {
	r *bytes.Reader
}

func (c *sliceConn) Read(b []byte) (int, error)         { return c.r.Read(b) }
func (c *sliceConn) Write(b []byte) (int, error)        { return len(b), nil }
func (c *sliceConn) Close() error                       { return nil }
func (c *sliceConn) LocalAddr() net.Addr                { return nil }
func (c *sliceConn) RemoteAddr() net.Addr               { return nil }
func (c *sliceConn) SetDeadline(t time.Time) error      { return nil }
func (c *sliceConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *sliceConn) SetWriteDeadline(t time.Time) error { return nil }

func buildSampleServerHelloRecord() []byte {
	// ServerHello body: version(2) + random(32) + sidLen(1) + cipher(2) + comp(1) + extLen(2) + exts
	var exts []byte
	// supported_versions (0x002b): 0x0304
	exts = binary.BigEndian.AppendUint16(exts, ExtSupportedVersions)
	exts = binary.BigEndian.AppendUint16(exts, 2)
	exts = binary.BigEndian.AppendUint16(exts, VersionTLS13)
	// key_share (0x0033): X25519 (32 bytes)
	exts = binary.BigEndian.AppendUint16(exts, ExtKeyShare)
	exts = binary.BigEndian.AppendUint16(exts, 36)
	exts = binary.BigEndian.AppendUint16(exts, GroupX25519)
	exts = binary.BigEndian.AppendUint16(exts, 32)
	exts = append(exts, make([]byte, 32)...)

	body := make([]byte, 0, 40+len(exts))
	body = binary.BigEndian.AppendUint16(body, VersionTLS12)
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // sidLen
	body = binary.BigEndian.AppendUint16(body, 0x1302)
	body = append(body, 0) // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	rec := make([]byte, 0, 5+4+len(body))
	rec = append(rec, RecordHandshake, 0x03, 0x03)
	rec = binary.BigEndian.AppendUint16(rec, uint16(4+len(body)))
	rec = append(rec, HandshakeServerHello, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	rec = append(rec, body...)
	return rec
}

func BenchmarkReadServerHandshake(b *testing.B) {
	rec := buildSampleServerHelloRecord()
	var c sliceConn
	r := bytes.NewReader(rec)
	c.r = r
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		r.Reset(rec)
		resp, err := ReadServerHandshake(&c, time.Time{})
		if err != nil || resp.CipherSuite != 0x1302 {
			b.Fatalf("unexpected result: resp=%+v err=%v", resp, err)
		}
	}
}

func BenchmarkParseServerHelloBody(b *testing.B) {
	rec := buildSampleServerHelloRecord()
	body := rec[9:]
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		var resp ServerResponse
		if err := ParseServerHelloBody(body, &resp); err != nil {
			b.Fatal(err)
		}
	}
}
