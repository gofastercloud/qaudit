package appframing

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"
)

// MongoDBProbeResult captures unauthenticated MongoDB OP_MSG `hello` plaintext exposure.
type MongoDBProbeResult struct {
	PlaintextHelloResponded bool
	TLSAvailable            bool
	BannerInfo              string
}

// ProbeMongoDBPlaintextHello sends an unauthenticated OP_MSG {hello: 1, $db: "admin"}
// to detect plaintext MongoDB listeners before/alongside TLS probing.
func ProbeMongoDBPlaintextHello(conn net.Conn, timeout time.Duration) (*MongoDBProbeResult, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	// Minimal BSON doc: { hello: 1, $db: "admin" }
	bsonDoc := buildMinimalMongoHelloBSON()
	// MsgHeader (16B) + flagBits (4B) + sectionKind 0 (1B) + BSON
	total := 16 + 4 + 1 + len(bsonDoc)
	pkt := make([]byte, total)
	binary.LittleEndian.PutUint32(pkt[0:4], uint32(total))
	binary.LittleEndian.PutUint32(pkt[4:8], 1)     // requestID
	binary.LittleEndian.PutUint32(pkt[12:16], 2013) // OP_MSG
	pkt[20] = 0                                     // section kind 0
	copy(pkt[21:], bsonDoc)

	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	var hdr [16]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return &MongoDBProbeResult{PlaintextHelloResponded: false}, nil
	}
	respLen := int(binary.LittleEndian.Uint32(hdr[0:4]))
	if respLen < 21 || respLen > 65536 {
		return &MongoDBProbeResult{PlaintextHelloResponded: false}, nil
	}
	body := make([]byte, respLen-16)
	if _, err := io.ReadFull(conn, body); err != nil {
		return &MongoDBProbeResult{PlaintextHelloResponded: false}, nil
	}
	s := string(body)
	return &MongoDBProbeResult{
		PlaintextHelloResponded: strings.Contains(s, "ismaster") || strings.Contains(s, "isWritablePrimary") || strings.Contains(s, "ok"),
		BannerInfo:              "mongodb-op-msg",
	}, nil
}

func buildMinimalMongoHelloBSON() []byte {
	var body []byte
	// int32 "hello" = 1 (type 0x10)
	body = append(body, 0x10)
	body = append(body, "hello\x00"...)
	body = binary.LittleEndian.AppendUint32(body, 1)
	// utf8 "$db" = "admin" (type 0x02)
	body = append(body, 0x02)
	body = append(body, "$db\x00"...)
	body = binary.LittleEndian.AppendUint32(body, 6)
	body = append(body, "admin\x00"...)
	body = append(body, 0x00) // document terminator

	doc := make([]byte, 4+len(body))
	binary.LittleEndian.PutUint32(doc[0:4], uint32(len(doc)))
	copy(doc[4:], body)
	return doc
}
