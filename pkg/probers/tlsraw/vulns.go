package tlsraw

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/gofastercloud/qaudit/pkg/iobuf"
)

// VulnProbeResults summarises non-exploitative wire-level vulnerability checks
// and weak-configuration signals for downstream finding and CBOM wiring.
type VulnProbeResults struct {
	HeartbleedVulnerable    bool     `json:"heartbleed_vulnerable,omitempty"`
	CCSInjectionVulnerable  bool     `json:"ccs_injection_vulnerable,omitempty"`
	ROBOTVulnerable         bool     `json:"robot_vulnerable,omitempty"`
	TicketbleedVulnerable   bool     `json:"ticketbleed_vulnerable,omitempty"`
	CRIMEVulnerable         bool     `json:"crime_vulnerable,omitempty"`
	LUCKY13Vulnerable       bool     `json:"lucky13_vulnerable,omitempty"`
	EMSSupported            bool     `json:"ems_supported,omitempty"`
	EncryptThenMACSupported bool     `json:"encrypt_then_mac_supported,omitempty"`
	FFDHEMaxBits            int      `json:"ffdhe_max_bits,omitempty"`
	DHEatVulnerable         bool     `json:"dheat_vulnerable,omitempty"`
	Sweet32Supported        bool     `json:"sweet32_supported,omitempty"`
	RC4Supported            bool     `json:"rc4_supported,omitempty"`
	NULLSupported           bool     `json:"null_supported,omitempty"`
	ANONSupported           bool     `json:"anon_supported,omitempty"`
	EXPORTSupported         bool     `json:"export_supported,omitempty"`
	POODLESupported         bool     `json:"poodle_supported,omitempty"`
	DROWNSupported          bool     `json:"drown_supported,omitempty"`
	RuleIDs                 []string `json:"rule_ids,omitempty"`
}

// ProbeHeartbleed performs a bounded, non-exploitative pre-auth Heartbleed
// (CVE-2014-0160) check. It inspects ONLY the response record type (0x18) and
// whether the returned payload length exceeds the sent Heartbeat payload.
// All response bytes are discarded and the pooled slab is zeroed immediately;
// 0 bytes of leaked memory are retained or logged.
func (p *Prober) ProbeHeartbleed(ctx context.Context, addr, startTLSProto, sni string) (bool, error) {
	conn, _, err := p.dialWithStartTLS(ctx, addr, startTLSProto, sni)
	if err != nil {
		return false, err
	}
	defer func() { _ = p.dialer.CloseConn(conn, p.opts.Gentle) }()

	slab := p.opts.Slabs.Get16K()
	defer slab.Release(true)

	var random [32]byte
	_, _ = rand.Read(random[:])
	n, err := tplVulnHeartbleed.PatchClientHello(slab.Bytes(), random, sni, nil)
	if err != nil {
		return false, err
	}

	deadline := time.Now().Add(p.opts.Timeout)
	_ = conn.SetWriteDeadline(deadline)
	if _, err := conn.Write(slab.Slice(n)); err != nil {
		return false, err
	}

	resp, err := ReadServerHandshake(conn, deadline)
	if err != nil || resp == nil || resp.AlertReceived || resp.CipherSuite == 0 {
		return false, err
	}
	if resp.NegotiatedVersion >= VersionTLS13 || resp.NegotiatedVersion < VersionTLS10 {
		return false, nil
	}

	// Send bounded HeartbeatRequest: type=1, declared payload_length=256 (0x0100),
	// actual payload=1 byte + 16 bytes padding (20 bytes total record payload).
	verHi := byte(resp.NegotiatedVersion >> 8)
	verLo := byte(resp.NegotiatedVersion)
	const sentPayloadLen = 20
	hbReq := [5 + sentPayloadLen]byte{
		RecordHeartbeat, verHi, verLo, 0x00, sentPayloadLen,
		HeartbeatRequest, 0x01, 0x00, // type=1, payload_length=256
		0x41, // 1 byte actual payload
		// remaining 16 bytes are zero padding
	}

	readDeadline := time.Now().Add(min(600*time.Millisecond, p.opts.Timeout))
	_ = conn.SetWriteDeadline(readDeadline)
	if _, err := conn.Write(hbReq[:]); err != nil {
		return false, nil
	}

	_ = conn.SetReadDeadline(readDeadline)
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return false, nil
	}
	recType := hdr[0]
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > 0 && recLen <= MaxRecordPayload {
		// Drain into pooled slab and immediately wipe via defer slab.Release(true).
		nRead := min(recLen, len(slab.Bytes()))
		_, _ = io.ReadFull(conn, slab.Slice(nRead))
	}

	return recType == RecordHeartbeat && recLen > sentPayloadLen, nil
}

// ProbeCCSInjection performs a pre-auth ChangeCipherSpec injection check
// (CVE-2014-0224). It sends an early ChangeCipherSpec record immediately after
// ServerHelloDone (before ClientKeyExchange). A patched server responds with
// Alert 10 (unexpected_message); a vulnerable server accepts the early CCS
// without sending Alert 10.
func (p *Prober) ProbeCCSInjection(ctx context.Context, addr, startTLSProto, sni string) (bool, error) {
	conn, _, err := p.dialWithStartTLS(ctx, addr, startTLSProto, sni)
	if err != nil {
		return false, err
	}
	defer func() { _ = p.dialer.CloseConn(conn, p.opts.Gentle) }()

	slab := p.opts.Slabs.Get4K()
	defer slab.Release(true)

	var random [32]byte
	_, _ = rand.Read(random[:])
	n, err := tplVulnCCSInjection.PatchClientHello(slab.Bytes(), random, sni, nil)
	if err != nil {
		return false, err
	}

	deadline := time.Now().Add(p.opts.Timeout)
	_ = conn.SetWriteDeadline(deadline)
	if _, err := conn.Write(slab.Slice(n)); err != nil {
		return false, err
	}

	resp, err := ReadServerHandshake(conn, deadline)
	if err != nil || resp == nil || resp.AlertReceived || resp.CipherSuite == 0 {
		return false, err
	}
	if resp.NegotiatedVersion >= VersionTLS13 || resp.NegotiatedVersion < VersionTLS10 {
		return false, nil
	}

	// Send early ChangeCipherSpec before ClientKeyExchange.
	ccs := [6]byte{
		RecordChangeCipherSpec,
		byte(resp.NegotiatedVersion >> 8),
		byte(resp.NegotiatedVersion),
		0x00, 0x01, 0x01,
	}
	wait := min(400*time.Millisecond, p.opts.Timeout)
	_ = conn.SetWriteDeadline(time.Now().Add(wait))
	if _, err := conn.Write(ccs[:]); err != nil {
		return false, nil
	}

	_ = conn.SetReadDeadline(time.Now().Add(wait))
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			// Server accepted early CCS silently and is waiting for ClientKeyExchange.
			return true, nil
		}
		// Immediate EOF/RST means server rejected the early CCS.
		return false, nil
	}
	if hdr[0] == RecordAlert {
		var alertBody [2]byte
		_, _ = io.ReadFull(conn, alertBody[:])
		// Patched servers send unexpected_message (10) or another fatal alert.
		return false, nil
	}
	// Server proceeded without unexpected_message alert.
	return true, nil
}

type oracleOutcome struct {
	alertReceived bool
	alertLevel    uint8
	alertDesc     uint8
	closedEOF     bool
	timedOut      bool
}

// ProbeROBOT performs a bounded, non-exploitative pre-auth PKCS#1 v1.5 oracle
// check (CVE-2017-13099) against static RSA (TLS_RSA_*) cipher suites.
// It compares server alert/close behaviour across 3 malformed RSA
// ClientKeyExchange vectors; distinguishable responses indicate an oracle.
func (p *Prober) ProbeROBOT(ctx context.Context, addr, startTLSProto, sni string, staticRSASuite uint16, rsaModBytes int) (bool, error) {
	if staticRSASuite == 0 || !IsStaticRSASuite(staticRSASuite) {
		return false, nil
	}
	if rsaModBytes < 64 {
		rsaModBytes = 256
	}

	vectors := make([][]byte, 3)
	// Vector 0: PKCS#1 v1.5 structure with wrong TLS version in PMS (0x03, 0x01)
	v0 := make([]byte, rsaModBytes)
	v0[0] = 0x00
	v0[1] = 0x02
	for i := 2; i < rsaModBytes-49; i++ {
		v0[i] = 0xAA
	}
	v0[rsaModBytes-49] = 0x00
	v0[rsaModBytes-48] = 0x03
	v0[rsaModBytes-47] = 0x01
	vectors[0] = v0

	// Vector 1: Invalid PKCS#1 v1.5 header (0x00, 0x00)
	v1 := make([]byte, rsaModBytes)
	for i := 2; i < rsaModBytes; i++ {
		v1[i] = 0xBB
	}
	vectors[1] = v1

	// Vector 2: Truncated PMS length (0x00, 0x02 ... 0x00 + 10 bytes)
	v2 := make([]byte, rsaModBytes)
	v2[0] = 0x00
	v2[1] = 0x02
	for i := 2; i < rsaModBytes-11; i++ {
		v2[i] = 0xCC
	}
	v2[rsaModBytes-11] = 0x00
	vectors[2] = v2

	outcomes := make([]oracleOutcome, 0, len(vectors))
	for _, vec := range vectors {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		out, err := p.sendROBOTVector(ctx, addr, startTLSProto, sni, staticRSASuite, vec)
		if err != nil {
			return false, err
		}
		outcomes = append(outcomes, out)
	}

	base := outcomes[0]
	for _, o := range outcomes[1:] {
		if o != base {
			return true, nil
		}
	}
	return false, nil
}

func (p *Prober) sendROBOTVector(ctx context.Context, addr, startTLSProto, sni string, suite uint16, encPMS []byte) (oracleOutcome, error) {
	var out oracleOutcome
	conn, _, err := p.dialWithStartTLS(ctx, addr, startTLSProto, sni)
	if err != nil {
		return out, err
	}
	defer func() { _ = p.dialer.CloseConn(conn, p.opts.Gentle) }()

	slab := p.opts.Slabs.Get4K()
	defer slab.Release(true)

	tpl := BuildTemplate(TemplateConfig{
		Name:              "vuln_robot",
		MaxVersion:        VersionTLS12,
		CipherSuites:      []uint16{suite},
		SupportedVersions: []uint16{VersionTLS12},
		SignatureSchemes:  defaultSigSchemes,
	})

	var random [32]byte
	_, _ = rand.Read(random[:])
	n, err := tpl.PatchClientHello(slab.Bytes(), random, sni, nil)
	if err != nil {
		return out, err
	}

	deadline := time.Now().Add(p.opts.Timeout)
	_ = conn.SetWriteDeadline(deadline)
	if _, err := conn.Write(slab.Slice(n)); err != nil {
		return out, err
	}

	resp, err := ReadServerHandshake(conn, deadline)
	if err != nil || resp == nil || resp.AlertReceived || resp.CipherSuite == 0 {
		if resp != nil && resp.AlertReceived {
			out.alertReceived = true
			out.alertLevel = resp.AlertLevel
			out.alertDesc = resp.AlertDesc
		}
		return out, err
	}

	verHi := byte(resp.NegotiatedVersion >> 8)
	verLo := byte(resp.NegotiatedVersion)

	// Build ClientKeyExchange (type 16) + ChangeCipherSpec + dummy Finished.
	ckeBodyLen := 2 + len(encPMS)
	ckeRecLen := 4 + ckeBodyLen
	buf := make([]byte, 0, 5+ckeRecLen+6+21)
	buf = append(buf, RecordHandshake, verHi, verLo, byte(ckeRecLen>>8), byte(ckeRecLen))
	buf = append(buf, HandshakeClientKeyExchange, byte(ckeBodyLen>>16), byte(ckeBodyLen>>8), byte(ckeBodyLen))
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(encPMS)))
	buf = append(buf, encPMS...)
	buf = append(buf, RecordChangeCipherSpec, verHi, verLo, 0x00, 0x01, 0x01)
	buf = append(buf, RecordHandshake, verHi, verLo, 0x00, 0x10, HandshakeFinished, 0x00, 0x00, 0x0c)
	buf = append(buf, make([]byte, 12)...)

	wait := min(500*time.Millisecond, p.opts.Timeout)
	_ = conn.SetWriteDeadline(time.Now().Add(wait))
	if _, err := conn.Write(buf); err != nil {
		out.closedEOF = true
		return out, nil
	}

	_ = conn.SetReadDeadline(time.Now().Add(wait))
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			out.timedOut = true
		} else {
			out.closedEOF = true
		}
		return out, nil
	}
	if hdr[0] == RecordAlert {
		var alertBody [2]byte
		if _, err := io.ReadFull(conn, alertBody[:]); err == nil {
			out.alertReceived = true
			out.alertLevel = alertBody[0]
			out.alertDesc = alertBody[1]
		}
	}
	return out, nil
}

// ProbeTicketbleed performs a bounded TLS 1.2 Ticketbleed (CVE-2016-9244) check.
// It sends a 1-byte SessionID alongside an empty SessionTicket extension and
// checks ONLY the boolean condition that the server echoes a 32-byte SessionID
// with non-zero trailing bytes. The pooled slab is zeroed immediately; 0 bytes
// of leaked memory are retained or logged.
func (p *Prober) ProbeTicketbleed(ctx context.Context, addr, startTLSProto, sni string) (bool, error) {
	conn, _, err := p.dialWithStartTLS(ctx, addr, startTLSProto, sni)
	if err != nil {
		return false, err
	}
	defer func() { _ = p.dialer.CloseConn(conn, p.opts.Gentle) }()

	slab := p.opts.Slabs.Get16K()
	defer slab.Release(true)

	var random [32]byte
	_, _ = rand.Read(random[:])
	n, err := tplVulnTicketbleed.PatchClientHello(slab.Bytes(), random, sni, nil)
	if err != nil {
		return false, err
	}

	deadline := time.Now().Add(p.opts.Timeout)
	_ = conn.SetWriteDeadline(deadline)
	if _, err := conn.Write(slab.Slice(n)); err != nil {
		return false, err
	}

	// Read first TLS record directly into pooled slab so zeroing wipes everything.
	_ = conn.SetReadDeadline(deadline)
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return false, err
	}
	if hdr[0] != RecordHandshake {
		return false, nil
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 42 || recLen > len(slab.Bytes()) {
		return false, nil
	}
	buf := slab.Slice(recLen)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return false, err
	}
	// ServerHello starts with 4-byte handshake header (type=2), 2-byte version, 32-byte random, 1-byte sidLen.
	if buf[0] != HandshakeServerHello {
		return false, nil
	}
	sidLen := int(buf[38])
	if sidLen != 32 || 39+sidLen > len(buf) {
		return false, nil
	}
	sid := buf[39 : 39+sidLen]
	if sid[0] != 0x41 {
		return false, nil
	}
	for _, b := range sid[1:] {
		if b != 0 {
			return true, nil
		}
	}
	return false, nil
}

// ProbeCRIME checks whether the server accepts TLS DEFLATE compression (0x01).
func (p *Prober) ProbeCRIME(ctx context.Context, addr, startTLSProto, sni string) (bool, error) {
	resp, _, err := p.probeTemplateWithSlab(ctx, addr, startTLSProto, sni, tplVulnCRIME, nil, true)
	if err != nil || resp == nil || resp.AlertReceived || resp.CipherSuite == 0 {
		return false, err
	}
	return resp.CompressionMethod != 0, nil
}

// ProbeECHSupport sends a TLS 1.3 ClientHello with an RFC 9849 GREASE ECH
// extension (0xFE0D) to verify clean ECH handling without middlebox/server rejection.
func (p *Prober) ProbeECHSupport(ctx context.Context, addr, startTLSProto, sni string) (bool, error) {
	resp, _, err := p.probeTemplateWithSlab(ctx, addr, startTLSProto, sni, tplECHGrease, func(k *iobuf.KeySlot) []byte {
		return k.X25519Pub[:]
	}, true)
	if err != nil || resp == nil || resp.AlertReceived || resp.CipherSuite == 0 {
		return false, err
	}
	return resp.NegotiatedVersion == VersionTLS13, nil
}

var (
	tplVulnHeartbleed = BuildTemplate(TemplateConfig{
		Name:              "vuln_heartbleed",
		MaxVersion:        VersionTLS12,
		CipherSuites:      AllKnownTLS12Suites(),
		SupportedVersions: []uint16{VersionTLS12, VersionTLS11, VersionTLS10},
		SupportedGroups:   []uint16{GroupX25519, GroupSecp256r1, GroupFFDHE2048},
		SignatureSchemes:  defaultSigSchemes,
		IncludeHeartbeat:  true,
	})

	tplVulnCCSInjection = BuildTemplate(TemplateConfig{
		Name:              "vuln_ccs_injection",
		MaxVersion:        VersionTLS12,
		CipherSuites:      AllKnownTLS12Suites(),
		SupportedVersions: []uint16{VersionTLS12, VersionTLS11, VersionTLS10},
		SupportedGroups:   []uint16{GroupX25519, GroupSecp256r1, GroupFFDHE2048},
		SignatureSchemes:  defaultSigSchemes,
	})

	tplVulnTicketbleed = BuildTemplate(TemplateConfig{
		Name:                 "vuln_ticketbleed",
		MaxVersion:           VersionTLS12,
		CipherSuites:         AllKnownTLS12Suites(),
		SupportedVersions:    []uint16{VersionTLS12},
		SupportedGroups:      []uint16{GroupX25519, GroupSecp256r1, GroupFFDHE2048},
		SignatureSchemes:     defaultSigSchemes,
		UseCustomSessionID:   true,
		SessionID:            []byte{0x41},
		IncludeSessionTicket: true,
	})

	tplVulnCRIME = BuildTemplate(TemplateConfig{
		Name:               "vuln_crime",
		MaxVersion:         VersionTLS12,
		CipherSuites:       AllKnownTLS12Suites(),
		SupportedVersions:  []uint16{VersionTLS12, VersionTLS11, VersionTLS10},
		SupportedGroups:    []uint16{GroupX25519, GroupSecp256r1, GroupFFDHE2048},
		SignatureSchemes:   defaultSigSchemes,
		CompressionMethods: []byte{0x01, 0x00}, // DEFLATE + NULL
	})

	tplECHGrease = BuildTemplate(TemplateConfig{
		Name:              "rfc9849_ech_grease",
		MaxVersion:        VersionTLS13,
		CipherSuites:      AllKnownTLS13Suites(),
		SupportedVersions: []uint16{VersionTLS13},
		SupportedGroups:   []uint16{GroupX25519MLKEM768, GroupX25519},
		SignatureSchemes:  defaultSigSchemes,
		IncludePSKModes:   true,
		IncludeKeyShare:   true,
		KeyShareGroup:     GroupX25519,
		KeyShareSize:      32,
		IncludeECHGrease:  true,
	})
)
