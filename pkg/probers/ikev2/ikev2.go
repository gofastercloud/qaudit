// Package ikev2 implements a non-authenticating UDP 500/4500 IKEv1/IKEv2 prober
// testing classical DH groups, IKEv1 Aggressive Mode, RFC 7383 fragmentation,
// RFC 9370 IKE_INTERMEDIATE + ADDKE1..7 ML-KEM transforms, and Vendor ID capture.
package ikev2

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

const (
	ikeVersion20 uint8 = 0x20
	ikeVersion10 uint8 = 0x10

	exchangeIKESAInit     uint8 = 34
	exchangeIKEv1AggrMode uint8 = 4
	flagInitiator         uint8 = 0x08

	payloadNone   uint8 = 0
	payloadSA     uint8 = 33
	payloadKE     uint8 = 34
	payloadNonce  uint8 = 40
	payloadNotify uint8 = 41
	payloadVendor uint8 = 43

	notifyIKEv2FragSupported    uint16 = 16430 // RFC 7383
	notifyUsePPK                uint16 = 16436 // RFC 8784
	notifyIntermediateSupported uint16 = 16438 // RFC 9370
	notifyNoProposalChosen      uint16 = 14

	// IKEv2 Transform Types (RFC 7296 + RFC 9370 ADDKE1..7)
	txTypeEncr   uint8 = 1
	txTypePRF    uint8 = 2
	txTypeInteg  uint8 = 3
	txTypeKE     uint8 = 4
	txTypeADDKE1 uint8 = 6
	txTypeADDKE7 uint8 = 12

	// Key Exchange / ML-KEM Transform IDs (RFC 7296 / draft-ietf-ipsecme-ikev2-mlkem)
	keMODP768    uint16 = 1
	keMODP1024   uint16 = 2
	keMODP1536   uint16 = 5
	keMODP2048   uint16 = 14
	keMODP3072   uint16 = 15
	keMODP4096   uint16 = 16
	keMODP6144   uint16 = 17
	keMODP8192   uint16 = 18
	keECP256     uint16 = 19
	keECP384     uint16 = 20
	keECP521     uint16 = 21
	keCurve25519 uint16 = 31
	keCurve448   uint16 = 32
	keMLKEM512   uint16 = 35
	keMLKEM768   uint16 = 36
	keMLKEM1024  uint16 = 37

	attrTypeKeyLength uint16 = 14

	defaultProbeTimeout = 3 * time.Second
	maxProbeTimeout     = 10 * time.Second
	politeProbePacing   = 25 * time.Millisecond
)

// AuditResult wraps model.IKEv2Transcript with Wave 1B RFC 8784 PPK
// and RFC 9329 TCP/4500 stream-framed transport observations.
type AuditResult struct {
	Transcript   *model.IKEv2Transcript `json:"transcript"`
	PPKSupported bool                   `json:"ppk_supported,omitempty"`
	TCP4500Used  bool                   `json:"tcp_4500_used,omitempty"`
}

// Prober probes UDP 500/4500 and RFC 9329 TCP/4500 IKE endpoints without attempting Phase 1.5/2 auth.
type Prober struct {
	dialer  transport.Dialer
	timeout time.Duration
}

// NewProber creates an ikev2.Prober with a bounded timeout.
func NewProber(dialer transport.Dialer, timeout time.Duration) *Prober {
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	} else if timeout > maxProbeTimeout {
		timeout = maxProbeTimeout
	}
	return &Prober{dialer: dialer, timeout: timeout}
}

func (p *Prober) effectiveTimeout(ctx context.Context) time.Duration {
	t := p.timeout
	if t <= 0 {
		t = defaultProbeTimeout
	} else if t > maxProbeTimeout {
		t = maxProbeTimeout
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return time.Millisecond
		}
		if rem < t {
			t = rem
		}
	}
	return t
}

// Probe sends non-authenticating IKE_SA_INIT (PQC RFC 9370 + classical weak sweep)
// and IKEv1 Aggressive Mode probes against target over UDP.
func (p *Prober) Probe(ctx context.Context, target model.Target) (*model.IKEv2Transcript, error) {
	res, err := p.ProbeAudit(ctx, target)
	if res == nil {
		return nil, err
	}
	return res.Transcript, err
}

// ProbeAudit executes the UDP IKEv1/IKEv2 probe and returns an AuditResult
// including RFC 8784 USE_PPK support.
func (p *Prober) ProbeAudit(ctx context.Context, target model.Target) (*AuditResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	port := target.Port
	if port == 0 {
		port = 500
	}
	natt := port == 4500
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", port))
	if target.IP == "" && target.FQDN != "" {
		addr = net.JoinHostPort(target.FQDN, fmt.Sprintf("%d", port))
	}

	timeout := p.effectiveTimeout(ctx)
	deadline := time.Now().Add(timeout)

	pc, raddr, err := p.dialer.DialUDP(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer pc.Close()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = pc.SetDeadline(time.Now())
	})
	defer stopCancel()

	tx := &model.IKEv2Transcript{NATTDPort4500: natt}
	res := &AuditResult{Transcript: tx}
	_ = pc.SetDeadline(deadline)

	// 1. Primary RFC 9370 IKE_SA_INIT (ECP-256 + ADDKE1 ML-KEM-768/1024 + Fragmentation + Intermediate + USE_PPK)
	pqcReq := BuildIKESAInitPacket(natt, true)
	if _, err := pc.WriteTo(pqcReq, raddr); err != nil {
		tx.Errors = append(tx.Errors, err.Error())
		return res, err
	}

	buf := make([]byte, 4096)
	if n, _, err := pc.ReadFrom(buf); err == nil {
		parsed, perr := ParseIKEv2AuditResponse(buf[:n], natt)
		if perr == nil {
			mergeIKEAuditResult(res, parsed)
		}
	} else {
		tx.Errors = append(tx.Errors, err.Error())
	}

	// 2. Weak classical group/cipher probe (MODP 768/1024/1536/2048 + 3DES + SHA1)
	if !waitPolitePacing(ctx, politeProbePacing, deadline) {
		return res, nil
	}
	weakReq := BuildWeakClassicalIKESAInitPacket(natt)
	if _, err := pc.WriteTo(weakReq, raddr); err == nil {
		_ = pc.SetReadDeadline(minTime(deadline, time.Now().Add(minDuration(timeout, 800*time.Millisecond))))
		if n, _, err := pc.ReadFrom(buf); err == nil {
			if parsed, perr := ParseIKEv2AuditResponse(buf[:n], natt); perr == nil {
				mergeIKEAuditResult(res, parsed)
			}
		}
	}

	// 3. IKEv1 Aggressive Mode probe
	if !waitPolitePacing(ctx, politeProbePacing, deadline) {
		return res, nil
	}
	aggrReq := BuildIKEv1AggressivePacket(natt)
	if _, err := pc.WriteTo(aggrReq, raddr); err == nil {
		_ = pc.SetReadDeadline(minTime(deadline, time.Now().Add(minDuration(timeout, 600*time.Millisecond))))
		if n, _, err := pc.ReadFrom(buf); err == nil {
			off := 0
			if natt && n >= 4 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0 {
				off = 4
			}
			if n-off >= 28 && buf[off+17] == ikeVersion10 && buf[off+18] == exchangeIKEv1AggrMode {
				tx.IKEv1AggressiveMode = true
			}
		}
	}

	return res, nil
}

// ProbeTCP probes an RFC 9329 TCP/4500 stream-framed IKEv2 endpoint using a
// 2-byte big-endian length prefix and 4-byte 0x00000000 non-ESP marker.
func (p *Prober) ProbeTCP(ctx context.Context, target model.Target) (*AuditResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	port := target.Port
	if port == 0 {
		port = 4500
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", port))
	if target.IP == "" && target.FQDN != "" {
		addr = net.JoinHostPort(target.FQDN, fmt.Sprintf("%d", port))
	}

	timeout := p.effectiveTimeout(ctx)
	deadline := time.Now().Add(timeout)

	probeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	conn, err := p.dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = p.dialer.CloseConn(conn, false) }()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	_ = conn.SetDeadline(deadline)

	tx := &model.IKEv2Transcript{NATTDPort4500: port == 4500}
	res := &AuditResult{Transcript: tx, TCP4500Used: true}

	pqcReq := FrameTCP4500(BuildIKESAInitPacket(false, true))
	if _, err := conn.Write(pqcReq); err != nil {
		tx.Errors = append(tx.Errors, err.Error())
		return res, err
	}
	if respPkt, err := ReadTCP4500Frame(conn); err == nil {
		if parsed, perr := ParseIKEv2AuditResponse(respPkt, false); perr == nil {
			mergeIKEAuditResult(res, parsed)
		}
	} else {
		tx.Errors = append(tx.Errors, err.Error())
	}

	if !waitPolitePacing(ctx, politeProbePacing, deadline) {
		return res, nil
	}
	weakReq := FrameTCP4500(BuildWeakClassicalIKESAInitPacket(false))
	if _, err := conn.Write(weakReq); err == nil {
		_ = conn.SetReadDeadline(minTime(deadline, time.Now().Add(minDuration(timeout, 800*time.Millisecond))))
		if respPkt, err := ReadTCP4500Frame(conn); err == nil {
			if parsed, perr := ParseIKEv2AuditResponse(respPkt, false); perr == nil {
				mergeIKEAuditResult(res, parsed)
			}
		}
	}

	return res, nil
}

// FrameTCP4500 encodes an IKEv2 payload with the RFC 9329 2-byte big-endian
// length prefix (including the 2-byte length field) and 4-byte 0x00000000 non-ESP marker.
func FrameTCP4500(ikePayload []byte) []byte {
	frameLen := 2 + 4 + len(ikePayload)
	out := make([]byte, 0, frameLen)
	out = binary.BigEndian.AppendUint16(out, uint16(frameLen))
	out = append(out, 0, 0, 0, 0)
	out = append(out, ikePayload...)
	return out
}

// ReadTCP4500Frame reads one RFC 9329 stream-framed IKEv2 message from r,
// validating the 2-byte length prefix and 4-byte 0x00000000 non-ESP marker.
func ReadTCP4500Frame(r io.Reader) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	frameLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if frameLen < 6 {
		return nil, fmt.Errorf("ikev2: invalid RFC 9329 frame length %d", frameLen)
	}
	body := make([]byte, frameLen-2)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	if body[0] != 0 || body[1] != 0 || body[2] != 0 || body[3] != 0 {
		return nil, errors.New("ikev2: missing RFC 9329 non-ESP marker")
	}
	return body[4:], nil
}

func mergeIKEAuditResult(dst, src *AuditResult) {
	if dst == nil || src == nil || src.Transcript == nil {
		return
	}
	if src.PPKSupported {
		dst.PPKSupported = true
	}
	dt := dst.Transcript
	st := src.Transcript
	if dt.ResponderSPI == "" {
		dt.ResponderSPI = st.ResponderSPI
	}
	if dt.SelectedProposal == "" {
		dt.SelectedProposal = st.SelectedProposal
	}
	dt.FragmentationSupported = dt.FragmentationSupported || st.FragmentationSupported
	dt.IntermediateSupported = dt.IntermediateSupported || st.IntermediateSupported
	for _, g := range st.ADDKEMLKEMSupported {
		dt.ADDKEMLKEMSupported = appendUnique(dt.ADDKEMLKEMSupported, g)
	}
	for _, g := range st.ClassicalAcceptedGroups {
		dt.ClassicalAcceptedGroups = appendUnique(dt.ClassicalAcceptedGroups, g)
	}
	for _, w := range st.WeakAlgorithms {
		dt.WeakAlgorithms = appendUnique(dt.WeakAlgorithms, w)
	}
	for _, v := range st.VendorIDs {
		dt.VendorIDs = appendUnique(dt.VendorIDs, v)
	}
	for _, v := range st.EncryptionAlgorithms {
		dt.EncryptionAlgorithms = appendUnique(dt.EncryptionAlgorithms, v)
	}
	for _, v := range st.PRFAlgorithms {
		dt.PRFAlgorithms = appendUnique(dt.PRFAlgorithms, v)
	}
	for _, v := range st.IntegrityAlgorithms {
		dt.IntegrityAlgorithms = appendUnique(dt.IntegrityAlgorithms, v)
	}
	for _, v := range st.DHGroups {
		dt.DHGroups = appendUnique(dt.DHGroups, v)
	}
}

// BuildIKESAInitPacket builds an IKEv2 IKE_SA_INIT packet with optional RFC 9370 ADDKE1 ML-KEM transforms.
func BuildIKESAInitPacket(natt bool, includePQC bool) []byte {
	var spi [8]byte
	_, _ = rand.Read(spi[:])

	var transforms [][]byte
	// AES-GCM-256 (Encr ID 20, keylen 256 attribute)
	transforms = append(transforms, buildTransform(txTypeEncr, 20, []byte{0x80, 0x0e, 0x01, 0x00}))
	// PRF_HMAC_SHA2_384 (ID 6)
	transforms = append(transforms, buildTransform(txTypePRF, 6, nil))
	// KE ECP-256 (19) & ECP-384 (20)
	transforms = append(transforms, buildTransform(txTypeKE, keECP384, nil))
	transforms = append(transforms, buildTransform(txTypeKE, keECP256, nil))
	if includePQC {
		transforms = append(transforms, buildTransform(txTypeADDKE1, keMLKEM1024, nil))
		transforms = append(transforms, buildTransform(txTypeADDKE1, keMLKEM768, nil))
	}

	prop := buildProposal(1, 1, nil, transforms)
	saPayload := buildGenericPayload(payloadKE, prop) // nextPayload = KE

	keData := make([]byte, 4+64)
	binary.BigEndian.PutUint16(keData[0:2], keECP256)
	_, _ = rand.Read(keData[4:])
	kePayload := buildGenericPayload(payloadNonce, keData)

	nonceData := make([]byte, 32)
	_, _ = rand.Read(nonceData)
	noncePayload := buildGenericPayload(payloadNotify, nonceData)

	n1 := buildNotifyPayload(payloadNotify, notifyIKEv2FragSupported)
	var body []byte
	if includePQC {
		n2 := buildNotifyPayload(payloadNotify, notifyIntermediateSupported)
		n3 := buildNotifyPayload(payloadNone, notifyUsePPK)
		body = append(append(append(append(append(saPayload, kePayload...), noncePayload...), n1...), n2...), n3...)
	} else {
		n2 := buildNotifyPayload(payloadNone, notifyIntermediateSupported)
		body = append(append(append(append(saPayload, kePayload...), noncePayload...), n1...), n2...)
	}
	return wrapIKEHeader(natt, spi[:], make([]byte, 8), payloadSA, ikeVersion20, exchangeIKESAInit, flagInitiator, 0, body)
}

// BuildWeakClassicalIKESAInitPacket tests weak DH Groups 1, 2, 5, 14 and 3DES/SHA1.
func BuildWeakClassicalIKESAInitPacket(natt bool) []byte {
	var spi [8]byte
	_, _ = rand.Read(spi[:])

	transforms := [][]byte{
		buildTransform(txTypeEncr, 3, nil),       // ENCR_3DES
		buildTransform(txTypePRF, 2, nil),        // PRF_HMAC_SHA1
		buildTransform(txTypeInteg, 2, nil),      // AUTH_HMAC_SHA1_96
		buildTransform(txTypeKE, keMODP768, nil), // DH Group 1
		buildTransform(txTypeKE, keMODP1024, nil),
		buildTransform(txTypeKE, keMODP1536, nil),
		buildTransform(txTypeKE, keMODP2048, nil),
	}
	prop := buildProposal(1, 1, nil, transforms)
	saPayload := buildGenericPayload(payloadKE, prop)

	keData := make([]byte, 4+96)
	binary.BigEndian.PutUint16(keData[0:2], keMODP768)
	_, _ = rand.Read(keData[4:])
	kePayload := buildGenericPayload(payloadNonce, keData)

	nonceData := make([]byte, 16)
	_, _ = rand.Read(nonceData)
	noncePayload := buildGenericPayload(payloadNone, nonceData)

	body := append(append(saPayload, kePayload...), noncePayload...)
	return wrapIKEHeader(natt, spi[:], make([]byte, 8), payloadSA, ikeVersion20, exchangeIKESAInit, flagInitiator, 0, body)
}

// BuildIKEv1AggressivePacket builds a minimal non-authenticating IKEv1 Aggressive Mode probe.
func BuildIKEv1AggressivePacket(natt bool) []byte {
	var spi [8]byte
	_, _ = rand.Read(spi[:])
	// DOI=1 (IPsec), Situation=1 (Identity)
	saBody := make([]byte, 8+12)
	binary.BigEndian.PutUint32(saBody[0:4], 1)
	binary.BigEndian.PutUint32(saBody[4:8], 1)
	saPayload := buildGenericPayload(payloadNone, saBody)
	return wrapIKEHeader(natt, spi[:], make([]byte, 8), 1, ikeVersion10, exchangeIKEv1AggrMode, 0, 0, saPayload)
}

// ParseIKEv2Response parses an IKEv2 response packet into model.IKEv2Transcript.
// Exported for FuzzIKEv2TransformParser.
func ParseIKEv2Response(pkt []byte, port4500 bool) (*model.IKEv2Transcript, error) {
	res, err := ParseIKEv2AuditResponse(pkt, port4500)
	if res == nil {
		return nil, err
	}
	return res.Transcript, err
}

// ParseIKEv2AuditResponse parses an IKEv2 response packet into an AuditResult
// including RFC 8784 USE_PPK notification detection.
func ParseIKEv2AuditResponse(pkt []byte, port4500 bool) (*AuditResult, error) {
	if port4500 && len(pkt) >= 4 && pkt[0] == 0 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 0 {
		pkt = pkt[4:]
	}
	if len(pkt) < 28 {
		return nil, errors.New("ikev2: truncated IKE header")
	}
	nextPayload := pkt[16]
	ver := pkt[17]
	if ver != ikeVersion20 {
		return nil, fmt.Errorf("ikev2: unexpected version 0x%02x", ver)
	}
	totalLen := int(binary.BigEndian.Uint32(pkt[24:28]))
	if totalLen < 28 || totalLen > len(pkt) {
		totalLen = len(pkt)
	}

	tx := &model.IKEv2Transcript{
		NATTDPort4500: port4500,
		ResponderSPI:  hex.EncodeToString(pkt[8:16]),
	}
	res := &AuditResult{Transcript: tx}

	off := 28
	curPayload := nextPayload
	for curPayload != payloadNone && off+4 <= totalLen {
		np := pkt[off]
		pLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		if pLen < 4 || off+pLen > totalLen {
			return res, errors.New("ikev2: truncated generic payload")
		}
		pBody := pkt[off+4 : off+pLen]
		off += pLen

		switch curPayload {
		case payloadSA:
			parseSAPayload(pBody, tx)
		case payloadNotify:
			if len(pBody) >= 4 {
				nType := binary.BigEndian.Uint16(pBody[2:4])
				switch nType {
				case notifyIKEv2FragSupported:
					tx.FragmentationSupported = true
				case notifyUsePPK:
					res.PPKSupported = true
				case notifyIntermediateSupported:
					tx.IntermediateSupported = true
				}
			}
		case payloadVendor:
			if len(pBody) > 0 {
				tx.VendorIDs = append(tx.VendorIDs, hex.EncodeToString(pBody))
			}
		}
		curPayload = np
	}
	return res, nil
}

func parseSAPayload(body []byte, tx *model.IKEv2Transcript) {
	off := 0
	for off+8 <= len(body) {
		more := body[off]
		propLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		if propLen < 8 || off+propLen > len(body) {
			break
		}
		propNum := body[off+4]
		spiSize := int(body[off+6])
		numTx := int(body[off+7])
		tOff := off + 8 + spiSize
		if tOff > off+propLen {
			break
		}
		tx.SelectedProposal = fmt.Sprintf("proposal-%d", propNum)
		for i := 0; i < numTx && tOff+8 <= off+propLen; i++ {
			tLen := int(binary.BigEndian.Uint16(body[tOff+2 : tOff+4]))
			if tLen < 8 || tOff+tLen > off+propLen {
				break
			}
			tType := body[tOff+4]
			tID := binary.BigEndian.Uint16(body[tOff+6 : tOff+8])
			keyLen := parseKeyLengthAttr(body[tOff+8 : tOff+tLen])
			classifyIKETransform(tType, tID, keyLen, tx)
			tOff += tLen
		}
		off += propLen
		if more == 0 {
			break
		}
	}
}

func parseKeyLengthAttr(attrs []byte) uint16 {
	off := 0
	for off+4 <= len(attrs) {
		rawType := binary.BigEndian.Uint16(attrs[off : off+2])
		af := rawType & 0x8000
		attrType := rawType & 0x7fff
		if af != 0 {
			val := binary.BigEndian.Uint16(attrs[off+2 : off+4])
			if attrType == attrTypeKeyLength {
				return val
			}
			off += 4
		} else {
			vLen := int(binary.BigEndian.Uint16(attrs[off+2 : off+4]))
			if off+4+vLen > len(attrs) {
				break
			}
			if attrType == attrTypeKeyLength && vLen == 2 {
				return binary.BigEndian.Uint16(attrs[off+4 : off+6])
			}
			off += 4 + vLen
		}
	}
	return 0
}

func classifyIKETransform(tType uint8, tID uint16, keyLen uint16, tx *model.IKEv2Transcript) {
	switch tType {
	case txTypeEncr:
		tx.EncryptionAlgorithms = appendUnique(tx.EncryptionAlgorithms, encrName(tID, keyLen))
		switch tID {
		case 1:
			tx.WeakAlgorithms = appendUnique(tx.WeakAlgorithms, "ENCR_DES_IV64")
		case 2:
			tx.WeakAlgorithms = appendUnique(tx.WeakAlgorithms, "ENCR_DES")
		case 3:
			tx.WeakAlgorithms = appendUnique(tx.WeakAlgorithms, "ENCR_3DES")
		case 11:
			tx.WeakAlgorithms = appendUnique(tx.WeakAlgorithms, "ENCR_NULL")
		}
	case txTypePRF:
		tx.PRFAlgorithms = appendUnique(tx.PRFAlgorithms, prfName(tID))
		if tID == 1 || tID == 2 {
			tx.WeakAlgorithms = appendUnique(tx.WeakAlgorithms, fmt.Sprintf("PRF_WEAK_%d", tID))
		}
	case txTypeInteg:
		tx.IntegrityAlgorithms = appendUnique(tx.IntegrityAlgorithms, integName(tID))
		if tID == 1 || tID == 2 {
			tx.WeakAlgorithms = appendUnique(tx.WeakAlgorithms, fmt.Sprintf("INTEG_WEAK_%d", tID))
		}
	case txTypeKE:
		tx.DHGroups = appendUnique(tx.DHGroups, dhGroupName(tID))
		switch tID {
		case keMODP768:
			tx.ClassicalAcceptedGroups = appendUnique(tx.ClassicalAcceptedGroups, "MODP-768(DH1)")
			tx.WeakAlgorithms = appendUnique(tx.WeakAlgorithms, "DH_GROUP_1")
		case keMODP1024:
			tx.ClassicalAcceptedGroups = appendUnique(tx.ClassicalAcceptedGroups, "MODP-1024(DH2)")
			tx.WeakAlgorithms = appendUnique(tx.WeakAlgorithms, "DH_GROUP_2")
		case keMODP1536:
			tx.ClassicalAcceptedGroups = appendUnique(tx.ClassicalAcceptedGroups, "MODP-1536(DH5)")
			tx.WeakAlgorithms = appendUnique(tx.WeakAlgorithms, "DH_GROUP_5")
		case keMODP2048:
			tx.ClassicalAcceptedGroups = appendUnique(tx.ClassicalAcceptedGroups, "MODP-2048(DH14)")
			tx.WeakAlgorithms = appendUnique(tx.WeakAlgorithms, "DH_GROUP_14")
		case keMODP3072:
			tx.ClassicalAcceptedGroups = appendUnique(tx.ClassicalAcceptedGroups, "MODP-3072(DH15)")
		case keMODP4096:
			tx.ClassicalAcceptedGroups = appendUnique(tx.ClassicalAcceptedGroups, "MODP-4096(DH16)")
		case keECP256:
			tx.ClassicalAcceptedGroups = appendUnique(tx.ClassicalAcceptedGroups, "ECP-256(DH19)")
		case keECP384:
			tx.ClassicalAcceptedGroups = appendUnique(tx.ClassicalAcceptedGroups, "ECP-384(DH20)")
		case keECP521:
			tx.ClassicalAcceptedGroups = appendUnique(tx.ClassicalAcceptedGroups, "ECP-521(DH21)")
		case keCurve25519:
			tx.ClassicalAcceptedGroups = appendUnique(tx.ClassicalAcceptedGroups, "Curve25519(DH31)")
		case keMLKEM512:
			tx.ADDKEMLKEMSupported = appendUnique(tx.ADDKEMLKEMSupported, "ML-KEM-512")
		case keMLKEM768:
			tx.ADDKEMLKEMSupported = appendUnique(tx.ADDKEMLKEMSupported, "ML-KEM-768")
		case keMLKEM1024:
			tx.ADDKEMLKEMSupported = appendUnique(tx.ADDKEMLKEMSupported, "ML-KEM-1024")
		}
	default:
		if tType >= txTypeADDKE1 && tType <= txTypeADDKE7 {
			switch tID {
			case keMLKEM512:
				tx.ADDKEMLKEMSupported = appendUnique(tx.ADDKEMLKEMSupported, "ADDKE-ML-KEM-512")
				tx.DHGroups = appendUnique(tx.DHGroups, "ML-KEM-512")
			case keMLKEM768:
				tx.ADDKEMLKEMSupported = appendUnique(tx.ADDKEMLKEMSupported, "ADDKE-ML-KEM-768")
				tx.DHGroups = appendUnique(tx.DHGroups, "ML-KEM-768")
			case keMLKEM1024:
				tx.ADDKEMLKEMSupported = appendUnique(tx.ADDKEMLKEMSupported, "ADDKE-ML-KEM-1024")
				tx.DHGroups = appendUnique(tx.DHGroups, "ML-KEM-1024")
			}
		}
	}
}

var encrTransformNames = map[uint16]string{
	1:  "ENCR_DES_IV64",
	2:  "ENCR_DES",
	3:  "ENCR_3DES",
	4:  "ENCR_RC5",
	5:  "ENCR_IDEA",
	6:  "ENCR_CAST",
	7:  "ENCR_BLOWFISH",
	8:  "ENCR_3IDEA",
	9:  "ENCR_DES_IV32",
	11: "ENCR_NULL",
	12: "ENCR_AES_CBC",
	13: "ENCR_AES_CTR",
	14: "ENCR_AES_CCM_8",
	15: "ENCR_AES_CCM_12",
	16: "ENCR_AES_CCM_16",
	18: "ENCR_AES_GCM_8",
	19: "ENCR_AES_GCM_12",
	20: "ENCR_AES_GCM_16",
	21: "ENCR_NULL_AUTH_AES_GMAC",
	23: "ENCR_CAMELLIA_CBC",
	24: "ENCR_CAMELLIA_CTR",
	25: "ENCR_CAMELLIA_CCM_8",
	26: "ENCR_CAMELLIA_CCM_12",
	27: "ENCR_CAMELLIA_CCM_16",
	28: "ENCR_CHACHA20_POLY1305",
}

func encrName(tID uint16, keyLen uint16) string {
	base, ok := encrTransformNames[tID]
	if !ok {
		base = fmt.Sprintf("ENCR_%d", tID)
	}
	if keyLen > 0 {
		return fmt.Sprintf("%s-%d", base, keyLen)
	}
	return base
}

var prfTransformNames = map[uint16]string{
	1: "PRF_HMAC_MD5",
	2: "PRF_HMAC_SHA1",
	3: "PRF_HMAC_TIGER",
	4: "PRF_AES128_XCBC",
	5: "PRF_HMAC_SHA2_256",
	6: "PRF_HMAC_SHA2_384",
	7: "PRF_HMAC_SHA2_512",
	8: "PRF_AES128_CMAC",
}

func prfName(tID uint16) string {
	if name, ok := prfTransformNames[tID]; ok {
		return name
	}
	return fmt.Sprintf("PRF_%d", tID)
}

var integTransformNames = map[uint16]string{
	0:  "AUTH_NONE",
	1:  "AUTH_HMAC_MD5_96",
	2:  "AUTH_HMAC_SHA1_96",
	3:  "AUTH_DES_MAC",
	4:  "AUTH_KPDK_MD5",
	5:  "AUTH_AES_XCBC_96",
	6:  "AUTH_HMAC_MD5_128",
	7:  "AUTH_HMAC_SHA1_160",
	8:  "AUTH_AES_CMAC_96",
	9:  "AUTH_AES_128_GMAC",
	10: "AUTH_AES_192_GMAC",
	11: "AUTH_AES_256_GMAC",
	12: "AUTH_HMAC_SHA2_256_128",
	13: "AUTH_HMAC_SHA2_384_192",
	14: "AUTH_HMAC_SHA2_512_256",
}

func integName(tID uint16) string {
	if name, ok := integTransformNames[tID]; ok {
		return name
	}
	return fmt.Sprintf("INTEG_%d", tID)
}

var dhGroupNames = map[uint16]string{
	keMODP768:    "MODP-768 (DH1)",
	keMODP1024:   "MODP-1024 (DH2)",
	keMODP1536:   "MODP-1536 (DH5)",
	keMODP2048:   "MODP-2048 (DH14)",
	keMODP3072:   "MODP-3072 (DH15)",
	keMODP4096:   "MODP-4096 (DH16)",
	keMODP6144:   "MODP-6144 (DH17)",
	keMODP8192:   "MODP-8192 (DH18)",
	keECP256:     "ECP-256 (DH19)",
	keECP384:     "ECP-384 (DH20)",
	keECP521:     "ECP-521 (DH21)",
	keCurve25519: "Curve25519 (DH31)",
	keCurve448:   "Curve448 (DH32)",
	keMLKEM512:   "ML-KEM-512",
	keMLKEM768:   "ML-KEM-768",
	keMLKEM1024:  "ML-KEM-1024",
}

func dhGroupName(tID uint16) string {
	if name, ok := dhGroupNames[tID]; ok {
		return name
	}
	return fmt.Sprintf("DH-%d", tID)
}

func appendUnique(dst []string, v string) []string {
	if !slices.Contains(dst, v) {
		return append(dst, v)
	}
	return dst
}

func buildTransform(tType uint8, tID uint16, attr []byte) []byte {
	b := make([]byte, 8+len(attr))
	b[0] = 3
	binary.BigEndian.PutUint16(b[2:4], uint16(8+len(attr)))
	b[4] = tType
	binary.BigEndian.PutUint16(b[6:8], tID)
	copy(b[8:], attr)
	return b
}

func buildProposal(num, protoID uint8, spi []byte, transforms [][]byte) []byte {
	var txBytes []byte
	for i, t := range transforms {
		cp := append([]byte(nil), t...)
		if i == len(transforms)-1 {
			cp[0] = 0
		}
		txBytes = append(txBytes, cp...)
	}
	propLen := 8 + len(spi) + len(txBytes)
	b := make([]byte, 8+len(spi))
	b[0] = 0
	binary.BigEndian.PutUint16(b[2:4], uint16(propLen))
	b[4] = num
	b[5] = protoID
	b[6] = byte(len(spi))
	b[7] = byte(len(transforms))
	copy(b[8:], spi)
	return append(b, txBytes...)
}

func buildGenericPayload(nextPayload uint8, body []byte) []byte {
	b := make([]byte, 4+len(body))
	b[0] = nextPayload
	binary.BigEndian.PutUint16(b[2:4], uint16(4+len(body)))
	copy(b[4:], body)
	return b
}

func buildNotifyPayload(nextPayload uint8, notifyType uint16) []byte {
	body := make([]byte, 4)
	binary.BigEndian.PutUint16(body[2:4], notifyType)
	return buildGenericPayload(nextPayload, body)
}

func wrapIKEHeader(natt bool, initSPI, respSPI []byte, nextPayload, ver, exch, flags uint8, msgID uint32, body []byte) []byte {
	total := 28 + len(body)
	var out []byte
	if natt {
		out = append(out, 0, 0, 0, 0)
	}
	hdr := make([]byte, 28)
	copy(hdr[0:8], initSPI)
	copy(hdr[8:16], respSPI)
	hdr[16] = nextPayload
	hdr[17] = ver
	hdr[18] = exch
	hdr[19] = flags
	binary.BigEndian.PutUint32(hdr[20:24], msgID)
	binary.BigEndian.PutUint32(hdr[24:28], uint32(total))
	return append(append(out, hdr...), body...)
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func waitPolitePacing(ctx context.Context, d time.Duration, deadline time.Time) bool {
	if ctx.Err() != nil {
		return false
	}
	rem := time.Until(deadline)
	if rem <= 0 {
		return false
	}
	if d <= 0 {
		return true
	}
	if d > rem {
		d = rem
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return time.Now().Before(deadline)
	}
}
