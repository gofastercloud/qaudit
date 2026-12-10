// Package quicdtls implements non-authenticating RFC 9001 QUIC Initial
// PQC/TLS 1.3 probes and RFC 9147 DTLS 1.2/1.3 probes.
package quicdtls

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

const (
	QUICVersion1 uint32 = 0x00000001
	MaxQUICRead         = 64 * 1024
)

// RFC 9001 Section 5.2 QUIC v1 Initial Salt.
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
	0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
	0xcc, 0xbb, 0x7f, 0x0a,
}

type quicSecrets struct {
	key []byte
	iv  []byte
	hp  []byte
}

func deriveInitialSecrets(dcid []byte, isClient bool) (quicSecrets, error) {
	var sec quicSecrets
	var err error
	fips140.WithoutEnforcement(func() {
		sec, err = deriveInitialSecretsRaw(dcid, isClient)
	})
	return sec, err
}

func deriveInitialSecretsRaw(dcid []byte, isClient bool) (quicSecrets, error) {
	initialSecret, err := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	if err != nil {
		return quicSecrets{}, err
	}
	label := "server in"
	if isClient {
		label = "client in"
	}
	secret, err := hkdfExpandLabel(initialSecret, label, 32)
	if err != nil {
		return quicSecrets{}, err
	}
	key, err := hkdfExpandLabel(secret, "quic key", 16)
	if err != nil {
		return quicSecrets{}, err
	}
	iv, err := hkdfExpandLabel(secret, "quic iv", 12)
	if err != nil {
		return quicSecrets{}, err
	}
	hp, err := hkdfExpandLabel(secret, "quic hp", 16)
	if err != nil {
		return quicSecrets{}, err
	}
	return quicSecrets{key: key, iv: iv, hp: hp}, nil
}

func hkdfExpandLabel(secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 4+len(fullLabel))
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0) // empty context
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

// BuildInitialDatagrams builds one or more RFC 9001 QUIC Initial datagrams
// carrying a TLS 1.3 handshake payload (splitting across datagrams if PQC
// key_share pushes the ClientHello beyond single-MTU capacity).
func BuildInitialDatagrams(dcid, scid, clientHelloHandshake []byte, maxDatagram int) ([][]byte, error) {
	if maxDatagram < 1200 {
		maxDatagram = 1200
	}
	var out [][]byte
	var retErr error
	fips140.WithoutEnforcement(func() {
		sec, err := deriveInitialSecretsRaw(dcid, true)
		if err != nil {
			retErr = err
			return
		}
		block, err := aes.NewCipher(sec.key)
		if err != nil {
			retErr = err
			return
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			retErr = err
			return
		}
		hpBlock, err := aes.NewCipher(sec.hp)
		if err != nil {
			retErr = err
			return
		}

		maxChunk := maxDatagram - (1 + 4 + 1 + len(dcid) + 1 + len(scid) + 1 + 2 + 2 + 16 + 8)
		if maxChunk < 256 {
			maxChunk = 256
		}

		var datagrams [][]byte
		offset := 0
		var pktNum uint64
		for offset < len(clientHelloHandshake) {
			end := min(len(clientHelloHandshake), offset+maxChunk)
			chunk := clientHelloHandshake[offset:end]

			var cryptoFrame []byte
			cryptoFrame = append(cryptoFrame, 0x06)
			cryptoFrame = appendVarInt(cryptoFrame, uint64(offset))
			cryptoFrame = appendVarInt(cryptoFrame, uint64(len(chunk)))
			cryptoFrame = append(cryptoFrame, chunk...)

			hdrBaseLen := 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 1 + 2
			targetPayloadLen := len(cryptoFrame)
			if hdrBaseLen+2+targetPayloadLen+aead.Overhead() < 1200 {
				targetPayloadLen = 1200 - hdrBaseLen - 2 - aead.Overhead()
			}
			if len(cryptoFrame) < targetPayloadLen {
				cryptoFrame = append(cryptoFrame, make([]byte, targetPayloadLen-len(cryptoFrame))...)
			}

			var hdr []byte
			hdr = append(hdr, 0xC1)
			hdr = binary.BigEndian.AppendUint32(hdr, QUICVersion1)
			hdr = append(hdr, byte(len(dcid)))
			hdr = append(hdr, dcid...)
			hdr = append(hdr, byte(len(scid)))
			hdr = append(hdr, scid...)
			hdr = append(hdr, 0x00)

			pnLen := 2
			pktLen := pnLen + len(cryptoFrame) + aead.Overhead()
			hdr = appendVarInt2B(hdr, uint64(pktLen))
			pnOffset := len(hdr)
			hdr = binary.BigEndian.AppendUint16(hdr, uint16(pktNum))

			nonce := make([]byte, 12)
			copy(nonce, sec.iv)
			var pnBytes [12]byte
			binary.BigEndian.PutUint64(pnBytes[4:], pktNum)
			for i := range nonce {
				nonce[i] ^= pnBytes[i]
			}

			ciphertext := aead.Seal(nil, nonce, cryptoFrame, hdr)
			pkt := append(hdr, ciphertext...)

			sampleOffset := pnOffset + 4
			if sampleOffset+16 <= len(pkt) {
				var mask [16]byte
				hpBlock.Encrypt(mask[:], pkt[sampleOffset:sampleOffset+16])
				pkt[0] ^= mask[0] & 0x0f
				for i := 0; i < pnLen; i++ {
					pkt[pnOffset+i] ^= mask[1+i]
				}
			}

			datagrams = append(datagrams, pkt)
			offset = end
			pktNum++
		}
		out = datagrams
	})
	return out, retErr
}

// CryptoFragment represents one CRYPTO frame slice extracted from a QUIC packet.
type CryptoFragment struct {
	Offset uint64
	Data   []byte
}

// ReassembleCryptoFrames orders and stitches CRYPTO fragments into a contiguous
// TLS handshake byte stream, rejecting gaps or oversized streams.
func ReassembleCryptoFrames(frags []CryptoFragment) ([]byte, error) {
	if len(frags) == 0 {
		return nil, errors.New("quic: no CRYPTO frames")
	}
	sorted := make([]CryptoFragment, len(frags))
	copy(sorted, frags)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Offset < sorted[j].Offset })

	var out []byte
	var cur uint64
	for _, f := range sorted {
		if f.Offset > cur {
			return nil, fmt.Errorf("quic: missing CRYPTO bytes at offset %d (have %d)", cur, f.Offset)
		}
		end := f.Offset + uint64(len(f.Data))
		if end <= cur {
			continue
		}
		if end > MaxQUICRead {
			return nil, errors.New("quic: CRYPTO stream exceeds max bound")
		}
		start := cur - f.Offset
		out = append(out, f.Data[start:]...)
		cur = end
	}
	return out, nil
}

// DecryptServerInitialPacket decrypts a server QUIC Initial packet using dcid and
// extracts any CRYPTO frames inside. Exported for fuzzing & testing.
func DecryptServerInitialPacket(pkt, dcid []byte) ([]CryptoFragment, bool, error) {
	if len(pkt) < 7 {
		return nil, false, errors.New("quic: short packet")
	}
	first := pkt[0]
	if (first & 0x80) == 0 {
		return nil, false, errors.New("quic: not a long header packet")
	}
	pktType := (first & 0x30) >> 4
	ver := binary.BigEndian.Uint32(pkt[1:5])
	if ver == 0 {
		return nil, false, errors.New("quic: version negotiation packet")
	}
	// Retry packet has pktType == 3
	if pktType == 3 {
		return nil, true, nil
	}
	if pktType != 0 {
		return nil, false, fmt.Errorf("quic: non-initial packet type %d", pktType)
	}

	off := 5
	if off >= len(pkt) {
		return nil, false, errors.New("quic: truncated dcid len")
	}
	dlen := int(pkt[off])
	off++
	if off+dlen >= len(pkt) {
		return nil, false, errors.New("quic: truncated dcid")
	}
	off += dlen
	slen := int(pkt[off])
	off++
	if off+slen >= len(pkt) {
		return nil, false, errors.New("quic: truncated scid")
	}
	off += slen

	// Token length (Initial only)
	tokLen, n := readVarInt(pkt[off:])
	if n <= 0 || off+n+int(tokLen) > len(pkt) {
		return nil, false, errors.New("quic: invalid token")
	}
	off += n + int(tokLen)

	pktLen, n := readVarInt(pkt[off:])
	if n <= 0 {
		return nil, false, errors.New("quic: invalid packet length")
	}
	off += n
	pnOffset := off
	if pnOffset+4+16 > len(pkt) {
		return nil, false, errors.New("quic: packet too short for header protection sample")
	}

	sec, err := deriveInitialSecrets(dcid, false)
	if err != nil {
		return nil, false, err
	}
	hpBlock, err := aes.NewCipher(sec.hp)
	if err != nil {
		return nil, false, err
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])

	unmaskedFirst := first ^ (mask[0] & 0x0f)
	pnLen := int(unmaskedFirst&0x03) + 1
	if pnOffset+pnLen > len(pkt) {
		return nil, false, errors.New("quic: truncated packet number")
	}

	aad := make([]byte, pnOffset+pnLen)
	copy(aad, pkt[:pnOffset+pnLen])
	aad[0] = unmaskedFirst
	var pktNum uint64
	for i := 0; i < pnLen; i++ {
		b := pkt[pnOffset+i] ^ mask[1+i]
		aad[pnOffset+i] = b
		pktNum = (pktNum << 8) | uint64(b)
	}

	end := min(len(pkt), pnOffset+int(pktLen))
	if end < pnOffset+pnLen+16 {
		return nil, false, errors.New("quic: truncated AEAD payload")
	}

	var plain []byte
	fips140.WithoutEnforcement(func() {
		block, berr := aes.NewCipher(sec.key)
		if berr != nil {
			err = berr
			return
		}
		aead, aerr := cipher.NewGCM(block)
		if aerr != nil {
			err = aerr
			return
		}
		nonce := make([]byte, 12)
		copy(nonce, sec.iv)
		var pnBytes [12]byte
		binary.BigEndian.PutUint64(pnBytes[4:], pktNum)
		for i := range nonce {
			nonce[i] ^= pnBytes[i]
		}
		plain, err = aead.Open(nil, nonce, pkt[pnOffset+pnLen:end], aad)
	})
	if err != nil {
		return nil, false, fmt.Errorf("quic: initial decrypt failed: %w", err)
	}

	frags := parsePlainFrames(plain)
	return frags, false, nil
}

func parsePlainFrames(plain []byte) []CryptoFragment {
	var frags []CryptoFragment
	off := 0
	for off < len(plain) {
		ftype := plain[off]
		off++
		switch ftype {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x02, 0x03: // ACK
			// Skip ACK frame conservatively
			return frags
		case 0x06: // CRYPTO
			cOff, n1 := readVarInt(plain[off:])
			if n1 <= 0 {
				return frags
			}
			off += n1
			cLen, n2 := readVarInt(plain[off:])
			if n2 <= 0 || off+n2+int(cLen) > len(plain) {
				return frags
			}
			off += n2
			frags = append(frags, CryptoFragment{
				Offset: cOff,
				Data:   append([]byte(nil), plain[off:off+int(cLen)]...),
			})
			off += int(cLen)
		default:
			return frags
		}
	}
	return frags
}

// ProbeQUIC executes a non-authenticating QUIC v1 Initial handshake probe
// offering RFC 10024 X25519MLKEM768 and stops upon ServerHello decryption.
func ProbeQUIC(ctx context.Context, dialer transport.Dialer, target model.Target, keyShare []byte, timeout time.Duration) (*model.QUICTranscript, error) {
	res, err := ProbeQUICWithBudget(ctx, dialer, target, keyShare, timeout)
	if res == nil {
		return nil, err
	}
	return res.Transcript, err
}

// ProbeQUICWithBudget executes ProbeQUIC while enforcing and returning RFC 9000
// 3x anti-amplification budget tracking.
func ProbeQUICWithBudget(ctx context.Context, dialer transport.Dialer, target model.Target, keyShare []byte, timeout time.Duration) (*QUICProbeResult, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	if target.IP == "" && target.FQDN != "" {
		addr = net.JoinHostPort(target.FQDN, fmt.Sprintf("%d", target.Port))
	}
	sni := target.SNI
	if sni == "" {
		sni = target.FQDN
	}

	pc, raddr, err := dialer.DialUDP(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer pc.Close()

	var dcid [8]byte
	var scid [8]byte
	var random [32]byte
	_, _ = rand.Read(dcid[:])
	_, _ = rand.Read(scid[:])
	_, _ = rand.Read(random[:])

	if len(keyShare) < 1216 {
		keyShare = make([]byte, 1216)
		_, _ = rand.Read(keyShare)
	}

	recBuf := make([]byte, 4096)
	n, err := tlsraw.TemplateX25519MLKEM768.PatchClientHello(recBuf, random, sni, keyShare)
	if err != nil {
		return nil, err
	}
	// Strip 5-byte TLS record header; QUIC CRYPTO frames carry raw TLS Handshake messages.
	handshakeBytes := recBuf[5:n]

	dgrams, err := BuildVersionedInitialDatagrams(QUICVersion1, dcid[:], scid[:], handshakeBytes, 1200, false)
	if err != nil {
		return nil, err
	}

	tx := &model.QUICTranscript{
		Version:          "QUICv1",
		MultiDatagramPQC: len(dgrams) > 1,
	}
	budget := NewAntiAmplificationBudget()
	for _, dg := range dgrams {
		budget.RecordSent(len(dg))
	}
	probeRes := &QUICProbeResult{Transcript: tx, Budget: budget}

	_ = pc.SetDeadline(time.Now().Add(timeout))
	bc := transport.NewUDPBatchConn(pc)
	if _, err := bc.WriteBatch(raddr, dgrams); err != nil {
		return probeRes, err
	}

	v1Ch := make(chan quicInitialReadResult, 1)
	v2Ch := make(chan quicInitialReadResult, 1)

	stopCancel := context.AfterFunc(ctx, func() {
		_ = pc.SetReadDeadline(time.Now())
	})
	defer stopCancel()

	// Run QUIC v1 reader and QUIC v2 probe concurrently so v2-only targets do not
	// block for the full v1 timeout before probing v2.
	go func() {
		v1Ch <- readQUICInitialResponse(pc, dcid[:], 0, budget)
	}()

	go func() {
		okV2, srV2, retryV2 := probeQUICVersion(ctx, dialer, addr, QUICVersion2, handshakeBytes, min(timeout, 600*time.Millisecond), false)
		v2Ch <- quicInitialReadResult{ok: okV2, ver: QUICVersion2, sr: srV2, retry: retryV2}
	}()

	var v1Res, v2Res quicInitialReadResult
	select {
	case v1Res = <-v1Ch:
		v2Res = <-v2Ch
	case v2Res = <-v2Ch:
		if v2Res.ok {
			// v2 succeeded; allow a brief grace window for dual-stack v1 before cutting off v1 read.
			grace := min(timeout, 250*time.Millisecond)
			timer := time.NewTimer(grace)
			select {
			case v1Res = <-v1Ch:
				timer.Stop()
			case <-timer.C:
				_ = pc.SetReadDeadline(time.Now())
				v1Res = <-v1Ch
			}
		} else {
			v1Res = <-v1Ch
		}
	}

	if v1Res.ver == QUICVersion2 || v2Res.ok {
		tx.QUICv2Supported = true
	}

	v1OK := v1Res.ok
	if v1OK {
		tx.RetryReceived = v1Res.retry
		if v1Res.ver == QUICVersion2 {
			tx.Version = "QUICv2"
		}
		applyQUICServerResponse(tx, v1Res.sr)
	} else if v2Res.ok {
		tx.Version = "QUICv2"
		tx.RetryReceived = v2Res.retry
		applyQUICServerResponse(tx, v2Res.sr)
		tx.Errors = nil
	} else if v1Res.errMsg != "" {
		tx.Errors = append(tx.Errors, v1Res.errMsg)
	}

	// Optional --quic-chaos-probe: verify out-of-order split ClientHello + PING/PADDING acceptance.
	if target.Tags["quic_chaos_probe"] == "true" && (v1OK || tx.QUICv2Supported) {
		tryVer := QUICVersion1
		if tx.QUICv2Supported && !v1OK {
			tryVer = QUICVersion2
		}
		if okChaos, _, _ := probeQUICVersion(ctx, dialer, addr, tryVer, handshakeBytes, min(timeout, 800*time.Millisecond), true); !okChaos {
			tx.ChaosProbeDropped = true
		}
	}

	return probeRes, nil
}

type quicInitialReadResult struct {
	ok     bool
	ver    uint32
	sr     *tlsraw.ServerResponse
	retry  bool
	errMsg string
}

func applyQUICServerResponse(tx *model.QUICTranscript, sr *tlsraw.ServerResponse) {
	if sr == nil {
		return
	}
	tx.NegotiatedCipher = tlsraw.LookupCipherSuite(sr.CipherSuite).Name
	tx.NegotiatedGroupID = sr.KeyShareGroup
	tx.NegotiatedGroup = tlsraw.GroupName(sr.KeyShareGroup)
	tx.ALPN = sr.ALPN
	if tlsraw.IsPQCGroup(sr.KeyShareGroup) {
		tx.PQCSupportedGroups = []string{tx.NegotiatedGroup}
	}
}

func readQUICInitialResponse(pc net.PacketConn, dcid []byte, expectVersion uint32, budget *AntiAmplificationBudget) quicInitialReadResult {
	reasm := NewIntervalReassembler()
	rxBuf := make([]byte, 4096)
	var res quicInitialReadResult
	for i := 0; i < 16; i++ {
		rn, _, rerr := pc.ReadFrom(rxBuf)
		if rerr != nil {
			if _, ok := reasm.ContiguousFromZero(); !ok && !res.retry && res.errMsg == "" {
				res.errMsg = rerr.Error()
			}
			break
		}
		if budget != nil {
			if berr := budget.RecordReceived(rn); berr != nil {
				if _, ok := reasm.ContiguousFromZero(); !ok && !res.retry && res.errMsg == "" {
					res.errMsg = berr.Error()
				}
				break
			}
		}
		ver, frags, retry, derr := DecryptInitialPacketVersioned(rxBuf[:rn], dcid, false)
		if expectVersion != 0 && (derr != nil || ver != expectVersion) {
			continue
		}
		if ver == QUICVersion2 {
			res.ver = QUICVersion2
		}
		if retry {
			res.ok = true
			res.retry = true
			return res
		}
		if derr == nil && len(frags) > 0 {
			for _, f := range frags {
				_ = reasm.Add(f.Offset, f.Data)
			}
			stream, ok := reasm.ContiguousFromZero()
			if ok && len(stream) >= 42 && stream[0] == tlsraw.HandshakeServerHello {
				hsLen := int(stream[1])<<16 | int(stream[2])<<8 | int(stream[3])
				if len(stream) >= 4+hsLen {
					var sr tlsraw.ServerResponse
					sr.ExtensionData = make(map[uint16][]byte)
					if tlsraw.ParseServerHelloBody(stream[4:4+hsLen], &sr) == nil {
						res.ok = true
						res.ver = ver
						res.sr = &sr
						return res
					}
				}
			}
		}
	}
	return res
}

func probeQUICVersion(ctx context.Context, dialer transport.Dialer, addr string, version uint32, handshakeBytes []byte, timeout time.Duration, chaos bool) (bool, *tlsraw.ServerResponse, bool) {
	pc, raddr, err := dialer.DialUDP(ctx, addr)
	if err != nil {
		return false, nil, false
	}
	defer pc.Close()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = pc.SetReadDeadline(time.Now())
	})
	defer stopCancel()

	var dcid, scid [8]byte
	_, _ = rand.Read(dcid[:])
	_, _ = rand.Read(scid[:])

	dgrams, err := BuildVersionedInitialDatagrams(version, dcid[:], scid[:], handshakeBytes, 1200, chaos)
	if err != nil {
		return false, nil, false
	}
	v2Budget := NewAntiAmplificationBudget()
	for _, dg := range dgrams {
		v2Budget.RecordSent(len(dg))
	}
	_ = pc.SetDeadline(time.Now().Add(timeout))
	bc := transport.NewUDPBatchConn(pc)
	if _, err := bc.WriteBatch(raddr, dgrams); err != nil {
		return false, nil, false
	}
	res := readQUICInitialResponse(pc, dcid[:], version, v2Budget)
	return res.ok, res.sr, res.retry
}

func appendVarInt(dst []byte, v uint64) []byte {
	switch {
	case v < 64:
		return append(dst, byte(v))
	case v < 16384:
		return append(dst, byte(0x40|(v>>8)), byte(v))
	default:
		return append(dst, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	}
}

func appendVarInt2B(dst []byte, v uint64) []byte {
	return append(dst, byte(0x40|((v>>8)&0x3f)), byte(v))
}

func readVarInt(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	prefix := b[0] >> 6
	length := 1 << prefix
	if len(b) < length {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, length
}
