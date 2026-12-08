package quicdtls

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// QUICVersion2 is RFC 9369 QUIC version 2 (0x6b3343cf).
const QUICVersion2 uint32 = 0x6b3343cf

// RFC 9369 Section 3.1 QUIC v2 Initial Salt.
var quicV2InitialSalt = []byte{
	0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb,
	0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
	0xf9, 0xbd, 0x2e, 0xd9,
}

func deriveInitialSecretsForVersion(version uint32, dcid []byte, isClient bool) (quicSecrets, error) {
	var sec quicSecrets
	var err error
	fips140.WithoutEnforcement(func() {
		sec, err = deriveInitialSecretsForVersionRaw(version, dcid, isClient)
	})
	return sec, err
}

func deriveInitialSecretsForVersionRaw(version uint32, dcid []byte, isClient bool) (quicSecrets, error) {
	salt := quicV1InitialSalt
	keyLbl, ivLbl, hpLbl := "quic key", "quic iv", "quic hp"
	if version == QUICVersion2 {
		salt = quicV2InitialSalt
		keyLbl, ivLbl, hpLbl = "quicv2 key", "quicv2 iv", "quicv2 hp"
	}

	initialSecret, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return quicSecrets{}, err
	}
	dirLabel := "server in"
	if isClient {
		dirLabel = "client in"
	}
	secret, err := hkdfExpandLabel(initialSecret, dirLabel, 32)
	if err != nil {
		return quicSecrets{}, err
	}
	key, err := hkdfExpandLabel(secret, keyLbl, 16)
	if err != nil {
		return quicSecrets{}, err
	}
	iv, err := hkdfExpandLabel(secret, ivLbl, 12)
	if err != nil {
		return quicSecrets{}, err
	}
	hp, err := hkdfExpandLabel(secret, hpLbl, 16)
	if err != nil {
		return quicSecrets{}, err
	}
	return quicSecrets{key: key, iv: iv, hp: hp}, nil
}

func longHeaderInitialTypeBits(version uint32) byte {
	if version == QUICVersion2 {
		return 0x01 // RFC 9369 §3.2: Initial = 0b01
	}
	return 0x00 // RFC 9000: Initial = 0b00
}

func decodeLongHeaderPacketKind(version uint32, pktType byte) (isInitial, isRetry bool) {
	if version == QUICVersion2 {
		// RFC 9369: Retry = 0b00, Initial = 0b01, 0-RTT = 0b10, Handshake = 0b11
		return pktType == 0x01, pktType == 0x00
	}
	// RFC 9000: Initial = 0b00, 0-RTT = 0b01, Handshake = 0b10, Retry = 0b11
	return pktType == 0x00, pktType == 0x03
}

// BuildVersionedInitialDatagrams encodes client-side QUIC v1 (0x00000001) or QUIC v2 (0x6b3343cf)
// Initial packets ("client in" secrets). When chaosMode is true, the ClientHello CRYPTO payload is split into
// 3 out-of-order CRYPTO frames interspersed with PING (0x01) + PADDING (0x00) frames
// to detect middlebox QUIC ossification drops (--quic-chaos-probe).
func BuildVersionedInitialDatagrams(version uint32, dcid, scid, clientHelloHandshake []byte, maxDatagram int, chaosMode bool) ([][]byte, error) {
	return buildVersionedInitialDatagrams(version, dcid, scid, clientHelloHandshake, maxDatagram, chaosMode, true)
}

// BuildVersionedServerInitialDatagrams encodes server-side QUIC v1 (0x00000001) or QUIC v2 (0x6b3343cf)
// Initial packets ("server in" secrets) matching DecryptInitialPacketVersioned(..., false).
func BuildVersionedServerInitialDatagrams(version uint32, dcid, scid, payload []byte, maxDatagram int, chaosMode bool) ([][]byte, error) {
	return buildVersionedInitialDatagrams(version, dcid, scid, payload, maxDatagram, chaosMode, false)
}

func buildVersionedInitialDatagrams(version uint32, dcid, scid, payload []byte, maxDatagram int, chaosMode bool, isClient bool) ([][]byte, error) {
	if maxDatagram < 1200 {
		maxDatagram = 1200
	}
	sec, err := deriveInitialSecretsForVersion(version, dcid, isClient)
	if err != nil {
		return nil, err
	}
	var block cipher.Block
	var aead cipher.AEAD
	var hpBlock cipher.Block
	var aesErr error
	fips140.WithoutEnforcement(func() {
		block, aesErr = aes.NewCipher(sec.key)
		if aesErr != nil {
			return
		}
		aead, aesErr = cipher.NewGCM(block)
		if aesErr != nil {
			return
		}
		hpBlock, aesErr = aes.NewCipher(sec.hp)
	})
	if aesErr != nil {
		return nil, aesErr
	}

	type chunk struct {
		off  int
		data []byte
	}
	var chunks []chunk
	const maxChunk = 1000
	if chaosMode && len(payload) > 30 {
		s1 := len(payload) / 3
		s2 := (2 * len(payload)) / 3
		// Out-of-order emission: middle -> tail -> head
		rawChunks := []chunk{
			{off: s1, data: payload[s1:s2]},
			{off: s2, data: payload[s2:]},
			{off: 0, data: payload[:s1]},
		}
		for _, rc := range rawChunks {
			if len(rc.data) <= maxChunk {
				chunks = append(chunks, rc)
				continue
			}
			for off := 0; off < len(rc.data); {
				end := min(off+maxChunk, len(rc.data))
				chunks = append(chunks, chunk{off: rc.off + off, data: rc.data[off:end]})
				off = end
			}
		}
	} else {
		for off := 0; off < len(payload); {
			end := min(off+maxChunk, len(payload))
			chunks = append(chunks, chunk{off: off, data: payload[off:end]})
			off = end
		}
	}

	datagrams := make([][]byte, 0, len(chunks))
	pnTypeBits := longHeaderInitialTypeBits(version) << 4

	for pktNum, ch := range chunks {
		var plain []byte
		if chaosMode {
			plain = append(plain, 0x01, 0x00) // PING + PADDING
		}
		plain = append(plain, 0x06) // CRYPTO frame
		plain = appendVarInt(plain, uint64(ch.off))
		plain = appendVarInt(plain, uint64(len(ch.data)))
		plain = append(plain, ch.data...)
		if chaosMode {
			plain = append(plain, 0x01) // trailing PING
		}

		hdrBase := make([]byte, 0, 32)
		pnLen := 2
		hdrBase = append(hdrBase, 0xc0|pnTypeBits|byte(pnLen-1))
		hdrBase = binary.BigEndian.AppendUint32(hdrBase, version)
		hdrBase = append(hdrBase, byte(len(dcid)))
		hdrBase = append(hdrBase, dcid...)
		hdrBase = append(hdrBase, byte(len(scid)))
		hdrBase = append(hdrBase, scid...)
		hdrBase = appendVarInt(hdrBase, 0) // token len

		targetPad := 0
		baseOverhead := len(hdrBase) + 2 + pnLen + len(plain) + 16
		if baseOverhead < maxDatagram {
			targetPad = maxDatagram - baseOverhead
		}
		if targetPad > 0 {
			plain = append(plain, make([]byte, targetPad)...)
		}

		pktPayloadLen := pnLen + len(plain) + 16
		hdr := appendVarInt(hdrBase, uint64(pktPayloadLen))
		pnOffset := len(hdr)
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(pktNum))

		nonce := make([]byte, 12)
		copy(nonce, sec.iv)
		var pnBytes [12]byte
		binary.BigEndian.PutUint64(pnBytes[4:], uint64(pktNum))
		for i := range nonce {
			nonce[i] ^= pnBytes[i]
		}
		var ciphertext []byte
		fips140.WithoutEnforcement(func() {
			ciphertext = aead.Seal(nil, nonce, plain, hdr)
		})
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
	}
	return datagrams, nil
}

// DecryptInitialPacketVersioned auto-detects QUIC v1 or RFC 9369 QUIC v2 Initial packets
// (and extracts client or server CRYPTO fragments). Exported for Forge & unit tests.
func DecryptInitialPacketVersioned(pkt, dcid []byte, fromClient bool) (uint32, []CryptoFragment, bool, error) {
	if len(pkt) < 7 {
		return 0, nil, false, errors.New("quic: short packet")
	}
	first := pkt[0]
	if (first & 0x80) == 0 {
		return 0, nil, false, errors.New("quic: not a long header packet")
	}
	pktType := (first & 0x30) >> 4
	ver := binary.BigEndian.Uint32(pkt[1:5])
	if ver == 0 {
		return ver, nil, false, errors.New("quic: version negotiation packet")
	}
	isInit, isRetry := decodeLongHeaderPacketKind(ver, pktType)
	if isRetry {
		return ver, nil, true, nil
	}
	if !isInit {
		return ver, nil, false, fmt.Errorf("quic: non-initial packet type %d for version 0x%08x", pktType, ver)
	}

	off := 5
	if off >= len(pkt) {
		return ver, nil, false, errors.New("quic: truncated dcid len")
	}
	dlen := int(pkt[off])
	off++
	if off+dlen >= len(pkt) {
		return ver, nil, false, errors.New("quic: truncated dcid")
	}
	if len(dcid) == 0 {
		dcid = pkt[off : off+dlen]
	}
	off += dlen
	slen := int(pkt[off])
	off++
	if off+slen >= len(pkt) {
		return ver, nil, false, errors.New("quic: truncated scid")
	}
	off += slen

	tokLen, n := readVarInt(pkt[off:])
	if n <= 0 || off+n+int(tokLen) > len(pkt) {
		return ver, nil, false, errors.New("quic: invalid token")
	}
	off += n + int(tokLen)

	pktLen, n := readVarInt(pkt[off:])
	if n <= 0 {
		return ver, nil, false, errors.New("quic: invalid packet length")
	}
	off += n
	pnOffset := off
	if pnOffset+4+16 > len(pkt) {
		return ver, nil, false, errors.New("quic: packet too short for HP sample")
	}

	sec, err := deriveInitialSecretsForVersion(ver, dcid, fromClient)
	if err != nil {
		return ver, nil, false, err
	}
	hpBlock, err := aes.NewCipher(sec.hp)
	if err != nil {
		return ver, nil, false, err
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])

	unmaskedFirst := first ^ (mask[0] & 0x0f)
	pnLen := int(unmaskedFirst&0x03) + 1
	if pnOffset+pnLen > len(pkt) {
		return ver, nil, false, errors.New("quic: truncated packet number")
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
		return ver, nil, false, errors.New("quic: truncated AEAD payload")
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
		return ver, nil, false, fmt.Errorf("quicv2: initial decrypt failed: %w", err)
	}

	return ver, parsePlainFrames(plain), false, nil
}
