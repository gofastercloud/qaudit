package sshraw

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
)

const (
	sshMsgExtInfo      uint8 = 7
	sshMsgNewKeys      uint8 = 21
	sshMsgKexECDHInit  uint8 = 30
	sshMsgKexECDHReply uint8 = 31
)

// ParseExtInfoPayload parses an unpadded RFC 8308 SSH_MSG_EXT_INFO payload
// (starting at msg type 7) and extracts server-sig-algs, weak user-auth algorithms,
// and PQC user-auth algorithms.
func ParseExtInfoPayload(payload []byte) (serverSigAlgs, weakAuth, pqcAuth []string, err error) {
	if len(payload) < 5 || payload[0] != sshMsgExtInfo {
		return nil, nil, nil, errors.New("ssh: invalid SSH_MSG_EXT_INFO payload")
	}
	count := binary.BigEndian.Uint32(payload[1:5])
	if count > 64 {
		count = 64
	}
	cur := payload[5:]
	for i := uint32(0); i < count; i++ {
		nameB, next, err := readSSHString(cur)
		if err != nil {
			break
		}
		valB, next2, err := readSSHString(next)
		if err != nil {
			break
		}
		cur = next2
		if string(nameB) == "server-sig-algs" && len(valB) > 0 {
			for _, alg := range strings.Split(string(valB), ",") {
				alg = strings.TrimSpace(alg)
				if alg == "" {
					continue
				}
				serverSigAlgs = append(serverSigAlgs, alg)
				if alg == "ssh-rsa" || alg == "ssh-dss" {
					weakAuth = append(weakAuth, alg)
				}
				if strings.Contains(alg, "mldsa") || strings.Contains(alg, "slhdsa") {
					pqcAuth = append(pqcAuth, alg)
				}
			}
		}
	}
	return serverSigAlgs, weakAuth, pqcAuth, nil
}

// negotiatePreAuthExtInfo continues a curve25519-sha256 SSH handshake after SSH_MSG_KEXINIT,
// performs SSH_MSG_NEWKEYS, reads encrypted SSH_MSG_EXT_INFO (msg 7) within a 250ms bound,
// and returns BEFORE ever emitting SSH_MSG_SERVICE_REQUEST("ssh-userauth") (FR-DELTA-06).
func negotiatePreAuthExtInfo(conn net.Conn, br *bufio.Reader, vC, vS string, iC, iS []byte, tx *model.SSHTranscript) {
	if tx == nil || !slices.Contains(tx.KexAlgorithms, "curve25519-sha256") {
		return
	}
	encAlg := pickSupportedGCM(tx.EncryptionS2C)
	if encAlg == "" {
		return
	}
	strictKex := slices.Contains(tx.KexAlgorithms, "kex-strict-s-v00@openssh.com")

	var priv *ecdh.PrivateKey
	var err error
	fips140.WithoutEnforcement(func() {
		priv, err = ecdh.X25519().GenerateKey(rand.Reader)
	})
	if err != nil || priv == nil {
		return
	}
	qC := priv.PublicKey().Bytes()

	// Send SSH_MSG_KEX_ECDH_INIT (30)
	initPayload := make([]byte, 0, 1+4+len(qC))
	initPayload = append(initPayload, sshMsgKexECDHInit)
	initPayload = binary.BigEndian.AppendUint32(initPayload, uint32(len(qC)))
	initPayload = append(initPayload, qC...)
	_ = conn.SetDeadline(time.Now().Add(250 * time.Millisecond))
	if _, err := conn.Write(frameClearSSHPacket(initPayload)); err != nil {
		return
	}

	seqS2C := uint32(1) // server KEXINIT was seq 0
	if strictKex {
		seqS2C = 1
	}

	var kS, qS []byte
	var gotNewKeys bool
	for step := 0; step < 4 && !gotNewKeys; step++ {
		pktPayload, err := readClearSSHPacket(br)
		if err != nil || len(pktPayload) == 0 {
			return
		}
		switch pktPayload[0] {
		case sshMsgKexECDHReply:
			seqS2C++
			var rerr error
			kS, qS, rerr = parseKexECDHReply(pktPayload[1:])
			if rerr != nil {
				return
			}
		case sshMsgNewKeys:
			seqS2C++
			gotNewKeys = true
		default:
			seqS2C++
		}
	}
	if !gotNewKeys || len(kS) == 0 || len(qS) != 32 {
		return
	}

	var sharedSecret []byte
	fips140.WithoutEnforcement(func() {
		peerPub, perr := ecdh.X25519().NewPublicKey(qS)
		if perr != nil {
			return
		}
		sharedSecret, err = priv.ECDH(peerPub)
	})
	if err != nil || len(sharedSecret) == 0 {
		return
	}

	// Send client SSH_MSG_NEWKEYS (21) immediately prior to reading EXT_INFO.
	// Strictly NEVER send SSH_MSG_SERVICE_REQUEST ("ssh-userauth").
	if _, err := conn.Write(frameClearSSHPacket([]byte{sshMsgNewKeys})); err != nil {
		return
	}

	h := computeCurve25519ExchangeHash(vC, vS, iC, iS, kS, qC, qS, sharedSecret)
	kMPInt := encodeMPInt(sharedSecret)
	ivS2C := deriveSSHKey(kMPInt, h, h, 'B', 12)
	keyLen := 16
	if strings.HasPrefix(encAlg, "aes256") || strings.HasPrefix(encAlg, "chacha20") {
		keyLen = 32
	}
	keyS2C := deriveSSHKey(kMPInt, h, h, 'D', keyLen)
	if encAlg == "aes256-gcm@openssh.com" || encAlg == "aes128-gcm@openssh.com" {
		var extPayload []byte
		var rerr error
		fips140.WithoutEnforcement(func() {
			block, berr := aes.NewCipher(keyS2C)
			if berr != nil {
				rerr = berr
				return
			}
			aead, aerr := cipher.NewGCM(block)
			if aerr != nil {
				rerr = aerr
				return
			}
			extPayload, rerr = readGCMSSHPacket(br, aead, ivS2C)
		})
		if rerr != nil || len(extPayload) == 0 || extPayload[0] != sshMsgExtInfo {
			return
		}
		if sigAlgs, weak, pqc, perr := ParseExtInfoPayload(extPayload); perr == nil {
			tx.ExtInfoServerSigAlgs = sigAlgs
			tx.ExtInfoWeakUserAuth = weak
			tx.ExtInfoPQCUserAuth = pqc
		}
	}
}

func pickSupportedGCM(algs []string) string {
	for _, a := range algs {
		if a == "aes256-gcm@openssh.com" || a == "aes128-gcm@openssh.com" {
			return a
		}
	}
	return ""
}

func frameClearSSHPacket(payload []byte) []byte {
	padLen := 8 - ((len(payload) + 5) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := 1 + len(payload) + padLen
	out := make([]byte, 0, 4+pktLen)
	out = binary.BigEndian.AppendUint32(out, uint32(pktLen))
	out = append(out, byte(padLen))
	out = append(out, payload...)
	out = append(out, make([]byte, padLen)...)
	return out
}

func readClearSSHPacket(br *bufio.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[0:4])
	padLen := hdr[4]
	if pktLen < 2 || pktLen > maxKexPacketSize {
		return nil, errors.New("ssh: invalid packet length")
	}
	body := make([]byte, int(pktLen)-1)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, err
	}
	payLen := len(body) - int(padLen)
	if payLen <= 0 {
		return nil, errors.New("ssh: invalid pad length")
	}
	return body[:payLen], nil
}

func readGCMSSHPacket(br *bufio.Reader, aead cipher.AEAD, iv []byte) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
		return nil, err
	}
	pktLen := binary.BigEndian.Uint32(lenBuf[:])
	if pktLen < 2 || pktLen > maxKexPacketSize {
		return nil, errors.New("ssh: invalid encrypted packet len")
	}
	cipherPlusTag := make([]byte, int(pktLen)+aead.Overhead())
	if _, err := io.ReadFull(br, cipherPlusTag); err != nil {
		return nil, err
	}
	var plain []byte
	var err error
	fips140.WithoutEnforcement(func() {
		plain, err = aead.Open(nil, iv, cipherPlusTag, lenBuf[:])
	})
	if err != nil || len(plain) < 2 {
		return nil, errors.New("ssh: AES-GCM EXT_INFO decrypt failed")
	}
	padLen := int(plain[0])
	if 1+padLen >= len(plain) {
		return nil, errors.New("ssh: invalid EXT_INFO pad")
	}
	return plain[1 : len(plain)-padLen], nil
}

func parseKexECDHReply(body []byte) (kS, qS []byte, err error) {
	kS, rest, err := readSSHString(body)
	if err != nil {
		return nil, nil, err
	}
	qS, _, err = readSSHString(rest)
	return kS, qS, err
}

func computeCurve25519ExchangeHash(vC, vS string, iC, iS, kS, qC, qS, shared []byte) []byte {
	h := sha256.New()
	writeStr := func(b []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		_, _ = h.Write(l[:])
		_, _ = h.Write(b)
	}
	writeStr([]byte(vC))
	writeStr([]byte(vS))
	writeStr(iC)
	writeStr(iS)
	writeStr(kS)
	writeStr(qC)
	writeStr(qS)
	writeStr(encodeMPIntBytes(shared))
	return h.Sum(nil)
}

func encodeMPIntBytes(raw []byte) []byte {
	i := 0
	for i < len(raw) && raw[i] == 0 {
		i++
	}
	trimmed := raw[i:]
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0]&0x80 != 0 {
		out := make([]byte, 1+len(trimmed))
		out[0] = 0
		copy(out[1:], trimmed)
		return out
	}
	return trimmed
}

func encodeMPInt(raw []byte) []byte {
	b := encodeMPIntBytes(raw)
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(b)))
	copy(out[4:], b)
	return out
}

func deriveSSHKey(kMPInt, h, sessionID []byte, letter byte, wantLen int) []byte {
	var out []byte
	hash := sha256.New()
	_, _ = hash.Write(kMPInt)
	_, _ = hash.Write(h)
	_, _ = hash.Write([]byte{letter})
	_, _ = hash.Write(sessionID)
	out = append(out, hash.Sum(nil)...)
	for len(out) < wantLen {
		hash.Reset()
		_, _ = hash.Write(kMPInt)
		_, _ = hash.Write(h)
		_, _ = hash.Write(out)
		out = append(out, hash.Sum(nil)...)
	}
	return out[:wantLen]
}

// WrapEXTInfoPacketForTest builds an AES-GCM encrypted SSH_MSG_EXT_INFO packet for tests and Forge personas.
func WrapEXTInfoPacketForTest(sharedB, hB []byte, encAlg, serverSigAlgs string) ([]byte, error) {
	keyLen := 16
	if encAlg == "aes256-gcm@openssh.com" {
		keyLen = 32
	}
	kMPInt := encodeMPInt(sharedB)
	iv := deriveSSHKey(kMPInt, hB, hB, 'B', 12)
	key := deriveSSHKey(kMPInt, hB, hB, 'D', keyLen)
	var sealed []byte
	var encErr error
	var lenBuf [4]byte
	fips140.WithoutEnforcement(func() {
		block, err := aes.NewCipher(key)
		if err != nil {
			encErr = err
			return
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			encErr = err
			return
		}
		var payload []byte
		payload = append(payload, sshMsgExtInfo)
		payload = binary.BigEndian.AppendUint32(payload, 1)
		name := "server-sig-algs"
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(name)))
		payload = append(payload, name...)
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(serverSigAlgs)))
		payload = append(payload, serverSigAlgs...)

		padLen := 8 - ((len(payload) + 1) % 8)
		if padLen < 4 {
			padLen += 8
		}
		inner := make([]byte, 0, 1+len(payload)+padLen)
		inner = append(inner, byte(padLen))
		inner = append(inner, payload...)
		inner = append(inner, make([]byte, padLen)...)

		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(inner)))
		sealed = aead.Seal(nil, iv, inner, lenBuf[:])
	})
	if encErr != nil {
		return nil, encErr
	}
	return append(lenBuf[:], sealed...), nil
}
