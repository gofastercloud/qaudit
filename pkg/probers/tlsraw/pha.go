package tlsraw

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/fips140"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
	"io"
	"net"
	"time"
)

const maxPHAHandshakeBuf = 64 * 1024

// ProbeTLS13PostHandshakeAuth performs a lightweight TLS 1.3 handshake
// advertising the post_handshake_auth (0x0031) extension and listens briefly
// after ClientFinished for an encrypted post-handshake CertificateRequest.
func (p *Prober) ProbeTLS13PostHandshakeAuth(ctx context.Context, addr, startTLSProto, sni string) (*CertificateRequestAudit, error) {
	conn, _, err := p.dialWithStartTLS(ctx, addr, startTLSProto, sni)
	if err != nil {
		return nil, err
	}
	defer func() { _ = p.dialer.CloseConn(conn, p.opts.Gentle) }()

	waitDur := min(50*time.Millisecond, p.opts.Timeout)
	if waitDur <= 0 {
		waitDur = 50 * time.Millisecond
	}
	_ = conn.SetDeadline(time.Now().Add(p.opts.Timeout + waitDur))

	var priv *ecdh.PrivateKey
	var errKey error
	fips140.WithoutEnforcement(func() {
		priv, errKey = ecdh.X25519().GenerateKey(rand.Reader)
	})
	if errKey != nil {
		return nil, errKey
	}

	var clientRandom [32]byte
	_, _ = rand.Read(clientRandom[:])

	chBody := buildPHAClientHelloBody(clientRandom[:], sni, priv.PublicKey().Bytes())
	chRec := make([]byte, 5+len(chBody))
	chRec[0] = 0x16
	chRec[1] = 0x03
	chRec[2] = 0x01
	binary.BigEndian.PutUint16(chRec[3:5], uint16(len(chBody)))
	copy(chRec[5:], chBody)

	if _, err := conn.Write(chRec); err != nil {
		return nil, err
	}

	shBody, err := readTLSPlainHandshakeMsg(conn, HandshakeServerHello)
	if err != nil {
		return nil, nil
	}

	shResp := ServerResponse{ExtensionData: make(map[uint16][]byte)}
	if err := ParseServerHelloBody(shBody[4:], &shResp); err != nil {
		return nil, err
	}
	if shResp.NegotiatedVersion != VersionTLS13 || shResp.IsHelloRetryRequest {
		return nil, nil
	}
	peerShare, ok := extractServerKeyShare(shBody, GroupX25519)
	if !ok {
		return nil, nil
	}

	var sharedSecret []byte
	var errECDH error
	fips140.WithoutEnforcement(func() {
		var pub *ecdh.PublicKey
		pub, errECDH = ecdh.X25519().NewPublicKey(peerShare)
		if errECDH == nil {
			sharedSecret, errECDH = priv.ECDH(pub)
		}
	})
	if errECDH != nil {
		return nil, errECDH
	}

	newHash := sha256.New
	if shResp.CipherSuite == 0x1302 { // TLS_AES_256_GCM_SHA384
		newHash = sha512.New384
	}
	hashSize := newHash().Size()

	th := newHash()
	th.Write(chBody)
	th.Write(shBody)
	chSHHash := th.Sum(nil)

	zeros := make([]byte, hashSize)
	earlySecret, err := hkdf.Extract(newHash, zeros, zeros)
	if err != nil {
		return nil, err
	}
	derivedSecret, err := tls13DeriveSecret(newHash, earlySecret, "derived", nil)
	if err != nil {
		return nil, err
	}
	hsSecret, err := hkdf.Extract(newHash, sharedSecret, derivedSecret)
	if err != nil {
		return nil, err
	}
	serverHSTraffic, err := tls13HKDFExpandLabel(newHash, hsSecret, "s hs traffic", chSHHash, hashSize)
	if err != nil {
		return nil, err
	}
	clientHSTraffic, err := tls13HKDFExpandLabel(newHash, hsSecret, "c hs traffic", chSHHash, hashSize)
	if err != nil {
		return nil, err
	}

	keyLen := 16
	if shResp.CipherSuite == 0x1302 {
		keyLen = 32
	}
	sHSKey, sHSIV, err := tls13TrafficKeys(newHash, serverHSTraffic, keyLen)
	if err != nil {
		return nil, err
	}
	cHSKey, cHSIV, err := tls13TrafficKeys(newHash, clientHSTraffic, keyLen)
	if err != nil {
		return nil, err
	}
	sHSAEAD, err := newAESGCM(sHSKey)
	if err != nil {
		return nil, err
	}
	cHSAEAD, err := newAESGCM(cHSKey)
	if err != nil {
		return nil, err
	}

	var sHSSeq uint64
	var hsBuf []byte
	gotFinished := false
	for !gotFinished {
		recType, payload, err := readTLSRecordRaw(conn)
		if err != nil {
			return nil, err
		}
		if recType == 0x14 { // ChangeCipherSpec
			continue
		}
		if recType == 0x15 { // Alert
			return nil, nil
		}
		if recType != 0x17 {
			continue
		}
		innerType, plain, err := tls13DecryptRecord(sHSAEAD, sHSIV, sHSSeq, payload)
		if err != nil {
			return nil, err
		}
		sHSSeq++
		if innerType != 0x16 {
			continue
		}
		if len(hsBuf)+len(plain) > maxPHAHandshakeBuf {
			return nil, ErrTruncatedRecord
		}
		hsBuf = append(hsBuf, plain...)
		for len(hsBuf) >= 4 {
			mLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if len(hsBuf) < 4+mLen {
				break
			}
			msg := hsBuf[:4+mLen]
			hsBuf = hsBuf[4+mLen:]
			th.Write(msg)
			if msg[0] == 0x14 { // Finished
				gotFinished = true
				break
			}
		}
	}

	serverFinHash := th.Sum(nil)

	// Send ClientFinished
	finKey, err := tls13HKDFExpandLabel(newHash, clientHSTraffic, "finished", nil, hashSize)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(newHash, finKey)
	mac.Write(serverFinHash)
	verifyData := mac.Sum(nil)

	cFinMsg := make([]byte, 4+len(verifyData))
	cFinMsg[0] = 0x14
	cFinMsg[1] = byte(len(verifyData) >> 16)
	cFinMsg[2] = byte(len(verifyData) >> 8)
	cFinMsg[3] = byte(len(verifyData))
	copy(cFinMsg[4:], verifyData)

	encFin := tls13EncryptRecord(cHSAEAD, cHSIV, 0, 0x16, cFinMsg)
	if _, err := conn.Write(encFin); err != nil {
		return nil, err
	}

	// Derive server application traffic keys to decrypt post-handshake CertificateRequest.
	derivedMaster, err := tls13DeriveSecret(newHash, hsSecret, "derived", nil)
	if err != nil {
		return nil, err
	}
	masterSecret, err := hkdf.Extract(newHash, zeros, derivedMaster)
	if err != nil {
		return nil, err
	}
	serverAppTraffic, err := tls13HKDFExpandLabel(newHash, masterSecret, "s ap traffic", serverFinHash, hashSize)
	if err != nil {
		return nil, err
	}
	sAppKey, sAppIV, err := tls13TrafficKeys(newHash, serverAppTraffic, keyLen)
	if err != nil {
		return nil, err
	}
	sAppAEAD, err := newAESGCM(sAppKey)
	if err != nil {
		return nil, err
	}

	_ = conn.SetReadDeadline(time.Now().Add(waitDur))
	var sAppSeq uint64
	var appHSBuf []byte
	for {
		recType, payload, err := readTLSRecordRaw(conn)
		if err != nil {
			return nil, nil
		}
		if recType != 0x17 {
			continue
		}
		innerType, plain, err := tls13DecryptRecord(sAppAEAD, sAppIV, sAppSeq, payload)
		if err != nil {
			return nil, nil
		}
		sAppSeq++
		if innerType != 0x16 {
			continue
		}
		if len(appHSBuf)+len(plain) > maxPHAHandshakeBuf {
			return nil, nil
		}
		appHSBuf = append(appHSBuf, plain...)
		for len(appHSBuf) >= 4 {
			mLen := int(appHSBuf[1])<<16 | int(appHSBuf[2])<<8 | int(appHSBuf[3])
			if len(appHSBuf) < 4+mLen {
				break
			}
			mType := appHSBuf[0]
			body := appHSBuf[4 : 4+mLen]
			appHSBuf = appHSBuf[4+mLen:]
			if mType == HandshakeCertificateRequest {
				aud, err := ParseCertificateRequest(body)
				if err != nil {
					return nil, err
				}
				aud.PostHandshakeAuth = true
				return &aud, nil
			}
		}
	}
}

func buildPHAClientHelloBody(random []byte, sni string, x25519Pub []byte) []byte {
	var exts []byte
	if sni != "" && net.ParseIP(sni) == nil {
		var sniExt []byte
		sniListLen := 3 + len(sni)
		sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(sniListLen))
		sniExt = append(sniExt, 0x00)
		sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(len(sni)))
		sniExt = append(sniExt, sni...)
		exts = appendTLSExt(exts, ExtServerName, sniExt)
	}
	// supported_versions: TLS 1.3 (0x0304)
	exts = appendTLSExt(exts, ExtSupportedVersions, []byte{0x02, 0x03, 0x04})
	// supported_groups: X25519 (0x001D)
	exts = appendTLSExt(exts, ExtSupportedGroups, []byte{0x00, 0x02, 0x00, 0x1D})
	// signature_algorithms
	exts = appendTLSExt(exts, ExtSignatureAlgorithms, []byte{0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x05, 0x03})
	// key_share: X25519
	var ks []byte
	ks = binary.BigEndian.AppendUint16(ks, uint16(4+len(x25519Pub)))
	ks = binary.BigEndian.AppendUint16(ks, GroupX25519)
	ks = binary.BigEndian.AppendUint16(ks, uint16(len(x25519Pub)))
	ks = append(ks, x25519Pub...)
	exts = appendTLSExt(exts, 0x0033, ks)
	// post_handshake_auth (0x0031): empty extension
	exts = appendTLSExt(exts, ExtPostHandshakeAuth, nil)

	var body []byte
	body = binary.BigEndian.AppendUint16(body, 0x0303)
	body = append(body, random...)
	body = append(body, 0x00) // session_id len
	// cipher suites: TLS_AES_128_GCM_SHA256 (0x1301), TLS_AES_256_GCM_SHA384 (0x1302)
	body = binary.BigEndian.AppendUint16(body, 4)
	body = binary.BigEndian.AppendUint16(body, 0x1301)
	body = binary.BigEndian.AppendUint16(body, 0x1302)
	body = append(body, 0x01, 0x00) // compression: null
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	msg := make([]byte, 4+len(body))
	msg[0] = 0x01
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg
}

func appendTLSExt(buf []byte, extType uint16, data []byte) []byte {
	buf = binary.BigEndian.AppendUint16(buf, extType)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(data)))
	return append(buf, data...)
}

func readTLSRecordRaw(conn net.Conn) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, nil, err
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > MaxRecordPayload {
		return 0, nil, ErrTruncatedRecord
	}
	payload := make([]byte, recLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

func readTLSPlainHandshakeMsg(conn net.Conn, wantType byte) ([]byte, error) {
	var buf []byte
	for {
		recType, payload, err := readTLSRecordRaw(conn)
		if err != nil {
			return nil, err
		}
		if recType != 0x16 {
			continue
		}
		if len(buf)+len(payload) > maxPHAHandshakeBuf {
			return nil, ErrTruncatedRecord
		}
		buf = append(buf, payload...)
		if len(buf) >= 4 {
			mLen := int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
			if len(buf) >= 4+mLen {
				if buf[0] != wantType {
					return nil, ErrTruncatedRecord
				}
				return buf[:4+mLen], nil
			}
		}
	}
}

func extractServerKeyShare(shMsg []byte, wantGroup uint16) ([]byte, bool) {
	if len(shMsg) < 4+38 {
		return nil, false
	}
	body := shMsg[4:]
	sidLen := int(body[34])
	pos := 35 + sidLen + 2 + 1
	if pos+2 > len(body) {
		return nil, false
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extLen > len(body) {
		return nil, false
	}
	exts := body[pos : pos+extLen]
	for len(exts) >= 4 {
		eType := binary.BigEndian.Uint16(exts[0:2])
		eLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if eLen > len(exts) {
			break
		}
		if eType == 0x0033 && eLen >= 4 {
			grp := binary.BigEndian.Uint16(exts[0:2])
			kLen := int(binary.BigEndian.Uint16(exts[2:4]))
			if grp == wantGroup && 4+kLen <= eLen {
				return bytes.Clone(exts[4 : 4+kLen]), true
			}
		}
		exts = exts[eLen:]
	}
	return nil, false
}

func tls13HKDFExpandLabel(newHash func() hash.Hash, secret []byte, label string, ctx []byte, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	var info []byte
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(ctx)))
	info = append(info, ctx...)
	return hkdf.Expand(newHash, secret, string(info), length)
}

func tls13DeriveSecret(newHash func() hash.Hash, secret []byte, label string, msgHash []byte) ([]byte, error) {
	if msgHash == nil {
		h := newHash()
		msgHash = h.Sum(nil)
	}
	return tls13HKDFExpandLabel(newHash, secret, label, msgHash, newHash().Size())
}

func tls13TrafficKeys(newHash func() hash.Hash, secret []byte, keyLen int) ([]byte, []byte, error) {
	key, err := tls13HKDFExpandLabel(newHash, secret, "key", nil, keyLen)
	if err != nil {
		return nil, nil, err
	}
	iv, err := tls13HKDFExpandLabel(newHash, secret, "iv", nil, 12)
	if err != nil {
		return nil, nil, err
	}
	return key, iv, nil
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	var aead cipher.AEAD
	var err error
	fips140.WithoutEnforcement(func() {
		var blk cipher.Block
		blk, err = aes.NewCipher(key)
		if err == nil {
			aead, err = cipher.NewGCM(blk)
		}
	})
	return aead, err
}

func tls13Nonce(iv []byte, seq uint64) []byte {
	nonce := make([]byte, 12)
	copy(nonce, iv)
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	for i := range 8 {
		nonce[4+i] ^= seqBytes[i]
	}
	return nonce
}

func tls13DecryptRecord(aead cipher.AEAD, iv []byte, seq uint64, ciphertext []byte) (byte, []byte, error) {
	var aad [5]byte
	aad[0] = 0x17
	aad[1] = 0x03
	aad[2] = 0x03
	binary.BigEndian.PutUint16(aad[3:5], uint16(len(ciphertext)))
	var plain []byte
	var err error
	fips140.WithoutEnforcement(func() {
		plain, err = aead.Open(nil, tls13Nonce(iv, seq), ciphertext, aad[:])
	})
	if err != nil {
		return 0, nil, err
	}
	for i := len(plain) - 1; i >= 0; i-- {
		if plain[i] != 0 {
			return plain[i], plain[:i], nil
		}
	}
	return 0, nil, ErrTruncatedRecord
}

func tls13EncryptRecord(aead cipher.AEAD, iv []byte, seq uint64, innerType byte, content []byte) []byte {
	plain := make([]byte, len(content)+1)
	copy(plain, content)
	plain[len(content)] = innerType
	ctLen := len(plain) + aead.Overhead()
	var aad [5]byte
	aad[0] = 0x17
	aad[1] = 0x03
	aad[2] = 0x03
	binary.BigEndian.PutUint16(aad[3:5], uint16(ctLen))
	var ct []byte
	fips140.WithoutEnforcement(func() {
		ct = aead.Seal(nil, tls13Nonce(iv, seq), plain, aad[:])
	})
	rec := make([]byte, 5+len(ct))
	copy(rec[:5], aad[:])
	copy(rec[5:], ct)
	return rec
}
