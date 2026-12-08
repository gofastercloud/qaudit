package sshraw

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"
)

const (
	SSH2CertTypeHost uint32 = 2
)

// HostKeyCertAudit captures OpenSSH host key or *-cert-v01@openssh.com / draft-ietf-sshm-cert
// validation findings extracted from K_S in SSH_MSG_KEX_ECDH_REPLY.
type HostKeyCertAudit struct {
	KeyType          string   `json:"key_type"`
	KeyBits          int      `json:"key_bits,omitempty"`
	IsCertificate    bool     `json:"is_certificate"`
	CertType         uint32   `json:"cert_type,omitempty"`
	Principals       []string `json:"principals,omitempty"`
	ValidAfter       uint64   `json:"valid_after,omitempty"`
	ValidBefore      uint64   `json:"valid_before,omitempty"`
	SignatureKeyType string   `json:"signature_key_type,omitempty"`
	CAFingerprint    string   `json:"ca_fingerprint,omitempty"`
	Violations       []string `json:"violations,omitempty"`
}

// ParseSSHKexReplyKS extracts K_S from an SSH_MSG_KEX_ECDH_REPLY (msg 31) payload.
func ParseSSHKexReplyKS(kexReplyPayload []byte) ([]byte, error) {
	if len(kexReplyPayload) < 5 || kexReplyPayload[0] != 31 {
		return nil, errors.New("ssh: not SSH_MSG_KEX_ECDH_REPLY (31)")
	}
	ksLen := int(binary.BigEndian.Uint32(kexReplyPayload[1:5]))
	if ksLen <= 0 || 5+ksLen > len(kexReplyPayload) {
		return nil, errors.New("ssh: truncated K_S host key blob")
	}
	return kexReplyPayload[5 : 5+ksLen], nil
}

// InspectHostKeyOrCert parses a wire SSH public key or OpenSSH *-cert-v01@openssh.com
// certificate (K_S) and validates host cert role, principals, validity window, and CA strength.
// Exported for FuzzSSHCertV01Parser.
func InspectHostKeyOrCert(ks []byte, targetHost string, now time.Time) (*HostKeyCertAudit, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	keyType, rest, err := readSSHString(ks)
	if err != nil {
		return nil, err
	}
	kt := string(keyType)
	aud := &HostKeyCertAudit{
		KeyType:       kt,
		IsCertificate: strings.Contains(kt, "-cert-v01@openssh.com") || strings.Contains(kt, "sshm-cert"),
	}

	if !aud.IsCertificate {
		switch kt {
		case "ssh-ed25519", "ssh-mldsa44-ed25519":
			aud.KeyBits = 256
		case "ecdsa-sha2-nistp256":
			aud.KeyBits = 256
		case "ecdsa-sha2-nistp384":
			aud.KeyBits = 384
		case "ssh-rsa":
			if _, rest2, err := readSSHString(rest); err == nil { // e
				if nBytes, _, err := readSSHString(rest2); err == nil && len(nBytes) > 0 {
					aud.KeyBits = len(bytes.TrimLeft(nBytes, "\x00")) * 8
				}
			}
		}
		return aud, nil
	}

	// OpenSSH certificate format:
	// string nonce; <key-specific fields>; uint64 serial; uint32 type; string key_id;
	// string valid_principals; uint64 valid_after; uint64 valid_before;
	// string critical_options; string extensions; string reserved; string signature_key; string signature
	_, cur, err := readSSHString(rest) // nonce
	if err != nil {
		return nil, err
	}
	switch {
	case strings.HasPrefix(kt, "ssh-ed25519"):
		_, cur, err = readSSHString(cur) // pk
	case strings.HasPrefix(kt, "ssh-rsa"):
		_, cur, err = readSSHString(cur) // e
		if err == nil {
			var n []byte
			n, cur, err = readSSHString(cur)
			if err == nil {
				aud.KeyBits = len(bytes.TrimLeft(n, "\x00")) * 8
			}
		}
	case strings.HasPrefix(kt, "ecdsa-sha2-"):
		_, cur, err = readSSHString(cur) // curve
		if err == nil {
			_, cur, err = readSSHString(cur) // Q
		}
	default:
		_, cur, err = readSSHString(cur)
	}
	if err != nil || len(cur) < 12 {
		return nil, errors.New("sshcert: truncated certificate key/serial/type fields")
	}
	cur = cur[8:] // skip uint64 serial
	aud.CertType = binary.BigEndian.Uint32(cur[0:4])
	cur = cur[4:]

	if aud.CertType != SSH2CertTypeHost {
		aud.Violations = append(aud.Violations, "SSH_CERT_NOT_HOST_TYPE")
	}

	_, cur, err = readSSHString(cur) // key_id
	if err != nil {
		return nil, err
	}
	principalsRaw, cur, err := readSSHString(cur)
	if err != nil {
		return nil, err
	}
	for p := principalsRaw; len(p) > 0; {
		var name []byte
		name, p, err = readSSHString(p)
		if err != nil {
			break
		}
		aud.Principals = append(aud.Principals, string(name))
	}
	if targetHost != "" && len(aud.Principals) > 0 && !slices.Contains(aud.Principals, targetHost) {
		aud.Violations = append(aud.Violations, "SSH_CERT_PRINCIPAL_MISMATCH")
	}

	if len(cur) < 16 {
		return nil, errors.New("sshcert: truncated validity window")
	}
	aud.ValidAfter = binary.BigEndian.Uint64(cur[0:8])
	aud.ValidBefore = binary.BigEndian.Uint64(cur[8:16])
	cur = cur[16:]

	nowU := uint64(now.Unix())
	if nowU < aud.ValidAfter || (aud.ValidBefore != ^uint64(0) && nowU >= aud.ValidBefore) {
		aud.Violations = append(aud.Violations, "SSH_CERT_EXPIRED_OR_NOT_YET_VALID")
	}

	// critical_options, extensions, reserved, signature_key
	for i := 0; i < 3; i++ {
		_, cur, err = readSSHString(cur)
		if err != nil {
			return aud, nil
		}
	}
	caKey, _, err := readSSHString(cur)
	if err == nil && len(caKey) > 4 {
		caSum := sha256.Sum256(caKey)
		aud.CAFingerprint = hex.EncodeToString(caSum[:])
		if caType, _, err := readSSHString(caKey); err == nil {
			aud.SignatureKeyType = string(caType)
			if aud.SignatureKeyType == "ssh-dss" || aud.SignatureKeyType == "ssh-rsa" {
				aud.Violations = append(aud.Violations, "SSH_CERT_WEAK_CA_KEY:"+aud.SignatureKeyType)
			}
		}
	}

	return aud, nil
}

func readSSHString(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("ssh: truncated string len")
	}
	n := int(binary.BigEndian.Uint32(b[0:4]))
	if n < 0 || 4+n > len(b) {
		return nil, nil, errors.New("ssh: truncated string body")
	}
	return b[4 : 4+n], b[4+n:], nil
}
