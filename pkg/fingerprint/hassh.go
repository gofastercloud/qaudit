package fingerprint

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
)

// ComputeHASSH computes Salesforce's BSD-3-Clause SSH Server HASSH fingerprint:
// MD5(kex;encryption_s2c;mac_s2c;compression_s2c).
func ComputeHASSH(tx *model.SSHTranscript) string {
	if tx == nil {
		return ""
	}
	raw := strings.Join([]string{
		strings.Join(tx.KexAlgorithms, ","),
		strings.Join(tx.EncryptionS2C, ","),
		strings.Join(tx.MACS2C, ","),
		strings.Join(tx.CompressionS2C, ","),
	}, ";")
	var sum [16]byte
	withoutFIPSEnforcement(func() {
		sum = md5.Sum([]byte(raw))
	})
	return hex.EncodeToString(sum[:])
}

// ComputeServerHelloHash computes a permissive native SHA-256 structural hash
// over the TLS ServerHello version, cipher suite, group, and ordered extensions.
func ComputeServerHelloHash(tx *model.TLSTranscript) string {
	if tx == nil || tx.NegotiatedCipherID == 0 {
		return ""
	}
	var b []byte
	b = append(b, tx.NegotiatedVersion...)
	b = binary.BigEndian.AppendUint16(b, tx.NegotiatedCipherID)
	b = binary.BigEndian.AppendUint16(b, tx.NegotiatedGroupID)
	for _, ext := range tx.ServerExtensions {
		b = binary.BigEndian.AppendUint16(b, ext)
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("sh1:%s", hex.EncodeToString(sum[:])[:32])
}
