//go:build ja4plus_noncommercial

package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
)

// JA4PlusEnabled reports whether the non-commercial FoxIO JA4+ module is compiled in.
const JA4PlusEnabled = true

// ComputeJA4Plus computes JA4S and JA4X fingerprints ONLY when compiled with
// `-tags ja4plus_noncommercial` (FoxIO License 1.1: non-commercial use only).
func ComputeJA4Plus(tx *model.ProtocolTranscript) map[string]string {
	out := make(map[string]string)
	if tx == nil {
		return out
	}
	if t := tx.TLS; t != nil && t.NegotiatedCipherID != 0 {
		verCode := "13"
		switch t.NegotiatedVersion {
		case "TLS 1.2":
			verCode = "12"
		case "TLS 1.1":
			verCode = "11"
		case "TLS 1.0":
			verCode = "10"
		}
		alpn := "00"
		if len(t.ALPN) >= 2 {
			alpn = t.ALPN[:2]
		} else if len(t.ALPN) == 1 {
			alpn = t.ALPN + "0"
		}
		var exts []string
		for _, e := range t.ServerExtensions {
			exts = append(exts, fmt.Sprintf("%04x", e))
		}
		extSum := sha256.Sum256([]byte(strings.Join(exts, ",")))
		out["ja4s"] = fmt.Sprintf("t%s%02d%s_%04x_%s", verCode, len(t.ServerExtensions), alpn, t.NegotiatedCipherID, hex.EncodeToString(extSum[:])[:12])

		if len(t.Certificates) > 0 {
			c := t.Certificates[0]
			sans := append([]string(nil), c.SANs...)
			sort.Strings(sans)
			sanSum := sha256.Sum256([]byte(strings.Join(sans, ",")))
			issSum := sha256.Sum256([]byte(c.Issuer))
			subSum := sha256.Sum256([]byte(c.Subject))
			out["ja4x"] = fmt.Sprintf("%s_%s_%s",
				hex.EncodeToString(issSum[:])[:12],
				hex.EncodeToString(subSum[:])[:12],
				hex.EncodeToString(sanSum[:])[:12])
		}
	}
	return out
}
