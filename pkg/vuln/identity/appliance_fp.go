package identity

import (
	"encoding/hex"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
)

type applianceRule struct {
	vendor  string
	product string
	part    string
	tokens  []string
}

var appliancePatterns = []applianceRule{
	{vendor: "fortinet", product: "fortios", part: "o", tokens: []string{"fortigate", "fortinet", "fortios"}},
	{vendor: "paloaltonetworks", product: "pan-os", part: "o", tokens: []string{"palo alto", "pan-os", "globalprotect"}},
	{vendor: "ivanti", product: "connect_secure", part: "a", tokens: []string{"ivanti", "pulse secure", "connect secure"}},
	{vendor: "cisco", product: "adaptive_security_appliance_software", part: "o", tokens: []string{"cisco asa", "cisco-asa", "anyconnect", "ftd"}},
	{vendor: "cisco", product: "ios_xe", part: "o", tokens: []string{"cisco-", "ios-xe", "ios xe"}},
	{vendor: "sonicwall", product: "sonicos", part: "o", tokens: []string{"sonicwall", "sonicos"}},
	{vendor: "citrix", product: "netscaler_gateway", part: "a", tokens: []string{"netscaler", "citrix gateway", "ns_aaf"}},
}

// ExtractApplianceCoords performs strictly passive edge VPN / firewall attribution
// from IKEv2 Vendor IDs, X.509 factory cert Subject/Issuer RDNs, and edge headers.
func ExtractApplianceCoords(tx *model.ProtocolTranscript) []ComponentCoord {
	if tx == nil {
		return nil
	}
	var evidence []string

	if tx.IKEv2 != nil {
		for _, vidHex := range tx.IKEv2.VendorIDs {
			if raw, err := hex.DecodeString(vidHex); err == nil {
				evidence = append(evidence, strings.ToLower(string(raw)))
			}
			evidence = append(evidence, strings.ToLower(vidHex))
		}
	}
	if tx.TLS != nil {
		for _, c := range tx.TLS.Certificates {
			evidence = append(evidence, strings.ToLower(c.Subject), strings.ToLower(c.Issuer))
		}
		for _, h := range tx.TLS.EdgeHeaders {
			evidence = append(evidence, strings.ToLower(h))
		}
	}
	if tx.SSH != nil && tx.SSH.Banner != "" {
		evidence = append(evidence, strings.ToLower(tx.SSH.Banner))
	}

	joined := strings.Join(evidence, "\n")
	if joined == "" {
		return nil
	}

	var out []ComponentCoord
	seen := make(map[string]bool)
	for _, rule := range appliancePatterns {
		for _, tok := range rule.tokens {
			if strings.Contains(joined, tok) {
				key := rule.vendor + ":" + rule.product
				if !seen[key] {
					seen[key] = true
					out = append(out, ComponentCoord{
						Ecosystem:   "appliance",
						Vendor:      rule.vendor,
						Product:     rule.product,
						CPE:         buildCPE(rule.part, rule.vendor, rule.product, "*"),
						ServiceRole: "edge-appliance",
						RawBanner:   tok,
					})
				}
				break
			}
		}
	}
	return out
}
