package engine

import (
	"fmt"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
)

var databaseStartTLS = map[string]string{
	"postgres":   "PostgreSQL",
	"postgresql": "PostgreSQL",
	"mysql":      "MySQL",
	"mssql":      "Microsoft SQL Server",
	"tds":        "Microsoft SQL Server",
	"oracle":     "Oracle Database",
	"mongodb":    "MongoDB",
}

var databasePorts = map[uint16]string{
	5432:  "PostgreSQL",
	3306:  "MySQL",
	1433:  "Microsoft SQL Server",
	1521:  "Oracle Database",
	2484:  "Oracle Database",
	27017: "MongoDB",
}

var mailStartTLS = map[string]string{
	"smtp": "SMTP",
	"imap": "IMAP",
	"pop3": "POP3",
}

var mailPorts = map[uint16]string{
	25:  "SMTP",
	465: "SMTPS",
	587: "SMTP",
	993: "IMAPS",
	995: "POP3S",
}

type sslVPNPattern struct {
	needle  string
	product string
}

var sslVPNPatterns = []sslVPNPattern{
	{needle: "/+cscoe+/", product: "Cisco AnyConnect"},
	{needle: "webvpn", product: "Cisco AnyConnect"},
	{needle: "x-aggregate-auth", product: "Cisco AnyConnect"},
	{needle: "cisco asa", product: "Cisco AnyConnect"},
	{needle: "anyconnect", product: "Cisco AnyConnect"},
	{needle: "fortigate", product: "FortiGate SSL-VPN"},
	{needle: "svpncookie", product: "FortiGate SSL-VPN"},
	{needle: "/remote/login", product: "FortiGate SSL-VPN"},
	{needle: "globalprotect", product: "Palo Alto GlobalProtect"},
	{needle: "/global-protect", product: "Palo Alto GlobalProtect"},
	{needle: "/dana-na", product: "Ivanti / Pulse Connect Secure"},
	{needle: "ivanti", product: "Ivanti / Pulse Connect Secure"},
	{needle: "pulse", product: "Ivanti / Pulse Connect Secure"},
	{needle: "openvpn", product: "OpenVPN"},
}

// ClassifyService classifies a scanned endpoint into a ServiceRole using only
// Wave 1 transcript, target metadata, and fingerprint observations (zero extra packets).
func ClassifyService(target model.Target, tx *model.ProtocolTranscript, fp *model.FingerprintResult) *model.DetectedService {
	hint := strings.TrimSpace(target.Tags["discovered_hint"])
	hintLower := strings.ToLower(hint)
	attrProduct := attributionProduct(fp)

	if svc := classifySSH(target, tx, attrProduct); svc != nil {
		return svc
	}
	if svc := classifyIKEv2(target, tx, attrProduct); svc != nil {
		return svc
	}
	if svc := classifyDatabase(target, tx, hint, hintLower, attrProduct); svc != nil {
		return svc
	}
	if svc := classifyMail(target, tx, hint, hintLower, attrProduct); svc != nil {
		return svc
	}
	if svc := classifySSLVPN(target, tx, fp, hint, hintLower, attrProduct); svc != nil {
		return svc
	}
	if svc := classifyInternalTLS(tx, attrProduct); svc != nil {
		return svc
	}
	if svc := classifyWebPublic(target, tx, hint, hintLower, attrProduct); svc != nil {
		return svc
	}

	signals := []string{
		fmt.Sprintf("transport=%s", target.Transport),
		fmt.Sprintf("port=%d", target.Port),
		"insufficient_classification_signals",
	}
	return &model.DetectedService{
		Role:       model.ServiceRoleUnknown,
		Product:    attrProduct,
		Confidence: 0.20,
		Signals:    signals,
	}
}

func classifySSH(target model.Target, tx *model.ProtocolTranscript, attrProduct string) *model.DetectedService {
	hasTranscript := tx != nil && tx.SSH != nil
	if target.Transport != model.TransportSSH && !hasTranscript {
		return nil
	}

	var signals []string
	if target.Transport == model.TransportSSH {
		signals = append(signals, "transport=ssh")
	}
	banner := ""
	if hasTranscript {
		signals = append(signals, "ssh_transcript=present")
		banner = strings.TrimSpace(tx.SSH.Banner)
		if banner != "" {
			signals = append(signals, "ssh_banner="+banner)
		}
	}

	product := extractSSHProduct(banner, attrProduct)
	conf := 0.90
	if hasTranscript {
		conf = 0.98
	}
	return &model.DetectedService{
		Role:       model.ServiceRoleSSH,
		Product:    product,
		Confidence: conf,
		Signals:    signals,
	}
}

func classifyIKEv2(target model.Target, tx *model.ProtocolTranscript, attrProduct string) *model.DetectedService {
	hasTranscript := tx != nil && tx.IKEv2 != nil
	if target.Transport != model.TransportIKEv2 && !hasTranscript {
		return nil
	}

	var signals []string
	if target.Transport == model.TransportIKEv2 {
		signals = append(signals, "transport=ikev2")
	}
	if target.Port == 500 || target.Port == 4500 {
		signals = append(signals, fmt.Sprintf("port=%d", target.Port))
	}

	var vendorIDs []string
	if hasTranscript {
		signals = append(signals, "ikev2_transcript=present")
		vendorIDs = tx.IKEv2.VendorIDs
		if len(vendorIDs) > 0 {
			signals = append(signals, "vendor_ids="+strings.Join(vendorIDs, ","))
		}
	}

	product := extractIKEv2Product(vendorIDs, attrProduct)
	conf := 0.90
	if hasTranscript {
		conf = 0.95
	}
	return &model.DetectedService{
		Role:       model.ServiceRoleVPNIKEv2,
		Product:    product,
		Confidence: conf,
		Signals:    signals,
	}
}

func classifyDatabase(target model.Target, tx *model.ProtocolTranscript, hint, hintLower, attrProduct string) *model.DetectedService {
	var signals []string
	product := ""
	conf := 0.0

	for _, proto := range startTLSCandidates(target, tx) {
		if prod, ok := databaseStartTLS[proto]; ok {
			signals = append(signals, "starttls="+proto)
			product = prod
			conf = 0.95
		}
	}
	if prod, ok := databasePorts[target.Port]; ok {
		signals = append(signals, fmt.Sprintf("port=%d", target.Port))
		if product == "" {
			product = prod
			conf = 0.85
		}
	}
	if hintLower != "" {
		if prod := matchHintMap(hintLower, databaseStartTLS, "database"); prod != "" {
			signals = append(signals, "discovered_hint="+hint)
			if product == "" && prod != "database" {
				product = prod
			}
			if conf < 0.90 {
				conf = 0.90
			}
		}
	}

	if len(signals) == 0 {
		return nil
	}
	if attrProduct != "" {
		product = attrProduct
	}
	return &model.DetectedService{
		Role:       model.ServiceRoleDatabase,
		Product:    product,
		Confidence: conf,
		Signals:    signals,
	}
}

func classifyMail(target model.Target, tx *model.ProtocolTranscript, hint, hintLower, attrProduct string) *model.DetectedService {
	var signals []string
	product := ""
	conf := 0.0

	for _, proto := range startTLSCandidates(target, tx) {
		if prod, ok := mailStartTLS[proto]; ok {
			signals = append(signals, "starttls="+proto)
			product = prod
			conf = 0.95
		}
	}
	if prod, ok := mailPorts[target.Port]; ok {
		signals = append(signals, fmt.Sprintf("port=%d", target.Port))
		if product == "" {
			product = prod
			conf = 0.90
		}
	}
	if hintLower != "" {
		if prod := matchHintMap(hintLower, mailStartTLS, "mail"); prod != "" {
			signals = append(signals, "discovered_hint="+hint)
			if product == "" && prod != "mail" {
				product = prod
			}
			if conf < 0.90 {
				conf = 0.90
			}
		}
	}

	if len(signals) == 0 {
		return nil
	}
	if attrProduct != "" {
		product = attrProduct
	}
	return &model.DetectedService{
		Role:       model.ServiceRoleMail,
		Product:    product,
		Confidence: conf,
		Signals:    signals,
	}
}

func classifySSLVPN(target model.Target, tx *model.ProtocolTranscript, fp *model.FingerprintResult, hint, hintLower, attrProduct string) *model.DetectedService {
	var signals []string
	product := ""
	conf := 0.0

	if tx != nil && tx.TLS != nil {
		for _, hdr := range tx.TLS.EdgeHeaders {
			if prod := matchSSLVPNText(hdr); prod != "" {
				signals = append(signals, "edge_header="+hdr)
				if product == "" {
					product = prod
				}
				conf = 0.95
			}
		}
	}

	if hintLower != "" {
		if prod := matchSSLVPNText(hintLower); prod != "" {
			signals = append(signals, "discovered_hint="+hint)
			if product == "" {
				product = prod
			}
			if conf < 0.90 {
				conf = 0.90
			}
		} else if strings.Contains(hintLower, "vpn-ssl") || strings.Contains(hintLower, "ssl-vpn") {
			signals = append(signals, "discovered_hint="+hint)
			if conf < 0.85 {
				conf = 0.85
			}
		}
	}

	if fp != nil && fp.Attribution != nil {
		if prod := matchSSLVPNText(fp.Attribution.Product); prod != "" {
			signals = append(signals, "attribution="+fp.Attribution.Product)
			if product == "" {
				product = prod
			}
			if conf < 0.95 {
				conf = 0.95
			}
		}
		for _, ev := range fp.Attribution.Evidence {
			if prod := matchSSLVPNText(ev); prod != "" {
				signals = append(signals, "attribution_evidence="+ev)
				if product == "" {
					product = prod
				}
				if conf < 0.92 {
					conf = 0.92
				}
			}
		}
	}

	isDTLS := target.Transport == model.TransportDTLS || (tx != nil && tx.DTLS != nil)
	if isDTLS && (target.Port == 443 || target.Port == 8443) {
		signals = append(signals, fmt.Sprintf("dtls_vpn_port=%d", target.Port))
		if conf < 0.85 {
			conf = 0.85
		}
	}

	if len(signals) == 0 {
		return nil
	}
	if product == "" && attrProduct != "" {
		product = attrProduct
	}
	return &model.DetectedService{
		Role:       model.ServiceRoleVPNSSL,
		Product:    product,
		Confidence: conf,
		Signals:    signals,
	}
}

func classifyInternalTLS(tx *model.ProtocolTranscript, attrProduct string) *model.DetectedService {
	leaf := leafCert(tx)
	if leaf == nil {
		return nil
	}

	var signals []string
	product := attrProduct
	switch leaf.PKIScope {
	case string(pki.ScopePrivatePKI):
		signals = append(signals, "pki_scope="+leaf.PKIScope)
	case pki.PKIScopeSPIFFESVID:
		signals = append(signals, "pki_scope="+leaf.PKIScope)
		if product == "" {
			product = "SPIFFE SVID"
		}
	}
	if leaf.IsSelfSigned {
		signals = append(signals, "cert=self-signed")
	}

	if len(signals) == 0 {
		return nil
	}
	return &model.DetectedService{
		Role:       model.ServiceRoleInternalTLS,
		Product:    product,
		Confidence: 0.90,
		Signals:    signals,
	}
}

func classifyWebPublic(target model.Target, tx *model.ProtocolTranscript, hint, hintLower, attrProduct string) *model.DetectedService {
	var signals []string
	conf := 0.0

	if alpn := extractHTTPALPN(tx); alpn != "" {
		signals = append(signals, "alpn="+alpn)
		conf = 0.90
	}

	isWebPort := target.Port == 443 || target.Port == 8443
	leaf := leafCert(tx)
	if isWebPort && leaf != nil {
		if leaf.PKIScope == string(pki.ScopeWebPKI) {
			signals = append(signals, fmt.Sprintf("port=%d", target.Port), "pki_scope="+leaf.PKIScope)
			conf = 0.95
		} else if !leaf.IsSelfSigned && leaf.PKIScope != string(pki.ScopePrivatePKI) && leaf.PKIScope != pki.PKIScopeSPIFFESVID {
			signals = append(signals, fmt.Sprintf("port=%d", target.Port), "cert=public-non-self-signed")
			if conf < 0.85 {
				conf = 0.85
			}
		}
	}

	if hintLower == "web-public" || hintLower == "https" || hintLower == "http" {
		signals = append(signals, "discovered_hint="+hint)
		if conf < 0.85 {
			conf = 0.85
		}
	}

	if len(signals) == 0 {
		return nil
	}
	return &model.DetectedService{
		Role:       model.ServiceRoleWebPublic,
		Product:    attrProduct,
		Confidence: conf,
		Signals:    signals,
	}
}

func attributionProduct(fp *model.FingerprintResult) string {
	if fp == nil || fp.Attribution == nil {
		return ""
	}
	return strings.TrimSpace(fp.Attribution.Product)
}

func startTLSCandidates(target model.Target, tx *model.ProtocolTranscript) []string {
	var out []string
	if s := strings.ToLower(strings.TrimSpace(target.StartTLS)); s != "" {
		out = append(out, s)
	}
	if tx != nil && tx.TLS != nil {
		if s := strings.ToLower(strings.TrimSpace(tx.TLS.StartTLSProtocol)); s != "" && (len(out) == 0 || out[0] != s) {
			out = append(out, s)
		}
	}
	return out
}

func matchHintMap(hintLower string, mapping map[string]string, genericKey string) string {
	for k, prod := range mapping {
		if strings.Contains(hintLower, k) {
			return prod
		}
	}
	if strings.Contains(hintLower, genericKey) {
		return genericKey
	}
	return ""
}

func matchSSLVPNText(text string) string {
	lower := strings.ToLower(text)
	for _, pat := range sslVPNPatterns {
		if strings.Contains(lower, pat.needle) {
			return pat.product
		}
	}
	return ""
}

func leafCert(tx *model.ProtocolTranscript) *model.CertInfo {
	if tx == nil {
		return nil
	}
	if tx.TLS != nil && len(tx.TLS.Certificates) > 0 {
		return &tx.TLS.Certificates[0]
	}
	if tx.QUIC != nil && len(tx.QUIC.Certificates) > 0 {
		return &tx.QUIC.Certificates[0]
	}
	if tx.DTLS != nil && len(tx.DTLS.Certificates) > 0 {
		return &tx.DTLS.Certificates[0]
	}
	return nil
}

func extractHTTPALPN(tx *model.ProtocolTranscript) string {
	if tx == nil {
		return ""
	}
	candidates := []string{}
	if tx.TLS != nil && tx.TLS.ALPN != "" {
		candidates = append(candidates, tx.TLS.ALPN)
	}
	if tx.QUIC != nil && tx.QUIC.ALPN != "" {
		candidates = append(candidates, tx.QUIC.ALPN)
	}
	for _, c := range candidates {
		lower := strings.ToLower(strings.TrimSpace(c))
		if lower == "h2" || lower == "http/1.1" || lower == "h3" || strings.HasPrefix(lower, "h3-") {
			return c
		}
	}
	return ""
}

func extractSSHProduct(banner, attrProduct string) string {
	lower := strings.ToLower(banner)
	switch {
	case strings.Contains(lower, "openssh"):
		return "OpenSSH"
	case strings.Contains(lower, "cisco"):
		return "Cisco SSH"
	case strings.Contains(lower, "dropbear"):
		return "Dropbear"
	case strings.Contains(lower, "paramiko"):
		return "Paramiko"
	case strings.Contains(lower, "libssh"):
		return "libssh"
	}
	if attrProduct != "" {
		return attrProduct
	}
	return ""
}

func extractIKEv2Product(vendorIDs []string, attrProduct string) string {
	for _, vid := range vendorIDs {
		lower := strings.ToLower(vid)
		switch {
		case strings.Contains(lower, "cisco"):
			return "Cisco"
		case strings.Contains(lower, "strongswan"):
			return "strongSwan"
		case strings.Contains(lower, "palo alto"):
			return "Palo Alto"
		case strings.Contains(lower, "fortinet") || strings.Contains(lower, "fortigate"):
			return "Fortinet"
		case strings.Contains(lower, "juniper"):
			return "Juniper"
		}
	}
	if len(vendorIDs) > 0 && strings.TrimSpace(vendorIDs[0]) != "" {
		return strings.TrimSpace(vendorIDs[0])
	}
	return attrProduct
}
