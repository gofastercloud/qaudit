package tlsraw

// TemplateMLDSAExt50 implements FR-DELTA-02 (go#82536 middlebox differential):
// compact (~380B) classical x25519 ClientHello explicitly placing mldsa44/65/87 (0x0904..0x0906)
// inside signature_algorithms_cert (ext 0x0032), while baseline templates keep them omitted from 0x0032.
var TemplateMLDSAExt50 = BuildTemplate(TemplateConfig{
	Name:                 "tls13_mldsa_ext50",
	MaxVersion:           VersionTLS13,
	CipherSuites:         []uint16{0x1302, 0x1303, 0x1301},
	SupportedVersions:    []uint16{VersionTLS13, VersionTLS12},
	SupportedGroups:      []uint16{GroupX25519, GroupSecp256r1},
	SignatureSchemes:     []uint16{SigMLDSA44, SigMLDSA65, SigMLDSA87, SigECDSASecp256r1SHA256, SigRSAPSSSHA256, SigEd25519},
	SignatureSchemesCert: []uint16{SigMLDSA44, SigMLDSA65, SigMLDSA87, SigECDSASecp256r1SHA256, SigRSAPSSSHA256, SigEd25519},
	IncludePSKModes:      true,
	IncludeKeyShare:      true,
	KeyShareGroup:        GroupX25519,
	KeyShareSize:         32,
})

// DetectMLDSAExt50Drop identifies defective DPI firewalls that reset/drop ClientHellos
// containing ML-DSA (0x0904..0x0906) inside signature_algorithms_cert (0x0032) while passing
// identical-sized classical ClientHellos without 0x0032 ML-DSA codepoints.
func DetectMLDSAExt50Drop(baseline350B, ext50Resp *ServerResponse, ext50Err error) bool {
	baselineOK := baseline350B != nil && !baseline350B.AlertReceived && baseline350B.CipherSuite != 0
	if !baselineOK {
		return false
	}
	if ext50Err != nil {
		return true
	}
	if ext50Resp == nil {
		return true
	}
	if ext50Resp.CipherSuite == 0 && ext50Resp.TCPCloseMode != "" {
		return true
	}
	return false
}
