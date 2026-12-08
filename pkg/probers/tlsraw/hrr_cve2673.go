package tlsraw

// TemplateHRRDeferredPQC implements FR-DELTA-01 (CVE-2026-2673):
// offers supported_groups=[0x11EC, 0x11EB, 0x001D] with only a classical 0x001D key_share.
var TemplateHRRDeferredPQC = BuildTemplate(TemplateConfig{
	Name:              "tls13_hrr_deferred_pqc",
	MaxVersion:        VersionTLS13,
	CipherSuites:      []uint16{0x1302, 0x1303, 0x1301},
	SupportedVersions: []uint16{VersionTLS13, VersionTLS12},
	SupportedGroups:   []uint16{GroupX25519MLKEM768, GroupSecP256r1MLKEM768, GroupX25519},
	SignatureSchemes:  defaultSigSchemes,
	IncludePSKModes:   true,
	IncludeKeyShare:   true,
	KeyShareGroup:     GroupX25519,
	KeyShareSize:      32,
})

// DetectHRRPQCDowngrade returns true when the primary PQC probe negotiated 0x11EC
// (X25519MLKEM768), yet the deferred-share probe received a direct ServerHello selecting
// classical 0x001D instead of a HelloRetryRequest asking for 0x11EC (OpenSSL CVE-2026-2673).
func DetectHRRPQCDowngrade(primary11EC, deferred *ServerResponse) bool {
	if primary11EC == nil || deferred == nil {
		return false
	}
	if primary11EC.AlertReceived || deferred.AlertReceived {
		return false
	}
	if primary11EC.KeyShareGroup != GroupX25519MLKEM768 {
		return false
	}
	if deferred.IsHelloRetryRequest {
		return false
	}
	return deferred.NegotiatedVersion == VersionTLS13 && deferred.KeyShareGroup == GroupX25519
}
