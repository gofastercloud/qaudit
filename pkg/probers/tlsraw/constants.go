// Package tlsraw implements zero-marshal ClientHello template patching,
// bounded wire-level TLS record/handshake parsing, RFC 10024 PQC probing,
// middlebox jumbo-ClientHello differential detection, and classical hygiene sweeps.
package tlsraw

import "fmt"

const (
	MaxCertChainBytes  = 256 * 1024 // 256 KiB bound to defeat certificate tarpits
	MaxRecordPayload   = 16384 + 2048
	MaxCipherBatchSize = 64 // Maximum cipher suites per ClientHello in O(K) enumeration
)

// Rule IDs exported for engine and CBOM wiring.
const (
	RuleDeprecatedDraftPQC  = "DEPRECATED_DRAFT_PQC"
	RulePQCMTU              = "QAUDIT-PQC-MTU-001"
	RuleHRRPQCDowngrade     = "TLS-HRR-PQC-DOWNGRADE"
	RuleHeartbleed          = "TLS-HEARTBLEED-CVE-2014-0160"
	RuleCCSInjection        = "TLS-CCS-INJECTION-CVE-2014-0224"
	RuleROBOT               = "TLS-ROBOT-CVE-2017-13099"
	RuleTicketbleed         = "TLS-TICKETBLEED-CVE-2016-9244"
	RuleDROWN               = "SSL-DROWN-CVE-2016-0800"
	RulePOODLE              = "SSL-POODLE-CVE-2014-3566"
	RuleCRIME               = "TLS-CRIME-CVE-2012-4929"
	RuleLUCKY13             = "TLS-LUCKY13-CVE-2013-0169"
	RuleLogjam              = "TLS-LOGJAM-CVE-2015-4000"
	RuleDHEat               = "TLS-DHEAT-CVE-2002-20001"
	RuleSweet32             = "TLS-SWEET32-CVE-2016-2183"
	RuleMissingEMS          = "TLS-MISSING-EMS-RFC7627"
	RuleMissingFallbackSCSV = "TLS-MISSING-FALLBACK-SCSV"
	RuleDeprecatedTLS       = "TLS-DEPRECATED-PROTOCOL"
	RuleWeakCipher          = "TLS-WEAK-CIPHER"
	RuleEarlyData           = "TLS-13-EARLY-DATA-0RTT"
)

// TLS / SSL Protocol Versions.
const (
	VersionSSLv2 = 0x0002
	VersionSSLv3 = 0x0300
	VersionTLS10 = 0x0301
	VersionTLS11 = 0x0302
	VersionTLS12 = 0x0303
	VersionTLS13 = 0x0304
)

// TLS SupportedGroups (RFC 8422, RFC 7919, RFC 10024, Draft Kyber, Pure ML-KEM).
const (
	GroupSecp256r1             uint16 = 0x0017
	GroupSecp384r1             uint16 = 0x0018
	GroupSecp521r1             uint16 = 0x0019
	GroupX25519                uint16 = 0x001D
	GroupX448                  uint16 = 0x001E
	GroupFFDHE2048             uint16 = 0x0100
	GroupFFDHE3072             uint16 = 0x0101
	GroupFFDHE4096             uint16 = 0x0102
	GroupMLKEM512              uint16 = 0x0200
	GroupMLKEM768              uint16 = 0x0201
	GroupMLKEM1024             uint16 = 0x0202
	GroupSecP256r1MLKEM768     uint16 = 0x11EB // RFC 10024 (4587, Rec=N)
	GroupX25519MLKEM768        uint16 = 0x11EC // RFC 10024 (4588, Rec=Y)
	GroupSecP384r1MLKEM1024    uint16 = 0x11ED // RFC 10024 (4589)
	GroupX25519Kyber768Draft00 uint16 = 0x6399 // Obsolete Draft Kyber
	GroupP256Kyber768Draft00   uint16 = 0x639A // Obsolete Draft Kyber
)

// TLS SignatureScheme values including NIST FIPS 204 ML-DSA.
const (
	SigECDSASecp256r1SHA256 uint16 = 0x0403
	SigECDSASecp384r1SHA384 uint16 = 0x0503
	SigECDSASecp521r1SHA512 uint16 = 0x0603
	SigRSAPSSSHA256         uint16 = 0x0804
	SigRSAPSSSHA384         uint16 = 0x0805
	SigRSAPSSSHA512         uint16 = 0x0806
	SigEd25519              uint16 = 0x0807
	SigMLDSA44              uint16 = 0x0904
	SigMLDSA65              uint16 = 0x0905
	SigMLDSA87              uint16 = 0x0906
)

// TLS Extension IDs.
const (
	ExtServerName              uint16 = 0x0000
	ExtStatusRequest           uint16 = 0x0005
	ExtSupportedGroups         uint16 = 0x000A
	ExtECPointFormats          uint16 = 0x000B
	ExtSignatureAlgorithms     uint16 = 0x000D
	ExtALPN                    uint16 = 0x0010
	ExtHeartbeat               uint16 = 0x000F
	ExtSCT                     uint16 = 0x0012
	ExtEncryptThenMAC          uint16 = 0x0016
	ExtExtendedMasterSecret    uint16 = 0x0017
	ExtSessionTicket           uint16 = 0x0023
	ExtPreSharedKey            uint16 = 0x0029
	ExtEarlyData               uint16 = 0x002A
	ExtSupportedVersions       uint16 = 0x002B
	ExtCookie                  uint16 = 0x002C
	ExtPSKKeyExchangeModes     uint16 = 0x002D
	ExtCertificateAuthorities  uint16 = 0x002F
	ExtPostHandshakeAuth       uint16 = 0x0031
	ExtSignatureAlgorithmsCert uint16 = 0x0032
	ExtDelegatedCredential     uint16 = 0x0022
	ExtMTCTrustAnchors         uint16 = 0xCA34 // IETF PLANTS WG Merkle Tree Certificates / trust_anchors provisional codepoint
	ExtKeyShare                uint16 = 0x0033
	ExtEncryptedClientHello    uint16 = 0xFE0D
	ExtRenegotiationInfo       uint16 = 0xFF01
)

// TLS Record and Handshake Types.
const (
	RecordChangeCipherSpec uint8 = 20
	RecordAlert            uint8 = 21
	RecordHandshake        uint8 = 22
	RecordApplicationData  uint8 = 23
	RecordHeartbeat        uint8 = 24

	HeartbeatRequest  uint8 = 1
	HeartbeatResponse uint8 = 2

	HandshakeClientHello        uint8 = 1
	HandshakeServerHello        uint8 = 2
	HandshakeNewSessionTicket   uint8 = 4
	HandshakeEncryptedExts      uint8 = 8
	HandshakeCertificate        uint8 = 11
	HandshakeServerKeyExchange  uint8 = 12
	HandshakeCertificateRequest uint8 = 13
	HandshakeServerHelloDone    uint8 = 14
	HandshakeClientKeyExchange  uint8 = 16
	HandshakeFinished           uint8 = 20
	HandshakeCertificateStatus  uint8 = 22
)

// Special Signaling Cipher Suite Value (RFC 7507).
const TLSFallbackSCSV uint16 = 0x5600

// HelloRetryRequestRandom is SHA-256("HelloRetryRequest") per RFC 8446 Section 4.1.3.
var HelloRetryRequestRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// CipherSuiteMeta describes security properties of a TLS cipher suite.
type CipherSuiteMeta struct {
	ID             uint16
	Name           string
	ForwardSecrecy bool
	AEAD           bool
	Weak           bool
	WeakReason     string
}

var knownCipherSuites = map[uint16]CipherSuiteMeta{
	0x1301: {0x1301, "TLS_AES_128_GCM_SHA256", true, true, false, ""},
	0x1302: {0x1302, "TLS_AES_256_GCM_SHA384", true, true, false, ""},
	0x1303: {0x1303, "TLS_CHACHA20_POLY1305_SHA256", true, true, false, ""},
	0x1304: {0x1304, "TLS_AES_128_CCM_SHA256", true, true, false, ""},
	0x1305: {0x1305, "TLS_AES_128_CCM_8_SHA256", true, true, false, ""},

	0xC02F: {0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", true, true, false, ""},
	0xC030: {0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", true, true, false, ""},
	0xC02B: {0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", true, true, false, ""},
	0xC02C: {0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", true, true, false, ""},
	0xC0AE: {0xC0AE, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", true, true, false, ""},
	0xCCA8: {0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", true, true, false, ""},
	0xCCA9: {0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", true, true, false, ""},
	0x009E: {0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", true, true, false, ""},
	0x009F: {0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", true, true, false, ""},

	// CBC suites
	0xC013: {0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", true, false, true, "CBC"},
	0xC014: {0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", true, false, true, "CBC"},
	0xC027: {0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", true, false, true, "CBC"},
	0xC028: {0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", true, false, true, "CBC"},
	0xC009: {0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", true, false, true, "CBC"},
	0xC00A: {0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", true, false, true, "CBC"},
	0x0033: {0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", true, false, true, "CBC"},
	0x0039: {0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", true, false, true, "CBC"},
	0x0067: {0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", true, false, true, "CBC"},
	0x006B: {0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", true, false, true, "CBC"},

	// Static RSA (no forward secrecy)
	0x009C: {0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256", false, true, true, "NO_FS_STATIC_RSA"},
	0x009D: {0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384", false, true, true, "NO_FS_STATIC_RSA"},
	0x002F: {0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", false, false, true, "NO_FS_STATIC_RSA_CBC"},
	0x0035: {0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", false, false, true, "NO_FS_STATIC_RSA_CBC"},
	0x003C: {0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256", false, false, true, "NO_FS_STATIC_RSA_CBC"},
	0x003D: {0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256", false, false, true, "NO_FS_STATIC_RSA_CBC"},

	// Broken: 3DES, RC4, EXPORT, NULL, ANON
	0x000A: {0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", false, false, true, "3DES_SWEET32"},
	0x0016: {0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", true, false, true, "3DES_SWEET32"},
	0xC012: {0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", true, false, true, "3DES_SWEET32"},
	0x0004: {0x0004, "TLS_RSA_WITH_RC4_128_MD5", false, false, true, "RC4"},
	0x0005: {0x0005, "TLS_RSA_WITH_RC4_128_SHA", false, false, true, "RC4"},
	0xC011: {0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", true, false, true, "RC4"},
	0x0000: {0x0000, "TLS_NULL_WITH_NULL_NULL", false, false, true, "NULL"},
	0x0001: {0x0001, "TLS_RSA_WITH_NULL_MD5", false, false, true, "NULL"},
	0x0002: {0x0002, "TLS_RSA_WITH_NULL_SHA", false, false, true, "NULL"},
	0x0003: {0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", false, false, true, "EXPORT"},
	0x0008: {0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", false, false, true, "EXPORT"},
	0x0014: {0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", false, false, true, "EXPORT"},
	0x0018: {0x0018, "TLS_DH_anon_WITH_RC4_128_MD5", false, false, true, "ANON"},
	0x001B: {0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", false, false, true, "ANON"},
	0x003A: {0x003A, "TLS_DH_anon_WITH_AES_128_CBC_SHA", false, false, true, "ANON"},
	0x00A6: {0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256", false, true, true, "ANON"},
}

// IsStaticRSASuite reports whether the cipher suite uses static RSA key exchange (no forward secrecy).
func IsStaticRSASuite(id uint16) bool {
	switch id {
	case 0x009C, 0x009D, 0x002F, 0x0035, 0x003C, 0x003D, 0x000A, 0x0004, 0x0005, 0x0001, 0x0002:
		return true
	default:
		return false
	}
}

// IsCBCSuite reports whether the cipher suite uses CBC mode encryption.
func IsCBCSuite(id uint16) bool {
	m := LookupCipherSuite(id)
	return m.WeakReason == "CBC" || m.WeakReason == "NO_FS_STATIC_RSA_CBC" || m.WeakReason == "3DES_SWEET32"
}

// AllKnownTLS12Suites returns all known TLS 1.2/1.1/1.0 cipher suite IDs for O(K) enumeration.
func AllKnownTLS12Suites() []uint16 {
	return []uint16{
		0xC02C, 0xC030, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC0AE,
		0x009E, 0x009F,
		0xC013, 0xC014, 0xC027, 0xC028, 0xC009, 0xC00A,
		0x0033, 0x0039, 0x0067, 0x006B,
		0x009C, 0x009D, 0x002F, 0x0035, 0x003C, 0x003D,
		0x000A, 0x0016, 0xC012,
		0x0004, 0x0005, 0xC011,
		0x0000, 0x0001, 0x0002,
		0x0003, 0x0008, 0x0014,
		0x0018, 0x001B, 0x003A, 0x00A6,
	}
}

// AllKnownTLS13Suites returns all TLS 1.3 cipher suite IDs for O(K) enumeration.
func AllKnownTLS13Suites() []uint16 {
	return []uint16{0x1302, 0x1303, 0x1301, 0x1304, 0x1305}
}

// LookupCipherSuite returns metadata for a TLS cipher suite ID.
func LookupCipherSuite(id uint16) CipherSuiteMeta {
	if m, ok := knownCipherSuites[id]; ok {
		return m
	}
	return CipherSuiteMeta{
		ID:   id,
		Name: fmt.Sprintf("TLS_UNKNOWN_0x%04X", id),
	}
}

// VersionName returns a human-readable TLS/SSL version name.
func VersionName(v uint16) string {
	switch v {
	case VersionSSLv2:
		return "SSL 2.0"
	case VersionSSLv3:
		return "SSL 3.0"
	case VersionTLS10:
		return "TLS 1.0"
	case VersionTLS11:
		return "TLS 1.1"
	case VersionTLS12:
		return "TLS 1.2"
	case VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04X", v)
	}
}

// GroupName returns the IANA / RFC 10024 name for a NamedGroup codepoint.
func GroupName(g uint16) string {
	switch g {
	case GroupSecp256r1:
		return "secp256r1"
	case GroupSecp384r1:
		return "secp384r1"
	case GroupSecp521r1:
		return "secp521r1"
	case GroupX25519:
		return "X25519"
	case GroupX448:
		return "X448"
	case GroupFFDHE2048:
		return "ffdhe2048"
	case GroupFFDHE3072:
		return "ffdhe3072"
	case GroupFFDHE4096:
		return "ffdhe4096"
	case GroupMLKEM512:
		return "MLKEM512"
	case GroupMLKEM768:
		return "MLKEM768"
	case GroupMLKEM1024:
		return "MLKEM1024"
	case GroupSecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case GroupX25519MLKEM768:
		return "X25519MLKEM768"
	case GroupSecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case GroupX25519Kyber768Draft00:
		return "X25519Kyber768Draft00"
	case GroupP256Kyber768Draft00:
		return "SecP256r1Kyber768Draft00"
	default:
		return fmt.Sprintf("0x%04X", g)
	}
}

// IsPQCGroup returns true for standardized or pure PQC groups (not obsolete drafts).
func IsPQCGroup(g uint16) bool {
	switch g {
	case GroupSecP256r1MLKEM768, GroupX25519MLKEM768, GroupSecP384r1MLKEM1024,
		GroupMLKEM512, GroupMLKEM768, GroupMLKEM1024:
		return true
	default:
		return false
	}
}

// IsDraftKyberGroup returns true for obsolete draft Kyber groups.
func IsDraftKyberGroup(g uint16) bool {
	return g == GroupX25519Kyber768Draft00 || g == GroupP256Kyber768Draft00
}

// SignatureSchemeName returns a human-readable name for a TLS SignatureScheme.
func SignatureSchemeName(s uint16) string {
	switch s {
	case SigMLDSA44:
		return "mldsa44"
	case SigMLDSA65:
		return "mldsa65"
	case SigMLDSA87:
		return "mldsa87"
	case SigEd25519:
		return "ed25519"
	case 0x0808:
		return "ed448"
	case SigECDSASecp256r1SHA256:
		return "ecdsa_secp256r1_sha256"
	case SigECDSASecp384r1SHA384:
		return "ecdsa_secp384r1_sha384"
	case SigECDSASecp521r1SHA512:
		return "ecdsa_secp521r1_sha512"
	case SigRSAPSSSHA256:
		return "rsa_pss_rsae_sha256"
	case SigRSAPSSSHA384:
		return "rsa_pss_rsae_sha384"
	case SigRSAPSSSHA512:
		return "rsa_pss_rsae_sha512"
	case 0x0809:
		return "rsa_pss_pss_sha256"
	case 0x080A:
		return "rsa_pss_pss_sha384"
	case 0x080B:
		return "rsa_pss_pss_sha512"
	case 0x0401:
		return "rsa_pkcs1_sha256"
	case 0x0501:
		return "rsa_pkcs1_sha384"
	case 0x0601:
		return "rsa_pkcs1_sha512"
	case 0x0201:
		return "rsa_pkcs1_sha1"
	case 0x0203:
		return "ecdsa_sha1"
	default:
		return fmt.Sprintf("0x%04X", s)
	}
}

// AlertDescriptionName maps TLS alert description codes to RFC names.
func AlertDescriptionName(desc uint8) string {
	switch desc {
	case 0:
		return "close_notify"
	case 10:
		return "unexpected_message"
	case 20:
		return "bad_record_mac"
	case 40:
		return "handshake_failure"
	case 42:
		return "bad_certificate"
	case 47:
		return "illegal_parameter"
	case 48:
		return "unknown_ca"
	case 50:
		return "decode_error"
	case 51:
		return "decrypt_error"
	case 70:
		return "protocol_version"
	case 71:
		return "insufficient_security"
	case 80:
		return "internal_error"
	case 86:
		return "inappropriate_fallback"
	case 109:
		return "missing_extension"
	case 110:
		return "unsupported_extension"
	case 112:
		return "unrecognized_name"
	default:
		return fmt.Sprintf("alert_%d", desc)
	}
}
