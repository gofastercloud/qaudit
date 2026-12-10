package tlsraw

import (
	"encoding/binary"
	"errors"
)

var ErrBufferTooSmall = errors.New("tlsraw: destination buffer too small")

// ClientHelloTemplate is an immutable pre-baked ClientHello skeleton that can
// be patched in-place into a caller-supplied byte slice in <100 ns with 0 allocs.
type ClientHelloTemplate struct {
	Name            string
	Head            []byte // Prefix + extensions up to key_share payload
	Suffix          []byte // trailing extensions after SNI (optional)
	RandomOffset    int    // offset of 32-byte ClientRandom inside Head
	ExtLenOffset    int    // offset of 2-byte Extensions length inside Head
	KeyShareGroup   uint16 // expected key_share group ID
	KeyShareSize    int    // expected key_share byte length (0 if no key_share)
	HasKeyShare     bool
	TargetTotalHint int
}

// TemplateConfig configures a pre-baked ClientHelloTemplate.
type TemplateConfig struct {
	Name                       string
	MaxVersion                 uint16
	CipherSuites               []uint16
	SupportedVersions          []uint16
	SupportedGroups            []uint16
	SignatureSchemes           []uint16
	SignatureSchemesCert       []uint16
	DelegatedCredentialSchemes []uint16
	ALPN                       []string
	IncludeStatusReq           bool
	IncludeSCT                 bool
	IncludeRenegInfo           bool
	IncludePSKModes            bool
	IncludeEarlyData           bool
	IncludeMTC                 bool
	IncludeKeyShare            bool
	IncludeEMS                 bool
	IncludeEncryptThenMAC      bool
	IncludeHeartbeat           bool
	IncludeSessionTicket       bool
	SessionTicket              []byte
	SessionID                  []byte
	UseCustomSessionID         bool
	CompressionMethods         []byte
	CompressCertAlgs           []uint16
	IncludeECHGrease           bool
	KeyShareGroup              uint16
	KeyShareSize               int
	PadToBytes                 int // optional padding extension to test middlebox MTU sensitivity
}

// BuildTemplate constructs an immutable ClientHelloTemplate for zero-alloc patching.
func BuildTemplate(cfg TemplateConfig) *ClientHelloTemplate {
	prefix := make([]byte, 0, 128)
	// Record header: Handshake (22), LegacyRecordVersion TLS 1.0 (0x0301), len placeholder
	prefix = append(prefix, RecordHandshake, 0x03, 0x01, 0x00, 0x00)
	// Handshake header: ClientHello (1), 3-byte len placeholder
	prefix = append(prefix, HandshakeClientHello, 0x00, 0x00, 0x00)
	// Legacy client version (0x0303 for TLS 1.2/1.3, or cfg.MaxVersion for <=1.1)
	legacyVer := uint16(VersionTLS12)
	if cfg.MaxVersion != 0 && cfg.MaxVersion < VersionTLS12 {
		legacyVer = cfg.MaxVersion
	}
	prefix = binary.BigEndian.AppendUint16(prefix, legacyVer)

	randomOffset := len(prefix)
	prefix = append(prefix, make([]byte, 32)...) // ClientRandom

	// legacy_session_id: custom (e.g. empty or 1-byte for Ticketbleed) or 32-byte middlebox compat
	if cfg.UseCustomSessionID {
		sidLen := len(cfg.SessionID)
		if sidLen > 32 {
			sidLen = 32
		}
		prefix = append(prefix, byte(sidLen))
		prefix = append(prefix, cfg.SessionID[:sidLen]...)
	} else {
		prefix = append(prefix, 32)
		for i := byte(0); i < 32; i++ {
			prefix = append(prefix, 0xa0+i)
		}
	}

	// CipherSuites
	prefix = binary.BigEndian.AppendUint16(prefix, uint16(len(cfg.CipherSuites)*2))
	for _, cs := range cfg.CipherSuites {
		prefix = binary.BigEndian.AppendUint16(prefix, cs)
	}

	// Compression methods: custom (e.g. DEFLATE+null for CRIME) or null only
	if len(cfg.CompressionMethods) > 0 {
		prefix = append(prefix, byte(len(cfg.CompressionMethods)))
		prefix = append(prefix, cfg.CompressionMethods...)
	} else {
		prefix = append(prefix, 0x01, 0x00)
	}

	extLenOffset := len(prefix)
	prefix = append(prefix, 0x00, 0x00) // Extensions length placeholder

	mid := make([]byte, 0, 256)

	// supported_versions
	if len(cfg.SupportedVersions) > 0 {
		svLen := 1 + len(cfg.SupportedVersions)*2
		mid = appendExtHeader(mid, ExtSupportedVersions, svLen)
		mid = append(mid, byte(len(cfg.SupportedVersions)*2))
		for _, v := range cfg.SupportedVersions {
			mid = binary.BigEndian.AppendUint16(mid, v)
		}
	}

	// supported_groups
	if len(cfg.SupportedGroups) > 0 {
		sgLen := 2 + len(cfg.SupportedGroups)*2
		mid = appendExtHeader(mid, ExtSupportedGroups, sgLen)
		mid = binary.BigEndian.AppendUint16(mid, uint16(len(cfg.SupportedGroups)*2))
		for _, g := range cfg.SupportedGroups {
			mid = binary.BigEndian.AppendUint16(mid, g)
		}
	}

	// ec_point_formats (uncompressed) for TLS 1.2 compat
	mid = appendExtHeader(mid, ExtECPointFormats, 2)
	mid = append(mid, 0x01, 0x00)

	// signature_algorithms
	if len(cfg.SignatureSchemes) > 0 {
		saLen := 2 + len(cfg.SignatureSchemes)*2
		mid = appendExtHeader(mid, ExtSignatureAlgorithms, saLen)
		mid = binary.BigEndian.AppendUint16(mid, uint16(len(cfg.SignatureSchemes)*2))
		for _, s := range cfg.SignatureSchemes {
			mid = binary.BigEndian.AppendUint16(mid, s)
		}
	}

	// signature_algorithms_cert (ext 0x0032) — only when explicitly requested (omitted on baseline per go#82536)
	if len(cfg.SignatureSchemesCert) > 0 {
		scLen := 2 + len(cfg.SignatureSchemesCert)*2
		mid = appendExtHeader(mid, ExtSignatureAlgorithmsCert, scLen)
		mid = binary.BigEndian.AppendUint16(mid, uint16(len(cfg.SignatureSchemesCert)*2))
		for _, s := range cfg.SignatureSchemesCert {
			mid = binary.BigEndian.AppendUint16(mid, s)
		}
	}

	// delegated_credential (RFC 9345 ext 34 / 0x0022)
	if len(cfg.DelegatedCredentialSchemes) > 0 {
		dcLen := 2 + len(cfg.DelegatedCredentialSchemes)*2
		mid = appendExtHeader(mid, ExtDelegatedCredential, dcLen)
		mid = binary.BigEndian.AppendUint16(mid, uint16(len(cfg.DelegatedCredentialSchemes)*2))
		for _, s := range cfg.DelegatedCredentialSchemes {
			mid = binary.BigEndian.AppendUint16(mid, s)
		}
	}

	if cfg.IncludePSKModes {
		mid = appendExtHeader(mid, ExtPSKKeyExchangeModes, 2)
		mid = append(mid, 0x01, 0x01) // psk_dhe_ke
	}

	if cfg.IncludeStatusReq {
		mid = appendExtHeader(mid, ExtStatusRequest, 5)
		mid = append(mid, 0x01, 0x00, 0x00, 0x00, 0x00) // OCSP
	}

	if cfg.IncludeSCT {
		mid = appendExtHeader(mid, ExtSCT, 0)
	}

	if cfg.IncludeRenegInfo {
		mid = appendExtHeader(mid, ExtRenegotiationInfo, 1)
		mid = append(mid, 0x00)
	}

	if len(cfg.ALPN) > 0 {
		protoListLen := 0
		for _, p := range cfg.ALPN {
			protoListLen += 1 + len(p)
		}
		mid = appendExtHeader(mid, ExtALPN, 2+protoListLen)
		mid = binary.BigEndian.AppendUint16(mid, uint16(protoListLen))
		for _, p := range cfg.ALPN {
			mid = append(mid, byte(len(p)))
			mid = append(mid, p...)
		}
	}

	if cfg.IncludeEarlyData {
		mid = appendExtHeader(mid, ExtEarlyData, 0)
	}

	if cfg.IncludeMTC {
		// Minimal trust_anchors / MTC capability signal
		mid = appendExtHeader(mid, ExtMTCTrustAnchors, 2)
		mid = append(mid, 0x00, 0x00)
	}

	if cfg.IncludeEMS {
		mid = appendExtHeader(mid, ExtExtendedMasterSecret, 0)
	}

	if cfg.IncludeEncryptThenMAC {
		mid = appendExtHeader(mid, ExtEncryptThenMAC, 0)
	}

	if cfg.IncludeHeartbeat {
		mid = appendExtHeader(mid, ExtHeartbeat, 1)
		mid = append(mid, 0x01) // peer_allowed_to_send
	}

	if cfg.IncludeSessionTicket {
		mid = appendExtHeader(mid, ExtSessionTicket, len(cfg.SessionTicket))
		mid = append(mid, cfg.SessionTicket...)
	}

	if len(cfg.CompressCertAlgs) > 0 {
		listLen := len(cfg.CompressCertAlgs) * 2
		mid = appendExtHeader(mid, ExtCompressCertificate, 1+listLen)
		mid = append(mid, byte(listLen))
		for _, alg := range cfg.CompressCertAlgs {
			mid = binary.BigEndian.AppendUint16(mid, alg)
		}
	}

	if cfg.IncludeECHGrease {
		// RFC 9849 GREASE ECH outer extension (type=0x00 outer, KDF=0x0001, AEAD=0x0001, config_id=0, enc=32B, payload=16B)
		echLen := 1 + 4 + 1 + 2 + 32 + 2 + 16
		mid = appendExtHeader(mid, ExtEncryptedClientHello, echLen)
		mid = append(mid, 0x00)       // outer
		mid = append(mid, 0x00, 0x01) // HKDF-SHA256
		mid = append(mid, 0x00, 0x01) // AES-128-GCM
		mid = append(mid, 0x00)       // config_id
		mid = binary.BigEndian.AppendUint16(mid, 32)
		mid = append(mid, make([]byte, 32)...)
		mid = binary.BigEndian.AppendUint16(mid, 16)
		mid = append(mid, make([]byte, 16)...)
	}

	if cfg.IncludeKeyShare {
		// key_share extension header + client_shares len + single KeyShareEntry header
		entryLen := 4 + cfg.KeyShareSize
		mid = appendExtHeader(mid, ExtKeyShare, 2+entryLen)
		mid = binary.BigEndian.AppendUint16(mid, uint16(entryLen))
		mid = binary.BigEndian.AppendUint16(mid, cfg.KeyShareGroup)
		mid = binary.BigEndian.AppendUint16(mid, uint16(cfg.KeyShareSize))
	}

	var suffix []byte
	if cfg.PadToBytes > 0 {
		cur := len(prefix) + len(mid) + cfg.KeyShareSize
		if cfg.PadToBytes > cur+4 {
			padLen := cfg.PadToBytes - cur - 4
			suffix = appendExtHeader(suffix, 0x0015, padLen)
			suffix = append(suffix, make([]byte, padLen)...)
		}
	}

	head := make([]byte, 0, len(prefix)+len(mid))
	head = append(head, prefix...)
	head = append(head, mid...)

	return &ClientHelloTemplate{
		Name:            cfg.Name,
		Head:            head,
		Suffix:          suffix,
		RandomOffset:    randomOffset,
		ExtLenOffset:    extLenOffset,
		KeyShareGroup:   cfg.KeyShareGroup,
		KeyShareSize:    cfg.KeyShareSize,
		HasKeyShare:     cfg.IncludeKeyShare,
		TargetTotalHint: len(head) + cfg.KeyShareSize + len(suffix) + 64,
	}
}

func appendExtHeader(dst []byte, extType uint16, extLen int) []byte {
	dst = binary.BigEndian.AppendUint16(dst, extType)
	return binary.BigEndian.AppendUint16(dst, uint16(extLen))
}

// PatchClientHello writes a complete TLS ClientHello record into dst without heap allocations.
func (t *ClientHelloTemplate) PatchClientHello(dst []byte, random [32]byte, sni string, keyShare []byte) (int, error) {
	sniLen := len(sni)
	sniExtLen := 0
	if sniLen > 0 {
		sniExtLen = 9 + sniLen
	}
	shareLen := 0
	if t.HasKeyShare {
		shareLen = t.KeyShareSize
		if len(keyShare) < shareLen {
			return 0, ErrBufferTooSmall
		}
	}
	headLen := len(t.Head)
	totalLen := headLen + shareLen + sniExtLen + len(t.Suffix)
	if len(dst) < totalLen {
		return 0, ErrBufferTooSmall
	}
	// BCE hint for slice writes below.
	_ = dst[totalLen-1]

	off := copy(dst, t.Head)
	copy(dst[t.RandomOffset:t.RandomOffset+32], random[:])

	if shareLen > 0 {
		off += copy(dst[off:], keyShare[:shareLen])
	}
	if sniLen > 0 {
		dst[off] = 0x00
		dst[off+1] = 0x00
		s5 := uint16(sniLen + 5)
		s3 := uint16(sniLen + 3)
		sl := uint16(sniLen)
		dst[off+2] = byte(s5 >> 8)
		dst[off+3] = byte(s5)
		dst[off+4] = byte(s3 >> 8)
		dst[off+5] = byte(s3)
		dst[off+6] = 0x00
		dst[off+7] = byte(sl >> 8)
		dst[off+8] = byte(sl)
		off += 9
		off += copy(dst[off:], sni)
	}
	if len(t.Suffix) > 0 {
		off += copy(dst[off:], t.Suffix)
	}

	recLen := uint16(off - 5)
	hsLen := uint32(off - 9)
	extLen := uint16(off - (t.ExtLenOffset + 2))

	dst[3] = byte(recLen >> 8)
	dst[4] = byte(recLen)
	dst[6] = byte(hsLen >> 16)
	dst[7] = byte(hsLen >> 8)
	dst[8] = byte(hsLen)
	dst[t.ExtLenOffset] = byte(extLen >> 8)
	dst[t.ExtLenOffset+1] = byte(extLen)

	return off, nil
}

// Standard Pre-baked Templates used across PQC, middlebox, and classical sweeps.
var (
	defaultTLS13Ciphers = []uint16{
		0x1302, // TLS_AES_256_GCM_SHA384
		0x1303, // TLS_CHACHA20_POLY1305_SHA256
		0x1301, // TLS_AES_128_GCM_SHA256
		0xC02C, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
		0xC030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
		0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
		0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	}
	defaultSigSchemes = []uint16{
		SigECDSASecp256r1SHA256,
		SigECDSASecp384r1SHA384,
		SigRSAPSSSHA256,
		SigRSAPSSSHA384,
		SigEd25519,
		0x0401, // rsa_pkcs1_sha256
	}
	pqcSigSchemes = []uint16{
		SigMLDSA87,
		SigMLDSA65,
		SigMLDSA44,
		SigECDSASecp256r1SHA256,
		SigECDSASecp384r1SHA384,
		SigRSAPSSSHA256,
		SigEd25519,
	}

	// TemplateX25519MLKEM768 is the RFC 10024 primary 0x11EC probe (~1,450B single-MSS).
	TemplateX25519MLKEM768 = BuildTemplate(TemplateConfig{
		Name:              "rfc10024_x25519mlkem768",
		MaxVersion:        VersionTLS13,
		CipherSuites:      defaultTLS13Ciphers,
		SupportedVersions: []uint16{VersionTLS13, VersionTLS12},
		SupportedGroups:   []uint16{GroupX25519MLKEM768, GroupX25519, GroupSecp256r1, GroupSecp384r1},
		SignatureSchemes:  pqcSigSchemes,
		ALPN:              []string{"h2", "http/1.1"},
		IncludeStatusReq:  true,
		IncludeSCT:        true,
		IncludeRenegInfo:  true,
		IncludePSKModes:   true,
		IncludeKeyShare:   true,
		KeyShareGroup:     GroupX25519MLKEM768,
		KeyShareSize:      1216,
	})

	// TemplateMTC probes isolated Merkle Tree Certificate / trust_anchors support.
	TemplateMTC = BuildTemplate(TemplateConfig{
		Name:              "plants_mtc",
		MaxVersion:        VersionTLS13,
		CipherSuites:      defaultTLS13Ciphers,
		SupportedVersions: []uint16{VersionTLS13},
		SupportedGroups:   []uint16{GroupX25519MLKEM768, GroupX25519},
		SignatureSchemes:  pqcSigSchemes,
		IncludePSKModes:   true,
		IncludeMTC:        true,
		IncludeKeyShare:   true,
		KeyShareGroup:     GroupX25519MLKEM768,
		KeyShareSize:      1216,
	})

	// TemplateSecP256r1MLKEM768 tests RFC 10024 0x11EB.
	TemplateSecP256r1MLKEM768 = BuildTemplate(TemplateConfig{
		Name:              "rfc10024_secp256r1mlkem768",
		MaxVersion:        VersionTLS13,
		CipherSuites:      defaultTLS13Ciphers,
		SupportedVersions: []uint16{VersionTLS13},
		SupportedGroups:   []uint16{GroupSecP256r1MLKEM768, GroupSecp256r1},
		SignatureSchemes:  defaultSigSchemes,
		IncludePSKModes:   true,
		IncludeKeyShare:   true,
		KeyShareGroup:     GroupSecP256r1MLKEM768,
		KeyShareSize:      1249,
	})

	// TemplateSecP384r1MLKEM1024 tests RFC 10024 0x11ED (~1,850B multi-segment ClientHello).
	TemplateSecP384r1MLKEM1024 = BuildTemplate(TemplateConfig{
		Name:              "rfc10024_secp384r1mlkem1024",
		MaxVersion:        VersionTLS13,
		CipherSuites:      defaultTLS13Ciphers,
		SupportedVersions: []uint16{VersionTLS13},
		SupportedGroups:   []uint16{GroupSecP384r1MLKEM1024, GroupSecp384r1},
		SignatureSchemes:  pqcSigSchemes,
		IncludePSKModes:   true,
		IncludeKeyShare:   true,
		KeyShareGroup:     GroupSecP384r1MLKEM1024,
		KeyShareSize:      1665,
	})

	// TemplateDraftKyber isolates obsolete 0x6399 / 0x639A draft Kyber debt.
	TemplateDraftKyber = BuildTemplate(TemplateConfig{
		Name:              "draft_kyber_0x6399",
		MaxVersion:        VersionTLS13,
		CipherSuites:      defaultTLS13Ciphers,
		SupportedVersions: []uint16{VersionTLS13},
		SupportedGroups:   []uint16{GroupX25519Kyber768Draft00, GroupP256Kyber768Draft00, GroupX25519},
		SignatureSchemes:  defaultSigSchemes,
		IncludePSKModes:   true,
		IncludeKeyShare:   true,
		KeyShareGroup:     GroupX25519Kyber768Draft00,
		KeyShareSize:      1216,
	})

	// TemplatePureMLKEM768 probes pure ML-KEM-768 (0x0201) and ML-KEM-1024 (0x0202).
	TemplatePureMLKEM768 = BuildTemplate(TemplateConfig{
		Name:              "pure_mlkem768",
		MaxVersion:        VersionTLS13,
		CipherSuites:      defaultTLS13Ciphers,
		SupportedVersions: []uint16{VersionTLS13},
		SupportedGroups:   []uint16{GroupMLKEM768, GroupMLKEM1024, GroupMLKEM512, GroupX25519},
		SignatureSchemes:  pqcSigSchemes,
		IncludePSKModes:   true,
		IncludeKeyShare:   true,
		KeyShareGroup:     GroupMLKEM768,
		KeyShareSize:      1184,
	})

	// TemplateClassical350B is the baseline ~350B classical ClientHello for middlebox comparison.
	TemplateClassical350B = BuildTemplate(TemplateConfig{
		Name:              "classical_350b",
		MaxVersion:        VersionTLS13,
		CipherSuites:      defaultTLS13Ciphers,
		SupportedVersions: []uint16{VersionTLS13, VersionTLS12},
		SupportedGroups:   []uint16{GroupX25519, GroupSecp256r1, GroupSecp384r1},
		SignatureSchemes:  defaultSigSchemes,
		IncludeStatusReq:  true,
		IncludeSCT:        true,
		IncludeRenegInfo:  true,
		IncludePSKModes:   true,
		IncludeKeyShare:   true,
		KeyShareGroup:     GroupX25519,
		KeyShareSize:      32,
	})
)
