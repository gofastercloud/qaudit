// Package model defines the core hexagonal domain types, output schemas
// (OWASP CycloneDX v1.6 CBOM, OASIS SARIF v2.1.0, NDJSON), and findings
// for qaudit.
package model

import "time"

// Severity represents a compliance or cryptographic finding severity.
type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// SeverityRank returns an ordered integer rank for severity comparison.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// TransportKind identifies the underlying transport or application protocol.
type TransportKind string

const (
	TransportTLS   TransportKind = "tls"
	TransportQUIC  TransportKind = "quic"
	TransportDTLS  TransportKind = "dtls"
	TransportSSH   TransportKind = "ssh"
	TransportIKEv2 TransportKind = "ikev2"
	TransportDNS   TransportKind = "dns"
)

// ProbeStatus classifies the outcome of a network probe.
type ProbeStatus string

const (
	ProbeStatusOK                  ProbeStatus = "ok"
	ProbeStatusEgressBlocked       ProbeStatus = "egress_blocked"
	ProbeStatusUnreachable         ProbeStatus = "unreachable"
	ProbeStatusStartTLSUnavailable ProbeStatus = "starttls_unavailable"
	ProbeStatusError               ProbeStatus = "error"
)

// Target describes a single network endpoint scheduled for cryptographic probing.
type Target struct {
	ID         string            `json:"id,omitempty"`
	IP         string            `json:"ip"`
	FQDN       string            `json:"fqdn,omitempty"`
	ParentFQDN string            `json:"parent_fqdn,omitempty"`
	Port       uint16            `json:"port"`
	Transport  TransportKind     `json:"transport"`
	SNI        string            `json:"sni,omitempty"`
	StartTLS   string            `json:"starttls,omitempty"`
	ProxyProto string            `json:"proxy_proto,omitempty"` // "", "v2", "v2-local"
	Tags       map[string]string `json:"tags,omitempty"`
}

// NetworkContext holds cloud, CDN, WAF, GeoIP, ASN, and anycast edge metadata.
type NetworkContext struct {
	Vendor             string     `json:"vendor,omitempty"`
	Category           string     `json:"category,omitempty"`
	Service            string     `json:"service,omitempty"`
	Region             string     `json:"region,omitempty"`
	IsAnycast          bool       `json:"is_anycast,omitempty"`
	EdgePoP            string     `json:"edge_pop,omitempty"`
	ASN                uint32     `json:"asn,omitempty"`
	ASName             string     `json:"as_name,omitempty"`
	ASDomain           string     `json:"as_domain,omitempty"`
	CountryCode        string     `json:"country_code,omitempty"`
	ContinentCode      string     `json:"continent_code,omitempty"`
	Source             string     `json:"source,omitempty"`
	IPInfoLoaded       bool       `json:"ipinfo_loaded,omitempty"`
	RPKIState          string     `json:"rpki_state,omitempty"` // Valid, Invalid, NotFound
	RPKIMaxLengthLoose bool       `json:"rpki_max_length_loose,omitempty"`
	RegistrableDomain  string     `json:"registrable_domain,omitempty"`
	DomainRegisteredAt *time.Time `json:"domain_registered_at,omitempty"`
	DomainAgeDays      int        `json:"domain_age_days,omitempty"`
	DomainNewlyReg     bool       `json:"domain_newly_registered,omitempty"`
}

// CompositeAlgorithmInfo captures RFC 10073 Composite ML-DSA decomposition
// metadata for CycloneDX 1.7.2 CBOM combiner + dependsOn emission.
type CompositeAlgorithmInfo struct {
	CombinerName       string `json:"combiner_name"`
	CombinerOID        string `json:"combiner_oid,omitempty"`
	PQCAlgorithm       string `json:"pqc_algorithm"`
	PQCParameterSet    string `json:"pqc_parameter_set"`
	ClassicalAlgorithm string `json:"classical_algorithm"`
}

// CertInfo captures parsed metadata for a single X.509 certificate in a chain.
type CertInfo struct {
	Index                int                     `json:"index"`
	SHA256               string                  `json:"sha256"`
	SPKISHA256           string                  `json:"spki_sha256"`
	Subject              string                  `json:"subject"`
	Issuer               string                  `json:"issuer"`
	SerialNumber         string                  `json:"serial_number"`
	NotBefore            time.Time               `json:"not_before"`
	NotAfter             time.Time               `json:"not_after"`
	ValidityDays         float64                 `json:"validity_days"`
	KeyAlgorithm         string                  `json:"key_algorithm"`
	KeyBits              int                     `json:"key_bits,omitempty"`
	Curve                string                  `json:"curve,omitempty"`
	SignatureAlgorithm   string                  `json:"signature_algorithm"`
	IsCA                 bool                    `json:"is_ca"`
	IsSelfSigned         bool                    `json:"is_self_signed"`
	SANs                 []string                `json:"sans,omitempty"`
	SCTCount             int                     `json:"sct_count,omitempty"`
	SCTLogIDs            []string                `json:"sct_log_ids,omitempty"`
	MustStaple           bool                    `json:"must_staple,omitempty"`
	AIAOCSP              []string                `json:"aia_ocsp,omitempty"`
	AIACA                []string                `json:"aia_ca,omitempty"`
	PKIScope             string                  `json:"pki_scope,omitempty"`
	HardwareModuleType   string                  `json:"hardware_module_type,omitempty"`
	HardwareModuleSerial string                  `json:"hardware_module_serial,omitempty"`
	IndefiniteValidity   bool                    `json:"indefinite_validity,omitempty"`
	LFDI                 string                  `json:"lfdi,omitempty"`
	SFDI                 string                  `json:"sfdi,omitempty"`
	Composite            *CompositeAlgorithmInfo `json:"composite,omitempty"`
	RawDER               []byte                  `json:"-"`
}

// TLSTranscript holds non-authenticating handshake and capability observations for TLS.
type TLSTranscript struct {
	ProbeStatus                ProbeStatus `json:"probe_status,omitempty"`
	SupportedVersions          []string    `json:"supported_versions,omitempty"`
	NegotiatedVersion          string      `json:"negotiated_version,omitempty"`
	NegotiatedCipher           string      `json:"negotiated_cipher,omitempty"`
	NegotiatedCipherID         uint16      `json:"negotiated_cipher_id,omitempty"`
	NegotiatedGroup            string      `json:"negotiated_group,omitempty"`
	NegotiatedGroupID          uint16      `json:"negotiated_group_id,omitempty"`
	ServerCipherPreference     bool        `json:"server_cipher_preference,omitempty"`
	PQCSupportedGroups         []string    `json:"pqc_supported_groups,omitempty"`
	PureMLKEMGroups            []string    `json:"pure_mlkem_groups,omitempty"`
	MLDSASignatureSchemes      []string    `json:"mldsa_signature_schemes,omitempty"`
	CSIPAUSTLSCCM8Supported    bool        `json:"csip_aus_tls_ccm8_supported,omitempty"`
	MTCSupported               bool        `json:"mtc_supported,omitempty"`
	DraftKyberSupported        bool        `json:"draft_kyber_supported,omitempty"`
	ObsoleteDraftKyberOnly     bool        `json:"obsolete_draft_kyber_only,omitempty"`
	MiddleboxPQCClientDrop     bool        `json:"middlebox_pqc_clienthello_drop,omitempty"`
	MiddleboxProbe350BOK       bool        `json:"middlebox_probe_350b_ok,omitempty"`
	MiddleboxProbe1450BOK      bool        `json:"middlebox_probe_1450b_ok,omitempty"`
	MiddleboxProbe1850BOK      bool        `json:"middlebox_probe_1850b_ok,omitempty"`
	SNILeafSHA256              string      `json:"sni_leaf_sha256,omitempty"`
	NoSNILeafSHA256            string      `json:"no_sni_leaf_sha256,omitempty"`
	DefaultVhostLeak           bool        `json:"default_vhost_leak,omitempty"`
	WeakSuites                 []string    `json:"weak_suites,omitempty"`
	FFDHEMinBits               int         `json:"ffdhe_min_bits,omitempty"`
	CompressionEnabled         bool        `json:"compression_enabled,omitempty"`
	SecureRenegotiation        bool        `json:"secure_renegotiation,omitempty"`
	FallbackSCSVSupported      bool        `json:"fallback_scsv_supported,omitempty"`
	OCSPStapling               bool        `json:"ocsp_stapling,omitempty"`
	OCSPStatus                 string      `json:"ocsp_status,omitempty"`
	EarlyDataAccepted          bool        `json:"early_data_accepted,omitempty"`
	ALPN                       string      `json:"alpn,omitempty"`
	ServerExtensions           []uint16    `json:"server_extensions,omitempty"`
	HelloRetryRequired         bool        `json:"hello_retry_required,omitempty"`
	HRRPQCDowngrade            bool        `json:"hrr_pqc_downgrade,omitempty"`
	MLDSAExt50MiddleboxDrop    bool        `json:"mldsa_ext50_middlebox_drop,omitempty"`
	MissingDowngradeSentinel   bool        `json:"missing_downgrade_sentinel,omitempty"`
	ActiveTLS13Downgrade       bool        `json:"active_tls13_downgrade,omitempty"`
	IncompleteCertChainWire    bool        `json:"incomplete_cert_chain_wire,omitempty"`
	DelegatedCredentialAlg     string      `json:"delegated_credential_alg,omitempty"`
	DelegatedCredentialValidS  uint32      `json:"delegated_credential_valid_s,omitempty"`
	DelegatedCredentialClassic bool        `json:"delegated_credential_classical_under_pqc,omitempty"`
	MTLSClientCertRequested    bool        `json:"mtls_client_cert_requested,omitempty"`
	MTLSClientCertRequired     bool        `json:"mtls_client_cert_required,omitempty"`
	MTLSPostHandshakeAuth      bool        `json:"mtls_post_handshake_auth,omitempty"`
	MTLSAcceptableCADNs        []string    `json:"mtls_acceptable_ca_dns,omitempty"`
	MTLSClientSigAlgs          []string    `json:"mtls_client_sig_algs,omitempty"`
	MTLSInternalCADisclosed    bool        `json:"mtls_internal_ca_disclosed,omitempty"`
	Certificates               []CertInfo  `json:"certificates,omitempty"`
	EdgeHeaders                []string    `json:"edge_headers,omitempty"`
	StartTLSProtocol           string      `json:"starttls_protocol,omitempty"`
	StartTLSSucceeded          bool        `json:"starttls_succeeded,omitempty"`
	QUICBlackholeDetected      bool        `json:"quic_blackhole_detected,omitempty"`
	AltSvcH3Port               uint16      `json:"alt_svc_h3_port,omitempty"`
	Errors                     []string    `json:"errors,omitempty"`
}

// QUICTranscript holds QUIC Initial handshake observations.
type QUICTranscript struct {
	Version            string     `json:"version,omitempty"`
	NegotiatedCipher   string     `json:"negotiated_cipher,omitempty"`
	NegotiatedGroup    string     `json:"negotiated_group,omitempty"`
	NegotiatedGroupID  uint16     `json:"negotiated_group_id,omitempty"`
	PQCSupportedGroups []string   `json:"pqc_supported_groups,omitempty"`
	ALPN               string     `json:"alpn,omitempty"`
	RetryReceived      bool       `json:"retry_received,omitempty"`
	MultiDatagramPQC   bool       `json:"multi_datagram_pqc,omitempty"`
	QUICv2Supported    bool       `json:"quic_v2_supported,omitempty"`
	ChaosProbeDropped  bool       `json:"chaos_probe_dropped,omitempty"`
	Certificates       []CertInfo `json:"certificates,omitempty"`
	AlertDesc          string     `json:"alert_desc,omitempty"`
	Errors             []string   `json:"errors,omitempty"`
}

// DTLSTranscript holds DTLS 1.2/1.3 handshake observations.
type DTLSTranscript struct {
	NegotiatedVersion string     `json:"negotiated_version,omitempty"`
	NegotiatedCipher  string     `json:"negotiated_cipher,omitempty"`
	CookieExchange    bool       `json:"cookie_exchange,omitempty"`
	Certificates      []CertInfo `json:"certificates,omitempty"`
	AlertDesc         string     `json:"alert_desc,omitempty"`
	Errors            []string   `json:"errors,omitempty"`
}

// TerrapinStatus classifies CVE-2023-48795 vulnerability state.
type TerrapinStatus string

const (
	TerrapinVulnerable  TerrapinStatus = "VULNERABLE"
	TerrapinMitigated   TerrapinStatus = "MITIGATED"
	TerrapinNotAffected TerrapinStatus = "NOT_AFFECTED"
)

// SSHTranscript holds SSH banner and SSH_MSG_KEXINIT observations.
type SSHTranscript struct {
	Banner                    string         `json:"banner,omitempty"`
	SSH1Supported             bool           `json:"ssh1_supported,omitempty"`
	KexAlgorithms             []string       `json:"kex_algorithms,omitempty"`
	HostKeyAlgorithms         []string       `json:"host_key_algorithms,omitempty"`
	EncryptionC2S             []string       `json:"encryption_c2s,omitempty"`
	EncryptionS2C             []string       `json:"encryption_s2c,omitempty"`
	MACC2S                    []string       `json:"mac_c2s,omitempty"`
	MACS2C                    []string       `json:"mac_s2c,omitempty"`
	CompressionC2S            []string       `json:"compression_c2s,omitempty"`
	CompressionS2C            []string       `json:"compression_s2c,omitempty"`
	PQCKex                    []string       `json:"pqc_kex,omitempty"`
	PQCHostKeys               []string       `json:"pqc_host_keys,omitempty"`
	DeprecatedAlgorithms      []string       `json:"deprecated_algorithms,omitempty"`
	StrictKexSupported        bool           `json:"strict_kex_supported,omitempty"`
	Terrapin                  TerrapinStatus `json:"terrapin,omitempty"`
	VendorNonIntersection     bool           `json:"vendor_non_intersection,omitempty"`
	NonIntersectionDetail     string         `json:"non_intersection_detail,omitempty"`
	ExtInfoServerSigAlgs      []string       `json:"ext_info_server_sig_algs,omitempty"`
	ExtInfoWeakUserAuth       []string       `json:"ext_info_weak_user_auth,omitempty"`
	ExtInfoPQCUserAuth        []string       `json:"ext_info_pqc_user_auth,omitempty"`
	KEXPosture                string         `json:"kex_posture,omitempty"`
	CompositePQCHostKeys      []string       `json:"composite_pqc_host_keys,omitempty"`
	ObsoleteOpenSSHAlgorithms []string       `json:"obsolete_openssh_algorithms,omitempty"`
	NegotiatedKex             string         `json:"negotiated_kex,omitempty"`
	NegotiatedHostKey         string         `json:"negotiated_host_key,omitempty"`
	Errors                    []string       `json:"errors,omitempty"`
}

// IKEv2Transcript holds IKEv1/IKEv2 IKE_SA_INIT and RFC 9370 ADDKE observations.
type IKEv2Transcript struct {
	ResponderSPI            string   `json:"responder_spi,omitempty"`
	NATTDPort4500           bool     `json:"natt_port_4500,omitempty"`
	IKEv1AggressiveMode     bool     `json:"ikev1_aggressive_mode,omitempty"`
	FragmentationSupported  bool     `json:"fragmentation_supported,omitempty"`
	IntermediateSupported   bool     `json:"intermediate_supported,omitempty"`
	ClassicalAcceptedGroups []string `json:"classical_accepted_groups,omitempty"`
	WeakAlgorithms          []string `json:"weak_algorithms,omitempty"`
	ADDKEMLKEMSupported     []string `json:"addke_mlkem_supported,omitempty"`
	SelectedProposal        string   `json:"selected_proposal,omitempty"`
	VendorIDs               []string `json:"vendor_ids,omitempty"`
	PPKSupported            bool     `json:"ppk_supported,omitempty"`
	TCP4500Used             bool     `json:"tcp_4500_used,omitempty"`
	EncryptionAlgorithms    []string `json:"encryption_algorithms,omitempty"`
	PRFAlgorithms           []string `json:"prf_algorithms,omitempty"`
	IntegrityAlgorithms     []string `json:"integrity_algorithms,omitempty"`
	DHGroups                []string `json:"dh_groups,omitempty"`
	Errors                  []string `json:"errors,omitempty"`
}

// CAARecord represents a parsed DNS CAA record.
type CAARecord struct {
	Flag       uint8  `json:"flag"`
	Tag        string `json:"tag"`
	Value      string `json:"value"`
	AccountURI string `json:"account_uri,omitempty"`
}

// TLSARecord represents a parsed DNS TLSA/DANE record.
type TLSARecord struct {
	Usage        uint8  `json:"usage"`
	Selector     uint8  `json:"selector"`
	MatchingType uint8  `json:"matching_type"`
	CertDataHex  string `json:"cert_data_hex"`
}

// HTTPSRecord represents a parsed DNS HTTPS/SVCB record.
type HTTPSRecord struct {
	Priority  uint16   `json:"priority"`
	Target    string   `json:"target"`
	Port      uint16   `json:"port,omitempty"`
	ALPN      []string `json:"alpn,omitempty"`
	IPv4Hints []string `json:"ipv4_hints,omitempty"`
	IPv6Hints []string `json:"ipv6_hints,omitempty"`
	HasECH    bool     `json:"has_ech,omitempty"`
	ECHConfig string   `json:"ech_config_b64,omitempty"`
}

// DNSCryptoResult holds cryptographic DNS records for a target FQDN.
type DNSCryptoResult struct {
	FQDN                 string        `json:"fqdn"`
	ARecords             []string      `json:"a_records,omitempty"`
	AAAARecords          []string      `json:"aaaa_records,omitempty"`
	CNAMEChain           []string      `json:"cname_chain,omitempty"`
	CyclicCNAMELoop      bool          `json:"cyclic_cname_loop,omitempty"`
	CAA                  []CAARecord   `json:"caa,omitempty"`
	CAAHasAccountURI     bool          `json:"caa_has_account_uri,omitempty"`
	TLSA                 []TLSARecord  `json:"tlsa,omitempty"`
	MTASTS               string        `json:"mta_sts,omitempty"`
	TLSRPT               string        `json:"tls_rpt,omitempty"`
	DNSSECAlgorithms     []string      `json:"dnssec_algorithms,omitempty"`
	DNSSECWeakAlgorithms []string      `json:"dnssec_weak_algorithms,omitempty"`
	HTTPS                []HTTPSRecord `json:"https,omitempty"`
	Errors               []string      `json:"errors,omitempty"`
}

// ProtocolTranscript aggregates per-protocol probe observations.
type ProtocolTranscript struct {
	TLS   *TLSTranscript   `json:"tls,omitempty"`
	QUIC  *QUICTranscript  `json:"quic,omitempty"`
	DTLS  *DTLSTranscript  `json:"dtls,omitempty"`
	SSH   *SSHTranscript   `json:"ssh,omitempty"`
	IKEv2 *IKEv2Transcript `json:"ikev2,omitempty"`
	DNS   *DNSCryptoResult `json:"dns,omitempty"`
}

// AlertVector captures TLS server behavior on malformed handshake probes.
type AlertVector struct {
	ProbeName    string `json:"probe_name"`
	AlertLevel   uint8  `json:"alert_level"`
	AlertDesc    uint8  `json:"alert_desc"`
	AlertName    string `json:"alert_name,omitempty"`
	TCPCloseMode string `json:"tcp_close_mode,omitempty"`
}

// LibraryAttribution identifies the inferred cryptographic stack or daemon.
type LibraryAttribution struct {
	Product      string   `json:"product"`
	VersionRange string   `json:"version_range,omitempty"`
	Confidence   float64  `json:"confidence"`
	Evidence     []string `json:"evidence,omitempty"`
}

// FingerprintResult aggregates permissive fingerprints and library attribution.
// JA4Plus is populated only when built with -tags ja4plus_noncommercial.
type FingerprintResult struct {
	JARM            string              `json:"jarm,omitempty"`
	PQJARM          string              `json:"pq_jarm,omitempty"`
	ServerHelloHash string              `json:"server_hello_hash,omitempty"`
	HASSH           string              `json:"hassh,omitempty"`
	AlertVectors    []AlertVector       `json:"alert_vectors,omitempty"`
	JA4Plus         map[string]string   `json:"ja4_plus,omitempty"`
	Attribution     *LibraryAttribution `json:"attribution,omitempty"`
}

// Finding represents a single policy or security compliance violation/observation.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Policy      string   `json:"policy"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Clause      string   `json:"clause,omitempty"`
	SunsetDate  string   `json:"sunset_date,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Target      string   `json:"target,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
}

// DiscoveredDomain captures CT log discovery and baseline diffing output.
type DiscoveredDomain struct {
	FQDN             string    `json:"fqdn"`
	FirstSeenAt      time.Time `json:"first_seen_at"`
	IssuerSPKISHA256 string    `json:"issuer_spki_sha256,omitempty"`
	IssuerCN         string    `json:"issuer_cn,omitempty"`
	CertSHA256       string    `json:"cert_sha256,omitempty"`
	SANs             []string  `json:"sans,omitempty"`
	Source           string    `json:"source,omitempty"`
	Alerts           []string  `json:"alerts,omitempty"`
}

// PQCReadinessSummary summarizes Mosca/HNDL migration priority, PQC downgrade
// surface, and 47-day/crypto-agility readiness for a scanned target.
type PQCReadinessSummary struct {
	HNDLPriority       string   `json:"hndl_priority,omitempty"`
	HNDLScore          int      `json:"hndl_score"`
	HNDLRationale      []string `json:"hndl_rationale,omitempty"`
	DowngradeSurface   []string `json:"downgrade_surface,omitempty"`
	CryptoAgilityScore int      `json:"crypto_agility_score"`
	CryptoAgilityTier  string   `json:"crypto_agility_tier,omitempty"`
}

// ProgressPhase identifies the current execution phase of a scan.
type ProgressPhase string

const (
	PhaseResolve  ProgressPhase = "RESOLVE"
	PhaseCoalesce ProgressPhase = "COALESCE"
	PhaseProbe    ProgressPhase = "PROBE"
	PhaseCBOMEmit ProgressPhase = "CBOM_EMIT"
)

// ProgressEvent reports real-time scan progress to a ProgressFunc callback.
type ProgressEvent struct {
	Phase            ProgressPhase `json:"phase"`
	CompletedTargets int           `json:"completed_targets"`
	TotalTargets     int           `json:"total_targets"`
	CoalescedHits    int           `json:"coalesced_hits"`
	CurrentTarget    string        `json:"current_target,omitempty"`
	Elapsed          time.Duration `json:"elapsed"`
}

// ProgressFunc receives live ProgressEvent updates during a scan.
type ProgressFunc func(ProgressEvent)

// ScanWarning is implemented by typed non-fatal warnings in ScanSummary.Warnings.
type ScanWarning interface {
	WarningCode() string
	Error() string
}

// ZeroTargetsWarning is emitted when a scan receives or resolves zero active targets.
type ZeroTargetsWarning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// WarningCode returns the stable warning code for ZeroTargetsWarning.
func (w ZeroTargetsWarning) WarningCode() string {
	if w.Code != "" {
		return w.Code
	}
	return "ZERO_TARGETS"
}

// Error implements error and ScanWarning.
func (w ZeroTargetsWarning) Error() string {
	if w.Message != "" {
		return w.Message
	}
	return "zero active targets to scan"
}

// ScanTelemetry captures per-phase and handshake latency telemetry for a scan.
type ScanTelemetry struct {
	ResolveDurationMs  int64 `json:"resolve_duration_ms"`
	CoalesceDurationMs int64 `json:"coalesce_duration_ms"`
	ProbeDurationMs    int64 `json:"probe_duration_ms"`
	CBOMEmitDurationMs int64 `json:"cbom_emit_duration_ms"`
	TotalDurationMs    int64 `json:"total_duration_ms"`
	P50HandshakeMs     int64 `json:"p50_handshake_ms"`
	P95HandshakeMs     int64 `json:"p95_handshake_ms"`
	CoalescedHits      int   `json:"coalesced_hits"`
}

// ScanSummary summarizes findings counts for fast reporting and exit-code decisions.
type ScanSummary struct {
	TotalFindings int                  `json:"total_findings"`
	BySeverity    map[Severity]int     `json:"by_severity"`
	MaxSeverity   Severity             `json:"max_severity"`
	DurationMs    int64                `json:"duration_ms"`
	PQCReadiness  *PQCReadinessSummary `json:"pqc_readiness,omitempty"`
	Telemetry     *ScanTelemetry       `json:"telemetry,omitempty"`
	Warnings      []ScanWarning        `json:"warnings,omitempty"`
}

// ServiceRole classifies the detected network service type of a target endpoint.
type ServiceRole string

const (
	ServiceRoleWebPublic   ServiceRole = "web-public"
	ServiceRoleVPNSSL      ServiceRole = "vpn-ssl"
	ServiceRoleVPNIKEv2    ServiceRole = "vpn-ikev2"
	ServiceRoleSSH         ServiceRole = "ssh"
	ServiceRoleDatabase    ServiceRole = "database"
	ServiceRoleMail        ServiceRole = "mail"
	ServiceRoleInternalTLS ServiceRole = "internal-tls"
	ServiceRoleUnknown     ServiceRole = "unknown"
)

// DetectedService records the zero-extra-packet service classification and supporting signals.
type DetectedService struct {
	Role       ServiceRole `json:"role"`
	Product    string      `json:"product,omitempty"`
	Confidence float64     `json:"confidence"`
	Signals    []string    `json:"signals,omitempty"`
}

// ScanResult is the top-level output produced by engine.Scanner for one target.
type ScanResult struct {
	ScanID            string             `json:"scan_id"`
	StartedAt         time.Time          `json:"started_at"`
	CompletedAt       time.Time          `json:"completed_at"`
	Target            Target             `json:"target"`
	Network           NetworkContext     `json:"network"`
	ProbeStatus       ProbeStatus        `json:"probe_status,omitempty"`
	Transcript        ProtocolTranscript `json:"transcript"`
	Fingerprint       FingerprintResult  `json:"fingerprint"`
	Service           *DetectedService   `json:"service,omitempty"`
	EvaluatedPolicies []string           `json:"evaluated_policies,omitempty"`
	Findings          []Finding          `json:"findings,omitempty"`
	Vulnerabilities   []VulnFinding      `json:"vulnerabilities,omitempty"`
	VulnDBWarning     string             `json:"vuln_db_warning,omitempty"`
	CoalescedFrom     string             `json:"coalesced_from,omitempty"`
	Summary           ScanSummary        `json:"summary"`
}
