package pki

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

var (
	// OIDTLSFeature is the RFC 7633 TLS Feature X.509 extension OID (1.3.6.1.5.5.7.1.24).
	OIDTLSFeature = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}

	// OIDEmbeddedSCTList is the RFC 6962 Certificate Transparency embedded SCT list OID (1.3.6.1.4.1.11129.2.4.2).
	OIDEmbeddedSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
)

// Rule IDs for OCSP Must-Staple, SCTs, and SPKI reuse.
const (
	RuleMustStapleWithoutOCSP = "MUST_STAPLE_WITHOUT_OCSP"
	RuleInsufficientSCTs      = "CT-INSUFFICIENT-SCTS"
	RuleSPKIReuse             = "PKI-SPKI-REUSE"
)

// MustStapleResult captures RFC 7633 TLS Feature (Must-Staple) inspection and stapling compliance.
type MustStapleResult struct {
	HasTLSFeature bool   `json:"has_tls_feature"`
	MustStaple    bool   `json:"must_staple"`
	Features      []int  `json:"features,omitempty"`
	OCSPStapled   bool   `json:"ocsp_stapled"`
	Compliant     bool   `json:"compliant"`
	RuleID        string `json:"rule_id,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// EvaluateMustStaple inspects the RFC 7633 TLS Feature extension (1.3.6.1.5.5.7.1.24)
// for status_request (5) or status_request_v2 (17) and checks whether OCSP stapling
// was observed when Must-Staple is required.
func EvaluateMustStaple(cert *x509.Certificate, ocspStapled bool) MustStapleResult {
	res := MustStapleResult{
		OCSPStapled: ocspStapled,
		Compliant:   true,
	}
	if cert == nil {
		return res
	}

	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(OIDTLSFeature) {
			continue
		}
		res.HasTLSFeature = true
		var features []int
		if _, err := asn1.Unmarshal(ext.Value, &features); err == nil {
			res.Features = features
			for _, f := range features {
				if f == 5 || f == 17 {
					res.MustStaple = true
					break
				}
			}
		}
		break
	}

	if res.MustStaple && !ocspStapled {
		res.Compliant = false
		res.RuleID = RuleMustStapleWithoutOCSP
		res.Reason = "RFC 7633 TLS Feature status_request (Must-Staple) is set without a stapled OCSP response"
	}
	return res
}

// EmbeddedSCT represents a single parsed RFC 6962 SignedCertificateTimestamp.
type EmbeddedSCT struct {
	Version     uint8  `json:"version"`
	LogIDHex    string `json:"log_id_hex"`
	LogIDBase64 string `json:"log_id_base64"`
	TimestampMs uint64 `json:"timestamp_ms"`
}

// EmbeddedSCTInfo holds all embedded SCTs parsed from extension 1.3.6.1.4.1.11129.2.4.2.
type EmbeddedSCTInfo struct {
	Present              bool          `json:"present"`
	SCTCount             int           `json:"sct_count"`
	Versions             []uint8       `json:"versions,omitempty"`
	DistinctLogIDs       []string      `json:"distinct_log_ids,omitempty"`
	DistinctLogIDsBase64 []string      `json:"distinct_log_ids_base64,omitempty"`
	SCTs                 []EmbeddedSCT `json:"scts,omitempty"`
	ParseError           string        `json:"parse_error,omitempty"`
}

// ParseEmbeddedSCTs extracts and bounds-checks RFC 6962 embedded SignedCertificateTimestamps
// from the X.509 extension 1.3.6.1.4.1.11129.2.4.2.
func ParseEmbeddedSCTs(cert *x509.Certificate) EmbeddedSCTInfo {
	if cert == nil {
		return EmbeddedSCTInfo{}
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(OIDEmbeddedSCTList) {
			continue
		}
		var rawList []byte
		if _, err := asn1.Unmarshal(ext.Value, &rawList); err != nil {
			return EmbeddedSCTInfo{
				Present:    true,
				ParseError: fmt.Sprintf("invalid ASN.1 OCTET STRING wrapper: %v", err),
			}
		}
		info, err := parseSCTListBytes(rawList)
		if err != nil {
			return EmbeddedSCTInfo{
				Present:    true,
				ParseError: err.Error(),
			}
		}
		info.Present = true
		return info
	}
	return EmbeddedSCTInfo{}
}

func parseSCTListBytes(raw []byte) (EmbeddedSCTInfo, error) {
	if len(raw) < 2 {
		return EmbeddedSCTInfo{}, errors.New("truncated SignedCertificateTimestampList length")
	}
	listLen := int(binary.BigEndian.Uint16(raw[0:2]))
	if listLen != len(raw)-2 {
		return EmbeddedSCTInfo{}, fmt.Errorf("SignedCertificateTimestampList length mismatch: header=%d actual=%d", listLen, len(raw)-2)
	}
	if listLen == 0 {
		return EmbeddedSCTInfo{}, errors.New("empty SignedCertificateTimestampList")
	}

	var out EmbeddedSCTInfo
	seenHex := make(map[string]bool)
	seenVer := make(map[uint8]bool)

	pos := 2
	end := len(raw)
	for pos < end {
		if pos+2 > end {
			return EmbeddedSCTInfo{}, errors.New("truncated SerializedSCT length")
		}
		sctLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		pos += 2
		if sctLen <= 0 || pos+sctLen > end {
			return EmbeddedSCTInfo{}, fmt.Errorf("invalid SerializedSCT length %d at offset %d", sctLen, pos-2)
		}
		sct := raw[pos : pos+sctLen]
		pos += sctLen

		// Minimum SCT v1 structure: 1 (version) + 32 (logID) + 8 (timestamp) + 2 (extLen) = 43 bytes.
		if len(sct) < 43 {
			return EmbeddedSCTInfo{}, fmt.Errorf("truncated SCT payload (%d < 43 bytes)", len(sct))
		}
		ver := sct[0]
		logID := sct[1:33]
		tsMs := binary.BigEndian.Uint64(sct[33:41])
		extLen := int(binary.BigEndian.Uint16(sct[41:43]))
		if 43+extLen > len(sct) {
			return EmbeddedSCTInfo{}, fmt.Errorf("SCT extensions length %d exceeds payload bounds %d", extLen, len(sct)-43)
		}

		logHex := hex.EncodeToString(logID)
		logB64 := base64.StdEncoding.EncodeToString(logID)

		out.SCTs = append(out.SCTs, EmbeddedSCT{
			Version:     ver,
			LogIDHex:    logHex,
			LogIDBase64: logB64,
			TimestampMs: tsMs,
		})
		if !seenVer[ver] {
			seenVer[ver] = true
			out.Versions = append(out.Versions, ver)
		}
		if !seenHex[logHex] {
			seenHex[logHex] = true
			out.DistinctLogIDs = append(out.DistinctLogIDs, logHex)
			out.DistinctLogIDsBase64 = append(out.DistinctLogIDsBase64, logB64)
		}
	}

	out.SCTCount = len(out.SCTs)
	return out, nil
}

// SCTComplianceSummary combines embedded X.509 SCTs with TLS-extension SCTs.
type SCTComplianceSummary struct {
	EmbeddedCount       int    `json:"embedded_count"`
	TLSExtensionCount   int    `json:"tls_extension_count"`
	TotalCount          int    `json:"total_count"`
	DistinctLogCount    int    `json:"distinct_log_count"`
	HasEmbedded         bool   `json:"has_embedded"`
	MeetsMinimumTwoSCTs bool   `json:"meets_minimum_two_scts"`
	RuleID              string `json:"rule_id,omitempty"`
}

// EvaluateSCTCompliance combines embedded SCT counts with TLS-extension SCT counts
// to evaluate Certificate Transparency coverage.
func EvaluateSCTCompliance(embedded EmbeddedSCTInfo, tlsExtSCTCount int) SCTComplianceSummary {
	if tlsExtSCTCount < 0 {
		tlsExtSCTCount = 0
	}
	total := embedded.SCTCount + tlsExtSCTCount
	summary := SCTComplianceSummary{
		EmbeddedCount:       embedded.SCTCount,
		TLSExtensionCount:   tlsExtSCTCount,
		TotalCount:          total,
		DistinctLogCount:    len(embedded.DistinctLogIDs),
		HasEmbedded:         embedded.Present && embedded.SCTCount > 0,
		MeetsMinimumTwoSCTs: total >= 2,
	}
	if !summary.MeetsMinimumTwoSCTs {
		summary.RuleID = RuleInsufficientSCTs
	}
	return summary
}

// AIAMetadata captures Authority Information Access (AIA) URLs and scheme hygiene
// without performing any outbound network requests.
type AIAMetadata struct {
	OCSPURLs         []string `json:"ocsp_urls,omitempty"`
	CAIssuersURLs    []string `json:"ca_issuers_urls,omitempty"`
	MissingOCSP      bool     `json:"missing_ocsp"`
	MissingCAIssuers bool     `json:"missing_ca_issuers"`
	MissingAIA       bool     `json:"missing_aia"`
	HTTPOnlyURLs     []string `json:"http_only_urls,omitempty"`
	UnsafeSchemeURLs []string `json:"unsafe_scheme_urls,omitempty"`
	Warnings         []string `json:"warnings,omitempty"`
}

// InspectAIAMetadata extracts id-ad-ocsp and id-ad-caIssuers URLs from cert and flags
// missing AIA entries, HTTP-only URLs, and unsafe/non-HTTP(S) schemes offline.
func InspectAIAMetadata(cert *x509.Certificate) AIAMetadata {
	if cert == nil {
		return AIAMetadata{MissingOCSP: true, MissingCAIssuers: true, MissingAIA: true}
	}

	meta := AIAMetadata{
		OCSPURLs:         append([]string(nil), cert.OCSPServer...),
		CAIssuersURLs:    append([]string(nil), cert.IssuingCertificateURL...),
		MissingOCSP:      len(cert.OCSPServer) == 0,
		MissingCAIssuers: len(cert.IssuingCertificateURL) == 0,
	}
	meta.MissingAIA = meta.MissingOCSP && meta.MissingCAIssuers

	checkURL := func(kind, raw string) {
		trimmed := strings.TrimSpace(raw)
		u, err := url.Parse(trimmed)
		if err != nil || u.Scheme == "" || u.Hostname() == "" {
			meta.UnsafeSchemeURLs = append(meta.UnsafeSchemeURLs, raw)
			meta.Warnings = append(meta.Warnings, fmt.Sprintf("aia %s malformed or missing host: %q", kind, raw))
			return
		}
		switch strings.ToLower(u.Scheme) {
		case "http":
			meta.HTTPOnlyURLs = append(meta.HTTPOnlyURLs, trimmed)
		case "https":
			// Valid TLS-protected URL.
		default:
			meta.UnsafeSchemeURLs = append(meta.UnsafeSchemeURLs, trimmed)
			meta.Warnings = append(meta.Warnings, fmt.Sprintf("aia %s uses unsafe/non-HTTP scheme %q: %q", kind, u.Scheme, raw))
		}
	}

	for _, raw := range meta.OCSPURLs {
		checkURL("ocsp", raw)
	}
	for _, raw := range meta.CAIssuersURLs {
		checkURL("caIssuers", raw)
	}

	return meta
}

// ComputeSPKISHA256 returns the lowercase hex-encoded SHA-256 digest of
// cert.RawSubjectPublicKeyInfo, or an empty string if unavailable.
func ComputeSPKISHA256(cert *x509.Certificate) string {
	if cert == nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// SPKIEntry associates an endpoint or hostname with a certificate's SPKI SHA-256 fingerprint.
type SPKIEntry struct {
	Endpoint   string `json:"endpoint"`
	Hostname   string `json:"hostname,omitempty"`
	SPKISHA256 string `json:"spki_sha256"`
	Subject    string `json:"subject,omitempty"`
}

// SPKIReuseGroup describes a set of distinct endpoints/hostnames sharing the same SPKI SHA-256 key.
type SPKIReuseGroup struct {
	SPKISHA256 string   `json:"spki_sha256"`
	Endpoints  []string `json:"endpoints"`
	Hostnames  []string `json:"hostnames,omitempty"`
	Count      int      `json:"count"`
}

// DetectSPKIReuse groups SPKIEntry records by SPKI SHA-256 fingerprint and returns
// groups where more than one distinct endpoint or hostname shares the same public key.
func DetectSPKIReuse(entries []SPKIEntry) []SPKIReuseGroup {
	type bucket struct {
		endpoints map[string]bool
		hostnames map[string]bool
	}
	bySPKI := make(map[string]*bucket)
	for _, e := range entries {
		fp := strings.ToLower(strings.TrimSpace(e.SPKISHA256))
		if fp == "" {
			continue
		}
		b, ok := bySPKI[fp]
		if !ok {
			b = &bucket{
				endpoints: make(map[string]bool),
				hostnames: make(map[string]bool),
			}
			bySPKI[fp] = b
		}
		if ep := strings.TrimSpace(e.Endpoint); ep != "" {
			b.endpoints[ep] = true
		}
		if hn := strings.ToLower(strings.TrimSpace(e.Hostname)); hn != "" {
			b.hostnames[hn] = true
		}
	}

	var groups []SPKIReuseGroup
	for fp, b := range bySPKI {
		if len(b.endpoints) <= 1 && len(b.hostnames) <= 1 {
			continue
		}
		eps := make([]string, 0, len(b.endpoints))
		for ep := range b.endpoints {
			eps = append(eps, ep)
		}
		sort.Strings(eps)

		hns := make([]string, 0, len(b.hostnames))
		for hn := range b.hostnames {
			hns = append(hns, hn)
		}
		sort.Strings(hns)

		cnt := len(eps)
		if len(hns) > cnt {
			cnt = len(hns)
		}
		groups = append(groups, SPKIReuseGroup{
			SPKISHA256: fp,
			Endpoints:  eps,
			Hostnames:  hns,
			Count:      cnt,
		})
	}

	sort.Slice(groups, func(i, j int) bool {
		return groups[i].SPKISHA256 < groups[j].SPKISHA256
	})
	return groups
}

// CertExtensionReport aggregates OCSP Must-Staple, embedded/combined SCTs, AIA metadata,
// and SPKI SHA-256 fingerprinting for a single X.509 certificate.
type CertExtensionReport struct {
	SPKISHA256    string               `json:"spki_sha256"`
	MustStaple    MustStapleResult     `json:"must_staple"`
	EmbeddedSCTs  EmbeddedSCTInfo      `json:"embedded_scts"`
	SCTCompliance SCTComplianceSummary `json:"sct_compliance"`
	AIA           AIAMetadata          `json:"aia"`
}

// InspectCertificateExtensions extracts Must-Staple, RFC 6962 embedded SCTs,
// AIA metadata, and SPKI SHA-256 from cert without making outbound network calls.
func InspectCertificateExtensions(cert *x509.Certificate, ocspStapled bool, tlsExtSCTCount int) (*CertExtensionReport, error) {
	if cert == nil {
		return nil, errors.New("pki: nil certificate")
	}
	embedded := ParseEmbeddedSCTs(cert)
	return &CertExtensionReport{
		SPKISHA256:    ComputeSPKISHA256(cert),
		MustStaple:    EvaluateMustStaple(cert, ocspStapled),
		EmbeddedSCTs:  embedded,
		SCTCompliance: EvaluateSCTCompliance(embedded, tlsExtSCTCount),
		AIA:           InspectAIAMetadata(cert),
	}, nil
}
