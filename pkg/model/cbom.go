package model

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// IPInfoAttribution is the mandatory CC-BY-SA 4.0 attribution notice when IPinfo data is used.
const IPInfoAttribution = "IP address data powered by IPinfo (https://ipinfo.io)"

// FIRSTEPSSAttribution is the mandatory FIRST.org notice when EPSS scores are emitted.
const FIRSTEPSSAttribution = "Exploitability data includes EPSS scores by FIRST.org — see https://www.first.org/epss"

// CycloneDXBOM represents an OWASP CycloneDX v1.6/v1.7 JSON document (CBOM + VEX).
type CycloneDXBOM struct {
	BOMFormat       string                   `json:"bomFormat"`
	SpecVersion     string                   `json:"specVersion"`
	SerialNumber    string                   `json:"serialNumber"`
	Version         int                      `json:"version"`
	Metadata        CycloneDXMetadata        `json:"metadata"`
	Components      []CycloneDXComponent     `json:"components"`
	Vulnerabilities []CycloneDXVulnerability `json:"vulnerabilities,omitempty"`
}

// CycloneDXVulnerability encodes CycloneDX 1.6/1.7 VEX vulnerability records.
type CycloneDXVulnerability struct {
	BOMRef     string                      `json:"bom-ref,omitempty"`
	ID         string                      `json:"id"`
	Source     *CycloneDXVulnSource        `json:"source,omitempty"`
	Ratings    []CycloneDXVulnRating       `json:"ratings,omitempty"`
	CWEs       []int                       `json:"cwes,omitempty"`
	Advisories []CycloneDXAdvisory         `json:"advisories,omitempty"`
	Analysis   *CycloneDXVulnAnalysis      `json:"analysis,omitempty"`
	Affects    []CycloneDXVulnAffects      `json:"affects,omitempty"`
	Properties []CycloneDXProperty         `json:"properties,omitempty"`
}

type CycloneDXVulnSource struct {
	Name string `json:"name,omitempty"`
	URL  string `json:"url,omitempty"`
}

type CycloneDXVulnRating struct {
	Score  float32 `json:"score,omitempty"`
	Method string  `json:"method,omitempty"`
}

type CycloneDXAdvisory struct {
	Title string `json:"title,omitempty"`
	URL   string `json:"url,omitempty"`
}

type CycloneDXVulnAnalysis struct {
	State         string `json:"state"`
	Justification string `json:"justification,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

type CycloneDXVulnAffects struct {
	Ref string `json:"ref"`
}

// CycloneDXMetadata holds BOM generation timestamp, tools, and properties.
type CycloneDXMetadata struct {
	Timestamp  string              `json:"timestamp"`
	Tools      CycloneDXTools      `json:"tools"`
	Properties []CycloneDXProperty `json:"properties,omitempty"`
}

// CycloneDXTools conforms to CycloneDX 1.6 metadata.tools.components.
type CycloneDXTools struct {
	Components []CycloneDXToolComponent `json:"components"`
}

// CycloneDXToolComponent identifies qaudit in CycloneDX metadata.
type CycloneDXToolComponent struct {
	Type    string `json:"type"`
	Author  string `json:"author,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// CycloneDXProperty represents a key/value metadata or component property.
type CycloneDXProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CycloneDXComponent represents a cryptographic-asset component in CycloneDX 1.6.
type CycloneDXComponent struct {
	Type             string                    `json:"type"`
	BOMRef           string                    `json:"bom-ref"`
	Name             string                    `json:"name"`
	Version          string                    `json:"version,omitempty"`
	CryptoProperties *CycloneDXCryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []CycloneDXProperty       `json:"properties,omitempty"`
}

// CycloneDXCryptoProperties encodes CycloneDX 1.6 cryptographic-asset metadata.
type CycloneDXCryptoProperties struct {
	AssetType             string                       `json:"assetType"`
	AlgorithmProperties   *CycloneDXAlgorithmProps     `json:"algorithmProperties,omitempty"`
	CertificateProperties *CycloneDXCertificateProps   `json:"certificateProperties,omitempty"`
	ProtocolProperties    *CycloneDXProtocolProps      `json:"protocolProperties,omitempty"`
	RelatedCryptoMaterial *CycloneDXRelatedMaterial    `json:"relatedCryptoMaterialProperties,omitempty"`
	OID                   string                       `json:"oid,omitempty"`
}

// CycloneDXAlgorithmProps describes cryptographic algorithm parameters.
type CycloneDXAlgorithmProps struct {
	Primitive              string   `json:"primitive,omitempty"`
	ParameterSetIdentifier string   `json:"parameterSetIdentifier,omitempty"`
	ExecutionEnvironment   string   `json:"executionEnvironment,omitempty"`
	CryptoFunctions        []string `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel int      `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel,omitempty"`
}

// CycloneDXCertificateProps describes X.509 certificate properties.
type CycloneDXCertificateProps struct {
	SubjectName        string `json:"subjectName,omitempty"`
	IssuerName         string `json:"issuerName,omitempty"`
	NotValidBefore     string `json:"notValidBefore,omitempty"`
	NotValidAfter      string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat  string `json:"certificateFormat,omitempty"`
	CertificateExtension string `json:"certificateExtension,omitempty"`
}

// CycloneDXProtocolProps describes negotiated TLS/QUIC/SSH/IKEv2 protocol details.
type CycloneDXProtocolProps struct {
	Type         string                   `json:"type"`
	Version      string                   `json:"version,omitempty"`
	CipherSuites []CycloneDXCipherSuite   `json:"cipherSuites,omitempty"`
}

// CycloneDXCipherSuite models a protocol cipher suite in CycloneDX 1.6.
type CycloneDXCipherSuite struct {
	Name        string   `json:"name"`
	Algorithms  []string `json:"algorithms,omitempty"`
	Identifiers []string `json:"identifiers,omitempty"`
}

// CycloneDXRelatedMaterial describes keys and public/ephemeral material.
type CycloneDXRelatedMaterial struct {
	Type           string `json:"type"`
	ID             string `json:"id,omitempty"`
	Size           int    `json:"size,omitempty"`
	AlgorithmRef   string `json:"algorithmRef,omitempty"`
}

// BuildCycloneDX converts one or more ScanResults into an OWASP CycloneDX v1.6 CBOM.
func BuildCycloneDX(toolVersion string, results ...ScanResult) CycloneDXBOM {
	if toolVersion == "" {
		toolVersion = "0.1.0-dev"
	}
	bom := CycloneDXBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + newUUIDv4(),
		Version:      1,
		Metadata: CycloneDXMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: CycloneDXTools{
				Components: []CycloneDXToolComponent{
					{
						Type:    "application",
						Author:  "gofastercloud",
						Name:    "qaudit",
						Version: toolVersion,
					},
				},
			},
		},
		Components: make([]CycloneDXComponent, 0, len(results)*4),
	}

	seenRefs := make(map[string]struct{})
	addComponent := func(c CycloneDXComponent) {
		if _, exists := seenRefs[c.BOMRef]; exists {
			return
		}
		seenRefs[c.BOMRef] = struct{}{}
		bom.Components = append(bom.Components, c)
	}

	ipInfoSeen := false
	for _, r := range results {
		targetLabel := formatTargetLabel(r.Target)
		if r.Network.IPInfoLoaded {
			ipInfoSeen = true
		}

		netProps := netIntelProperties(r.Network)

		if t := r.Transcript.TLS; t != nil {
			protoProps := &CycloneDXProtocolProps{
				Type:    "tls",
				Version: t.NegotiatedVersion,
			}
			if t.NegotiatedCipher != "" {
				protoProps.CipherSuites = []CycloneDXCipherSuite{
					{
						Name:        t.NegotiatedCipher,
						Identifiers: []string{fmt.Sprintf("0x%04X", t.NegotiatedCipherID)},
					},
				}
			}
			tlsProps := append([]CycloneDXProperty{}, netProps...)
			tlsProps = append(tlsProps,
				CycloneDXProperty{Name: "qaudit:pqc:negotiated_group", Value: t.NegotiatedGroup},
				CycloneDXProperty{Name: "qaudit:pqc:obsolete_draft_kyber_only", Value: fmt.Sprintf("%t", t.ObsoleteDraftKyberOnly)},
				CycloneDXProperty{Name: "qaudit:pqc:middlebox_clienthello_drop", Value: fmt.Sprintf("%t", t.MiddleboxPQCClientDrop)},
			)
			if len(t.PQCSupportedGroups) > 0 {
				tlsProps = append(tlsProps, CycloneDXProperty{
					Name:  "qaudit:pqc:supported_groups",
					Value: strings.Join(t.PQCSupportedGroups, ","),
				})
			}
			addComponent(CycloneDXComponent{
				Type:   "cryptographic-asset",
				BOMRef: fmt.Sprintf("protocol:tls:%s", targetLabel),
				Name:   fmt.Sprintf("TLS endpoint %s", targetLabel),
				CryptoProperties: &CycloneDXCryptoProperties{
					AssetType:          "protocol",
					ProtocolProperties: protoProps,
				},
				Properties: tlsProps,
			})

			if t.NegotiatedGroup != "" {
				addAlgorithmComponent(addComponent, t.NegotiatedGroup, "key-agreement", pqcQuantumLevel(t.NegotiatedGroup))
			}
			for _, g := range t.PQCSupportedGroups {
				addAlgorithmComponent(addComponent, g, "kem", pqcQuantumLevel(g))
			}
			for _, sig := range t.MLDSASignatureSchemes {
				addAlgorithmComponent(addComponent, sig, "signature", pqcQuantumLevel(sig))
			}
			for _, cert := range t.Certificates {
				addCertComponents(addComponent, targetLabel, cert)
			}
		}

		if q := r.Transcript.QUIC; q != nil {
			addComponent(CycloneDXComponent{
				Type:   "cryptographic-asset",
				BOMRef: fmt.Sprintf("protocol:quic:%s", targetLabel),
				Name:   fmt.Sprintf("QUIC endpoint %s", targetLabel),
				CryptoProperties: &CycloneDXCryptoProperties{
					AssetType: "protocol",
					ProtocolProperties: &CycloneDXProtocolProps{
						Type:    "quic",
						Version: q.Version,
					},
				},
				Properties: append(append([]CycloneDXProperty{}, netProps...),
					CycloneDXProperty{Name: "qaudit:pqc:negotiated_group", Value: q.NegotiatedGroup},
				),
			})
			for _, cert := range q.Certificates {
				addCertComponents(addComponent, targetLabel, cert)
			}
		}

		if d := r.Transcript.DTLS; d != nil {
			addComponent(CycloneDXComponent{
				Type:   "cryptographic-asset",
				BOMRef: fmt.Sprintf("protocol:dtls:%s", targetLabel),
				Name:   fmt.Sprintf("DTLS endpoint %s", targetLabel),
				CryptoProperties: &CycloneDXCryptoProperties{
					AssetType: "protocol",
					ProtocolProperties: &CycloneDXProtocolProps{
						Type:    "dtls",
						Version: d.NegotiatedVersion,
					},
				},
				Properties: netProps,
			})
			for _, cert := range d.Certificates {
				addCertComponents(addComponent, targetLabel, cert)
			}
		}

		if s := r.Transcript.SSH; s != nil {
			sshProps := append([]CycloneDXProperty{}, netProps...)
			sshProps = append(sshProps,
				CycloneDXProperty{Name: "qaudit:ssh:terrapin", Value: string(s.Terrapin)},
				CycloneDXProperty{Name: "qaudit:ssh:strict_kex", Value: fmt.Sprintf("%t", s.StrictKexSupported)},
			)
			if len(s.PQCKex) > 0 {
				sshProps = append(sshProps, CycloneDXProperty{
					Name:  "qaudit:pqc:ssh_kex",
					Value: strings.Join(s.PQCKex, ","),
				})
			}
			addComponent(CycloneDXComponent{
				Type:   "cryptographic-asset",
				BOMRef: fmt.Sprintf("protocol:ssh:%s", targetLabel),
				Name:   fmt.Sprintf("SSH endpoint %s", targetLabel),
				CryptoProperties: &CycloneDXCryptoProperties{
					AssetType: "protocol",
					ProtocolProperties: &CycloneDXProtocolProps{
						Type:    "ssh",
						Version: s.Banner,
					},
				},
				Properties: sshProps,
			})
			for _, kex := range s.PQCKex {
				addAlgorithmComponent(addComponent, kex, "key-agreement", pqcQuantumLevel(kex))
			}
		}

		if ike := r.Transcript.IKEv2; ike != nil {
			ikeProps := append([]CycloneDXProperty{}, netProps...)
			if len(ike.ADDKEMLKEMSupported) > 0 {
				ikeProps = append(ikeProps, CycloneDXProperty{
					Name:  "qaudit:pqc:ikev2_addke",
					Value: strings.Join(ike.ADDKEMLKEMSupported, ","),
				})
			}
			addComponent(CycloneDXComponent{
				Type:   "cryptographic-asset",
				BOMRef: fmt.Sprintf("protocol:ikev2:%s", targetLabel),
				Name:   fmt.Sprintf("IKEv2 endpoint %s", targetLabel),
				CryptoProperties: &CycloneDXCryptoProperties{
					AssetType: "protocol",
					ProtocolProperties: &CycloneDXProtocolProps{
						Type:    "ikev2",
						Version: "2.0",
					},
				},
				Properties: ikeProps,
			})
		}
	}

	if ipInfoSeen {
		bom.Metadata.Properties = append(bom.Metadata.Properties, CycloneDXProperty{
			Name:  "qaudit:attribution:ipinfo",
			Value: IPInfoAttribution,
		})
	}

	epssSeen := false
	for _, r := range results {
		targetLabel := formatTargetLabel(r.Target)
		for idx, v := range r.Vulnerabilities {
			if v.EPSS != nil {
				epssSeen = true
			}
			affectRef := fmt.Sprintf("endpoint:%s", targetLabel)
			if v.MatchedPURL != "" {
				affectRef = v.MatchedPURL
			} else if v.MatchedCPE != "" {
				affectRef = v.MatchedCPE
			}
			addComponent(CycloneDXComponent{
				Type:   "cryptographic-asset",
				BOMRef: affectRef,
				Name:   v.ComponentName,
			})

			vuln := CycloneDXVulnerability{
				BOMRef: fmt.Sprintf("vuln:%s:%s:%d", targetLabel, v.CVEID, idx),
				ID:     v.CVEID,
				Analysis: &CycloneDXVulnAnalysis{
					State:         v.VEXState,
					Justification: v.VEXJustification,
					Detail:        v.VEXDetail,
				},
				Affects: []CycloneDXVulnAffects{{Ref: affectRef}},
			}
			if v.SourceName != "" || v.SourceURL != "" {
				vuln.Source = &CycloneDXVulnSource{Name: v.SourceName, URL: v.SourceURL}
			}
			if v.CVSSv4 > 0 {
				vuln.Ratings = append(vuln.Ratings, CycloneDXVulnRating{Score: v.CVSSv4, Method: "CVSSv4"})
			}
			if v.CVSSv3 > 0 {
				vuln.Ratings = append(vuln.Ratings, CycloneDXVulnRating{Score: v.CVSSv3, Method: "CVSSv31"})
			}
			for _, a := range v.Aliases {
				vuln.Advisories = append(vuln.Advisories, CycloneDXAdvisory{Title: a})
			}
			for _, cwe := range v.CWEs {
				var num int
				if _, err := fmt.Sscanf(cwe, "CWE-%d", &num); err == nil && num > 0 {
					vuln.CWEs = append(vuln.CWEs, num)
				}
			}
			if v.KEV != nil {
				vuln.Properties = append(vuln.Properties,
					CycloneDXProperty{Name: "qaudit:kev:dateAdded", Value: v.KEV.DateAdded},
					CycloneDXProperty{Name: "qaudit:kev:dueDate", Value: v.KEV.DueDate},
					CycloneDXProperty{Name: "qaudit:kev:ransomware", Value: v.KEV.KnownRansomwareCampaignUse},
					CycloneDXProperty{Name: "qaudit:kev:forensicTriage", Value: fmt.Sprintf("%t", v.KEV.ForensicTriageRequired)},
				)
			}
			if v.EPSS != nil {
				vuln.Properties = append(vuln.Properties,
					CycloneDXProperty{Name: "qaudit:epss:score", Value: fmt.Sprintf("%.5f", v.EPSS.Score)},
					CycloneDXProperty{Name: "qaudit:epss:percentile", Value: fmt.Sprintf("%.5f", v.EPSS.Percentile)},
					CycloneDXProperty{Name: "qaudit:epss:model", Value: v.EPSS.ModelVersion},
				)
			}
			if v.SSVC != nil {
				vuln.Properties = append(vuln.Properties, CycloneDXProperty{
					Name:  "qaudit:ssvc:vector",
					Value: fmt.Sprintf("E:%s/A:%s/T:%s", v.SSVC.Exploitation, v.SSVC.Automatable, v.SSVC.TechnicalImpact),
				})
			}
			for _, s := range v.ApplicableSLAs {
				switch s.Framework {
				case "CISA-BOD-26-04":
					vuln.Properties = append(vuln.Properties, CycloneDXProperty{
						Name:  "qaudit:sla:bod2604",
						Value: fmt.Sprintf("%s (forensic_hold=%t)", s.PermanentFixWindow, s.ForensicHoldPrePatch),
					})
				case "ASD-ISM-2026-12":
					vuln.Properties = append(vuln.Properties, CycloneDXProperty{
						Name:  "qaudit:sla:asd_ism_2026",
						Value: fmt.Sprintf("%s: mitigate=%s fix=%s", s.ControlID, s.MitigationWindow, s.PermanentFixWindow),
					})
				}
			}
			bom.Vulnerabilities = append(bom.Vulnerabilities, vuln)
		}
	}
	if epssSeen {
		bom.Metadata.Properties = append(bom.Metadata.Properties, CycloneDXProperty{
			Name:  "qaudit:attribution:epss",
			Value: FIRSTEPSSAttribution,
		})
	}

	return bom
}

// WriteCycloneDX encodes a CycloneDX v1.6 CBOM to w as pretty-printed JSON.
func WriteCycloneDX(w io.Writer, toolVersion string, results ...ScanResult) error {
	bom := BuildCycloneDX(toolVersion, results...)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}

func addAlgorithmComponent(add func(CycloneDXComponent), name, primitive string, qLevel int) {
	if name == "" {
		return
	}
	add(CycloneDXComponent{
		Type:   "cryptographic-asset",
		BOMRef: "alg:" + name,
		Name:   name,
		CryptoProperties: &CycloneDXCryptoProperties{
			AssetType: "algorithm",
			AlgorithmProperties: &CycloneDXAlgorithmProps{
				Primitive:                primitive,
				ParameterSetIdentifier:   name,
				NISTQuantumSecurityLevel: qLevel,
			},
		},
	})
}

func addCertComponents(add func(CycloneDXComponent), targetLabel string, cert CertInfo) {
	keyRef := fmt.Sprintf("key:%s:%s:%d", cert.KeyAlgorithm, cert.SPKISHA256, cert.KeyBits)
	algRef := fmt.Sprintf("alg:%s", cert.SignatureAlgorithm)
	if cert.SignatureAlgorithm != "" {
		addAlgorithmComponent(add, cert.SignatureAlgorithm, "signature", pqcQuantumLevel(cert.SignatureAlgorithm))
	}
	add(CycloneDXComponent{
		Type:   "cryptographic-asset",
		BOMRef: keyRef,
		Name:   fmt.Sprintf("%s public key (%s)", cert.KeyAlgorithm, cert.Curve),
		CryptoProperties: &CycloneDXCryptoProperties{
			AssetType: "related-crypto-material",
			RelatedCryptoMaterial: &CycloneDXRelatedMaterial{
				Type:         "public-key",
				ID:           cert.SPKISHA256,
				Size:         cert.KeyBits,
				AlgorithmRef: "alg:" + cert.KeyAlgorithm,
			},
		},
	})
	add(CycloneDXComponent{
		Type:   "cryptographic-asset",
		BOMRef: fmt.Sprintf("cert:%s:%s:%d", targetLabel, cert.SHA256, cert.Index),
		Name:   cert.Subject,
		CryptoProperties: &CycloneDXCryptoProperties{
			AssetType: "certificate",
			CertificateProperties: &CycloneDXCertificateProps{
				SubjectName:           cert.Subject,
				IssuerName:            cert.Issuer,
				NotValidBefore:        cert.NotBefore.UTC().Format(time.RFC3339),
				NotValidAfter:         cert.NotAfter.UTC().Format(time.RFC3339),
				SignatureAlgorithmRef: algRef,
				SubjectPublicKeyRef:   keyRef,
				CertificateFormat:     "X.509",
				CertificateExtension:  "der",
			},
		},
	})
}

func netIntelProperties(n NetworkContext) []CycloneDXProperty {
	var props []CycloneDXProperty
	if n.Vendor != "" {
		props = append(props, CycloneDXProperty{Name: "qaudit:netintel:vendor", Value: n.Vendor})
	}
	if n.Category != "" {
		props = append(props, CycloneDXProperty{Name: "qaudit:netintel:category", Value: n.Category})
	}
	if n.Region != "" {
		props = append(props, CycloneDXProperty{Name: "qaudit:netintel:region", Value: n.Region})
	}
	if n.ASN != 0 {
		props = append(props, CycloneDXProperty{Name: "qaudit:netintel:asn", Value: fmt.Sprintf("AS%d", n.ASN)})
	}
	if n.CountryCode != "" {
		props = append(props, CycloneDXProperty{Name: "qaudit:netintel:country", Value: n.CountryCode})
	}
	if n.EdgePoP != "" {
		props = append(props, CycloneDXProperty{Name: "qaudit:netintel:edge_pop", Value: n.EdgePoP})
	}
	return props
}

func pqcQuantumLevel(name string) int {
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "1024"), strings.Contains(upper, "MLDSA87"), strings.Contains(upper, "ML-DSA-87"):
		return 5
	case strings.Contains(upper, "768"), strings.Contains(upper, "MLDSA65"), strings.Contains(upper, "ML-DSA-65"), strings.Contains(upper, "SNTRUP761"):
		return 3
	case strings.Contains(upper, "512"), strings.Contains(upper, "MLDSA44"), strings.Contains(upper, "ML-DSA-44"):
		return 1
	default:
		return 0
	}
}

func formatTargetLabel(t Target) string {
	host := t.FQDN
	if host == "" {
		host = t.IP
	}
	return fmt.Sprintf("%s:%d", host, t.Port)
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
