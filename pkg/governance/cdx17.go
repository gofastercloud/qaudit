// Package governance implements ECMA-424 2nd Edition (CycloneDX v1.7) CBOM
// serialization, transparent TLS interception proxy detection, and crypto-drift
// regression + Mosca HNDL scoring.
package governance

import (
	"fmt"
	"io"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/model"
)

// CBOMOptions controls CycloneDX 1.7/1.6 output generation.
type CBOMOptions struct {
	SpecVersion string // "1.7" (default) | "1.6"
	ToolVersion string
	TLP         cdx.TLPClassification // optional: CLEAR, GREEN, AMBER, RED
}

// BuildCycloneDX17 builds an ECMA-424 2nd Edition CycloneDX v1.7 (or 1.6) BOM
// using typed algorithmFamily, closed ellipticCurve enums, root citations[], and VEX.
func BuildCycloneDX17(opts CBOMOptions, results ...model.ScanResult) *cdx.BOM {
	if opts.ToolVersion == "" {
		opts.ToolVersion = "0.1.0-dev"
	}
	spec := cdx.SpecVersion1_7
	if opts.SpecVersion == "1.6" {
		spec = cdx.SpecVersion1_6
	}

	bom := cdx.NewBOM()
	bom.SpecVersion = spec
	bom.Version = 1

	base16 := model.BuildCycloneDX(opts.ToolVersion, results...)
	bom.SerialNumber = base16.SerialNumber

	metaProps := make([]cdx.Property, 0, len(base16.Metadata.Properties))
	for _, p := range base16.Metadata.Properties {
		metaProps = append(metaProps, cdx.Property{Name: p.Name, Value: p.Value})
	}

	bom.Metadata = &cdx.Metadata{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{
			Components: &[]cdx.Component{
				{
					Type:    cdx.ComponentTypeApplication,
					Name:    "qaudit",
					Version: opts.ToolVersion,
					Author:  "gofastercloud",
				},
			},
		},
	}
	if len(metaProps) > 0 {
		bom.Metadata.Properties = &metaProps
	}
	if opts.TLP != "" {
		bom.Metadata.DistributionConstraints = &cdx.DistributionConstraints{TLP: opts.TLP}
	}

	comps := make([]cdx.Component, 0, len(base16.Components))
	for _, c := range base16.Components {
		comp := cdx.Component{
			Type:    cdx.ComponentTypeCryptographicAsset,
			BOMRef:  c.BOMRef,
			Name:    c.Name,
			Version: c.Version,
		}
		if len(c.Properties) > 0 {
			ps := make([]cdx.Property, len(c.Properties))
			for i, p := range c.Properties {
				ps[i] = cdx.Property{Name: p.Name, Value: p.Value}
			}
			comp.Properties = &ps
		}
		if c.CryptoProperties != nil {
			cp := &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetType(c.CryptoProperties.AssetType),
				OID:       c.CryptoProperties.OID,
			}
			if a := c.CryptoProperties.AlgorithmProperties; a != nil {
				ql := a.NISTQuantumSecurityLevel
				capProps := &cdx.CryptoAlgorithmProperties{
					Primitive:                cdx.CryptoPrimitive(a.Primitive),
					ParameterSetIdentifier:   a.ParameterSetIdentifier,
					AlgorithmFamily:          inferAlgorithmFamily(a.ParameterSetIdentifier),
					EllipticCurve:            closedEllipticCurveEnum(a.ParameterSetIdentifier),
					NistQuantumSecurityLevel: &ql,
				}
				if spec == cdx.SpecVersion1_6 && capProps.EllipticCurve != "" {
					capProps.Curve = capProps.EllipticCurve
					capProps.EllipticCurve = ""
					capProps.AlgorithmFamily = ""
				}
				cp.AlgorithmProperties = capProps
			}
			if cert := c.CryptoProperties.CertificateProperties; cert != nil {
				cp.CertificateProperties = &cdx.CertificateProperties{
					SubjectName:           cert.SubjectName,
					IssuerName:            cert.IssuerName,
					NotValidBefore:        cert.NotValidBefore,
					NotValidAfter:         cert.NotValidAfter,
					SignatureAlgorithmRef: cdx.BOMReference(cert.SignatureAlgorithmRef),
					SubjectPublicKeyRef:   cdx.BOMReference(cert.SubjectPublicKeyRef),
					CertificateFormat:     cert.CertificateFormat,
					CertificateExtension:  cert.CertificateExtension,
				}
			}
			if pr := c.CryptoProperties.ProtocolProperties; pr != nil {
				var csList []cdx.CipherSuite
				for _, s := range pr.CipherSuites {
					csList = append(csList, cdx.CipherSuite{
						Name:        s.Name,
						Identifiers: &s.Identifiers,
					})
				}
				pp := &cdx.CryptoProtocolProperties{
					Type:    cdx.CryptoProtocolType(pr.Type),
					Version: pr.Version,
				}
				if len(csList) > 0 {
					pp.CipherSuites = &csList
				}
				cp.ProtocolProperties = pp
			}
			if rm := c.CryptoProperties.RelatedCryptoMaterial; rm != nil {
				sz := rm.Size
				cp.RelatedCryptoMaterialProperties = &cdx.RelatedCryptoMaterialProperties{
					Type:         cdx.RelatedCryptoMaterialType(rm.Type),
					ID:           rm.ID,
					Size:         &sz,
					AlgorithmRef: cdx.BOMReference(rm.AlgorithmRef),
				}
			}
			comp.CryptoProperties = cp
		}
		comps = append(comps, comp)
	}
	bom.Components = &comps

	if len(base16.Vulnerabilities) > 0 {
		vulns := make([]cdx.Vulnerability, 0, len(base16.Vulnerabilities))
		for _, v := range base16.Vulnerabilities {
			cv := cdx.Vulnerability{
				BOMRef: v.BOMRef,
				ID:     v.ID,
			}
			if v.Source != nil {
				cv.Source = &cdx.Source{Name: v.Source.Name, URL: v.Source.URL}
			}
			if len(v.CWEs) > 0 {
				cwes := append([]int(nil), v.CWEs...)
				cv.CWEs = &cwes
			}
			if len(v.Ratings) > 0 {
				rs := make([]cdx.VulnerabilityRating, len(v.Ratings))
				for i, r := range v.Ratings {
					sc := float64(r.Score)
					rs[i] = cdx.VulnerabilityRating{Score: &sc, Method: cdx.ScoringMethod(r.Method)}
				}
				cv.Ratings = &rs
			}
			if v.Analysis != nil {
				cv.Analysis = &cdx.VulnerabilityAnalysis{
					State:         cdx.ImpactAnalysisState(v.Analysis.State),
					Justification: cdx.ImpactAnalysisJustification(v.Analysis.Justification),
					Detail:        v.Analysis.Detail,
				}
			}
			if len(v.Affects) > 0 {
				af := make([]cdx.Affects, len(v.Affects))
				for i, a := range v.Affects {
					af[i] = cdx.Affects{Ref: a.Ref}
				}
				cv.Affects = &af
			}
			if len(v.Properties) > 0 {
				ps := make([]cdx.Property, len(v.Properties))
				for i, p := range v.Properties {
					ps[i] = cdx.Property{Name: p.Name, Value: p.Value}
				}
				cv.Properties = &ps
			}
			vulns = append(vulns, cv)
		}
		bom.Vulnerabilities = &vulns
	}

	if spec == cdx.SpecVersion1_7 {
		ts := time.Now().UTC().Format(time.RFC3339)
		citations := []cdx.Citation{
			{BOMRef: "cite:wire-prober", Timestamp: ts, Process: "qaudit-wire-prober", Note: "Non-authenticating handshake observation"},
			{BOMRef: "cite:vulndb", Timestamp: ts, Process: "qaudit-vulndb-qdb", Note: "Offline CISA KEV / EPSS / cvelistV5 / OSV correlation"},
			{BOMRef: "cite:truststore", Timestamp: ts, Process: "qaudit-trustdb", Note: "CCADB v5 / Mozilla OneCRL / Chrome CRLSet simulation"},
		}
		bom.Citations = &citations
	}

	return bom
}

// WriteCycloneDX17 writes a CycloneDX 1.7 (or 1.6) JSON CBOM to w.
func WriteCycloneDX17(w io.Writer, opts CBOMOptions, results ...model.ScanResult) error {
	bom := BuildCycloneDX17(opts, results...)
	spec := cdx.SpecVersion1_7
	if opts.SpecVersion == "1.6" {
		spec = cdx.SpecVersion1_6
	}
	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	return enc.EncodeVersion(bom, spec)
}

func inferAlgorithmFamily(name string) string {
	u := strings.ToUpper(name)
	switch {
	case strings.Contains(u, "MLKEM"), strings.Contains(u, "ML-KEM"):
		return "ML-KEM"
	case strings.Contains(u, "MLDSA"), strings.Contains(u, "ML-DSA"):
		return "ML-DSA"
	case strings.Contains(u, "SLH"):
		return "SLH-DSA"
	case strings.Contains(u, "ECDSA"):
		return "ECDSA"
	case strings.Contains(u, "X25519"), strings.Contains(u, "SECP"), strings.Contains(u, "P-256"), strings.Contains(u, "P-384"):
		return "ECDH"
	case strings.Contains(u, "RSA"):
		return "RSA"
	case strings.Contains(u, "AES"):
		return "AES"
	case strings.Contains(u, "ED25519"):
		return "EdDSA"
	default:
		return fmt.Sprintf("OTHER")
	}
}

func closedEllipticCurveEnum(name string) string {
	u := strings.ToUpper(name)
	switch {
	case strings.Contains(u, "P256"), strings.Contains(u, "P-256"), strings.Contains(u, "SECP256R1"):
		return "NIST P-256"
	case strings.Contains(u, "P384"), strings.Contains(u, "P-384"), strings.Contains(u, "SECP384R1"):
		return "NIST P-384"
	case strings.Contains(u, "P521"), strings.Contains(u, "P-521"), strings.Contains(u, "SECP521R1"):
		return "NIST P-521"
	case strings.Contains(u, "X25519"), strings.Contains(u, "ED25519"):
		return "Curve25519"
	case strings.Contains(u, "X448"), strings.Contains(u, "ED448"):
		return "Curve448"
	default:
		return ""
	}
}
