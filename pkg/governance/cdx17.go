// Package governance implements ECMA-424 2nd Edition (CycloneDX v1.7.2) CBOM
// serialization, transparent TLS interception proxy detection, and crypto-drift
// regression + Mosca HNDL scoring.
package governance

import (
	"io"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/model"
)

// CBOMOptions controls strict CycloneDX 1.7.2 CBOM output generation.
type CBOMOptions struct {
	SpecVersion string // ignored; always emits strict CycloneDX 1.7
	ToolVersion string
	TLP         cdx.TLPClassification // optional: CLEAR, GREEN, AMBER, RED
}

// BuildCycloneDX17 builds a strict ECMA-424 2nd Edition CycloneDX v1.7.2 BOM
// using typed algorithmFamily, closed ellipticCurve enums, relatedCryptographicAssets,
// RFC 10024 combiner dependencies, root citations[], and VEX.
func BuildCycloneDX17(opts CBOMOptions, results ...model.ScanResult) *cdx.BOM {
	bom := model.BuildCycloneDX(opts.ToolVersion, results...)
	if opts.TLP != "" {
		bom.Metadata.DistributionConstraints = &cdx.DistributionConstraints{TLP: opts.TLP}
	}
	ts := time.Now().UTC().Format(time.RFC3339)
	if bom.Metadata != nil && bom.Metadata.Timestamp != "" {
		ts = bom.Metadata.Timestamp
	}
	citations := []cdx.Citation{
		{BOMRef: "cite:wire-prober", Pointers: &[]string{"/components"}, Timestamp: ts, Process: "qaudit-wire-prober", Note: "Non-authenticating handshake observation"},
		{BOMRef: "cite:vulndb", Pointers: &[]string{"/vulnerabilities"}, Timestamp: ts, Process: "qaudit-vulndb-qdb", Note: "Offline CISA KEV / EPSS / cvelistV5 / OSV correlation"},
		{BOMRef: "cite:truststore", Pointers: &[]string{"/components"}, Timestamp: ts, Process: "qaudit-trustdb", Note: "CCADB v5 / Mozilla OneCRL / Chrome CRLSet simulation"},
	}
	bom.Citations = &citations
	return bom
}

// WriteCycloneDX17 writes a strict CycloneDX 1.7.2 JSON CBOM to w.
func WriteCycloneDX17(w io.Writer, opts CBOMOptions, results ...model.ScanResult) error {
	bom := BuildCycloneDX17(opts, results...)
	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	return enc.Encode(bom)
}

// WriteCycloneDX17XML writes a strict CycloneDX 1.7.2 XML CBOM to w.
func WriteCycloneDX17XML(w io.Writer, opts CBOMOptions, results ...model.ScanResult) error {
	bom := BuildCycloneDX17(opts, results...)
	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatXML)
	enc.SetPretty(true)
	return enc.Encode(bom)
}
