package cbombridge

import (
	"errors"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/secgraph-contracts/pkg/contracts"
)

const indefiniteNotAfterRFC3339 = "9999-12-31T23:59:59Z"

// DeriveCryptoPostureFacts derives deterministic CryptoPostureFacts from a
// CycloneDX 1.7.2 CBOM using the current UTC time for certificate expiry checks.
func DeriveCryptoPostureFacts(bom *cdx.BOM) (contracts.CryptoPostureFacts, error) {
	return DeriveCryptoPostureFactsAt(bom, time.Now().UTC())
}

// DeriveCryptoPostureFactsAt derives deterministic CryptoPostureFacts from a
// CycloneDX 1.7.2 CBOM relative to the supplied reference timestamp.
func DeriveCryptoPostureFactsAt(bom *cdx.BOM, now time.Time) (contracts.CryptoPostureFacts, error) {
	if bom == nil {
		return contracts.CryptoPostureFacts{}, errors.New("cbombridge: nil BOM")
	}
	if strings.TrimSpace(bom.SerialNumber) == "" {
		return contracts.CryptoPostureFacts{}, errors.New("cbombridge: BOM missing serialNumber")
	}

	facts := contracts.CryptoPostureFacts{
		CBOMSerialNumber: bom.SerialNumber,
		MinTLSVersion:    "unknown",
	}

	components := flattenComponents(bom.Components)
	deps := buildDependencyMap(bom.Dependencies)

	// Index algorithm components by BOMRef and identify safe combiners.
	algByRef := make(map[string]cdx.Component)
	safeCombiners := make([]string, 0)
	for _, c := range components {
		if c.CryptoProperties == nil || c.CryptoProperties.AssetType != cdx.CryptoAssetTypeAlgorithm {
			continue
		}
		if c.BOMRef != "" {
			algByRef[c.BOMRef] = c
		}
		ap := c.CryptoProperties.AlgorithmProperties
		if ap != nil && ap.Primitive == cdx.CryptoPrimitiveCombiner && nistLevel(ap) > 0 {
			facts.PQCKeyExchangeHybrid = true
			if c.BOMRef != "" {
				safeCombiners = append(safeCombiners, c.BOMRef)
			}
		}
	}

	// Track classical key-agree children of quantum-safe combiners vs. directly negotiated protocol refs.
	childOfSafeCombiner := make(map[string]bool)
	for _, combRef := range safeCombiners {
		for _, childRef := range deps[combRef] {
			childOfSafeCombiner[childRef] = true
		}
	}

	directlyNegotiated := make(map[string]bool)
	minTLSRank := 0
	csipMarker := false
	csipCCM8Supported := false

	for _, c := range components {
		if hasCSIPPropertyMarker(c.Properties) {
			csipMarker = true
		}
		if isCSIPCCM8PropertyTrue(c.Properties) {
			csipMarker = true
			csipCCM8Supported = true
		}

		if c.CryptoProperties == nil {
			continue
		}

		switch c.CryptoProperties.AssetType {
		case cdx.CryptoAssetTypeProtocol:
			pp := c.CryptoProperties.ProtocolProperties
			if pp == nil {
				continue
			}
			// Collect directly negotiated refs from protocol.
			if c.BOMRef != "" {
				for _, ref := range deps[c.BOMRef] {
					directlyNegotiated[ref] = true
				}
			}
			if pp.CryptoRefArray != nil {
				for _, ref := range *pp.CryptoRefArray {
					directlyNegotiated[string(ref)] = true
				}
			}
			if pp.RelatedCryptographicAssets != nil {
				for _, rca := range *pp.RelatedCryptographicAssets {
					if rca.Ref != "" {
						directlyNegotiated[rca.Ref] = true
					}
				}
			}
			if pp.CipherSuites != nil {
				for _, cs := range *pp.CipherSuites {
					if cs.Algorithms != nil {
						for _, algRef := range *cs.Algorithms {
							directlyNegotiated[string(algRef)] = true
						}
					}
					if isCipherSuiteCCM8(cs) {
						csipMarker = true
						if isTLS12Protocol(pp, c.Properties) {
							csipCCM8Supported = true
						}
					}
				}
			}

			if strings.EqualFold(string(pp.Type), string(cdx.CryptoProtocolTypeTLS)) {
				if norm, rank := normalizeTLSVersion(pp.Version); rank > 0 {
					if minTLSRank == 0 || rank < minTLSRank {
						minTLSRank = rank
						facts.MinTLSVersion = norm
					}
				}
				for _, v := range supportedVersionsFromProps(c.Properties) {
					if norm, rank := normalizeTLSVersion(v); rank > 0 {
						if minTLSRank == 0 || rank < minTLSRank {
							minTLSRank = rank
							facts.MinTLSVersion = norm
						}
					}
				}
			}

		case cdx.CryptoAssetTypeCertificate:
			cp := c.CryptoProperties.CertificateProperties
			if cp == nil {
				continue
			}
			if hasCSIPCertExtension(cp, c.Properties) {
				csipMarker = true
			}
			if isCertExpiringWithin30D(cp, c.Properties, now) {
				facts.ExpiringCerts30D++
			}
		}
	}

	// Also check top-level BOM properties if any.
	if bom.Metadata != nil && bom.Metadata.Properties != nil {
		if hasCSIPPropertyMarker(bom.Metadata.Properties) {
			csipMarker = true
		}
	}

	// Count quantum-vulnerable KEX and Signature algorithms.
	for _, c := range components {
		if c.CryptoProperties == nil || c.CryptoProperties.AssetType != cdx.CryptoAssetTypeAlgorithm {
			continue
		}
		ap := c.CryptoProperties.AlgorithmProperties
		if ap == nil {
			continue
		}
		if nistLevel(ap) > 0 {
			continue
		}

		switch ap.Primitive {
		case cdx.CryptoPrimitiveKeyAgree:
			if c.BOMRef != "" && childOfSafeCombiner[c.BOMRef] && !directlyNegotiated[c.BOMRef] {
				continue
			}
			facts.QuantumVulnerableKEXCount++
		case cdx.CryptoPrimitiveKEM, cdx.CryptoPrimitiveCombiner:
			facts.QuantumVulnerableKEXCount++
		case cdx.CryptoPrimitiveSignature:
			facts.QuantumVulnerableSigCount++
		}
	}

	if csipMarker {
		v := csipCCM8Supported
		facts.CSIPAUSTLSCCM8Compliant = &v
	}

	return facts, nil
}

// BuildFactBundle constructs a schema-valid contracts.FactBundle from an EntityProfile
// and a CycloneDX 1.7.2 CBOM using the current UTC time.
func BuildFactBundle(profile contracts.EntityProfile, bom *cdx.BOM, bundleID string) (contracts.FactBundle, error) {
	return BuildFactBundleAt(profile, bom, bundleID, time.Now().UTC())
}

// BuildFactBundleAt constructs a schema-valid contracts.FactBundle from an EntityProfile
// and a CycloneDX 1.7.2 CBOM using the supplied reference timestamp.
func BuildFactBundleAt(profile contracts.EntityProfile, bom *cdx.BOM, bundleID string, now time.Time) (contracts.FactBundle, error) {
	if strings.TrimSpace(profile.EntityID) == "" {
		return contracts.FactBundle{}, errors.New("cbombridge: EntityProfile missing entity_id")
	}
	if strings.TrimSpace(bundleID) == "" {
		return contracts.FactBundle{}, errors.New("cbombridge: bundleID is required")
	}

	posture, err := DeriveCryptoPostureFactsAt(bom, now)
	if err != nil {
		return contracts.FactBundle{}, err
	}

	fociTier := strings.TrimSpace(profile.SanctionsAndFOCI.FOCIRiskTier)
	if fociTier == "" {
		fociTier = "NONE"
	}

	return contracts.FactBundle{
		SchemaVersion: contracts.SchemaVersion,
		BundleID:      bundleID,
		EntityID:      profile.EntityID,
		SubjectContext: contracts.SubjectContext{
			JurisdictionPrimary: "AU",
			StateLicences:       []string{},
			SOCIAssetClass:      "NONE",
			AESCSFTargetProfile: "NONE",
		},
		SupplierFacts: contracts.SupplierFacts{
			SupplierRole:             "MINOR_SUPPLIER",
			OffshoreAccessCountries:  []string{},
			OffshoreStorageCountries: []string{},
			FOCIRiskTier:             fociTier,
		},
		CryptoPostureFacts: posture,
		PolicyAndSLAClaims: []contracts.PolicyAndSLAClaim{},
		CollectedAt:        now.UTC().Format(time.RFC3339),
	}, nil
}

func flattenComponents(comps *[]cdx.Component) []cdx.Component {
	if comps == nil {
		return nil
	}
	var out []cdx.Component
	for _, c := range *comps {
		out = append(out, c)
		if c.Components != nil {
			out = append(out, flattenComponents(c.Components)...)
		}
	}
	return out
}

func buildDependencyMap(deps *[]cdx.Dependency) map[string][]string {
	out := make(map[string][]string)
	if deps == nil {
		return out
	}
	for _, d := range *deps {
		if d.Dependencies != nil {
			out[d.Ref] = append(out[d.Ref], *d.Dependencies...)
		}
	}
	return out
}

func nistLevel(ap *cdx.CryptoAlgorithmProperties) int {
	if ap == nil || ap.NistQuantumSecurityLevel == nil {
		return 0
	}
	return *ap.NistQuantumSecurityLevel
}

func normalizeTLSVersion(raw string) (string, int) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "TLSV")
	s = strings.TrimPrefix(s, "TLS ")
	s = strings.TrimSpace(s)

	switch s {
	case "SSL 2.0", "SSLV2", "2.0":
		return "SSL 2.0", 1
	case "SSL 3.0", "SSLV3", "3.0":
		return "SSL 3.0", 2
	case "1.0", "1":
		return "1.0", 3
	case "1.1":
		return "1.1", 4
	case "1.2":
		return "1.2", 5
	case "1.3":
		return "1.3", 6
	default:
		return "", 0
	}
}

func supportedVersionsFromProps(props *[]cdx.Property) []string {
	if props == nil {
		return nil
	}
	var out []string
	for _, p := range *props {
		if p.Name == "qaudit:tls:supported_versions" && p.Value != "" {
			for _, part := range strings.Split(p.Value, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
	}
	return out
}

func isTLS12Protocol(pp *cdx.CryptoProtocolProperties, props *[]cdx.Property) bool {
	if pp != nil {
		if norm, _ := normalizeTLSVersion(pp.Version); norm == "1.2" {
			return true
		}
	}
	for _, v := range supportedVersionsFromProps(props) {
		if norm, _ := normalizeTLSVersion(v); norm == "1.2" {
			return true
		}
	}
	return false
}

func isCipherSuiteCCM8(cs cdx.CipherSuite) bool {
	if strings.EqualFold(strings.TrimSpace(cs.Name), "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8") {
		return true
	}
	if cs.Identifiers != nil {
		for _, id := range *cs.Identifiers {
			norm := strings.ToUpper(strings.TrimSpace(id))
			if norm == "0XC0AE" || norm == "0XC0,0XAE" || norm == "C0AE" {
				return true
			}
		}
	}
	return false
}

func hasCSIPPropertyMarker(props *[]cdx.Property) bool {
	if props == nil {
		return false
	}
	for _, p := range *props {
		if p.Name == "qaudit:csip_aus" ||
			strings.HasPrefix(p.Name, "qaudit:csip_aus:") ||
			strings.HasPrefix(p.Name, "qaudit:ieee2030_5:") {
			return true
		}
	}
	return false
}

func isCSIPCCM8PropertyTrue(props *[]cdx.Property) bool {
	if props == nil {
		return false
	}
	for _, p := range *props {
		if p.Name == "qaudit:csip_aus:tls_ccm8_supported" && strings.EqualFold(strings.TrimSpace(p.Value), "true") {
			return true
		}
	}
	return false
}

func hasCSIPCertExtension(cp *cdx.CertificateProperties, props *[]cdx.Property) bool {
	if cp != nil && cp.CertificateExtensions != nil {
		for _, ext := range *cp.CertificateExtensions {
			if ext.Custom != nil {
				if strings.Contains(ext.Custom.Name, "1.3.6.1.5.5.7.8.4") ||
					strings.Contains(ext.Custom.Value, "1.3.6.1.5.5.7.8.4") {
					return true
				}
			}
			if ext.Common != nil {
				if strings.Contains(ext.Common.Value, "1.3.6.1.5.5.7.8.4") {
					return true
				}
			}
		}
	}
	if props != nil {
		for _, p := range *props {
			if strings.Contains(p.Name, "1.3.6.1.5.5.7.8.4") || strings.Contains(p.Value, "1.3.6.1.5.5.7.8.4") {
				return true
			}
		}
	}
	return false
}

func isCertExpiringWithin30D(cp *cdx.CertificateProperties, props *[]cdx.Property, now time.Time) bool {
	if cp == nil || strings.TrimSpace(cp.NotValidAfter) == "" {
		return false
	}
	if props != nil {
		for _, p := range *props {
			if p.Name == "qaudit:cert:indefinite_validity" && strings.EqualFold(strings.TrimSpace(p.Value), "true") {
				return false
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(cp.NotValidAfter), indefiniteNotAfterRFC3339) {
		return false
	}
	t, err := time.Parse(time.RFC3339, cp.NotValidAfter)
	if err != nil {
		t, err = time.Parse(time.RFC3339Nano, cp.NotValidAfter)
		if err != nil {
			return false
		}
	}
	if t.UTC().Equal(time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)) {
		return false
	}
	return !t.After(now.Add(30 * 24 * time.Hour))
}
