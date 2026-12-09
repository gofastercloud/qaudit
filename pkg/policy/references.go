package policy

import "strings"

// ProfileReference describes an authoritative cryptographic standard or policy profile.
type ProfileReference struct {
	ID        string
	Authority string
	Title     string
	URL       string
	Summary   string
}

var canonicalProfileReferences = []ProfileReference{
	{
		ID:        "asd-ism-2030",
		Authority: "Australian Signals Directorate (ASD)",
		Title:     "Information Security Manual (ISM)",
		URL:       "https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism",
		Summary:   "ML-KEM-1024 & ML-DSA-87 required; classical & ML-KEM-768 disallowed post-2030",
	},
	{
		ID:        "nist-ir-8547",
		Authority: "US NIST",
		Title:     "NIST IR 8547: Transition to Post-Quantum Cryptography Standards",
		URL:       "https://csrc.nist.gov/pubs/ir/8547/ipd",
		Summary:   "Deprecation 2030, disallowance 2035; PQ/T hybrids permitted",
	},
	{
		ID:        "nsa-cnsa-2.0",
		Authority: "US NSA",
		Title:     "Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)",
		URL:       "https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/",
		Summary:   "Acquisition 2027, full transition 2030-2031; ML-KEM-1024 & AES-256",
	},
	{
		ID:        "uk-ncsc-2035",
		Authority: "UK NCSC",
		Title:     "Post-Quantum Cryptography Migration Timelines",
		URL:       "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
		Summary:   "Staged UK migration milestones: 2028 / 2031 / 2035",
	},
	{
		ID:        "canada-itsm-40-001",
		Authority: "Canadian Centre for Cyber Security (CCCS)",
		Title:     "ITSAP.00.017 / ITSM.40.001 Quantum-Readiness Guidance",
		URL:       "https://www.cyber.gc.ca/en/guidance/preparing-your-organization-quantum-threat-cryptography-itsap00017",
		Summary:   "Canadian PQC migration milestones: 2026 / 2031 / 2035",
	},
	{
		ID:        "nzism-pqc",
		Authority: "NZ NCSC (GCSB)",
		Title:     "New Zealand Information Security Manual (NZISM)",
		URL:       "https://www.nzism.gcsb.govt.nz/",
		Summary:   "New Zealand PQC readiness & 2030 transition target",
	},
	{
		ID:        "cabf-2026",
		Authority: "CA/Browser Forum",
		Title:     "TLS Baseline Requirements (SC-081v3 / SC-098v2)",
		URL:       "https://cabforum.org/working-groups/server/baseline-requirements/requirements/",
		Summary:   "Leaf validity caps: 200d (2026) -> 100d (2027) -> 47d (2029)",
	},
	{
		ID:        "chrome-164",
		Authority: "Google Chrome",
		Title:     "Chrome Root Program Policy",
		URL:       "https://www.chromium.org/Home/chromium-security/root-ca-policy/",
		Summary:   "CA ECDSA P-256 distrust & modern WebPKI policy (2027-03-15)",
	},
	{
		ID:        "cisa-kev",
		Authority: "US CISA",
		Title:     "Known Exploited Vulnerabilities (KEV) Catalog & BOD 26-04",
		URL:       "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
		Summary:   "72h remediation & forensic hold on exploited edge CVEs",
	},
	{
		ID:        "ietf-tls13",
		Authority: "IETF",
		Title:     "RFC 8446 (TLS 1.3) & RFC 10024 (Hybrid ML-KEM in TLS 1.3)",
		URL:       "https://datatracker.ietf.org/doc/rfc8446/",
		Summary:   "TLS 1.3 protocol & X25519MLKEM768 (0x11EC) hybrid key exchange",
	},
}

var profileReferenceAliases = map[string]string{
	"cisa-bod-26-04":  "cisa-kev",
	"asd-ism-2026-12": "asd-ism-2030",
	"rfc8446":         "ietf-tls13",
	"rfc10024":        "ietf-tls13",
}

// ProfileReferences returns a copy of all canonical authoritative references in deterministic order.
func ProfileReferences() []ProfileReference {
	out := make([]ProfileReference, len(canonicalProfileReferences))
	copy(out, canonicalProfileReferences)
	return out
}

// LookupProfileReference resolves a canonical profile or standard ID (or known alias) case-insensitively.
func LookupProfileReference(id string) (ProfileReference, bool) {
	norm := strings.ToLower(strings.TrimSpace(id))
	if norm == "" {
		return ProfileReference{}, false
	}
	if canonical, ok := profileReferenceAliases[norm]; ok {
		norm = canonical
	}
	for _, ref := range canonicalProfileReferences {
		if ref.ID == norm {
			return ref, true
		}
	}
	return ProfileReference{}, false
}
