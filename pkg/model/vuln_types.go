package model

import "time"

// EvidenceTier classifies vulnerability attribution confidence per Phase 7 FR-VULN-03.
type EvidenceTier uint8

const (
	Tier1WireConfirmed    EvidenceTier = iota + 1 // Non-destructive protocol state proves vulnerability
	Tier2ADistroVuln                              // Exact distro pkg revision < distro advisory fixed version
	Tier2BBackportPatched                         // Upstream matches, but distro revision >= fixed (VEX resolved)
	Tier2CEnvMismatch                             // Runtime/OS precondition proven absent (VEX not_affected)
	Tier2DFeatureGated                            // Non-default option or non-TLS/SSH API surface (VEX in_triage)
	Tier3UpstreamInferred                         // Fingerprint/upstream version range only; backport unknown
)

// SSVCVector holds CISA-ADP Stakeholder-Specific Vulnerability Categorization values.
type SSVCVector struct {
	Exploitation    string `json:"exploitation"`     // "none", "poc", "active"
	Automatable     string `json:"automatable"`      // "yes", "no"
	TechnicalImpact string `json:"technical_impact"` // "partial", "total"
}

// KEVMetadata holds CISA Known Exploited Vulnerabilities catalog metadata (2026-09-02 schema).
type KEVMetadata struct {
	CatalogVersion             string `json:"catalog_version"`
	DateAdded                  string `json:"date_added"`
	DueDate                    string `json:"due_date"`
	RequiredAction             string `json:"required_action"`
	KnownRansomwareCampaignUse string `json:"known_ransomware_campaign_use"`
	ForensicTriageRequired     bool   `json:"forensic_triage_required"`
}

// EPSSMetadata holds FIRST.org EPSS v5 exploitation probability scores.
type EPSSMetadata struct {
	Score        float64 `json:"score"`
	Percentile   float64 `json:"percentile"`
	ModelVersion string  `json:"model_version"`
	ScoreDate    string  `json:"score_date"`
}

// RemediationSLA represents a binding regulatory remediation clock (BOD 26-04 / ASD ISM-2185).
type RemediationSLA struct {
	Framework            string        `json:"framework"`
	ControlID            string        `json:"control_id,omitempty"`
	MitigationWindow     time.Duration `json:"mitigation_window"`
	PermanentFixWindow   time.Duration `json:"permanent_fix_window"`
	ForensicHoldPrePatch bool          `json:"forensic_hold_pre_patch"`
}

// VulnFinding represents a zero-I/O correlated CVE/KEV/VEX/SLA observation.
type VulnFinding struct {
	CVEID            string           `json:"cve_id"`
	Aliases          []string         `json:"aliases,omitempty"`
	CWEs             []string         `json:"cwes,omitempty"`
	MatchedCPE       string           `json:"matched_cpe,omitempty"`
	MatchedPURL      string           `json:"matched_purl,omitempty"`
	ComponentName    string           `json:"component_name,omitempty"`
	SourceName       string           `json:"source_name,omitempty"`
	SourceURL        string           `json:"source_url,omitempty"`
	Tier             EvidenceTier     `json:"evidence_tier"`
	Confidence       float64          `json:"confidence"`
	VEXState         string           `json:"vex_state"`
	VEXJustification string           `json:"vex_justification,omitempty"`
	VEXDetail        string           `json:"vex_detail,omitempty"`
	CVSSv4           float32          `json:"cvss_v4,omitempty"`
	CVSSv3           float32          `json:"cvss_v3,omitempty"`
	KEV              *KEVMetadata     `json:"kev,omitempty"`
	EPSS             *EPSSMetadata    `json:"epss,omitempty"`
	SSVC             *SSVCVector      `json:"ssvc,omitempty"`
	ApplicableSLAs   []RemediationSLA `json:"applicable_slas,omitempty"`
	HighExploitProb  bool             `json:"high_exploit_probability,omitempty"`
	Suppressed       bool             `json:"suppressed,omitempty"`
}

// DBHeader describes the compiled mmap vulndb.qdb metadata.
type DBHeader struct {
	Magic           string    `json:"magic"`
	SchemaVersion   uint32    `json:"schema_version"`
	BuildTimestamp  time.Time `json:"build_timestamp"`
	KEVCatalogVer   string    `json:"kev_catalog_version"`
	EPSSModelVer    string    `json:"epss_model_version"`
	EPSSScoreDate   string    `json:"epss_score_date"`
	RecordCount     uint32    `json:"record_count"`
	SHA256          string    `json:"sha256,omitempty"`
}
