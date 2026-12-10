// Package vuln implements zero-network-IO vulnerability correlation against a
// pre-compiled memory-mapped multi-feed index (vulndb.qdb), 3-tier VEX
// backport/environment/feature-gating classification, and regulatory SLA evaluation.
package vuln

import (
	"net/netip"

	"github.com/gofastercloud/qaudit/pkg/model"
)

// Type aliases to pkg/model keep the package dependency graph a strict DAG.
type EvidenceTier = model.EvidenceTier

const (
	Tier1WireConfirmed    = model.Tier1WireConfirmed
	Tier2ADistroVuln      = model.Tier2ADistroVuln
	Tier2BBackportPatched = model.Tier2BBackportPatched
	Tier2CEnvMismatch     = model.Tier2CEnvMismatch
	Tier2DFeatureGated    = model.Tier2DFeatureGated
	Tier3UpstreamInferred = model.Tier3UpstreamInferred
)

type SSVCVector = model.SSVCVector
type KEVMetadata = model.KEVMetadata
type EPSSMetadata = model.EPSSMetadata
type RemediationSLA = model.RemediationSLA
type VulnFinding = model.VulnFinding
type DBHeader = model.DBHeader

// Rule constants re-exported for downstream engine and CBOM wiring.
const (
	RuleDeprecatedDraftPQC = "DEPRECATED_DRAFT_PQC"
	RulePQCMTU             = "QAUDIT-PQC-MTU-001"
)

// Correlator executes zero-I/O mmap vulnerability matching against a scanned target transcript.
type Correlator interface {
	Correlate(targetIP netip.Addr, transcript *model.ProtocolTranscript) ([]VulnFinding, error)
	DBMetadata() DBHeader
}
