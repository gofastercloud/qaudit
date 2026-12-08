// Package engine implements sub-5us zero-network-IO mmap vulnerability
// correlation, Swiss-Table banner memoization, wire-confirmed CVE matching,
// and 3-Tier VEX/SLA evaluation.
package engine

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/policy/sla"
	"github.com/gofastercloud/qaudit/pkg/vuln/compiler"
	"github.com/gofastercloud/qaudit/pkg/vuln/identity"
)

const staleDBAge = 48 * time.Hour

// FIRSTEPSSAttribution is the mandatory FIRST.org attribution notice when EPSS data is emitted.
const FIRSTEPSSAttribution = "Exploitability data includes EPSS scores by FIRST.org — see https://www.first.org/epss"

type bannerCacheKey struct {
	product string
	banner  string
	role    string
}

// Matcher implements vuln.Correlator and engine.VulnCorrelator with zero network I/O
// and a per-(Product, RawBanner) memoization cache.
type Matcher struct {
	qdb       *compiler.QDBReader
	memoMu    sync.RWMutex
	memo      map[bannerCacheKey][]model.VulnFinding
	nowFn     func() time.Time
}

// OpenQDBFile opens vulndb.qdb from disk and initializes a Matcher.
func OpenQDBFile(path string) (*Matcher, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return NewMatcherFromQDBBytes(raw)
}

// NewMatcherFromQDBBytes initializes a Matcher from compiled vulndb.qdb bytes.
func NewMatcherFromQDBBytes(raw []byte) (*Matcher, error) {
	qdb, err := compiler.OpenQDBBytes(raw)
	if err != nil {
		return nil, err
	}
	return NewMatcher(qdb), nil
}

// NewMatcher wraps an opened QDBReader in a memoizing Matcher.
func NewMatcher(qdb *compiler.QDBReader) *Matcher {
	return &Matcher{
		qdb:   qdb,
		memo:  make(map[bannerCacheKey][]model.VulnFinding, 256),
		nowFn: func() time.Time { return time.Now().UTC() },
	}
}

// DBMetadata returns the loaded vulndb.qdb header metadata.
func (m *Matcher) DBMetadata() model.DBHeader {
	if m == nil || m.qdb == nil {
		return model.DBHeader{}
	}
	return m.qdb.Header
}

// StaleWarning returns a non-fatal warning string if vulndb.qdb is older than 48h.
func (m *Matcher) StaleWarning() string {
	if m == nil || m.qdb == nil || m.qdb.Header.BuildTimestamp.IsZero() {
		return ""
	}
	age := m.nowFn().Sub(m.qdb.Header.BuildTimestamp)
	if age > staleDBAge {
		return fmt.Sprintf("WARN: vulndb.qdb is %.1fh old (>48h); run `qaudit db update --vulns` for current CISA KEV / EPSS / BOD 26-04 clocks", age.Hours())
	}
	return ""
}

// Correlate implements vuln.Correlator against a ProtocolTranscript.
func (m *Matcher) Correlate(targetIP netip.Addr, tx *model.ProtocolTranscript) ([]model.VulnFinding, error) {
	vulns, _, err := m.CorrelateResult(targetIP, 0, "", tx, nil)
	return vulns, err
}

// CorrelateResult implements engine.VulnCorrelator using both transcript and fingerprint attribution.
func (m *Matcher) CorrelateResult(targetIP netip.Addr, _ uint16, _ string, tx *model.ProtocolTranscript, fp *model.FingerprintResult) ([]model.VulnFinding, string, error) {
	var findings []model.VulnFinding
	seenCVE := make(map[string]bool)

	// 1. Passive Tier-1 wire-confirmed vulnerabilities
	for _, wf := range EvaluateWireConfirmedCVEs(tx) {
		sla.EvaluateSLAs(targetIP, &wf)
		seenCVE[wf.CVEID] = true
		findings = append(findings, wf)
	}

	if m == nil || m.qdb == nil {
		return findings, "", nil
	}

	// 2. Coordinate lookup (memoized per product + raw banner)
	coords := identity.ExtractCoordinates(tx, fp)
	for _, coord := range coords {
		matches := m.lookupCoordMemoized(coord)
		for _, vf := range matches {
			if seenCVE[vf.CVEID] {
				continue
			}
			seenCVE[vf.CVEID] = true
			// Copy and evaluate target-IP-specific SLAs (public vs RFC1918)
			cp := vf
			cp.ApplicableSLAs = nil
			sla.EvaluateSLAs(targetIP, &cp)
			findings = append(findings, cp)
		}
	}

	return findings, m.StaleWarning(), nil
}

// LookupCoordMemoized exposes cached lookup for direct microbenchmarking.
func (m *Matcher) LookupCoordMemoized(coord identity.ComponentCoord) []model.VulnFinding {
	return m.lookupCoordMemoized(coord)
}

func (m *Matcher) lookupCoordMemoized(coord identity.ComponentCoord) []model.VulnFinding {
	key := bannerCacheKey{product: coord.Product, banner: coord.RawBanner, role: coord.ServiceRole}
	m.memoMu.RLock()
	if cached, ok := m.memo[key]; ok {
		m.memoMu.RUnlock()
		return cached
	}
	m.memoMu.RUnlock()

	computed := m.lookupCoordUncached(coord)
	m.memoMu.Lock()
	m.memo[key] = computed
	m.memoMu.Unlock()
	return computed
}

func (m *Matcher) lookupCoordUncached(coord identity.ComponentCoord) []model.VulnFinding {
	// Query both distro ecosystem key and upstream product key if distro is present
	ecosystems := []string{coord.Ecosystem}
	if coord.Distro != "" {
		if coord.Product == "openssh" {
			ecosystems = append(ecosystems, "openssh")
		} else if coord.Product == "openssl" {
			ecosystems = append(ecosystems, "openssl")
		}
	}

	var out []model.VulnFinding
	seen := make(map[string]bool)
	for _, eco := range ecosystems {
		ranges := m.qdb.LookupProductRanges(eco, coord.Vendor, coord.Product)
		for _, rng := range ranges {
			distroHint, _ := m.qdb.ReadString(rng.DistroHintOff, uint32(rng.DistroHintLen))
			if distroHint != "" && coord.Distro != "" && !strings.EqualFold(distroHint, coord.Distro) {
				continue
			}
			// Do not match a distro-specific rule to a bare upstream banner
			if distroHint != "" && coord.Distro == "" {
				continue
			}

			minV, _ := m.qdb.ReadString(rng.MinVerOff, uint32(rng.MinVerLen))
			maxV, _ := m.qdb.ReadString(rng.MaxVerOff, uint32(rng.MaxVerLen))
			fixAdv, _ := m.qdb.ReadString(rng.FixedAdvOff, uint32(rng.FixedAdvLen))
			cveRec, ok := m.qdb.GetCVE(rng.CVERecordIdx)
			if !ok {
				continue
			}
			cveID, _ := m.qdb.ReadString(cveRec.CVEIDOff, uint32(cveRec.CVEIDLen))
			if seen[cveID] {
				continue
			}

			matched, tier, conf, vexState, vexJust, vexDetail, suppressed := ClassifyMatch(coord, rng, minV, maxV, fixAdv, cveID)
			if !matched {
				continue
			}
			seen[cveID] = true

			cweStr, _ := m.qdb.ReadString(cveRec.CWEOff, uint32(cveRec.CWELen))
			var cwes []string
			if cweStr != "" {
				cwes = strings.Split(cweStr, ",")
			}
			meta := m.qdb.GetCVEMeta(rng.CVERecordIdx)

			vf := model.VulnFinding{
				CVEID:            cveID,
				Aliases:          meta.Aliases,
				CWEs:             cwes,
				MatchedCPE:       coord.CPE,
				MatchedPURL:      coord.PURL,
				ComponentName:    coord.Product + " " + coord.Version,
				SourceName:       meta.SourceName,
				SourceURL:        meta.SourceURL,
				Tier:             tier,
				Confidence:       conf,
				VEXState:         vexState,
				VEXJustification: vexJust,
				VEXDetail:        vexDetail,
				CVSSv4:           float32(cveRec.CVSSv4x10) / 10.0,
				CVSSv3:           float32(cveRec.CVSSv3x10) / 10.0,
				Suppressed:       suppressed,
			}

			if cveRec.EPSSu32 > 0 {
				vf.EPSS = &model.EPSSMetadata{
					Score:        float64(cveRec.EPSSu32) / 1e9,
					Percentile:   float64(cveRec.EPSSPctU32) / 1e9,
					ModelVersion: m.qdb.Header.EPSSModelVer,
					ScoreDate:    m.qdb.Header.EPSSScoreDate,
				}
			}

			if (rng.Flags & compiler.FlagIsKEV) != 0 {
				rw := "Unknown"
				if (rng.Flags & compiler.FlagRansomware) != 0 {
					rw = "Known"
				}
				vf.KEV = &model.KEVMetadata{
					CatalogVersion:             meta.KEVCatalog,
					DateAdded:                  meta.KEVDateAdded,
					DueDate:                    meta.KEVDueDate,
					RequiredAction:             meta.ReqAction,
					KnownRansomwareCampaignUse: rw,
					ForensicTriageRequired:     (rng.Flags & compiler.FlagForensicHold) != 0,
				}
			}

			if (rng.Flags & (compiler.FlagSSVCActive | compiler.FlagSSVCPoC | compiler.FlagSSVCAuto | compiler.FlagSSVCTotal)) != 0 {
				exp := "none"
				if (rng.Flags & compiler.FlagSSVCActive) != 0 {
					exp = "active"
				} else if (rng.Flags & compiler.FlagSSVCPoC) != 0 {
					exp = "poc"
				}
				auto := "no"
				if (rng.Flags & compiler.FlagSSVCAuto) != 0 {
					auto = "yes"
				}
				imp := "partial"
				if (rng.Flags & compiler.FlagSSVCTotal) != 0 {
					imp = "total"
				}
				vf.SSVC = &model.SSVCVector{
					Exploitation:    exp,
					Automatable:     auto,
					TechnicalImpact: imp,
				}
			}

			out = append(out, vf)
		}
	}
	return out
}
