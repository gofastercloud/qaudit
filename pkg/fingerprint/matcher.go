package fingerprint

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
)

//go:embed signatures.db.json
var embeddedSignaturesJSON []byte

// SignatureRule represents one cryptographic stack attribution rule.
type SignatureRule struct {
	ID             string   `json:"id"`
	Product        string   `json:"product"`
	VersionRange   string   `json:"version_range"`
	Protocol       string   `json:"protocol"`
	JarmPrefixes   []string `json:"jarm_prefixes,omitempty"`
	PQJarmPrefixes []string `json:"pq_jarm_prefixes,omitempty"`
	HASSHHashes    []string `json:"hassh_hashes,omitempty"`
	BannerContains []string `json:"banner_contains,omitempty"`
	PQCGroups      []string `json:"pqc_groups,omitempty"`
	PQCKex         []string `json:"pqc_kex,omitempty"`
	PQCHostKeys    []string `json:"pqc_host_keys,omitempty"`
	DraftKyberOnly bool     `json:"draft_kyber_only,omitempty"`
	ExtOrder       []uint16 `json:"ext_order,omitempty"`
	AlertDesc      []uint8  `json:"alert_desc,omitempty"`
	Confidence     float64  `json:"confidence"`
}

// Matcher evaluates observed TLS/SSH fingerprints against signatures.db.json.
type Matcher struct {
	rules []SignatureRule
}

// NewDefaultMatcher loads the embedded signatures.db.json database.
func NewDefaultMatcher() (*Matcher, error) {
	var rules []SignatureRule
	if err := json.Unmarshal(embeddedSignaturesJSON, &rules); err != nil {
		return nil, err
	}
	return &Matcher{rules: rules}, nil
}

// Attribute matches fp and transcript evidence to the highest-scoring library family.
func (m *Matcher) Attribute(fp *model.FingerprintResult, tx *model.ProtocolTranscript) *model.LibraryAttribution {
	if fp == nil || tx == nil {
		return nil
	}

	var best *model.LibraryAttribution
	bestScore := 0.0

	for _, rule := range m.rules {
		score := 0.0
		var evidence []string

		if rule.Protocol == "ssh" && tx.SSH != nil {
			s := tx.SSH
			for _, sub := range rule.BannerContains {
				if strings.Contains(s.Banner, sub) {
					score += 0.60
					evidence = append(evidence, "banner:"+sub)
					break
				}
			}
			for _, k := range rule.PQCKex {
				if slices.Contains(s.PQCKex, k) {
					score += 0.25
					evidence = append(evidence, "pqc_kex:"+k)
				}
			}
			for _, hk := range rule.PQCHostKeys {
				if slices.Contains(s.PQCHostKeys, hk) {
					score += 0.20
					evidence = append(evidence, "pqc_host_key:"+hk)
				}
			}
			if fp.HASSH != "" && slices.Contains(rule.HASSHHashes, fp.HASSH) {
				score += 0.30
				evidence = append(evidence, "hassh:"+fp.HASSH)
			}
		}

		if rule.Protocol == "tls" && tx.TLS != nil {
			t := tx.TLS
			if fp.JARM != "" {
				for _, pfx := range rule.JarmPrefixes {
					if strings.HasPrefix(fp.JARM, pfx) {
						score += 0.55
						evidence = append(evidence, "jarm_prefix:"+pfx)
						break
					}
				}
			}
			if fp.PQJARM != "" {
				for _, pfx := range rule.PQJarmPrefixes {
					if strings.HasPrefix(fp.PQJARM, pfx) {
						score += 0.35
						evidence = append(evidence, "pq_jarm:"+pfx)
						break
					}
				}
			}
			for _, g := range rule.PQCGroups {
				if slices.Contains(t.PQCSupportedGroups, g) {
					score += 0.25
					evidence = append(evidence, "pqc_group:"+g)
				}
			}
			if rule.DraftKyberOnly && t.ObsoleteDraftKyberOnly {
				score += 0.45
				evidence = append(evidence, "draft_kyber_only")
			}
			if len(rule.ExtOrder) > 0 && slices.Equal(t.ServerExtensions, rule.ExtOrder) {
				score += 0.25
				evidence = append(evidence, "server_ext_order")
			}
			for _, av := range fp.AlertVectors {
				if slices.Contains(rule.AlertDesc, av.AlertDesc) {
					score += 0.15
					evidence = append(evidence, "alert_desc")
					break
				}
			}
		}

		if score > 0 {
			conf := minFloat(0.99, score*rule.Confidence+0.15)
			if score >= 0.45 && conf > bestScore {
				bestScore = conf
				best = &model.LibraryAttribution{
					Product:      rule.Product,
					VersionRange: rule.VersionRange,
					Confidence:   conf,
					Evidence:     evidence,
				}
			}
		}
	}

	return best
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
