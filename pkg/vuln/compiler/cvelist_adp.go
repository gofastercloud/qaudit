package compiler

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
)

// CVE5AffectedRange captures one normalized affected version range from cvelistV5 CNA.
type CVE5AffectedRange struct {
	Vendor      string
	Product     string
	Ecosystem   string
	CPEs        []string
	MinVersion  string
	MaxVersion  string
	MinIncl     bool
	MaxIncl     bool
	FixedVer    string
	DistroHint  string
}

// CVE5Record holds parsed CVE JSON 5.x metadata, affected ranges, CWEs, and CISA-ADP SSVC.
type CVE5Record struct {
	CVEID    string
	State    string
	CWEs     []string
	Affected []CVE5AffectedRange
	SSVC     *model.SSVCVector
	CVSSv4   float32
	CVSSv3   float32
}

// ParseCVE5Record parses a single CVE JSON 5.x document, dropping REJECTED records
// and extracting CISA-ADP SSVC directly from containers.adp.
func ParseCVE5Record(r io.Reader) (*CVE5Record, bool, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 8<<20))
	if err != nil {
		return nil, false, err
	}

	var doc struct {
		Metadata struct {
			CVEID string `json:"cveId"`
			State string `json:"state"`
		} `json:"cveMetadata"`
		Containers struct {
			CNA struct {
				Affected []struct {
					Vendor        string   `json:"vendor"`
					Product       string   `json:"product"`
					DefaultStatus string   `json:"defaultStatus"`
					CPEs          []string `json:"cpes"`
					Versions      []struct {
						Version         string `json:"version"`
						Status          string `json:"status"`
						LessThan        string `json:"lessThan"`
						LessThanOrEqual string `json:"lessThanOrEqual"`
						VersionType     string `json:"versionType"`
					} `json:"versions"`
				} `json:"affected"`
				ProblemTypes []struct {
					Descriptions []struct {
						CWEID string `json:"cweId"`
					} `json:"descriptions"`
				} `json:"problemTypes"`
				Metrics []struct {
					CVSSV40 *struct {
						BaseScore float32 `json:"baseScore"`
					} `json:"cvssV4_0"`
					CVSSV31 *struct {
						BaseScore float32 `json:"baseScore"`
					} `json:"cvssV3_1"`
				} `json:"metrics"`
			} `json:"cna"`
			ADP []struct {
				ProviderMetadata struct {
					ShortName string `json:"shortName"`
				} `json:"providerMetadata"`
				Metrics []struct {
					Other *struct {
						Type    string `json:"type"`
						Content struct {
							Options []map[string]string `json:"options"`
						} `json:"content"`
					} `json:"other"`
					CVSSV31 *struct {
						BaseScore float32 `json:"baseScore"`
					} `json:"cvssV3_1"`
				} `json:"metrics"`
			} `json:"adp"`
		} `json:"containers"`
	}

	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, false, err
	}
	if strings.EqualFold(doc.Metadata.State, "REJECTED") || doc.Metadata.CVEID == "" {
		return nil, false, nil
	}

	rec := &CVE5Record{
		CVEID: doc.Metadata.CVEID,
		State: doc.Metadata.State,
	}

	for _, pt := range doc.Containers.CNA.ProblemTypes {
		for _, d := range pt.Descriptions {
			if d.CWEID != "" {
				rec.CWEs = append(rec.CWEs, d.CWEID)
			}
		}
	}
	for _, m := range doc.Containers.CNA.Metrics {
		if m.CVSSV40 != nil && rec.CVSSv4 == 0 {
			rec.CVSSv4 = m.CVSSV40.BaseScore
		}
		if m.CVSSV31 != nil && rec.CVSSv3 == 0 {
			rec.CVSSv3 = m.CVSSV31.BaseScore
		}
	}

	for _, aff := range doc.Containers.CNA.Affected {
		for _, v := range aff.Versions {
			if !strings.EqualFold(v.Status, "affected") {
				continue
			}
			rng := CVE5AffectedRange{
				Vendor:     strings.ToLower(aff.Vendor),
				Product:    strings.ToLower(aff.Product),
				Ecosystem:  strings.ToLower(v.VersionType),
				CPEs:       aff.CPEs,
				MinVersion: v.Version,
				MinIncl:    true,
			}
			if v.LessThan != "" {
				rng.MaxVersion = v.LessThan
				rng.MaxIncl = false
				rng.FixedVer = v.LessThan
			} else if v.LessThanOrEqual != "" {
				rng.MaxVersion = v.LessThanOrEqual
				rng.MaxIncl = true
			} else {
				rng.MaxVersion = v.Version
				rng.MaxIncl = true
			}
			rec.Affected = append(rec.Affected, rng)
		}
	}

	// Extract CISA-ADP SSVC vector directly from containers.adp
	for _, adp := range doc.Containers.ADP {
		if !strings.EqualFold(adp.ProviderMetadata.ShortName, "CISA-ADP") {
			continue
		}
		for _, m := range adp.Metrics {
			if m.CVSSV31 != nil && rec.CVSSv3 == 0 {
				rec.CVSSv3 = m.CVSSV31.BaseScore
			}
			if m.Other != nil && strings.EqualFold(m.Other.Type, "ssvc") {
				vec := &model.SSVCVector{}
				for _, opt := range m.Other.Content.Options {
					if v, ok := opt["Exploitation"]; ok {
						vec.Exploitation = strings.ToLower(v)
					}
					if v, ok := opt["Automatable"]; ok {
						vec.Automatable = strings.ToLower(v)
					}
					if v, ok := opt["Technical Impact"]; ok {
						vec.TechnicalImpact = strings.ToLower(v)
					}
				}
				rec.SSVC = vec
			}
		}
	}

	return rec, true, nil
}
