package compiler

import (
	"encoding/json"
	"io"
	"strings"
)

// OSVNormalizedRecord represents an OSV.dev v1.9.2 or Red Hat CSAF VEX advisory
// mapped to its primary CVE ID (with withdrawn records dropped).
type OSVNormalizedRecord struct {
	ID         string
	PrimaryCVE string
	Aliases    []string
	Upstream   []string
	SourceName string
	SourceURL  string
	Ecosystem  string
	Package    string
	Distro     string
	FixedVer   string
	Status     string // "affected" | "fixed" | "not_affected"
}

// ParseOSVRecord parses one OSV v1.9.2 JSON entry, dropping withdrawn records
// and linking DSA/USN/GHSA/RUSTSEC aliases to a canonical CVE-* primary ID.
func ParseOSVRecord(r io.Reader) ([]OSVNormalizedRecord, bool, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 8<<20))
	if err != nil {
		return nil, false, err
	}
	var doc struct {
		ID        string   `json:"id"`
		Withdrawn string   `json:"withdrawn"`
		Aliases   []string `json:"aliases"`
		Upstream  []string `json:"upstream"`
		Affected  []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
				PURL      string `json:"purl"`
			} `json:"package"`
			Ranges []struct {
				Type   string `json:"type"`
				Events []struct {
					Introduced string `json:"introduced"`
					Fixed      string `json:"fixed"`
				} `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
		References []struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		} `json:"references"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, false, err
	}
	if doc.Withdrawn != "" || doc.ID == "" {
		return nil, false, nil
	}

	primaryCVE := ""
	if strings.HasPrefix(doc.ID, "CVE-") {
		primaryCVE = doc.ID
	}
	for _, c := range append(append([]string(nil), doc.Aliases...), doc.Upstream...) {
		if strings.HasPrefix(c, "CVE-") {
			primaryCVE = c
			break
		}
	}
	if primaryCVE == "" {
		primaryCVE = doc.ID
	}

	srcURL := "https://osv.dev/vulnerability/" + doc.ID
	for _, ref := range doc.References {
		if ref.Type == "ADVISORY" && ref.URL != "" {
			srcURL = ref.URL
			break
		}
	}

	var out []OSVNormalizedRecord
	for _, aff := range doc.Affected {
		eco := strings.ToLower(aff.Package.Ecosystem)
		distro := ""
		if strings.HasPrefix(eco, "ubuntu") {
			distro = "ubuntu"
		} else if strings.HasPrefix(eco, "debian") {
			distro = "debian"
		} else if strings.HasPrefix(eco, "alpine") {
			distro = "alpine"
		} else if strings.HasPrefix(eco, "rocky") || strings.HasPrefix(eco, "almalinux") || strings.HasPrefix(eco, "red hat") {
			distro = "rhel"
		}
		var fixed string
		for _, rng := range aff.Ranges {
			for _, ev := range rng.Events {
				if ev.Fixed != "" {
					fixed = ev.Fixed
				}
			}
		}
		out = append(out, OSVNormalizedRecord{
			ID:         doc.ID,
			PrimaryCVE: primaryCVE,
			Aliases:    append([]string{doc.ID}, doc.Aliases...),
			Upstream:   doc.Upstream,
			SourceName: "OSV.dev",
			SourceURL:  srcURL,
			Ecosystem:  eco,
			Package:    strings.ToLower(aff.Package.Name),
			Distro:     distro,
			FixedVer:   fixed,
			Status:     "affected",
		})
	}
	return out, len(out) > 0, nil
}

// ParseRedHatCSAFVEX parses a Red Hat CSAF 2.0 VEX document and respects deletions.
func ParseRedHatCSAFVEX(r io.Reader, deletedIDs map[string]bool) ([]OSVNormalizedRecord, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 16<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Document struct {
			Tracking struct {
				ID string `json:"id"`
			} `json:"tracking"`
		} `json:"document"`
		Vulnerabilities []struct {
			CVE           string `json:"cve"`
			ProductStatus struct {
				Fixed          []string `json:"fixed"`
				KnownAffected  []string `json:"known_affected"`
				KnownNotAffect []string `json:"known_not_affected"`
			} `json:"product_status"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	advID := doc.Document.Tracking.ID
	if deletedIDs != nil && deletedIDs[advID] {
		return nil, nil
	}

	var out []OSVNormalizedRecord
	for _, v := range doc.Vulnerabilities {
		if v.CVE == "" {
			continue
		}
		for _, p := range v.ProductStatus.Fixed {
			out = append(out, OSVNormalizedRecord{
				ID:         advID,
				PrimaryCVE: v.CVE,
				Aliases:    []string{advID},
				SourceName: "Red Hat CSAF VEX",
				SourceURL:  "https://access.redhat.com/security/cve/" + v.CVE,
				Ecosystem:  "rpm",
				Package:    strings.ToLower(p),
				Distro:     "rhel",
				FixedVer:   p,
				Status:     "fixed",
			})
		}
		for _, p := range v.ProductStatus.KnownAffected {
			out = append(out, OSVNormalizedRecord{
				ID:         advID,
				PrimaryCVE: v.CVE,
				Aliases:    []string{advID},
				SourceName: "Red Hat CSAF VEX",
				SourceURL:  "https://access.redhat.com/security/cve/" + v.CVE,
				Ecosystem:  "rpm",
				Package:    strings.ToLower(p),
				Distro:     "rhel",
				Status:     "affected",
			})
		}
	}
	return out, nil
}
