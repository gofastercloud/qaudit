package model

import (
	"encoding/json"
	"io"
	"time"
)

const openVEXContext = "https://openvex.dev/ns/v0.2.0"

// OpenVEXDocument represents a standalone OpenVEX JSON document (--format openvex).
type OpenVEXDocument struct {
	Context    string             `json:"@context"`
	ID         string             `json:"@id"`
	Author     string             `json:"author"`
	Timestamp  string             `json:"timestamp"`
	Version    int                `json:"version"`
	Statements []OpenVEXStatement `json:"statements"`
}

// OpenVEXStatement maps one VulnFinding to an OpenVEX status/justification.
type OpenVEXStatement struct {
	Vulnerability struct {
		Name string `json:"name"`
	} `json:"vulnerability"`
	Products []struct {
		ID string `json:"@id"`
	} `json:"products"`
	Status        string `json:"status"` // affected | fixed | not_affected | under_investigation
	Justification string `json:"justification,omitempty"`
	ImpactStatement string `json:"impact_statement,omitempty"`
}

// BuildOpenVEX converts ScanResults into a standalone OpenVEX document.
func BuildOpenVEX(results ...ScanResult) OpenVEXDocument {
	doc := OpenVEXDocument{
		Context:    openVEXContext,
		ID:         "https://qaudit.local/vex/" + newUUIDv4(),
		Author:     "qaudit",
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		Version:    1,
		Statements: make([]OpenVEXStatement, 0),
	}

	for _, r := range results {
		targetID := formatTargetLabel(r.Target)
		for _, v := range r.Vulnerabilities {
			st := OpenVEXStatement{
				Status: translateVEXToOpenVEX(v.VEXState),
			}
			st.Vulnerability.Name = v.CVEID
			prodID := v.MatchedPURL
			if prodID == "" {
				prodID = v.MatchedCPE
			}
			if prodID == "" {
				prodID = targetID
			}
			st.Products = append(st.Products, struct {
				ID string `json:"@id"`
			}{ID: prodID})

			if st.Status == "not_affected" {
				st.Justification = "vulnerable_code_not_present"
				if v.VEXJustification == "code_not_reachable" {
					st.Justification = "vulnerable_code_not_in_execute_path"
				}
				st.ImpactStatement = v.VEXDetail
			}
			doc.Statements = append(doc.Statements, st)
		}
	}
	return doc
}

// WriteOpenVEX writes OpenVEX JSON to w.
func WriteOpenVEX(w io.Writer, results ...ScanResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(BuildOpenVEX(results...))
}

func translateVEXToOpenVEX(cdxState string) string {
	switch cdxState {
	case "exploitable":
		return "affected"
	case "resolved_with_pedigree", "resolved":
		return "fixed"
	case "not_affected":
		return "not_affected"
	default:
		return "under_investigation"
	}
}
