package model

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const (
	sarifSchemaURL      = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json"
	sarifMaxRunResults  = 25000
)

// SARIFLog represents an OASIS SARIF v2.1.0 document.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun represents one tool invocation run inside a SARIF log.
type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

// SARIFTool identifies the analysis tool.
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

// SARIFDriver describes qaudit and its reported rules.
type SARIFDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []SARIFRule `json:"rules,omitempty"`
}

// SARIFRule defines metadata for a finding RuleID.
type SARIFRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription SARIFMessage   `json:"shortDescription"`
	FullDescription  *SARIFMessage  `json:"fullDescription,omitempty"`
	Help             *SARIFMessage  `json:"help,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

// SARIFResult represents a single policy finding in SARIF v2.1.0.
type SARIFResult struct {
	RuleID     string            `json:"ruleId"`
	Level      string            `json:"level"`
	Message    SARIFMessage      `json:"message"`
	Locations  []SARIFLocation   `json:"locations,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
}

// SARIFMessage holds plain text message fields.
type SARIFMessage struct {
	Text string `json:"text"`
}

// SARIFLocation locates a scanned network endpoint in SARIF.
type SARIFLocation struct {
	PhysicalLocation *SARIFPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []SARIFLogicalLocation `json:"logicalLocations,omitempty"`
}

// SARIFPhysicalLocation uses artifactLocation URI for network endpoint targets.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
}

// SARIFArtifactLocation holds the target URI.
type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

// SARIFLogicalLocation names the logical target endpoint.
type SARIFLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

// BuildSARIF converts ScanResults into an OASIS SARIF v2.1.0 document.
func BuildSARIF(toolVersion string, results ...ScanResult) SARIFLog {
	if toolVersion == "" {
		toolVersion = "0.1.0-dev"
	}
	ruleIdx := make(map[string]struct{})
	var rules []SARIFRule
	var sarifResults []SARIFResult

	for _, r := range results {
		targetLabel := formatTargetLabel(r.Target)
		for _, f := range r.Findings {
			if _, ok := ruleIdx[f.RuleID]; !ok {
				ruleIdx[f.RuleID] = struct{}{}
				props := map[string]any{"policy": f.Policy}
				if f.Clause != "" {
					props["clause"] = f.Clause
				}
				if f.SunsetDate != "" {
					props["sunsetDate"] = f.SunsetDate
				}
				var help *SARIFMessage
				if f.Remediation != "" {
					help = &SARIFMessage{Text: f.Remediation}
				}
				rules = append(rules, SARIFRule{
					ID:               f.RuleID,
					Name:             f.Title,
					ShortDescription: SARIFMessage{Text: f.Title},
					FullDescription:  &SARIFMessage{Text: f.Description},
					Help:             help,
					Properties:       props,
				})
			}

			locTarget := f.Target
			if locTarget == "" {
				locTarget = targetLabel
			}
			msg := f.Description
			if f.Evidence != "" {
				msg += " (" + f.Evidence + ")"
			}
			props := map[string]string{
				"policy":   f.Policy,
				"severity": string(f.Severity),
			}
			if f.SunsetDate != "" {
				props["sunsetDate"] = f.SunsetDate
			}
			sarifResults = append(sarifResults, SARIFResult{
				RuleID:  f.RuleID,
				Level:   sarifLevel(f.Severity),
				Message: SARIFMessage{Text: msg},
				Locations: []SARIFLocation{
					{
						PhysicalLocation: &SARIFPhysicalLocation{
							ArtifactLocation: SARIFArtifactLocation{URI: locTarget},
						},
						LogicalLocations: []SARIFLogicalLocation{
							{
								Name:               locTarget,
								FullyQualifiedName: locTarget,
								Kind:               "network-endpoint",
							},
						},
					},
				},
				Properties: props,
			})
		}

		// Phase 7: Emit non-suppressed VulnFindings with security-severity, precision, and KEV/CWE tags.
		for _, v := range r.Vulnerabilities {
			if v.Suppressed {
				continue
			}
			if _, ok := ruleIdx[v.CVEID]; !ok {
				ruleIdx[v.CVEID] = struct{}{}
				secSev := max(v.CVSSv4, v.CVSSv3)
				if secSev == 0 {
					secSev = 5.0
				}
				if v.KEV != nil && secSev < 9.1 {
					secSev = 9.1
				}
				tags := []string{"security"}
				for _, cwe := range v.CWEs {
					tags = append(tags, "external/cwe/"+strings.ToLower(cwe))
				}
				if v.KEV != nil {
					tags = append(tags, "kev")
				}
				rules = append(rules, SARIFRule{
					ID:               v.CVEID,
					Name:             v.CVEID,
					ShortDescription: SARIFMessage{Text: fmt.Sprintf("%s (%s)", v.CVEID, v.ComponentName)},
					Properties: map[string]any{
						"security-severity": fmt.Sprintf("%.1f", secSev),
						"precision":         sarifPrecision(v.Tier),
						"tags":              tags,
					},
				})
			}

			level := "warning"
			if v.KEV != nil || v.CVSSv4 >= 9.0 || v.CVSSv3 >= 9.0 {
				level = "error"
			} else if v.Tier == Tier2DFeatureGated {
				level = "note"
			}
			msg := v.VEXDetail
			if msg == "" {
				msg = fmt.Sprintf("%s matched %s (%s)", v.CVEID, v.ComponentName, v.VEXState)
			}
			sarifResults = append(sarifResults, SARIFResult{
				RuleID:  v.CVEID,
				Level:   level,
				Message: SARIFMessage{Text: msg},
				Locations: []SARIFLocation{
					{
						PhysicalLocation: &SARIFPhysicalLocation{
							ArtifactLocation: SARIFArtifactLocation{URI: targetLabel},
						},
						LogicalLocations: []SARIFLogicalLocation{
							{Name: targetLabel, FullyQualifiedName: targetLabel, Kind: "network-endpoint"},
						},
					},
				},
				Properties: map[string]string{
					"precision": sarifPrecision(v.Tier),
					"vexState":  v.VEXState,
				},
			})
		}
	}

	if sarifResults == nil {
		sarifResults = []SARIFResult{}
	}

	var runs []SARIFRun
	for start := 0; start < len(sarifResults) || start == 0; start += sarifMaxRunResults {
		end := min(len(sarifResults), start+sarifMaxRunResults)
		chunk := sarifResults[start:end]
		runs = append(runs, SARIFRun{
			Tool: SARIFTool{
				Driver: SARIFDriver{
					Name:           "qaudit",
					InformationURI: "https://github.com/gofastercloud/qaudit",
					Version:        toolVersion,
					Rules:          rules,
				},
			},
			Results: chunk,
		})
		if end == len(sarifResults) {
			break
		}
	}

	return SARIFLog{
		Schema:  sarifSchemaURL,
		Version: "2.1.0",
		Runs:    runs,
	}
}

func sarifPrecision(t EvidenceTier) string {
	switch t {
	case Tier1WireConfirmed:
		return "very-high"
	case Tier2ADistroVuln:
		return "high"
	default:
		return "medium"
	}
}

// WriteSARIF encodes a SARIF v2.1.0 document to w.
func WriteSARIF(w io.Writer, toolVersion string, results ...ScanResult) error {
	doc := BuildSARIF(toolVersion, results...)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func sarifLevel(s Severity) string {
	switch s {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
