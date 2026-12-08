package governance

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
)

// DriftFinding describes a cryptographic posture regression between two CBOM snapshots.
type DriftFinding struct {
	Code        string `json:"code"`
	Severity    string `json:"severity"`
	Component   string `json:"component"`
	Description string `json:"description"`
	Before      string `json:"before,omitempty"`
	After       string `json:"after,omitempty"`
}

// CBOMDiffReport summarizes crypto-drift regressions and Mosca HNDL risk scores.
type CBOMDiffReport struct {
	BaselineSerial    string         `json:"baseline_serial"`
	CurrentSerial     string         `json:"current_serial"`
	Regressions       []DriftFinding `json:"regressions"`
	HNDLPriorityScore int            `json:"hndl_priority_score"` // 0..100
	MoscaAtRisk       bool           `json:"mosca_at_risk"`
	ShelfLifeYears    float64        `json:"shelf_life_years"`
}

type minBOM struct {
	SerialNumber string `json:"serialNumber"`
	Components   []struct {
		BOMRef           string `json:"bom-ref"`
		Name             string `json:"name"`
		CryptoProperties *struct {
			AssetType          string `json:"assetType"`
			ProtocolProperties *struct {
				Type         string `json:"type"`
				Version      string `json:"version"`
				CipherSuites []struct {
					Name string `json:"name"`
				} `json:"cipherSuites"`
			} `json:"protocolProperties"`
		} `json:"cryptoProperties"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"components"`
	Vulnerabilities []struct {
		ID         string `json:"id"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"vulnerabilities"`
}

// DiffCBOMs compares baselineJSON and currentJSON CycloneDX 1.6/1.7 CBOMs
// and computes drift regressions plus the Mosca HNDL_Priority_Score (0-100).
func DiffCBOMs(baselineJSON, currentJSON []byte, shelfLifeYears float64) (*CBOMDiffReport, error) {
	var base, cur minBOM
	if err := json.Unmarshal(baselineJSON, &base); err != nil {
		return nil, fmt.Errorf("parse baseline CBOM: %w", err)
	}
	if err := json.Unmarshal(currentJSON, &cur); err != nil {
		return nil, fmt.Errorf("parse current CBOM: %w", err)
	}
	if shelfLifeYears <= 0 {
		shelfLifeYears = 5.0
	}

	rep := &CBOMDiffReport{
		BaselineSerial: base.SerialNumber,
		CurrentSerial:  cur.SerialNumber,
		ShelfLifeYears: shelfLifeYears,
	}

	propMap := func(props []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}) map[string]string {
		m := make(map[string]string, len(props))
		for _, p := range props {
			m[p.Name] = p.Value
		}
		return m
	}

	baseComps := make(map[string]map[string]string)
	baseCiphers := make(map[string][]string)
	for _, c := range base.Components {
		baseComps[c.BOMRef] = propMap(c.Properties)
		if c.CryptoProperties != nil && c.CryptoProperties.ProtocolProperties != nil {
			for _, cs := range c.CryptoProperties.ProtocolProperties.CipherSuites {
				baseCiphers[c.BOMRef] = append(baseCiphers[c.BOMRef], cs.Name)
			}
		}
	}

	hasClassicalOnlyKEX := false
	hasPQCKEX := false

	for _, c := range cur.Components {
		curProps := propMap(c.Properties)
		prevProps, existed := baseComps[c.BOMRef]

		if g := curProps["qaudit:pqc:negotiated_group"]; g != "" {
			if strings.Contains(strings.ToUpper(g), "MLKEM") {
				hasPQCKEX = true
			} else {
				hasClassicalOnlyKEX = true
			}
		}

		if existed {
			prevPQC := prevProps["qaudit:pqc:supported_groups"]
			curPQC := curProps["qaudit:pqc:supported_groups"]
			if prevPQC != "" && curPQC == "" {
				rep.Regressions = append(rep.Regressions, DriftFinding{
					Code:        "DRIFT_PQC_REGRESSION",
					Severity:    "HIGH",
					Component:   c.BOMRef,
					Description: "Post-quantum hybrid key agreement regressed to classical-only.",
					Before:      prevPQC,
					After:       curProps["qaudit:pqc:negotiated_group"],
				})
			}

			if prevSTEK := prevProps["qaudit:tls:stek_key_name"]; prevSTEK != "" && prevSTEK == curProps["qaudit:tls:stek_key_name"] {
				rep.Regressions = append(rep.Regressions, DriftFinding{
					Code:        "DRIFT_STEK_ROTATION_STALL",
					Severity:    "MEDIUM",
					Component:   c.BOMRef,
					Description: "TLS 1.2 session ticket encryption key (STEK) key_name did not rotate across snapshots.",
					Before:      prevSTEK,
					After:       curProps["qaudit:tls:stek_key_name"],
				})
			}
		}

		if c.CryptoProperties != nil && c.CryptoProperties.ProtocolProperties != nil {
			for _, cs := range c.CryptoProperties.ProtocolProperties.CipherSuites {
				if (strings.Contains(cs.Name, "_CBC_") || strings.Contains(cs.Name, "RC4") || strings.Contains(cs.Name, "3DES")) &&
					!slices.Contains(baseCiphers[c.BOMRef], cs.Name) {
					rep.Regressions = append(rep.Regressions, DriftFinding{
						Code:        "DRIFT_WEAK_CIPHER_REENABLED",
						Severity:    "HIGH",
						Component:   c.BOMRef,
						Description: "Weak or non-AEAD cipher suite newly enabled.",
						After:       cs.Name,
					})
				}
			}
			if strings.HasPrefix(c.BOMRef, "protocol:plaintext:") && !existed {
				rep.Regressions = append(rep.Regressions, DriftFinding{
					Code:        "DRIFT_NEW_UNENCRYPTED_PORT",
					Severity:    "HIGH",
					Component:   c.BOMRef,
					Description: "New plaintext listener appeared without transport encryption.",
				})
			}
		}
	}

	baseKEVs := make(map[string]bool)
	for _, v := range base.Vulnerabilities {
		for _, p := range v.Properties {
			if p.Name == "qaudit:kev:dateAdded" {
				baseKEVs[v.ID] = true
			}
		}
	}
	newKEVCount := 0
	for _, v := range cur.Vulnerabilities {
		for _, p := range v.Properties {
			if p.Name == "qaudit:kev:dateAdded" && !baseKEVs[v.ID] {
				newKEVCount++
				rep.Regressions = append(rep.Regressions, DriftFinding{
					Code:        "DRIFT_NEW_KEV_EXPOSURE",
					Severity:    "CRITICAL",
					Component:   v.ID,
					Description: "New CISA KEV vulnerability detected relative to baseline CBOM.",
					After:       v.ID,
				})
				break
			}
		}
	}

	// Mosca inequality: ShelfLife (x) + MigrationTime (y) > Quantum/Regulatory Horizon (z = 4.0y to 2030)
	const migrationYears = 1.5
	const deadlineHorizonYears = 4.0 // 2026 -> 2030
	rep.MoscaAtRisk = (shelfLifeYears + migrationYears) > deadlineHorizonYears

	score := 10.0
	if hasClassicalOnlyKEX && !hasPQCKEX {
		score += 45.0
		if rep.MoscaAtRisk {
			score += min(30.0, (shelfLifeYears+migrationYears-deadlineHorizonYears)*5.0)
		}
	}
	score += float64(len(rep.Regressions)*10 + newKEVCount*15)
	if score > 100 {
		score = 100
	}
	rep.HNDLPriorityScore = int(math.Round(score))
	return rep, nil
}
