package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

var legacyDefaultPolicies = []string{
	"cabf-2026",
	"chrome-164",
	"nist-ir-8547",
	"nsa-cnsa-2.0",
	"asd-ism-2030",
	"uk-ncsc-2035",
	"canada-itsm-40-001",
	"nzism-pqc",
}

// GeneratePolicyInput defines parameters for qaudit_generate_policy.
type GeneratePolicyInput struct {
	Description       string   `json:"description" jsonschema:"Natural-language compliance, PQC, WebPKI, or remediation SLA requirements"`
	Jurisdictions     []string `json:"jurisdictions,omitempty" jsonschema:"Optional jurisdiction hints (e.g. AU, US, UK, CA, NZ, FiveEyes)"`
	IncludeCLIExample bool     `json:"include_cli_example,omitempty" jsonschema:"Include structured API payload example alongside CLI command"`
}

// PolicyRecommendation explains why a compliance profile was selected.
type PolicyRecommendation struct {
	ProfileID     string `json:"profile_id"`
	Reason        string `json:"reason"`
	SunsetHorizon string `json:"sunset_horizon,omitempty"`
}

// GeneratePolicyOutput returns validated qaudit policy profiles, CLI flags, and rationale.
type GeneratePolicyOutput struct {
	Policies         []string               `json:"policies"`
	PolicyFlag       string                 `json:"policy_flag"`
	RecommendedFlags []string               `json:"recommended_flags,omitempty"`
	CLICommand       string                 `json:"cli_command"`
	APIExample       map[string]any         `json:"api_example,omitempty"`
	Recommendations  []PolicyRecommendation `json:"recommendations"`
	UnmatchedHints   []string               `json:"unmatched_hints,omitempty"`
}

type policyCatalogEntry struct {
	reason string
	sunset string
}

var policyCatalog = map[string]policyCatalogEntry{
	"cabf-2026": {
		reason: "CA/B Forum Ballot SC-081v3 subscriber certificate validity caps (200d -> 100d -> 47d), ZLint v3 RFC 5280 checks, and SC-098v2 CAA accounturi readiness.",
		sunset: "2029-03-15 (47d)",
	},
	"chrome-164": {
		reason: "Chrome Root Program v164+ ECDSA P-256 CA distrust (no grandfathering) and WebPKI leaf compliance.",
		sunset: "2027-03-15",
	},
	"nist-ir-8547": {
		reason: "US NIST IR 8547 / OMB M-26-15 PQC transition mandating PQ/T hybrid KEM (X25519MLKEM768) and FIPS 204 ML-DSA migration.",
		sunset: "2030-12-31 (HVA KEM) / 2035-12-31 (disallow)",
	},
	"nsa-cnsa-2.0": {
		reason: "US NSA CNSA 2.0 National Security Systems mandate requiring ML-KEM-1024 and AES-256/SHA-384 symmetric strength.",
		sunset: "2027-01-01 (acq) / 2030-12-31 (phaseout)",
	},
	"asd-ism-2030": {
		reason: "Australian ASD ISM PQC transition disallowing unapproved schemes (SLH-DSA/LMS/XMSS) and classical crypto after 2030.",
		sunset: "2030-12-31",
	},
	"uk-ncsc-2035": {
		reason: "UK NCSC post-quantum cryptography migration milestones (2028/2031/2035).",
		sunset: "2035-12-31",
	},
	"canada-itsm-40-001": {
		reason: "Canadian CCCS ITSM.40.001 & TBS SPIN quantum-readiness cryptographic migration timelines.",
		sunset: "2035-12-31",
	},
	"nzism-pqc": {
		reason: "New Zealand GCSB NZISM post-quantum cryptography readiness requirements.",
		sunset: "2030-12-31",
	},
}

var fiveEyesPQCProfiles = []string{
	"nist-ir-8547",
	"nsa-cnsa-2.0",
	"asd-ism-2030",
	"uk-ncsc-2035",
	"canada-itsm-40-001",
	"nzism-pqc",
}

var defaultBaselineProfiles = []string{
	"cabf-2026",
	"chrome-164",
	"nist-ir-8547",
}

func (s *Server) handleGeneratePolicy(_ context.Context, _ *mcpsdk.CallToolRequest, in GeneratePolicyInput) (*mcpsdk.CallToolResult, GeneratePolicyOutput, error) {
	out, err := GeneratePolicy(in)
	if err != nil {
		return nil, GeneratePolicyOutput{}, err
	}
	summary := fmt.Sprintf("Generated %d policies (%s): %s", len(out.Policies), out.PolicyFlag, out.CLICommand)
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: summary}},
	}, out, nil
}

// GeneratePolicy deterministically maps natural-language requirements and optional
// jurisdiction hints into validated qaudit --policy profiles, CLI flags, and rationale.
func GeneratePolicy(in GeneratePolicyInput) (GeneratePolicyOutput, error) {
	desc := sanitizePolicyText(in.Description, 4096)
	if desc == "" {
		return GeneratePolicyOutput{}, errors.New("description is required")
	}

	var combinedParts []string
	combinedParts = append(combinedParts, strings.ToLower(desc))
	for _, j := range in.Jurisdictions {
		cleanJ := sanitizePolicyText(j, 64)
		if cleanJ != "" {
			combinedParts = append(combinedParts, strings.ToLower(cleanJ))
		}
	}
	text := strings.Join(combinedParts, " ")

	selected := make(map[string]bool)

	// Five Eyes / all PQC / global government
	if containsAny(text, "five eyes", "five-eyes", "fiveeyes", "5 eyes", "all pqc", "global government", "fvey") {
		for _, p := range fiveEyesPQCProfiles {
			selected[p] = true
		}
	}

	// US Federal / NIST / FIPS / CNSA / DoD / NSS
	if containsAny(text, "us federal", "united states", "nist", "fips", "eo 14412", "omb m-26-15", "hva") || containsWord(text, "us") {
		selected["nist-ir-8547"] = true
	}
	if containsAny(text, "cnsa", "nsa", "dod", "national security system", "ml-kem-1024", "aes-256") || containsWord(text, "nss") {
		selected["nsa-cnsa-2.0"] = true
	}

	// Australia / ASD / ISM / ACSC
	if containsAny(text, "australia", "australian", "asd", "ism", "acsc", "ism-2185") || containsWord(text, "au") {
		selected["asd-ism-2030"] = true
	}

	// UK / NCSC / Britain
	if containsAny(text, "uk", "britain", "british", "ncsc", "united kingdom") {
		selected["uk-ncsc-2035"] = true
	}

	// Canada / CCCS / CSE / ITSM
	if containsAny(text, "canada", "canadian", "cccs", "cse", "itsm", "tbs spin") || containsWord(text, "ca") {
		selected["canada-itsm-40-001"] = true
	}

	// New Zealand / NZISM / GCSB
	if containsAny(text, "new zealand", "nzism", "gcsb") || containsWord(text, "nz") {
		selected["nzism-pqc"] = true
	}

	// Generic PQC readiness without a specific country defaults to NIST IR 8547
	if len(selected) == 0 && containsAny(text, "pqc", "post-quantum", "post quantum", "quantum", "ml-kem", "ml-dsa", "kyber") {
		selected["nist-ir-8547"] = true
	}

	// WebPKI / browser / Chrome / CA/B Forum / validity / EKU / public HTTPS / ecommerce
	if containsAny(text, "webpki", "browser", "chrome", "ca/b", "cabf", "47-day", "47 day", "100-day", "100 day", "200-day", "200 day", "eku", "clientauth", "public https", "public api", "ecommerce", "e-commerce", "acme", "ari", "caa") {
		selected["cabf-2026"] = true
		selected["chrome-164"] = true
	}

	// Sensible baseline fallback when generic/broad
	if len(selected) == 0 {
		for _, p := range defaultBaselineProfiles {
			selected[p] = true
		}
	}

	// Validate strictly against legacyDefaultPolicies in canonical order.
	policies := make([]string, 0, len(selected))
	for _, validID := range legacyDefaultPolicies {
		if selected[validID] {
			policies = append(policies, validID)
		}
	}

	policyFlag := "--policy " + strings.Join(policies, ",")

	flags := matchRecommendedFlags(text)
	unmatched := matchUnmatchedHints(text)

	cliParts := []string{"qaudit scan", policyFlag}
	cliParts = append(cliParts, flags...)
	cliParts = append(cliParts, "example.com")
	cliCmd := strings.Join(cliParts, " ")

	recs := make([]PolicyRecommendation, 0, len(policies))
	for _, id := range policies {
		entry := policyCatalog[id]
		recs = append(recs, PolicyRecommendation{
			ProfileID:     id,
			Reason:        entry.reason,
			SunsetHorizon: entry.sunset,
		})
	}

	out := GeneratePolicyOutput{
		Policies:         policies,
		PolicyFlag:       policyFlag,
		RecommendedFlags: flags,
		CLICommand:       cliCmd,
		Recommendations:  recs,
		UnmatchedHints:   unmatched,
	}

	if in.IncludeCLIExample {
		out.APIExample = map[string]any{
			"tool": "qaudit_scan_target",
			"arguments": map[string]any{
				"target":   "example.com",
				"policies": policies,
				"offline":  hasString(flags, "--offline"),
				"gentle":   hasString(flags, "--gentle"),
			},
		}
	}

	return out, nil
}

func matchRecommendedFlags(text string) []string {
	var flags []string
	if containsAny(text, "kev", "bod 26-04", "bod-26-04", "known exploited") {
		flags = append(flags, "--fail-on-kev")
	}
	if containsAny(text, "strict", "blocking", "ci gate", "fail on high", "fail-on-severity", "high severity") {
		flags = append(flags, "--fail-on-severity HIGH")
	}
	if containsAny(text, "sarif", "github code scanning", "code scanning") {
		flags = append(flags, "--format sarif")
	} else if containsAny(text, "cbom", "cyclonedx", "sbom") {
		flags = append(flags, "--format cbom17")
	}
	if containsAny(text, "tlp amber", "tlp:amber") {
		flags = append(flags, "--tlp AMBER")
	} else if containsAny(text, "tlp red", "tlp:red") {
		flags = append(flags, "--tlp RED")
	} else if containsAny(text, "tlp green", "tlp:green") {
		flags = append(flags, "--tlp GREEN")
	} else if containsAny(text, "tlp clear", "tlp:clear") {
		flags = append(flags, "--tlp CLEAR")
	}
	if containsAny(text, "air-gapped", "airgapped", "air gapped", "offline", "no internet", "no dns") {
		flags = append(flags, "--offline")
	}
	if containsAny(text, "rate-limited", "rate limited", "sensitive production", "gentle", "throttle", "low impact") {
		flags = append(flags, "--gentle")
	}
	if containsAny(text, "rpki", "bgp", "vrp", "roa") {
		flags = append(flags, "--vrp rpki.json")
	}
	if containsAny(text, "aia-chase", "aia chase", "chase aia", "intermediate fetch") {
		flags = append(flags, "--aia-chase")
	}
	return flags
}

func matchUnmatchedHints(text string) []string {
	var hints []string
	if containsAny(text, "exploit", "pentest", "penetration test", "brute force", "bruteforce", "password spray", "authenticated scan", "sql injection", "xss") {
		hints = append(hints, "qaudit operates strictly in a non-authenticating, non-exploitative PQC, WebPKI, and passive vulnerability-metadata lane (terminates immediately post-handshake) and does not perform exploit or authenticated pentesting.")
	}
	if containsAny(text, "sslbl", "malware c2") {
		hints = append(hints, "SSLBL malware C2 flag (--sslbl) is not available in this CLI build.")
	}
	return hints
}

func sanitizePolicyText(raw string, maxBytes int) string {
	var b strings.Builder
	written := 0
	for _, r := range raw {
		if r == utf8.RuneError || isUnsafeWireRune(r) {
			continue
		}
		rLen := utf8.RuneLen(r)
		if rLen < 0 || written+rLen > maxBytes {
			break
		}
		b.WriteRune(r)
		written += rLen
	}
	return strings.TrimSpace(b.String())
}

func containsAny(text string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(text, n) {
			return true
		}
	}
	return false
}

func containsWord(text, word string) bool {
	for _, tok := range strings.FieldsFunc(text, func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' && r != '_'
	}) {
		if tok == word {
			return true
		}
	}
	return false
}

func hasString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}
