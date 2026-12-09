package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/policy"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *Server) registerResourcesAndPrompts() {
	// Resource Templates
	s.mcpServer.AddResourceTemplate(&mcpsdk.ResourceTemplate{
		URITemplate: "qaudit://scans/{scan_id}/cbom",
		Name:        "Scan CBOM (CycloneDX 1.7)",
		Description: "Retrieves the CycloneDX 1.7 Cryptographic Bill of Materials for a completed scan_id.",
		MIMEType:    "application/vnd.cyclonedx+json",
	}, s.handleReadScanArtifact("cbom", "application/vnd.cyclonedx+json"))

	s.mcpServer.AddResourceTemplate(&mcpsdk.ResourceTemplate{
		URITemplate: "qaudit://scans/{scan_id}/sarif",
		Name:        "Scan SARIF 2.1.0",
		Description: "Retrieves the OASIS SARIF 2.1.0 report for a completed scan_id.",
		MIMEType:    "application/sarif+json",
	}, s.handleReadScanArtifact("sarif", "application/sarif+json"))

	s.mcpServer.AddResourceTemplate(&mcpsdk.ResourceTemplate{
		URITemplate: "qaudit://scans/{scan_id}/findings",
		Name:        "Scan Findings JSON",
		Description: "Retrieves full structured findings and transcript metadata for a completed scan_id.",
		MIMEType:    "application/json",
	}, s.handleReadScanArtifact("findings", "application/json"))

	s.mcpServer.AddResourceTemplate(&mcpsdk.ResourceTemplate{
		URITemplate: "qaudit://policies/{profile_id}",
		Name:        "Policy Profile Metadata",
		Description: "Describes a built-in Five Eyes / WebPKI / PQC compliance policy profile.",
		MIMEType:    "application/json",
	}, s.handleReadPolicyProfile)

	// Prompts
	s.mcpServer.AddPrompt(&mcpsdk.Prompt{
		Name:        "five_eyes_pqc_readiness_audit",
		Title:       "Five Eyes PQC Readiness Audit",
		Description: "Guided PQC migration audit across NIST IR 8547, NSA CNSA 2.0, ASD ISM, UK NCSC, CCCS ITSM.40.001, and NZISM.",
		Arguments: []*mcpsdk.PromptArgument{
			{Name: "targets", Description: "Comma-separated host[:port] or CIDR targets", Required: true},
		},
	}, func(_ context.Context, req *mcpsdk.GetPromptRequest) (*mcpsdk.GetPromptResult, error) {
		targets := req.Params.Arguments["targets"]
		return &mcpsdk.GetPromptResult{
			Description: "Execute Five Eyes PQC readiness assessment using qaudit tools",
			Messages: []*mcpsdk.PromptMessage{
				{
					Role: "user",
					Content: &mcpsdk.TextContent{
						Text: fmt.Sprintf("Audit these targets against all Five Eyes PQC profiles (nist-ir-8547, nsa-cnsa-2.0, asd-ism-2030, uk-ncsc-2035, canada-itsm-40-001, nzism-pqc): %s. Use qaudit_scan_target or qaudit_sweep_estate, summarize 2026/2030/2031/2035 compliance gaps, and retrieve the CycloneDX CBOM resource.", targets),
					},
				},
			},
		}, nil
	})

	s.mcpServer.AddPrompt(&mcpsdk.Prompt{
		Name:        "bod_26_04_kev_triage",
		Title:       "CISA BOD 26-04 / KEV Triage",
		Description: "Triage discovered cryptographic & network vulnerabilities by KEV dueDate, EPSS percentile, and VEX confidence tier.",
		Arguments: []*mcpsdk.PromptArgument{
			{Name: "scan_id", Description: "Completed scan_id or target", Required: true},
		},
	}, func(_ context.Context, req *mcpsdk.GetPromptRequest) (*mcpsdk.GetPromptResult, error) {
		scanID := req.Params.Arguments["scan_id"]
		return &mcpsdk.GetPromptResult{
			Description: "Prioritize CISA KEV and BOD 26-04 findings by SLA urgency",
			Messages: []*mcpsdk.PromptMessage{
				{
					Role: "user",
					Content: &mcpsdk.TextContent{
						Text: fmt.Sprintf("Inspect scan %s using qaudit_db_status and qaudit://scans/%s/findings. Separate TIER_1_WIRE_CONFIRMED from TIER_3_VERSION_ONLY findings, preserve any EPSS attribution notice, and rank remediation by CISA KEV dueDate.", scanID, scanID),
					},
				},
			},
		}, nil
	})

	s.mcpServer.AddPrompt(&mcpsdk.Prompt{
		Name:        "webpki_2027_migration_check",
		Title:       "WebPKI 2026–2029 Certificate Lifecycle Check",
		Description: "Check CA/B Forum SC-081v3 200d->100d->47d validity cliffs, Chrome v1.8 clientAuth EKU prohibition, and ACME ARI (RFC 9773).",
		Arguments: []*mcpsdk.PromptArgument{
			{Name: "targets", Description: "WebPKI TLS endpoints to verify", Required: true},
		},
	}, func(_ context.Context, req *mcpsdk.GetPromptRequest) (*mcpsdk.GetPromptResult, error) {
		targets := req.Params.Arguments["targets"]
		return &mcpsdk.GetPromptResult{
			Description: "Assess WebPKI 47-day automation and EKU readiness",
			Messages: []*mcpsdk.PromptMessage{
				{
					Role: "user",
					Content: &mcpsdk.TextContent{
						Text: fmt.Sprintf("Evaluate WebPKI readiness for %s using policies cabf-2026 and chrome-164. Flag any id-kp-clientAuth EKU on TLS leaves (deadline 2027-03-15), 200d/100d/47d validity cliffs, missing ACME CAA accounturi, or ARI renewal alerts via qaudit_check_ari.", targets),
					},
				},
			},
		}, nil
	})

	s.mcpServer.AddPrompt(&mcpsdk.Prompt{
		Name:        "policy_generator",
		Title:       "Natural-Language Policy Generator",
		Description: "Convert plain-English compliance, PQC, WebPKI, or remediation SLA requirements into validated qaudit --policy profiles and CLI/API scan commands.",
		Arguments: []*mcpsdk.PromptArgument{
			{Name: "requirements", Description: "Plain-English compliance, PQC, WebPKI, or CI/SLA requirements", Required: true},
			{Name: "target_environment", Description: "Optional target environment or jurisdiction context", Required: false},
		},
	}, func(_ context.Context, req *mcpsdk.GetPromptRequest) (*mcpsdk.GetPromptResult, error) {
		requirements := req.Params.Arguments["requirements"]
		targetEnv := req.Params.Arguments["target_environment"]
		envClause := ""
		if strings.TrimSpace(targetEnv) != "" {
			envClause = fmt.Sprintf(" Target environment: %s.", targetEnv)
		}
		return &mcpsdk.GetPromptResult{
			Description: "Generate validated qaudit policy profiles and scan command from natural-language requirements",
			Messages: []*mcpsdk.PromptMessage{
				{
					Role: "user",
					Content: &mcpsdk.TextContent{
						Text: fmt.Sprintf("Translate these requirements into a validated qaudit policy configuration: %s.%s First invoke qaudit_generate_policy, then inspect each matching qaudit://policies/{profile_id} resource to verify profile metadata, and return the final --policy string and copy-pasteable qaudit scan command.", requirements, envClause),
					},
				},
			},
		}, nil
	})
}

func (s *Server) handleReadScanArtifact(kind, mime string) mcpsdk.ResourceHandler {
	return func(_ context.Context, req *mcpsdk.ReadResourceRequest) (*mcpsdk.ReadResourceResult, error) {
		uri := req.Params.URI
		scanID := extractScanIDFromURI(uri, kind)
		if scanID == "" {
			return nil, mcpsdk.ResourceNotFoundError(uri)
		}
		data, ok := s.artifacts.Get(scanID, kind)
		if !ok {
			return nil, mcpsdk.ResourceNotFoundError(uri)
		}
		return &mcpsdk.ReadResourceResult{
			Contents: []*mcpsdk.ResourceContents{
				{
					URI:      uri,
					MIMEType: mime,
					Text:     string(data),
				},
			},
		}, nil
	}
}

func (s *Server) handleReadPolicyProfile(_ context.Context, req *mcpsdk.ReadResourceRequest) (*mcpsdk.ReadResourceResult, error) {
	uri := req.Params.URI
	const prefix = "qaudit://policies/"
	if !strings.HasPrefix(uri, prefix) {
		return nil, mcpsdk.ResourceNotFoundError(uri)
	}
	prof := strings.TrimPrefix(uri, prefix)
	found := false
	for _, p := range policy.DefaultPolicies {
		if p == prof {
			found = true
			break
		}
	}
	if !found {
		return nil, mcpsdk.ResourceNotFoundError(uri)
	}
	body, _ := json.MarshalIndent(map[string]any{
		"profile_id":         prof,
		"available_profiles": policy.DefaultPolicies,
		"source":             "qaudit built-in policy engine",
	}, "", "  ")
	return &mcpsdk.ReadResourceResult{
		Contents: []*mcpsdk.ResourceContents{
			{
				URI:      uri,
				MIMEType: "application/json",
				Text:     string(body),
			},
		},
	}, nil
}

func extractScanIDFromURI(uri, expectedKind string) string {
	const prefix = "qaudit://scans/"
	if !strings.HasPrefix(uri, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(uri, prefix)
	suffix := "/" + expectedKind
	if !strings.HasSuffix(rest, suffix) {
		return ""
	}
	id := strings.TrimSuffix(rest, suffix)
	if id == "" || strings.Contains(id, "/") {
		return ""
	}
	return id
}
