package mcp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/intel"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
	"github.com/gofastercloud/qaudit/pkg/policy"
	vulnengine "github.com/gofastercloud/qaudit/pkg/vuln/engine"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func boolPtr(v bool) *bool { return &v }

// ScanTargetInput defines parameters for qaudit_scan_target.
type ScanTargetInput struct {
	Target            string   `json:"target" jsonschema:"Target IP, host[:port], URL scheme (tls://, https://, ssh://, quic://, mssql://, mongodb://, ovpn://), etc."`
	Port              uint16   `json:"port,omitempty" jsonschema:"Optional port override (defaults by scheme or 443)"`
	Policies          []string `json:"policies,omitempty" jsonschema:"Compliance policies to evaluate (default: cabf-2026, chrome-164, nist-ir-8547; supports 'auto' or 'auto,<jurisdiction>' such as 'auto,asd-ism-2030')"`
	Offline           bool     `json:"offline,omitempty" jsonschema:"Disable live DNS/fallback queries during scan"`
	Gentle            bool     `json:"gentle,omitempty" jsonschema:"Cap per-IP concurrency to GentleMaxConnsPerIP (2)"`
	Discover          bool     `json:"discover,omitempty" jsonschema:"Opt in to lightweight service discovery across a curated port list (excludes UDP/51820 WireGuard)"`
	DiscoverTimeoutMs int      `json:"discover_timeout_ms,omitempty" jsonschema:"Optional per-probe timeout in milliseconds when discover=true (default: 750)"`
}

// SanitizedBanner captures MCP06-sanitized wire metadata extracted from transcripts.
type SanitizedBanner struct {
	LeafSubject string   `json:"leaf_subject,omitempty"`
	LeafIssuer  string   `json:"leaf_issuer,omitempty"`
	LeafSANs    []string `json:"leaf_sans,omitempty"`
	SSHBanner   string   `json:"ssh_banner,omitempty"`
}

// AdditionalScanResult represents a secondary discovered service result on the same host.
type AdditionalScanResult struct {
	ScanID            string                 `json:"scan_id"`
	Target            model.Target           `json:"target"`
	Service           *model.DetectedService `json:"service,omitempty"`
	EvaluatedPolicies []string               `json:"evaluated_policies,omitempty"`
	Summary           model.ScanSummary      `json:"summary"`
	Findings          []model.Finding        `json:"findings,omitempty"`
	Vulnerabilities   []model.VulnFinding    `json:"vulnerabilities,omitempty"`
	SanitizedWire     SanitizedBanner        `json:"sanitized_wire,omitempty"`
	VulnDBWarning     string                 `json:"vuln_db_warning,omitempty"`
	IPInfoNotice      string                 `json:"ipinfo_notice,omitempty"`
	EPSSNotice        string                 `json:"epss_notice,omitempty"`
	ResourceLinks     []ResourceRef          `json:"resource_links,omitempty"`
}

// ScanTargetOutput returns concise structured findings + sanitized wire banners + ResourceLinks.
type ScanTargetOutput struct {
	ScanID            string                 `json:"scan_id"`
	Target            model.Target           `json:"target"`
	Service           *model.DetectedService `json:"service,omitempty"`
	EvaluatedPolicies []string               `json:"evaluated_policies,omitempty"`
	Summary           model.ScanSummary      `json:"summary"`
	Findings          []model.Finding        `json:"findings,omitempty"`
	Vulnerabilities   []model.VulnFinding    `json:"vulnerabilities,omitempty"`
	SanitizedWire     SanitizedBanner        `json:"sanitized_wire,omitempty"`
	VulnDBWarning     string                 `json:"vuln_db_warning,omitempty"`
	IPInfoNotice      string                 `json:"ipinfo_notice,omitempty"`
	EPSSNotice        string                 `json:"epss_notice,omitempty"`
	ResourceLinks     []ResourceRef          `json:"resource_links,omitempty"`
	AdditionalResults []AdditionalScanResult `json:"additional_results,omitempty"`
}

// SweepEstateInput launches an asynchronous multi-target sweep under io.modelcontextprotocol/tasks.
type SweepEstateInput struct {
	Targets      []string `json:"targets" jsonschema:"List of CIDRs, hostnames, or host:port targets"`
	Ports        []uint16 `json:"ports,omitempty" jsonschema:"Default ports if omitted per target (default: 443)"`
	Policies     []string `json:"policies,omitempty" jsonschema:"Policy profiles to evaluate"`
	Gentle       bool     `json:"gentle,omitempty" jsonschema:"Enable gentle per-IP throttling"`
	Approved     bool     `json:"approved,omitempty" jsonschema:"Set true together with requestState from tasks/update for >64 host sweeps"`
	RequestState string   `json:"requestState,omitempty" jsonschema:"HMAC-signed state token confirming >64 host sweeps"`
}

// SweepEstateOutput represents the io.modelcontextprotocol/tasks handle returned by qaudit_sweep_estate.
type SweepEstateOutput struct {
	ResultType     string                `json:"resultType"`
	TaskID         string                `json:"taskId"`
	Status         TaskStatus            `json:"status"`
	TTLMs          int64                 `json:"ttlMs"`
	PollIntervalMs int64                 `json:"pollIntervalMs"`
	TotalTargets   int                   `json:"totalTargets"`
	RequestState   string                `json:"requestState,omitempty"`
	PromptMessage  string        `json:"promptMessage,omitempty"`
	ResourceLinks  []ResourceRef `json:"resource_links,omitempty"`
}

// CTDiscoverInput defines parameters for passive Certificate Transparency lookup.
type CTDiscoverInput struct {
	Domain         string `json:"domain" jsonschema:"Root domain to query in CT sources"`
	Source         string `json:"source,omitempty" jsonschema:"CT source: certspotter or crtsh (default certspotter)"`
	BaseURL        string `json:"base_url,omitempty" jsonschema:"Optional CT endpoint override"`
	ExpectedIssuer string `json:"expected_issuer,omitempty" jsonschema:"Expected issuer CN for shadow-CA detection"`
}

// CTDiscoverOutput returns discovered CT subdomains with sanitized subjects/SANs.
type CTDiscoverOutput struct {
	Domain  string                   `json:"domain"`
	Count   int                      `json:"count"`
	Domains []model.DiscoveredDomain `json:"domains"`
}

// EnrichIPInput defines parameters for offline ASN/cloud/geo enrichment.
type EnrichIPInput struct {
	IP string `json:"ip" jsonschema:"IPv4 or IPv6 address to look up"`
}

// EnrichIPOutput returns BART cloud trie + MMDB metadata + required IPinfo attribution when present.
type EnrichIPOutput struct {
	IP           string               `json:"ip"`
	CloudMatched bool                 `json:"cloud_matched"`
	Network      model.NetworkContext `json:"network"`
	IPInfoNotice string               `json:"ipinfo_notice,omitempty"`
}

// CheckARIInput checks ACME Renewal Information (RFC 9773).
type CheckARIInput struct {
	RenewalInfoBase string `json:"renewal_info_base" jsonschema:"ACME directory renewalInfo base URL (HTTPS)"`
	CertPEM         string `json:"cert_pem,omitempty" jsonschema:"PEM or base64 DER leaf certificate to derive CertID"`
	CertID          string `json:"cert_id,omitempty" jsonschema:"Pre-computed RFC 9773 CertID (base64url(AKI).base64url(serial))"`
}

// CheckARIOutput returns the ACME suggested renewal window and revocation warning.
type CheckARIOutput struct {
	CertID      string           `json:"cert_id"`
	ARIResponse pki.ARIResponse  `json:"ari_response"`
}

// DiffCBOMInput diffs two CycloneDX CBOM documents stored in memory or provided inline.
type DiffCBOMInput struct {
	BaselineScanID string  `json:"baseline_scan_id,omitempty" jsonschema:"Previously stored baseline scan_id"`
	CurrentScanID  string  `json:"current_scan_id,omitempty" jsonschema:"Previously stored current scan_id"`
	BaselineJSON   string  `json:"baseline_json,omitempty" jsonschema:"Inline CycloneDX baseline JSON"`
	CurrentJSON    string  `json:"current_json,omitempty" jsonschema:"Inline CycloneDX current JSON"`
	ShelfLifeYears float64 `json:"shelf_life_years,omitempty" jsonschema:"HNDL shelf life horizon in years (default 10)"`
}

// DiffCBOMOutput wraps governance.CBOMDiffReport.
type DiffCBOMOutput struct {
	Report *governance.CBOMDiffReport `json:"report"`
}

// ExplainRuleInput queries built-in normative references for a finding rule_id or CVE.
type ExplainRuleInput struct {
	RuleID string `json:"rule_id" jsonschema:"Rule ID (e.g. WEBPKI_2027_CLIENT_AUTH_EKU, CNSA_2_0_KEY_NONCONFORMANCE, TERRAPIN_VULN_CVE_2023_48795)"`
}

// ExplainRuleOutput returns authoritative compliance clause and remediation guidance.
type ExplainRuleOutput struct {
	RuleID      string   `json:"rule_id"`
	Standard    string   `json:"standard"`
	Clause      string   `json:"clause"`
	Severity    string   `json:"severity"`
	SunsetDate  string   `json:"sunset_date,omitempty"`
	Rationale   string   `json:"rationale"`
	Remediation string   `json:"remediation"`
	Policies    []string `json:"policies,omitempty"`
}

// DBStatusOutput summarizes loaded local intelligence and vulnerability database state.
type DBStatusOutput struct {
	VulnDBLoaded  bool           `json:"vulndb_loaded"`
	VulnDBHeader  model.DBHeader `json:"vulndb_header,omitempty"`
	VulnDBWarning string         `json:"vulndb_warning,omitempty"`
	CloudTrieOK   bool           `json:"cloud_trie_loaded"`
	GeoReaderOK   bool           `json:"geo_reader_loaded"`
	IPInfoNotice  string         `json:"ipinfo_notice,omitempty"`
	EPSSNotice    string         `json:"epss_notice,omitempty"`
	Policies      []string       `json:"available_policies"`
}

func (s *Server) registerTools() {
	// 1. qaudit_scan_target
	mcpsdk.AddTool(s.mcpServer, &mcpsdk.Tool{
		Name:        "qaudit_scan_target",
		Description: "Run non-exploitative single-target cryptographic and compliance audit (TLS/QUIC/DTLS/SSH/IKEv2/STARTTLS). Terminates immediately post-handshake.",
		Annotations: &mcpsdk.ToolAnnotations{
			Title:           "Scan Cryptographic Target",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(true),
		},
	}, s.handleScanTarget)

	// 2. qaudit_sweep_estate
	mcpsdk.AddTool(s.mcpServer, &mcpsdk.Tool{
		Name:        "qaudit_sweep_estate",
		Description: "Launch an asynchronous multi-target cryptographic discovery sweep using io.modelcontextprotocol/tasks. Sweeps >64 targets pause in input_required until confirmed via tasks/update.",
		Annotations: &mcpsdk.ToolAnnotations{
			Title:           "Sweep Cryptographic Estate",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(true),
		},
	}, s.handleSweepEstate)

	// 3. qaudit_ct_discover
	mcpsdk.AddTool(s.mcpServer, &mcpsdk.Tool{
		Name:        "qaudit_ct_discover",
		Description: "Discover subdomains and issuing CAs passively via Certificate Transparency logs without scanning hosts.",
		Annotations: &mcpsdk.ToolAnnotations{
			Title:           "Certificate Transparency Discovery",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(true),
		},
	}, s.handleCTDiscover)

	// 4. qaudit_enrich_ip
	mcpsdk.AddTool(s.mcpServer, &mcpsdk.Tool{
		Name:        "qaudit_enrich_ip",
		Description: "Enrich a single IP with local cloud/CDN/WAF BART trie and ASN/country MMDB intelligence without touching external hosts.",
		Annotations: &mcpsdk.ToolAnnotations{
			Title:           "Enrich IP Intelligence",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleEnrichIP)

	// 5. qaudit_check_ari
	mcpsdk.AddTool(s.mcpServer, &mcpsdk.Tool{
		Name:        "qaudit_check_ari",
		Description: "Query ACME Renewal Information (RFC 9773) for an X.509 certificate or precomputed CertID.",
		Annotations: &mcpsdk.ToolAnnotations{
			Title:           "Check ACME Renewal Info (RFC 9773)",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(true),
		},
	}, s.handleCheckARI)

	// 6. qaudit_diff_cbom
	mcpsdk.AddTool(s.mcpServer, &mcpsdk.Tool{
		Name:        "qaudit_diff_cbom",
		Description: "Diff two CycloneDX 1.6/1.7 CBOM documents for HNDL urgency shifts, certificate expirations, and PQC regressions.",
		Annotations: &mcpsdk.ToolAnnotations{
			Title:           "Diff CBOM Baseline",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleDiffCBOM)

	// 7. qaudit_explain_rule
	mcpsdk.AddTool(s.mcpServer, &mcpsdk.Tool{
		Name:        "qaudit_explain_rule",
		Description: "Explain any qaudit compliance rule or PQC mandate with exact regulatory clause, sunset date, and remediation guidance.",
		Annotations: &mcpsdk.ToolAnnotations{
			Title:           "Explain Compliance Rule",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleExplainRule)

	// 8. qaudit_db_status
	mcpsdk.AddTool(s.mcpServer, &mcpsdk.Tool{
		Name:        "qaudit_db_status",
		Description: "Inspect local vulndb.qdb manifest, GeoIP/CloudTrie status, and supported compliance profiles.",
		Annotations: &mcpsdk.ToolAnnotations{
			Title:           "Database & Engine Status",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleDBStatus)

	// 9. qaudit_generate_policy
	mcpsdk.AddTool(s.mcpServer, &mcpsdk.Tool{
		Name:        "qaudit_generate_policy",
		Description: "Translate natural-language compliance, PQC, WebPKI, or remediation SLA requirements into validated qaudit --policy profiles, CLI flags, and normative rationale.",
		Annotations: &mcpsdk.ToolAnnotations{
			Title:           "Generate Compliance Policy",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleGeneratePolicy)
}

func (s *Server) handleScanTarget(ctx context.Context, _ *mcpsdk.CallToolRequest, in ScanTargetInput) (*mcpsdk.CallToolResult, ScanTargetOutput, error) {
	if strings.TrimSpace(in.Target) == "" {
		return nil, ScanTargetOutput{}, errors.New("target is required")
	}

	var defaultPorts []uint16
	if in.Port != 0 {
		defaultPorts = []uint16{in.Port}
	}
	targets, err := engine.ExpandTargets(ctx, []string{strings.TrimSpace(in.Target)}, defaultPorts, s.dnsResolver)
	if err != nil {
		return nil, ScanTargetOutput{}, err
	}
	if len(targets) == 0 {
		return nil, ScanTargetOutput{}, fmt.Errorf("no scannable endpoints expanded from %q", in.Target)
	}
	tgt := targets[0]
	if in.Port != 0 {
		tgt.Port = in.Port
	}

	// SSRF post-DNS validation & IP pinning (no DNS rebinding).
	hostOrIP := tgt.FQDN
	if hostOrIP == "" {
		hostOrIP = tgt.IP
	}
	pinnedIP, err := s.scope.ResolveAndPin(ctx, hostOrIP)
	if err != nil {
		return nil, ScanTargetOutput{}, err
	}
	tgt.IP = pinnedIP.String()

	policies := in.Policies
	var targetsToScan []model.Target
	if in.Discover {
		if len(policies) == 0 {
			policies = []string{"auto"}
		}
		discTimeout := engine.DefaultDiscoverTimeout
		if in.DiscoverTimeoutMs > 0 {
			discTimeout = time.Duration(in.DiscoverTimeoutMs) * time.Millisecond
		}
		discovered, derr := engine.DiscoverServices(ctx, nil, hostOrIP, engine.DiscoverOptions{
			Timeout:  discTimeout,
			Gentle:   in.Gentle,
			PinnedIP: pinnedIP.String(),
		})
		if derr != nil {
			return nil, ScanTargetOutput{}, derr
		}
		if len(discovered) == 0 {
			return nil, ScanTargetOutput{}, fmt.Errorf("no services discovered on %s", hostOrIP)
		}
		targetsToScan = discovered
	} else {
		targetsToScan = []model.Target{tgt}
	}

	sc, err := s.getScanner(policies, in.Offline, in.Gentle)
	if err != nil {
		return nil, ScanTargetOutput{}, err
	}

	var out ScanTargetOutput
	var allLinks []ResourceRef
	var summaryParts []string
	for idx, scanTgt := range targetsToScan {
		res := sc.ScanTarget(ctx, scanTgt)
		itemOut, links, berr := s.buildScanTargetOutput(res)
		if berr != nil {
			return nil, ScanTargetOutput{}, berr
		}
		allLinks = append(allLinks, links...)
		summaryParts = append(summaryParts, fmt.Sprintf(
			"Scan %s completed for %s:%d (%s): %d findings (max severity %s), %d vulnerabilities in %d ms.",
			res.ScanID, scanTgt.IP, scanTgt.Port, scanTgt.Transport, res.Summary.TotalFindings, res.Summary.MaxSeverity, len(res.Vulnerabilities), res.Summary.DurationMs,
		))
		if idx == 0 {
			out = itemOut
		} else {
			out.AdditionalResults = append(out.AdditionalResults, AdditionalScanResult{
				ScanID:            itemOut.ScanID,
				Target:            itemOut.Target,
				Service:           itemOut.Service,
				EvaluatedPolicies: itemOut.EvaluatedPolicies,
				Summary:           itemOut.Summary,
				Findings:          itemOut.Findings,
				Vulnerabilities:   itemOut.Vulnerabilities,
				SanitizedWire:     itemOut.SanitizedWire,
				VulnDBWarning:     itemOut.VulnDBWarning,
				IPInfoNotice:      itemOut.IPInfoNotice,
				EPSSNotice:        itemOut.EPSSNotice,
				ResourceLinks:     itemOut.ResourceLinks,
			})
		}
	}

	content := make([]mcpsdk.Content, 0, 1+len(allLinks))
	content = append(content, &mcpsdk.TextContent{Text: strings.Join(summaryParts, "\n")})
	for i := range allLinks {
		l := allLinks[i]
		content = append(content, &mcpsdk.ResourceLink{
			URI:         l.URI,
			Name:        l.Name,
			Title:       l.Title,
			Description: l.Description,
			MIMEType:    l.MIMEType,
		})
	}
	return &mcpsdk.CallToolResult{Content: content}, out, nil
}

func (s *Server) buildScanTargetOutput(res model.ScanResult) (ScanTargetOutput, []ResourceRef, error) {
	links, err := s.storeScanArtifacts(res)
	if err != nil {
		return ScanTargetOutput{}, nil, err
	}
	san := sanitizeTranscriptWireData(&res.Transcript)
	sanFindings := sanitizeFindings(res.Findings)

	var ipNotice, epssNotice string
	if res.Network.IPInfoLoaded {
		ipNotice = model.IPInfoAttribution
	}
	if hasEPSS(res.Vulnerabilities) {
		epssNotice = vulnengine.FIRSTEPSSAttribution
	}

	return ScanTargetOutput{
		ScanID:            res.ScanID,
		Target:            res.Target,
		Service:           res.Service,
		EvaluatedPolicies: res.EvaluatedPolicies,
		Summary:           res.Summary,
		Findings:          sanFindings,
		Vulnerabilities:   res.Vulnerabilities,
		SanitizedWire:     san,
		VulnDBWarning:     res.VulnDBWarning,
		IPInfoNotice:      ipNotice,
		EPSSNotice:        epssNotice,
		ResourceLinks:     links,
	}, links, nil
}

func (s *Server) handleSweepEstate(ctx context.Context, _ *mcpsdk.CallToolRequest, in SweepEstateInput) (*mcpsdk.CallToolResult, SweepEstateOutput, error) {
	if len(in.Targets) == 0 {
		return nil, SweepEstateOutput{}, errors.New("targets must contain at least one entry")
	}

	callerSub := callerSubFromContext(ctx)
	ports := in.Ports
	if len(ports) == 0 {
		ports = []uint16{443}
	}

	// ExpandTargets expands CIDRs locally without DNS I/O on IP CIDRs; resolve/pin non-IP hosts cleanly before scanning.
	expanded, err := engine.ExpandTargets(ctx, in.Targets, ports, s.dnsResolver)
	if err != nil {
		return nil, SweepEstateOutput{}, err
	}
	if len(expanded) == 0 {
		return nil, SweepEstateOutput{}, errors.New("target expansion yielded zero targets")
	}

	// SSRF gate every target before queueing.
	pinned := make([]model.Target, 0, len(expanded))
	for _, tgt := range expanded {
		hostOrIP := tgt.FQDN
		if hostOrIP == "" {
			hostOrIP = tgt.IP
		}
		addr, err := s.scope.ResolveAndPin(ctx, hostOrIP)
		if err != nil {
			return nil, SweepEstateOutput{}, err
		}
		tgt.IP = addr.String()
		pinned = append(pinned, tgt)
	}

	rawTargets := make([]string, len(pinned))
	for i, t := range pinned {
		rawTargets[i] = fmt.Sprintf("%s:%d", t.IP, t.Port)
	}

	// Non-blocking input_required approval pause when > 64 targets.
	if len(pinned) > DefaultSweepApprovalThreshold && !in.Approved {
		rec := s.tasks.CreateInputRequiredTask(callerSub, rawTargets, SweepRequestMeta{
			Ports:    ports,
			Policies: in.Policies,
			Gentle:   in.Gentle,
		}, 15*time.Minute)
		out := SweepEstateOutput{
			ResultType:     "task",
			TaskID:         rec.TaskID,
			Status:         rec.Status,
			TTLMs:          rec.TTLMs,
			PollIntervalMs: rec.PollIntervalMs,
			TotalTargets:   rec.TotalTargets,
			RequestState:   rec.RequestState,
			PromptMessage:  rec.PromptMessage,
		}
		return &mcpsdk.CallToolResult{
			Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: rec.PromptMessage}},
		}, out, nil
	}

	bgCtx, cancel := context.WithCancel(context.Background())
	rec := s.tasks.CreateWorkingTask(callerSub, len(pinned), 15*time.Minute, cancel)
	s.launchSweepWorker(bgCtx, rec.TaskID, pinned, in.Policies, in.Gentle)

	out := SweepEstateOutput{
		ResultType:     "task",
		TaskID:         rec.TaskID,
		Status:         rec.Status,
		TTLMs:          rec.TTLMs,
		PollIntervalMs: rec.PollIntervalMs,
		TotalTargets:   rec.TotalTargets,
	}
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: fmt.Sprintf("Started async sweep task %s for %d targets.", rec.TaskID, rec.TotalTargets)}},
	}, out, nil
}

func (s *Server) launchSweepWorker(ctx context.Context, taskID string, targets []model.Target, policies []string, gentle bool) {
	go func() {
		sc, err := s.getScanner(policies, false, gentle)
		if err != nil {
			s.tasks.Fail(taskID, err)
			return
		}
		totalFindings := 0
		results := make([]model.ScanResult, 0, len(targets))
		for i, tgt := range targets {
			select {
			case <-ctx.Done():
				s.tasks.Fail(taskID, ctx.Err())
				return
			default:
			}
			res := sc.ScanTarget(ctx, tgt)
			results = append(results, res)
			totalFindings += len(res.Findings)
			s.tasks.UpdateProgress(taskID, i+1, totalFindings)
		}
		aggregateID := "sweep-" + taskID[:12]
		links, err := s.storeBatchArtifacts(aggregateID, results...)
		if err != nil {
			s.tasks.Fail(taskID, err)
			return
		}
		s.tasks.Complete(taskID, totalFindings, map[string]any{
			"scan_id":        aggregateID,
			"total_targets":  len(results),
			"total_findings": totalFindings,
		}, links)
	}()
}

func (s *Server) handleCTDiscover(ctx context.Context, _ *mcpsdk.CallToolRequest, in CTDiscoverInput) (*mcpsdk.CallToolResult, CTDiscoverOutput, error) {
	domain := strings.TrimSpace(in.Domain)
	if domain == "" {
		return nil, CTDiscoverOutput{}, errors.New("domain is required")
	}
	if !s.scope.IsAllowedDomain(domain) {
		return nil, CTDiscoverOutput{}, fmt.Errorf("%w: domain %q denied by allowlist", ErrSSRFBlocked, domain)
	}

	httpClient := s.scope.GuardedHTTPClient(8 * time.Second)
	disc := intel.NewCTDiscoverer(httpClient)
	opts := intel.CTReviewOptions{
		Domain:             domain,
		CertSpotterBaseURL: in.BaseURL,
	}
	if strings.TrimSpace(in.ExpectedIssuer) != "" {
		opts.ExpectedIssuerSPKIs = []string{strings.TrimSpace(in.ExpectedIssuer)}
	}
	if strings.EqualFold(in.Source, "crtsh") {
		opts.CRTShDSN = in.BaseURL
	}
	domains, err := disc.Discover(ctx, opts)
	if err != nil {
		return nil, CTDiscoverOutput{}, err
	}
	for i := range domains {
		domains[i].IssuerCN = SanitizeUntrustedWireString(domains[i].IssuerCN, 128)
		for j := range domains[i].SANs {
			domains[i].SANs[j] = SanitizeUntrustedWireString(domains[i].SANs[j], 128)
		}
	}
	out := CTDiscoverOutput{
		Domain:  domain,
		Count:   len(domains),
		Domains: domains,
	}
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: fmt.Sprintf("CT discovery for %s found %d domain records.", domain, len(domains))}},
	}, out, nil
}

func (s *Server) handleEnrichIP(_ context.Context, _ *mcpsdk.CallToolRequest, in EnrichIPInput) (*mcpsdk.CallToolResult, EnrichIPOutput, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(in.IP))
	if err != nil || !addr.IsValid() {
		return nil, EnrichIPOutput{}, fmt.Errorf("invalid IP address %q", in.IP)
	}
	addr = addr.Unmap()

	var nc model.NetworkContext
	cloudMatched := false
	if s.cloudTrie != nil {
		if info, ok := s.cloudTrie.Lookup(addr); ok {
			cloudMatched = true
			nc.Vendor = info.Vendor
			nc.Category = info.Category
			nc.Service = info.Service
			nc.Region = info.Region
			nc.IsAnycast = info.IsAnycast
			nc.Source = "cloud-trie"
		}
	}
	if s.geoReader != nil {
		_, _ = s.geoReader.Lookup(addr, &nc)
	}
	var ipNotice string
	if nc.IPInfoLoaded {
		ipNotice = model.IPInfoAttribution
	}
	out := EnrichIPOutput{
		IP:           addr.String(),
		CloudMatched: cloudMatched,
		Network:      nc,
		IPInfoNotice: ipNotice,
	}
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: fmt.Sprintf("IP %s enriched (vendor=%s, asn=%d, country=%s).", addr, nc.Vendor, nc.ASN, nc.CountryCode)}},
	}, out, nil
}

func (s *Server) handleCheckARI(ctx context.Context, _ *mcpsdk.CallToolRequest, in CheckARIInput) (*mcpsdk.CallToolResult, CheckARIOutput, error) {
	base := strings.TrimSpace(in.RenewalInfoBase)
	if base == "" {
		return nil, CheckARIOutput{}, errors.New("renewal_info_base is required")
	}
	certID := strings.TrimSpace(in.CertID)
	if certID == "" {
		if strings.TrimSpace(in.CertPEM) == "" {
			return nil, CheckARIOutput{}, errors.New("either cert_id or cert_pem must be provided")
		}
		cert, err := parseCertPEMOrBase64(in.CertPEM)
		if err != nil {
			return nil, CheckARIOutput{}, err
		}
		certID, err = pki.BuildARICertIDFromCert(cert)
		if err != nil {
			return nil, CheckARIOutput{}, err
		}
	}

	client := pki.NewARIClient(s.scope.GuardedHTTPClient(8*time.Second), 4)
	resp, err := client.CheckRenewalInfo(ctx, base, certID, time.Now().UTC())
	if err != nil {
		return nil, CheckARIOutput{}, err
	}
	out := CheckARIOutput{CertID: certID, ARIResponse: resp}
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: fmt.Sprintf("ARI status for %s: window [%s, %s], emergency_active=%v", certID, resp.SuggestedWindow.Start.Format(time.RFC3339), resp.SuggestedWindow.End.Format(time.RFC3339), resp.EmergencyActive)}},
	}, out, nil
}

func (s *Server) handleDiffCBOM(_ context.Context, _ *mcpsdk.CallToolRequest, in DiffCBOMInput) (*mcpsdk.CallToolResult, DiffCBOMOutput, error) {
	baseBytes := []byte(in.BaselineJSON)
	currBytes := []byte(in.CurrentJSON)

	if len(baseBytes) == 0 && in.BaselineScanID != "" {
		var ok bool
		baseBytes, ok = s.artifacts.Get(in.BaselineScanID, "cbom")
		if !ok {
			return nil, DiffCBOMOutput{}, fmt.Errorf("baseline scan_id %q CBOM not found", in.BaselineScanID)
		}
	}
	if len(currBytes) == 0 && in.CurrentScanID != "" {
		var ok bool
		currBytes, ok = s.artifacts.Get(in.CurrentScanID, "cbom")
		if !ok {
			return nil, DiffCBOMOutput{}, fmt.Errorf("current scan_id %q CBOM not found", in.CurrentScanID)
		}
	}
	if len(baseBytes) == 0 || len(currBytes) == 0 {
		return nil, DiffCBOMOutput{}, errors.New("both baseline and current CBOM documents or scan IDs are required")
	}

	report, err := governance.DiffCBOMs(baseBytes, currBytes, in.ShelfLifeYears)
	if err != nil {
		return nil, DiffCBOMOutput{}, err
	}
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: fmt.Sprintf("CBOM diff: %d regressions, HNDL score=%d, mosca_at_risk=%v.", len(report.Regressions), report.HNDLPriorityScore, report.MoscaAtRisk)}},
	}, DiffCBOMOutput{Report: report}, nil
}

func (s *Server) handleExplainRule(_ context.Context, _ *mcpsdk.CallToolRequest, in ExplainRuleInput) (*mcpsdk.CallToolResult, ExplainRuleOutput, error) {
	id := strings.ToUpper(strings.TrimSpace(in.RuleID))
	if id == "" {
		return nil, ExplainRuleOutput{}, errors.New("rule_id is required")
	}
	exp := lookupRuleExplanation(id)
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: fmt.Sprintf("%s (%s, %s): %s Remediation: %s", exp.RuleID, exp.Standard, exp.Clause, exp.Rationale, exp.Remediation)}},
	}, exp, nil
}

func (s *Server) handleDBStatus(_ context.Context, _ *mcpsdk.CallToolRequest, _ struct{}) (*mcpsdk.CallToolResult, DBStatusOutput, error) {
	var out DBStatusOutput
	out.CloudTrieOK = s.cloudTrie != nil
	out.GeoReaderOK = s.geoReader != nil
	out.Policies = append([]string(nil), policy.DefaultPolicies...)
	if s.vulnMatcher != nil {
		out.VulnDBLoaded = true
		out.VulnDBHeader = s.vulnMatcher.DBMetadata()
		out.VulnDBWarning = s.vulnMatcher.StaleWarning()
		out.EPSSNotice = vulnengine.FIRSTEPSSAttribution
	}
	if s.geoReader != nil {
		out.IPInfoNotice = model.IPInfoAttribution
	}
	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: fmt.Sprintf("DB status: vulndb=%v, cloud_trie=%v, geo_reader=%v, policies=%d", out.VulnDBLoaded, out.CloudTrieOK, out.GeoReaderOK, len(out.Policies))}},
	}, out, nil
}

func (s *Server) storeScanArtifacts(res model.ScanResult) ([]ResourceRef, error) {
	return s.storeBatchArtifacts(res.ScanID, res)
}

func (s *Server) storeBatchArtifacts(scanID string, results ...model.ScanResult) ([]ResourceRef, error) {
	if scanID == "" {
		return nil, errors.New("empty scan ID")
	}
	var cbomBuf bytes.Buffer
	if err := governance.WriteCycloneDX17(&cbomBuf, governance.CBOMOptions{SpecVersion: "1.7"}, results...); err != nil {
		return nil, err
	}
	var sarifBuf bytes.Buffer
	ver := s.cfg.Version
	if ver == "" {
		ver = "2026.12.0-dev"
	}
	if err := model.WriteSARIF(&sarifBuf, ver, results...); err != nil {
		return nil, err
	}
	findingsJSON, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return nil, err
	}

	s.artifacts.Put(scanID, "cbom", cbomBuf.Bytes())
	s.artifacts.Put(scanID, "sarif", sarifBuf.Bytes())
	s.artifacts.Put(scanID, "findings", findingsJSON)

	return []ResourceRef{
		{
			URI:         fmt.Sprintf("qaudit://scans/%s/cbom", scanID),
			Name:        "cbom",
			Title:       "CycloneDX 1.7 CBOM",
			Description: "Machine-readable Cryptographic Bill of Materials",
			MIMEType:    "application/vnd.cyclonedx+json",
		},
		{
			URI:         fmt.Sprintf("qaudit://scans/%s/sarif", scanID),
			Name:        "sarif",
			Title:       "SARIF 2.1.0 Report",
			Description: "Static Analysis Results Interchange Format findings",
			MIMEType:    "application/sarif+json",
		},
		{
			URI:         fmt.Sprintf("qaudit://scans/%s/findings", scanID),
			Name:        "findings",
			Title:       "Full Scan JSON",
			Description: "Complete ScanResult JSON payload",
			MIMEType:    "application/json",
		},
	}, nil
}

func sanitizeTranscriptWireData(tx *model.ProtocolTranscript) SanitizedBanner {
	var out SanitizedBanner
	if tx == nil {
		return out
	}
	if tx.TLS != nil && len(tx.TLS.Certificates) > 0 {
		leaf := tx.TLS.Certificates[0]
		out.LeafSubject = SanitizeUntrustedWireString(leaf.Subject, 256)
		out.LeafIssuer = SanitizeUntrustedWireString(leaf.Issuer, 256)
		for _, san := range leaf.SANs {
			if c := SanitizeUntrustedWireString(san, 128); c != "" {
				out.LeafSANs = append(out.LeafSANs, c)
			}
		}
	}
	if tx.SSH != nil {
		out.SSHBanner = SanitizeUntrustedWireString(tx.SSH.Banner, 256)
	}
	return out
}

func sanitizeFindings(in []model.Finding) []model.Finding {
	if len(in) == 0 {
		return nil
	}
	out := make([]model.Finding, len(in))
	copy(out, in)
	for i := range out {
		if out[i].Evidence != "" {
			out[i].Evidence = SanitizeUntrustedWireString(out[i].Evidence, 256)
		}
	}
	return out
}

func hasEPSS(vulns []model.VulnFinding) bool {
	for _, v := range vulns {
		if v.EPSS != nil && v.EPSS.Score > 0 {
			return true
		}
	}
	return false
}

func parseCertPEMOrBase64(raw string) (*x509.Certificate, error) {
	raw = strings.TrimSpace(raw)
	if block, _ := pem.Decode([]byte(raw)); block != nil {
		return x509.ParseCertificate(block.Bytes)
	}
	der, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate PEM or base64 DER: %w", err)
	}
	return x509.ParseCertificate(der)
}

func lookupRuleExplanation(id string) ExplainRuleOutput {
	catalog := map[string]ExplainRuleOutput{
		"WEBPKI_2027_CLIENT_AUTH_EKU": {
			RuleID:      "WEBPKI_2027_CLIENT_AUTH_EKU",
			Standard:    "Chrome Root Program Policy v1.8",
			Clause:      "Dedicated TLS Server Authentication PKI (effective 2026-06-15 sub-CAs / 2027-03-15 leaves)",
			Severity:    "HIGH",
			SunsetDate:  "2027-03-15",
			Rationale:   "Publicly trusted TLS server leaf certificates must not assert ExtKeyUsage id-kp-clientAuth under Chrome Root Program v1.8 dedicated serverAuth PKI separation.",
			Remediation: "Re-issue leaf certificate from a dedicated serverAuth-only sub-CA asserting only id-kp-serverAuth.",
			Policies:    []string{"chrome-164"},
		},
		"CNSA_2_0_KEY_NONCONFORMANCE": {
			RuleID:      "CNSA_2_0_KEY_NONCONFORMANCE",
			Standard:    "NSA CNSA 2.0 (FAQ v2.2 Oct 2026 / CSA PP-26-4956)",
			Clause:      "NSS PQC Algorithms (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512)",
			Severity:    "HIGH",
			SunsetDate:  "2030-12-31",
			Rationale:   "CNSA 2.0 requires ML-KEM-1024 for key establishment and ML-DSA-87 / LMS / XMSS for signing in National Security Systems.",
			Remediation: "Upgrade key exchange and server/PKI credentials to CNSA 2.0 parameter sets (ML-KEM-1024 / ML-DSA-87).",
			Policies:    []string{"nsa-cnsa-2.0"},
		},
		"ASD_ISM_POST2030_QUANTUM_VULNERABLE": {
			RuleID:      "ASD_ISM_POST2030_QUANTUM_VULNERABLE",
			Standard:    "ASD Information Security Manual (Sep/Dec 2026)",
			Clause:      "ISM-1917, ISM-1991, ISM-1995, ISM-1996",
			Severity:    "HIGH",
			SunsetDate:  "2030-12-31",
			Rationale:   "ASD ISM disallows RSA, DH, ECDH, ECDSA, AES-128/192, SHA-224/256, ML-KEM-768, and ML-DSA-65 after 2030, permitting only ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512.",
			Remediation: "Plan PQC migration by end 2026 (ISM-2073) and deploy AACA-compliant ML-KEM-1024 / ML-DSA-87 before end 2030.",
			Policies:    []string{"asd-ism-2030"},
		},
		"OBSOLETE_DRAFT_KYBER_ONLY": {
			RuleID:      "OBSOLETE_DRAFT_KYBER_ONLY",
			Standard:    "IETF RFC 10024 / NIST FIPS 203",
			Clause:      "X25519MLKEM768 (0x11EC) vs X25519Kyber768Draft00 (0x6399)",
			Severity:    "MEDIUM",
			Rationale:   "Server negotiated draft Kyber (0x6399) but dropped to classical ECDHE on standardized RFC 10024 X25519MLKEM768 (0x11EC).",
			Remediation: "Update TLS stack (OpenSSL 3.5+, BoringSSL, Go 1.24+) to enable standardized 0x11EC.",
			Policies:    []string{"pqc-hygiene", "nist-ir-8547"},
		},
		"MIDDLEBOX_PQC_CLIENTHELLO_DROP": {
			RuleID:      "MIDDLEBOX_PQC_CLIENTHELLO_DROP",
			Standard:    "IETF RFC 10024 / PMTUD Robustness",
			Clause:      "Two-segment PQ ClientHello middlebox blackhole check",
			Severity:    "HIGH",
			Rationale:   "Target answers small classical ClientHello but times out or resets connections on >1400-byte hybrid ML-KEM ClientHello, breaking PQC browsers.",
			Remediation: "Adjust firewall DPI/IDS MTU buffers and inspect TLS 1.3 multi-segment ClientHello handling.",
			Policies:    []string{"pqc-hygiene"},
		},
		"TERRAPIN_VULN_CVE_2023_48795": {
			RuleID:      "TERRAPIN_VULN_CVE_2023_48795",
			Standard:    "CVE-2023-48795 / OpenSSH strict-kex",
			Clause:      "SSH binary packet prefix truncation",
			Severity:    "HIGH",
			Rationale:   "Server supports ChaCha20-Poly1305 or Encrypt-then-MAC CBC without advertising kex-strict-s-v00@openssh.com.",
			Remediation: "Upgrade SSH server or enable strict-kex extension in sshd configuration.",
			Policies:    []string{"pqc-hygiene", "cve"},
		},
	}
	if exp, ok := catalog[id]; ok {
		return exp
	}
	return ExplainRuleOutput{
		RuleID:      id,
		Standard:    "qaudit Built-in Compliance & CVE Engine",
		Clause:      "Look up via CA/B Forum BR, Chrome Root Program, Five Eyes PQC, RFC 10024/10073, or CISA KEV",
		Severity:    "INFO",
		Rationale:   fmt.Sprintf("Rule %s is evaluated dynamically during cryptographic policy or CVE correlation.", id),
		Remediation: "Run qaudit_scan_target against the target endpoint or inspect full policy finding descriptions in SARIF output.",
		Policies:    policy.DefaultPolicies,
	}
}
