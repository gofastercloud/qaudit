package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/cbombridge"
	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/secgraph-contracts/pkg/contracts"
	"github.com/gofastercloud/secgraph-contracts/pkg/validate"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func boolPtr(v bool) *bool { return &v }

// SanitizedBanner captures MCP06-sanitized wire metadata extracted from transcripts.
type SanitizedBanner struct {
	LeafSubject string   `json:"leaf_subject,omitempty"`
	LeafIssuer  string   `json:"leaf_issuer,omitempty"`
	LeafSANs    []string `json:"leaf_sans,omitempty"`
	SSHBanner   string   `json:"ssh_banner,omitempty"`
}

// ScanEndpointInput defines parameters for scan_endpoint.
type ScanEndpointInput struct {
	Target            string `json:"target" jsonschema:"Target IP, host[:port], or URL scheme (tls://, https://, ssh://, quic://, etc.)"`
	Port              uint16 `json:"port,omitempty" jsonschema:"Optional port override (defaults by scheme or 443)"`
	Offline           bool   `json:"offline,omitempty" jsonschema:"Disable live DNS/fallback queries during scan"`
	Gentle            bool   `json:"gentle,omitempty" jsonschema:"Cap per-IP concurrency to GentleMaxConnsPerIP (2)"`
	Discover          bool   `json:"discover,omitempty" jsonschema:"Opt in to lightweight service discovery across a curated port list (excludes UDP/51820 WireGuard)"`
	DiscoverTimeoutMs int    `json:"discover_timeout_ms,omitempty" jsonschema:"Optional per-probe timeout in milliseconds when discover=true (default: 750)"`
}

// ScanEndpointOutput returns structured cryptographic sensor observations, CBOM serial, and CryptoPostureFacts.
type ScanEndpointOutput struct {
	ScanID             string                       `json:"scan_id"`
	Target             model.Target                 `json:"target"`
	Service            *model.DetectedService       `json:"service,omitempty"`
	CBOMSerialNumber   string                       `json:"cbom_serial_number"`
	CryptoPostureFacts contracts.CryptoPostureFacts `json:"crypto_posture_facts"`
	Summary            model.ScanSummary            `json:"summary"`
	Findings           []model.Finding              `json:"findings,omitempty"`
	SanitizedWire      SanitizedBanner              `json:"sanitized_wire,omitempty"`
	ResourceLinks      []ResourceRef                `json:"resource_links,omitempty"`
}

// ScanEntityProfileInput defines parameters for scan_entity_profile.
type ScanEntityProfileInput struct {
	EntityProfileJSON string `json:"entity_profile_json,omitempty" jsonschema:"Inline secgraph EntityProfile JSON payload"`
	ProfilePath       string `json:"profile_path,omitempty" jsonschema:"Path to a secgraph EntityProfile JSON file"`
	Offline           bool   `json:"offline,omitempty" jsonschema:"Disable live DNS/fallback queries during scan"`
	Gentle            bool   `json:"gentle,omitempty" jsonschema:"Cap per-IP concurrency to GentleMaxConnsPerIP (2)"`
}

// ScanEntityProfileOutput returns scan summary, CBOM serial, CryptoPostureFacts, and validated FactBundle.
type ScanEntityProfileOutput struct {
	ScanID             string                       `json:"scan_id"`
	EntityID           string                       `json:"entity_id"`
	ScannedTargets     int                          `json:"scanned_targets"`
	CBOMSerialNumber   string                       `json:"cbom_serial_number"`
	CryptoPostureFacts contracts.CryptoPostureFacts `json:"crypto_posture_facts"`
	FactBundle         contracts.FactBundle         `json:"fact_bundle"`
	ResourceLinks      []ResourceRef                `json:"resource_links,omitempty"`
}

// SummarizeCBOMFactsInput defines parameters for summarize_cbom_facts.
type SummarizeCBOMFactsInput struct {
	CBOMJSON string `json:"cbom_json,omitempty" jsonschema:"CycloneDX 1.7 CBOM JSON string"`
	ScanID   string `json:"scan_id,omitempty" jsonschema:"Completed scan_id in the MCP ArtifactStore"`
}

// SummarizeCBOMFactsOutput returns deterministic secgraph CryptoPostureFacts derived from a CycloneDX 1.7 CBOM.
type SummarizeCBOMFactsOutput struct {
	CryptoPostureFacts contracts.CryptoPostureFacts `json:"crypto_posture_facts"`
}

func (s *Server) registerTools() {
	mcpsdk.AddTool(s.mcpServer, &mcpsdk.Tool{
		Name:        "scan_endpoint",
		Title:       "Scan Endpoint Cryptographic Sensor",
		Description: "Perform a non-authenticating cryptographic wire scan of an endpoint (with SSRF/ScopePolicy validation), emit a CycloneDX 1.7 CBOM, and return CryptoPostureFacts + sanitized wire metadata.",
		Annotations: &mcpsdk.ToolAnnotations{
			Title:           "Scan Endpoint",
			ReadOnlyHint:    true,
			IdempotentHint:  true,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(true),
		},
	}, s.handleScanEndpoint)

	mcpsdk.AddTool(s.mcpServer, &mcpsdk.Tool{
		Name:        "scan_entity_profile",
		Title:       "Scan EntityProfile Footprint",
		Description: "Validate a secgraph EntityProfile, enforce ScopePolicy on all digital_footprint.endpoints, scan them, and return CycloneDX 1.7 CBOM serial, CryptoPostureFacts, and a schema-valid FactBundle.",
		Annotations: &mcpsdk.ToolAnnotations{
			Title:           "Scan EntityProfile",
			ReadOnlyHint:    true,
			IdempotentHint:  true,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(true),
		},
	}, s.handleScanEntityProfile)

	mcpsdk.AddTool(s.mcpServer, &mcpsdk.Tool{
		Name:        "summarize_cbom_facts",
		Title:       "Summarize CBOM CryptoPostureFacts",
		Description: "Deterministically derive secgraph CryptoPostureFacts from a CycloneDX 1.7 CBOM JSON payload or stored scan_id.",
		Annotations: &mcpsdk.ToolAnnotations{
			Title:           "Summarize CBOM Facts",
			ReadOnlyHint:    true,
			IdempotentHint:  true,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleSummarizeCBOMFacts)
}

func (s *Server) handleScanEndpoint(ctx context.Context, _ *mcpsdk.CallToolRequest, in ScanEndpointInput) (*mcpsdk.CallToolResult, ScanEndpointOutput, error) {
	if strings.TrimSpace(in.Target) == "" {
		return nil, ScanEndpointOutput{}, errors.New("target is required")
	}

	var defaultPorts []uint16
	if in.Port != 0 {
		defaultPorts = []uint16{in.Port}
	}
	targets, err := engine.ExpandTargets(ctx, []string{strings.TrimSpace(in.Target)}, defaultPorts, s.dnsResolver)
	if err != nil {
		return nil, ScanEndpointOutput{}, err
	}
	if len(targets) == 0 {
		return nil, ScanEndpointOutput{}, fmt.Errorf("no scannable endpoints expanded from %q", in.Target)
	}
	tgt := targets[0]
	if in.Port != 0 {
		tgt.Port = in.Port
	}

	hostOrIP := tgt.FQDN
	if hostOrIP == "" {
		hostOrIP = tgt.IP
	}
	pinnedIP, err := s.scope.ResolveAndPin(ctx, hostOrIP)
	if err != nil {
		return nil, ScanEndpointOutput{}, err
	}
	tgt.IP = pinnedIP.String()

	var targetsToScan []model.Target
	if in.Discover {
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
			return nil, ScanEndpointOutput{}, derr
		}
		if len(discovered) == 0 {
			return nil, ScanEndpointOutput{}, fmt.Errorf("no services discovered on %s", hostOrIP)
		}
		targetsToScan = discovered
	} else {
		targetsToScan = []model.Target{tgt}
	}

	sc, err := s.getScanner(nil, in.Offline, in.Gentle)
	if err != nil {
		return nil, ScanEndpointOutput{}, err
	}
	defer sc.Close()

	var results []model.ScanResult
	for res := range sc.ScanAll(ctx, targetsToScan) {
		results = append(results, res)
	}
	if len(results) == 0 {
		return nil, ScanEndpointOutput{}, errors.New("scan produced no results")
	}

	primary := results[0]
	bom, links, err := s.storeBatchArtifactsWithBOM(primary.ScanID, results...)
	if err != nil {
		return nil, ScanEndpointOutput{}, err
	}
	facts, err := cbombridge.DeriveCryptoPostureFacts(bom)
	if err != nil {
		return nil, ScanEndpointOutput{}, fmt.Errorf("derive crypto posture facts: %w", err)
	}

	out := ScanEndpointOutput{
		ScanID:             primary.ScanID,
		Target:             primary.Target,
		Service:            primary.Service,
		CBOMSerialNumber:   bom.SerialNumber,
		CryptoPostureFacts: facts,
		Summary:            primary.Summary,
		Findings:           sanitizeFindings(primary.Findings),
		SanitizedWire:      sanitizeTranscriptWireData(&primary.Transcript),
		ResourceLinks:      links,
	}

	summaryText := fmt.Sprintf("Scanned %s:%d (%s) -> scan_id=%s, cbom=%s, min_tls=%s, pqc_hybrid=%t, findings=%d",
		primary.Target.FQDN, primary.Target.Port, primary.Target.Transport,
		primary.ScanID, bom.SerialNumber, facts.MinTLSVersion, facts.PQCKeyExchangeHybrid, len(primary.Findings))

	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: summaryText}},
	}, out, nil
}

func (s *Server) handleScanEntityProfile(ctx context.Context, _ *mcpsdk.CallToolRequest, in ScanEntityProfileInput) (*mcpsdk.CallToolResult, ScanEntityProfileOutput, error) {
	var rawProfile []byte
	switch {
	case strings.TrimSpace(in.EntityProfileJSON) != "":
		rawProfile = []byte(in.EntityProfileJSON)
	case strings.TrimSpace(in.ProfilePath) != "":
		b, err := os.ReadFile(strings.TrimSpace(in.ProfilePath))
		if err != nil {
			return nil, ScanEntityProfileOutput{}, fmt.Errorf("read profile_path: %w", err)
		}
		rawProfile = b
	default:
		return nil, ScanEntityProfileOutput{}, errors.New("entity_profile_json or profile_path is required")
	}

	v, err := validate.New()
	if err != nil {
		return nil, ScanEntityProfileOutput{}, fmt.Errorf("init secgraph validator: %w", err)
	}
	profile, err := v.ValidateEntityProfile(rawProfile)
	if err != nil {
		return nil, ScanEntityProfileOutput{}, fmt.Errorf("invalid EntityProfile: %w", err)
	}

	targets := engine.TargetsFromEntityProfile(profile)
	if len(targets) == 0 {
		return nil, ScanEntityProfileOutput{}, errors.New("entity profile contains no scannable endpoints")
	}
	for i := range targets {
		hostOrIP := targets[i].FQDN
		if hostOrIP == "" {
			hostOrIP = targets[i].IP
		}
		pinnedIP, err := s.scope.ResolveAndPin(ctx, hostOrIP)
		if err != nil {
			return nil, ScanEntityProfileOutput{}, fmt.Errorf("endpoint %s blocked by scope policy: %w", hostOrIP, err)
		}
		targets[i].IP = pinnedIP.String()
	}

	sc, err := s.getScanner(nil, in.Offline, in.Gentle)
	if err != nil {
		return nil, ScanEntityProfileOutput{}, err
	}
	defer sc.Close()

	var results []model.ScanResult
	for res := range sc.ScanAll(ctx, targets) {
		results = append(results, res)
	}
	if len(results) == 0 {
		return nil, ScanEntityProfileOutput{}, errors.New("entity profile scan produced no results")
	}

	scanID := results[0].ScanID
	bom, links, err := s.storeBatchArtifactsWithBOM(scanID, results...)
	if err != nil {
		return nil, ScanEntityProfileOutput{}, err
	}

	bundleID, err := newMCPUUIDv7()
	if err != nil {
		return nil, ScanEntityProfileOutput{}, fmt.Errorf("generate bundle id: %w", err)
	}
	bundle, err := cbombridge.BuildFactBundle(profile, bom, bundleID)
	if err != nil {
		return nil, ScanEntityProfileOutput{}, fmt.Errorf("build fact bundle: %w", err)
	}
	bundleRaw, err := json.Marshal(bundle)
	if err != nil {
		return nil, ScanEntityProfileOutput{}, err
	}
	if _, err := v.ValidateFactBundle(bundleRaw); err != nil {
		return nil, ScanEntityProfileOutput{}, fmt.Errorf("validate fact bundle: %w", err)
	}

	out := ScanEntityProfileOutput{
		ScanID:             scanID,
		EntityID:           profile.EntityID,
		ScannedTargets:     len(results),
		CBOMSerialNumber:   bom.SerialNumber,
		CryptoPostureFacts: bundle.CryptoPostureFacts,
		FactBundle:         bundle,
		ResourceLinks:      links,
	}

	summaryText := fmt.Sprintf("Scanned %d endpoints for entity %s -> scan_id=%s, bundle_id=%s, min_tls=%s, pqc_hybrid=%t",
		len(results), profile.EntityID, scanID, bundle.BundleID, bundle.CryptoPostureFacts.MinTLSVersion, bundle.CryptoPostureFacts.PQCKeyExchangeHybrid)

	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: summaryText}},
	}, out, nil
}

func (s *Server) handleSummarizeCBOMFacts(_ context.Context, _ *mcpsdk.CallToolRequest, in SummarizeCBOMFactsInput) (*mcpsdk.CallToolResult, SummarizeCBOMFactsOutput, error) {
	var raw []byte
	switch {
	case strings.TrimSpace(in.CBOMJSON) != "":
		raw = []byte(in.CBOMJSON)
	case strings.TrimSpace(in.ScanID) != "":
		b, ok := s.artifacts.Get(strings.TrimSpace(in.ScanID), "cbom")
		if !ok {
			return nil, SummarizeCBOMFactsOutput{}, fmt.Errorf("no CBOM artifact found for scan_id %q", in.ScanID)
		}
		raw = b
	default:
		return nil, SummarizeCBOMFactsOutput{}, errors.New("cbom_json or scan_id is required")
	}

	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(bytes.NewReader(raw), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		return nil, SummarizeCBOMFactsOutput{}, fmt.Errorf("decode CycloneDX JSON: %w", err)
	}

	facts, err := cbombridge.DeriveCryptoPostureFacts(&bom)
	if err != nil {
		return nil, SummarizeCBOMFactsOutput{}, err
	}

	out := SummarizeCBOMFactsOutput{CryptoPostureFacts: facts}
	summaryText := fmt.Sprintf("CBOM %s: min_tls=%s, pqc_hybrid=%t, vuln_kex=%d, vuln_sig=%d, expiring_30d=%d",
		facts.CBOMSerialNumber, facts.MinTLSVersion, facts.PQCKeyExchangeHybrid,
		facts.QuantumVulnerableKEXCount, facts.QuantumVulnerableSigCount, facts.ExpiringCerts30D)

	return &mcpsdk.CallToolResult{
		Content: []mcpsdk.Content{&mcpsdk.TextContent{Text: summaryText}},
	}, out, nil
}

func (s *Server) launchSweepWorker(ctx context.Context, taskID string, targets []model.Target, _ []string, gentle bool) {
	go func() {
		sc, err := s.getScanner(nil, false, gentle)
		if err != nil {
			s.tasks.Fail(taskID, err)
			return
		}
		defer sc.Close()

		var results []model.ScanResult
		for res := range sc.ScanAll(ctx, targets) {
			results = append(results, res)
		}
		if ctx.Err() != nil {
			return
		}
		links, err := s.storeBatchArtifacts(taskID, results...)
		if err != nil {
			s.tasks.Fail(taskID, err)
			return
		}
		s.tasks.Complete(taskID, len(results), map[string]any{
			"total_scanned": len(results),
		}, links)
	}()
}

func (s *Server) storeScanArtifacts(res model.ScanResult) ([]ResourceRef, error) {
	return s.storeBatchArtifacts(res.ScanID, res)
}

func (s *Server) storeBatchArtifacts(scanID string, results ...model.ScanResult) ([]ResourceRef, error) {
	_, links, err := s.storeBatchArtifactsWithBOM(scanID, results...)
	return links, err
}

func (s *Server) storeBatchArtifactsWithBOM(scanID string, results ...model.ScanResult) (*cdx.BOM, []ResourceRef, error) {
	if scanID == "" {
		return nil, nil, errors.New("empty scan ID")
	}
	bom := governance.BuildCycloneDX17(governance.CBOMOptions{
		ToolVersion: s.cfg.Version,
		SpecVersion: "1.7",
	}, results...)
	var cbomBuf bytes.Buffer
	enc := cdx.NewBOMEncoder(&cbomBuf, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	if err := enc.Encode(bom); err != nil {
		return nil, nil, err
	}
	var sarifBuf bytes.Buffer
	ver := s.cfg.Version
	if ver == "" {
		ver = "2026.12.0-dev"
	}
	if err := model.WriteSARIF(&sarifBuf, ver, results...); err != nil {
		return nil, nil, err
	}
	findingsJSON, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return nil, nil, err
	}

	s.artifacts.Put(scanID, "cbom", cbomBuf.Bytes())
	s.artifacts.Put(scanID, "sarif", sarifBuf.Bytes())
	s.artifacts.Put(scanID, "findings", findingsJSON)

	return bom, []ResourceRef{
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

func newMCPUUIDv7() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	ms := uint64(time.Now().UTC().UnixMilli())
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
