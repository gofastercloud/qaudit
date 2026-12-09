package mcp

import (
	"context"
	"fmt"
	"strings"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *Server) registerResourcesAndPrompts() {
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
}

func (s *Server) handleReadScanArtifact(kind, mimeType string) mcpsdk.ResourceHandler {
	return func(_ context.Context, req *mcpsdk.ReadResourceRequest) (*mcpsdk.ReadResourceResult, error) {
		scanID := extractScanIDFromURI(req.Params.URI, kind)
		if scanID == "" {
			return nil, mcpsdk.ResourceNotFoundError(req.Params.URI)
		}
		data, ok := s.artifacts.Get(scanID, kind)
		if !ok {
			return nil, mcpsdk.ResourceNotFoundError(req.Params.URI)
		}
		return &mcpsdk.ReadResourceResult{
			Contents: []*mcpsdk.ResourceContents{
				{
					URI:      req.Params.URI,
					MIMEType: mimeType,
					Text:     string(data),
				},
			},
		}, nil
	}
}

func extractScanIDFromURI(uri, kind string) string {
	const prefix = "qaudit://scans/"
	if !strings.HasPrefix(uri, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(uri, prefix)
	suffix := "/" + kind
	if !strings.HasSuffix(rest, suffix) {
		return ""
	}
	id := strings.TrimSuffix(rest, suffix)
	if id == "" || strings.Contains(id, "/") {
		return ""
	}
	return fmt.Sprintf("%s", id)
}
