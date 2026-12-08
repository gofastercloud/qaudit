// Package compiler implements offline multi-feed ingestion (CISA KEV, FIRST EPSS v5,
// CVE JSON 5.x + CISA-ADP, OSV.dev, Red Hat CSAF VEX, NVD 2.0) and compiles
// deterministic mmap-ready vulndb.qdb binary indices.
package compiler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const CISAKEVFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// KEVFeed represents the CISA KEV catalog (2026-09-02 schema).
type KEVFeed struct {
	Title           string     `json:"title"`
	CatalogVersion  string     `json:"catalogVersion"`
	DateReleased    string     `json:"dateReleased"`
	Count           int        `json:"count"`
	Vulnerabilities []KEVEntry `json:"vulnerabilities"`
}

// KEVEntry models one CISA KEV item including BOD 26-04 forensicTriage.
type KEVEntry struct {
	CVEID                      string   `json:"cveID"`
	VendorProject              string   `json:"vendorProject"`
	Product                    string   `json:"product"`
	VulnerabilityName          string   `json:"vulnerabilityName"`
	DateAdded                  string   `json:"dateAdded"`
	ShortDescription           string   `json:"shortDescription"`
	RequiredAction             string   `json:"requiredAction"`
	DueDate                    string   `json:"dueDate"`
	KnownRansomwareCampaignUse string   `json:"knownRansomwareCampaignUse"`
	ForensicTriage             string   `json:"forensicTriage,omitempty"` // "Yes" | "No" (BOD 26-04)
	CWEs                       []string `json:"cwes,omitempty"`
	Notes                      string   `json:"notes,omitempty"`
}

// ParseKEVFeed parses and validates a CISA KEV JSON payload.
func ParseKEVFeed(r io.Reader) (*KEVFeed, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 32<<20))
	if err != nil {
		return nil, err
	}
	var feed KEVFeed
	if err := json.Unmarshal(raw, &feed); err != nil {
		return nil, err
	}
	if feed.CatalogVersion == "" || len(feed.Vulnerabilities) == 0 {
		return nil, errors.New("kev: invalid or empty KEV catalog")
	}
	for i, v := range feed.Vulnerabilities {
		if v.CVEID == "" || v.DateAdded == "" || v.DueDate == "" {
			return nil, fmt.Errorf("kev: entry %d missing required fields", i)
		}
	}
	return &feed, nil
}

// FetchKEVFeed downloads and validates the CISA KEV catalog.
func FetchKEVFeed(ctx context.Context, client *http.Client, endpoint string) (*KEVFeed, error) {
	if endpoint == "" {
		endpoint = CISAKEVFeedURL
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("kev HTTP %s", resp.Status)
	}
	return ParseKEVFeed(resp.Body)
}
