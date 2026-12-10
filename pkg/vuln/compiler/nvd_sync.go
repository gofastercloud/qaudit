package compiler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	NVDCVEEndpoint      = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	NVDCPEMatchEndpoint = "https://services.nvd.nist.gov/rest/json/cpematch/2.0"
)

// NVDClient performs strictly rate-limited incremental delta syncs against NVD 2.0.
type NVDClient struct {
	httpClient *http.Client
	apiKey     string
	baseURL    string
	minDelay   time.Duration
}

// NewNVDClient enforces NVD 2.0 pacing: <=5 req/30s unauthenticated (6.2s interval)
// or <=50 req/30s with apiKey (650ms interval).
func NewNVDClient(apiKey string, client *http.Client) *NVDClient {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	delay := 6200 * time.Millisecond
	if apiKey != "" {
		delay = 650 * time.Millisecond
	}
	return &NVDClient{
		httpClient: client,
		apiKey:     apiKey,
		baseURL:    NVDCVEEndpoint,
		minDelay:   delay,
	}
}

// NVDDeltaItem holds parsed CVE CVSS scores selecting Primary (or CNA fallback), never index 0 blindly.
type NVDDeltaItem struct {
	CVEID  string
	CVSSv4 float32
	CVSSv3 float32
}

// FetchDeltaWindow queries NVD 2.0 with a <=120-day lastModStartDate/lastModEndDate window
// and resultsPerPage=2000.
func (c *NVDClient) FetchDeltaWindow(ctx context.Context, start, end time.Time) ([]NVDDeltaItem, error) {
	if end.Sub(start) > 120*24*time.Hour {
		return nil, fmt.Errorf("nvd: delta window exceeds 120-day limit")
	}

	var out []NVDDeltaItem
	startIndex := 0
	for {
		u := fmt.Sprintf("%s?lastModStartDate=%s&lastModEndDate=%s&resultsPerPage=2000&startIndex=%d",
			strings.TrimRight(c.baseURL, "/"),
			url.QueryEscape(start.UTC().Format("2006-01-02T15:04:05.000")),
			url.QueryEscape(end.UTC().Format("2006-01-02T15:04:05.000")),
			startIndex,
		)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return out, err
		}
		if c.apiKey != "" {
			req.Header.Set("apiKey", c.apiKey)
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return out, err
		}

		var page struct {
			ResultsPerPage  int `json:"resultsPerPage"`
			TotalResults    int `json:"totalResults"`
			Vulnerabilities []struct {
				CVE struct {
					ID      string `json:"id"`
					Metrics struct {
						CVSSV40 []struct {
							Type     string `json:"type"`
							CVSSData struct {
								BaseScore float32 `json:"baseScore"`
							} `json:"cvssData"`
						} `json:"cvssMetricV40"`
						CVSSV31 []struct {
							Type     string `json:"type"`
							CVSSData struct {
								BaseScore float32 `json:"baseScore"`
							} `json:"cvssData"`
						} `json:"cvssMetricV31"`
					} `json:"metrics"`
				} `json:"cve"`
			} `json:"vulnerabilities"`
		}
		decErr := json.NewDecoder(resp.Body).Decode(&page)
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return out, fmt.Errorf("nvd HTTP %s", resp.Status)
		}
		if decErr != nil {
			return out, decErr
		}

		for _, v := range page.Vulnerabilities {
			item := NVDDeltaItem{CVEID: v.CVE.ID}
			// Select Primary first, CNA/Secondary fallback
			for _, m := range v.CVE.Metrics.CVSSV40 {
				if strings.EqualFold(m.Type, "Primary") {
					item.CVSSv4 = m.CVSSData.BaseScore
					break
				}
				if item.CVSSv4 == 0 {
					item.CVSSv4 = m.CVSSData.BaseScore
				}
			}
			for _, m := range v.CVE.Metrics.CVSSV31 {
				if strings.EqualFold(m.Type, "Primary") {
					item.CVSSv3 = m.CVSSData.BaseScore
					break
				}
				if item.CVSSv3 == 0 {
					item.CVSSv3 = m.CVSSData.BaseScore
				}
			}
			out = append(out, item)
		}

		startIndex += len(page.Vulnerabilities)
		if startIndex >= page.TotalResults || len(page.Vulnerabilities) == 0 {
			break
		}
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(c.minDelay):
		}
	}
	return out, nil
}
