// Package httpdowngrade performs single non-crawling HEAD checks for HSTS,
// Alt-Svc h3 coherence, experimental Require-PQ-Auth, HTTP->HTTPS redirects,
// and physical edge PoP header harvesting.
package httpdowngrade

import (
	"context"
	"crypto/tls"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// AuditResult summarizes transport-layer HTTP security header hygiene.
type AuditResult struct {
	HTTPRedirectsToHTTPS bool     `json:"http_redirects_to_https"`
	HSTSHeader           string   `json:"hsts_header,omitempty"`
	HSTSMaxAge           int64    `json:"hsts_max_age,omitempty"`
	HSTSIncludeSub       bool     `json:"hsts_include_subdomains"`
	HSTSPreload          bool     `json:"hsts_preload"`
	AltSvcHeader         string   `json:"alt_svc_header,omitempty"`
	AltSvcHasH3          bool     `json:"alt_svc_has_h3"`
	RequirePQAuth        string   `json:"require_pq_auth,omitempty"`
	EdgeHeaders          []string `json:"edge_headers,omitempty"`
	Findings             []string `json:"findings,omitempty"`
}

// ProbeHTTPS performs a single HEAD / request against httpsURL without crawling
// and optionally checks httpURL (TCP 80) for HTTPS redirect enforcement.
func ProbeHTTPS(ctx context.Context, httpsURL, httpURL string, timeout time.Duration) (*AuditResult, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	res := &AuditResult{}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, httpsURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return res, err
	}
	_ = resp.Body.Close()

	res.HSTSHeader = resp.Header.Get("Strict-Transport-Security")
	if res.HSTSHeader == "" {
		res.Findings = append(res.Findings, "MISSING_HSTS")
	} else {
		parseHSTS(res.HSTSHeader, res)
		if res.HSTSMaxAge < 31536000 {
			res.Findings = append(res.Findings, "WEAK_HSTS_MAX_AGE")
		}
	}

	res.AltSvcHeader = resp.Header.Get("Alt-Svc")
	if strings.Contains(strings.ToLower(res.AltSvcHeader), "h3=") {
		res.AltSvcHasH3 = true
	}
	res.RequirePQAuth = resp.Header.Get("Require-PQ-Auth")

	for _, hdrName := range []string{"CF-Ray", "X-Amz-Cf-Pop", "X-Served-By", "Server"} {
		if v := resp.Header.Get(hdrName); v != "" {
			res.EdgeHeaders = append(res.EdgeHeaders, hdrName+": "+v)
		}
	}

	if httpURL != "" {
		r80, err := http.NewRequestWithContext(ctx, http.MethodHead, httpURL, nil)
		if err == nil {
			resp80, err := client.Do(r80)
			if err == nil {
				_ = resp80.Body.Close()
				loc := resp80.Header.Get("Location")
				if resp80.StatusCode >= 300 && resp80.StatusCode < 400 && strings.HasPrefix(strings.ToLower(loc), "https://") {
					res.HTTPRedirectsToHTTPS = true
				} else {
					res.Findings = append(res.Findings, "HTTP_80_NO_HTTPS_REDIRECT")
				}
			}
		}
	}

	return res, nil
}

func parseHSTS(raw string, res *AuditResult) {
	for _, part := range strings.Split(raw, ";") {
		p := strings.TrimSpace(strings.ToLower(part))
		switch {
		case strings.HasPrefix(p, "max-age="):
			v, _ := strconv.ParseInt(strings.TrimPrefix(p, "max-age="), 10, 64)
			res.HSTSMaxAge = v
		case p == "includesubdomains":
			res.HSTSIncludeSub = true
		case p == "preload":
			res.HSTSPreload = true
		}
	}
}
