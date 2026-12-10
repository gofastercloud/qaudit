// Package httpdowngrade performs single non-crawling HEAD checks for HSTS,
// Alt-Svc h3 coherence and UDP QUIC blackhole cross-checking, experimental
// Require-PQ-Auth, HTTP->HTTPS redirects, and physical edge PoP header harvesting.
package httpdowngrade

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/quicdtls"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

// RuleQUICBlackhole is the finding rule ID emitted when an HTTP endpoint
// advertises Alt-Svc h3 but UDP QUIC probing is silently blackholed.
const RuleQUICBlackhole = "QAUDIT-QUIC-BLACKHOLE-001"

// AuditResult summarizes transport-layer HTTP security header hygiene.
type AuditResult struct {
	HTTPRedirectsToHTTPS  bool     `json:"http_redirects_to_https"`
	HSTSHeader            string   `json:"hsts_header,omitempty"`
	HSTSMaxAge            int64    `json:"hsts_max_age,omitempty"`
	HSTSIncludeSub        bool     `json:"hsts_include_subdomains"`
	HSTSPreload           bool     `json:"hsts_preload"`
	AltSvcHeader          string   `json:"alt_svc_header,omitempty"`
	AltSvcHasH3           bool     `json:"alt_svc_has_h3"`
	AltSvcH3Port          uint16   `json:"alt_svc_h3_port,omitempty"`
	AltSvcH3Ports         []uint16 `json:"alt_svc_h3_ports,omitempty"`
	QUICBlackholeDetected bool     `json:"quic_blackhole_detected,omitempty"`
	RequirePQAuth         string   `json:"require_pq_auth,omitempty"`
	EdgeHeaders           []string `json:"edge_headers,omitempty"`
	Findings              []string `json:"findings,omitempty"`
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
	res.AltSvcH3Ports = ParseAltSvcH3Ports(res.AltSvcHeader)
	if len(res.AltSvcH3Ports) > 0 {
		res.AltSvcHasH3 = true
		res.AltSvcH3Port = res.AltSvcH3Ports[0]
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

// ProbeHTTPSWithQUICCrossCheck runs ProbeHTTPS and cross-checks any advertised
// Alt-Svc h3 UDP port for silent QUIC blackholing (QAUDIT-QUIC-BLACKHOLE-001).
func ProbeHTTPSWithQUICCrossCheck(ctx context.Context, dialer transport.Dialer, httpsURL, httpURL string, timeout time.Duration) (*AuditResult, error) {
	res, err := ProbeHTTPS(ctx, httpsURL, httpURL, timeout)
	if err != nil {
		return res, err
	}
	u, perr := url.Parse(httpsURL)
	if perr == nil && u.Hostname() != "" {
		_ = CheckAltSvcQUICBlackhole(ctx, dialer, u.Hostname(), res, timeout)
	}
	return res, nil
}

// CheckAltSvcQUICBlackhole probes UDP QUIC on res.AltSvcH3Port and marks
// QUICBlackholeDetected plus RuleQUICBlackhole when no QUIC response is received.
func CheckAltSvcQUICBlackhole(ctx context.Context, dialer transport.Dialer, host string, res *AuditResult, timeout time.Duration) error {
	if res == nil || !res.AltSvcHasH3 || res.AltSvcH3Port == 0 || dialer == nil {
		return nil
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	target := model.Target{
		Port:      res.AltSvcH3Port,
		Transport: model.TransportQUIC,
	}
	if ip := net.ParseIP(host); ip != nil {
		target.IP = host
	} else {
		target.FQDN = host
		target.SNI = host
	}

	qtx, err := quicdtls.ProbeQUIC(ctx, dialer, target, nil, timeout)
	if err != nil || qtx == nil || (qtx.NegotiatedCipher == "" && !qtx.RetryReceived && len(qtx.Errors) > 0) {
		res.QUICBlackholeDetected = true
		if !slices.Contains(res.Findings, RuleQUICBlackhole) {
			res.Findings = append(res.Findings, RuleQUICBlackhole)
		}
	}
	return err
}

// ParseAltSvcH3Ports extracts deduplicated UDP port numbers from Alt-Svc h3 / h3-* entries
// such as `h3=":443"; ma=86400` or `h3-29=":8443"`.
func ParseAltSvcH3Ports(header string) []uint16 {
	if strings.TrimSpace(header) == "" || strings.EqualFold(strings.TrimSpace(header), "clear") {
		return nil
	}
	var ports []uint16
	for _, entry := range strings.Split(header, ",") {
		params := strings.Split(entry, ";")
		if len(params) == 0 {
			continue
		}
		kv := strings.SplitN(strings.TrimSpace(params[0]), "=", 2)
		if len(kv) != 2 {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(kv[0]))
		if proto != "h3" && !strings.HasPrefix(proto, "h3-") {
			continue
		}
		authority := strings.Trim(strings.TrimSpace(kv[1]), `"`)
		_, portStr, err := net.SplitHostPort(authority)
		if err != nil {
			if idx := strings.LastIndex(authority, ":"); idx >= 0 {
				portStr = authority[idx+1:]
			} else {
				continue
			}
		}
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			continue
		}
		u16 := uint16(p)
		if !slices.Contains(ports, u16) {
			ports = append(ports, u16)
		}
	}
	return ports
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
