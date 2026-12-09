package ui

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const expectedCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"

func TestHandlerAssetsAndHeaders(t *testing.T) {
	h := Handler()

	cases := []struct {
		path         string
		cacheControl string
		bodySubstr   string
	}{
		{path: "/", cacheControl: "no-cache", bodySubstr: "<title>qaudit"},
		{path: "/index.html", cacheControl: "no-cache", bodySubstr: "<title>qaudit"},
		{path: "/styles.css", cacheControl: "public, max-age=3600", bodySubstr: "@layer"},
		{path: "/app.js", cacheControl: "public, max-age=3600", bodySubstr: "SEV_RANK"},
		{path: "/favicon.svg", cacheControl: "public, max-age=3600", bodySubstr: `aria-label="QAudit"`},
	}

	for _, tc := range cases {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			req := httptest.NewRequest(method, tc.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			// http.FileServer redirects /index.html -> ./ with 301, so allow 200 or 301 for /index.html.
			if tc.path == "/index.html" && rec.Code == http.StatusMovedPermanently {
				if got := rec.Header().Get("Content-Security-Policy"); got != expectedCSP {
					t.Fatalf("%s %s CSP = %q, want %q", method, tc.path, got, expectedCSP)
				}
				continue
			}

			if rec.Code != http.StatusOK {
				t.Fatalf("%s %s status = %d, want 200", method, tc.path, rec.Code)
			}
			if got := rec.Header().Get("Content-Security-Policy"); got != expectedCSP {
				t.Fatalf("%s %s CSP = %q, want %q", method, tc.path, got, expectedCSP)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("%s %s X-Content-Type-Options = %q, want nosniff", method, tc.path, got)
			}
			if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
				t.Fatalf("%s %s Referrer-Policy = %q, want no-referrer", method, tc.path, got)
			}
			if got := rec.Header().Get("Cache-Control"); got != tc.cacheControl {
				t.Fatalf("%s %s Cache-Control = %q, want %q", method, tc.path, got, tc.cacheControl)
			}
			if method == http.MethodGet && !strings.Contains(rec.Body.String(), tc.bodySubstr) {
				t.Fatalf("GET %s body missing %q", tc.path, tc.bodySubstr)
			}
			if method == http.MethodHead && rec.Body.Len() != 0 {
				t.Fatalf("HEAD %s returned non-empty body (%d bytes)", tc.path, rec.Body.Len())
			}
		}
	}
}

func TestHandlerMethodNotAllowedAndNotFound(t *testing.T) {
	h := Handler()

	postReq := httptest.NewRequest(http.MethodPost, "/", nil)
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST / status = %d, want 405", postRec.Code)
	}

	notFoundReq := httptest.NewRequest(http.MethodGet, "/does-not-exist.txt", nil)
	notFoundRec := httptest.NewRecorder()
	h.ServeHTTP(notFoundRec, notFoundReq)
	if notFoundRec.Code != http.StatusNotFound {
		t.Fatalf("GET /does-not-exist.txt status = %d, want 404", notFoundRec.Code)
	}
}

func TestEmbeddedAssetsHygiene(t *testing.T) {
	for _, name := range []string{"assets/index.html", "assets/app.js"} {
		data, err := fs.ReadFile(embeddedAssets, name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(data)
		if strings.Contains(text, "style=") {
			t.Errorf("%s contains inline style= attribute (violates strict CSP)", name)
		}
		if strings.Contains(text, "—") {
			t.Errorf("%s contains em-dash (—)", name)
		}
		if strings.Contains(text, " – ") {
			t.Errorf("%s contains spaced en-dash ( – )", name)
		}
	}

	cssData, err := fs.ReadFile(embeddedAssets, "assets/styles.css")
	if err != nil {
		t.Fatalf("read assets/styles.css: %v", err)
	}
	if strings.Contains(string(cssData), "transition: all") {
		t.Errorf("assets/styles.css contains transition: all")
	}
	if !strings.Contains(string(cssData), "[hidden]") {
		t.Errorf("assets/styles.css must explicitly enforce [hidden] { display: none !important; } so flex/grid rules do not override HTML hidden")
	}

	htmlData, err := fs.ReadFile(embeddedAssets, "assets/index.html")
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	htmlText := string(htmlData)
	for _, id := range []string{`id="ai-settings-menu"`, `id="ai-chat-drawer"`, `id="ask-ai-btn"`, `id="discover-toggle"`, `id="discover-preview-btn"`, `id="policy-select"`, `id="jurisdiction-select"`, `id="report-badges"`, `id="key-facts"`, `id="print-report-header"`, `id="print-report-footer"`, `href="#sec-references"`} {
		if !strings.Contains(htmlText, id) {
			t.Errorf("assets/index.html missing %s", id)
		}
	}

	cssText := string(cssData)
	for _, cssToken := range []string{`@page`, `table-header-group`, `break-inside: avoid`, `:root[data-theme="dark"]`, `.print-report-header`, `.print-findings-table`} {
		if !strings.Contains(cssText, cssToken) {
			t.Errorf("assets/styles.css missing %q", cssToken)
		}
	}

	jsData, err := fs.ReadFile(embeddedAssets, "assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	jsText := string(jsData)
	for _, jsToken := range []string{
		`id="sec-references"`,
		`Cryptographic Assurance Audit Report`,
		`https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism`,
		`https://csrc.nist.gov/pubs/ir/8547/ipd`,
		`https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/`,
		`https://www.ncsc.gov.uk/guidance/pqc-migration-timelines`,
		`https://www.cyber.gc.ca/en/guidance/preparing-your-organization-quantum-threat-cryptography-itsap00017`,
		`https://www.nzism.gcsb.govt.nz/`,
		`https://cabforum.org/working-groups/server/baseline-requirements/requirements/`,
		`https://www.chromium.org/Home/chromium-security/root-ca-policy/`,
		`https://www.cisa.gov/known-exploited-vulnerabilities-catalog`,
		`https://datatracker.ietf.org/doc/rfc8446/`,
	} {
		if !strings.Contains(jsText, jsToken) {
			t.Errorf("assets/app.js missing %q", jsToken)
		}
	}

	if !strings.Contains(htmlText, `<link rel="icon" href="/favicon.svg" type="image/svg+xml">`) {
		t.Errorf("assets/index.html missing /favicon.svg link")
	}
	if !strings.Contains(htmlText, `class="brand-mark"`) || !strings.Contains(htmlText, `M37.5 37.5L48.5 48.5`) {
		t.Errorf("assets/index.html missing updated .brand-mark QAudit SVG")
	}

	favData, err := fs.ReadFile(embeddedAssets, "assets/favicon.svg")
	if err != nil {
		t.Fatalf("read assets/favicon.svg: %v", err)
	}
	favText := string(favData)
	if !strings.Contains(favText, `aria-label="QAudit"`) || !strings.Contains(favText, `<path`) {
		t.Errorf("assets/favicon.svg missing QAudit emblem aria-label or <path")
	}
}
