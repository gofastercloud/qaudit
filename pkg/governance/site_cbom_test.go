package governance_test

import (
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/gofastercloud/qaudit/pkg/governance"
)

var (
	reCBOMJSON    = regexp.MustCompile(`(?s)<code id="cbom-json">(.*?)</code>`)
	reHeadingTag  = regexp.MustCompile(`(?is)<h[1-6][^>]*>.*?</h[1-6]>`)
	reHTMLTag     = regexp.MustCompile(`(?s)<[^>]+>`)
	reBannedWords = regexp.MustCompile(`(?i)\b(soci|firb|foci)\b`)
)

func TestSiteCBOMAndEditorialGates(t *testing.T) {
	siteHTMLPath := filepath.Join("..", "..", "site", "index.html")
	rawBytes, err := os.ReadFile(siteHTMLPath)
	if err != nil {
		t.Fatalf("read %s: %v", siteHTMLPath, err)
	}
	rawHTML := string(rawBytes)

	// 1. NFR-SCHEMA-03: Extract <code id="cbom-json">...</code> and validate against CycloneDX 1.7 schema.
	m := reCBOMJSON.FindStringSubmatch(rawHTML)
	if len(m) != 2 {
		t.Fatalf("could not find <code id=\"cbom-json\">...</code> in %s", siteHTMLPath)
	}
	cbomJSON := html.UnescapeString(strings.TrimSpace(m[1]))
	if err := governance.ValidateCycloneDX17JSON([]byte(cbomJSON)); err != nil {
		t.Fatalf("homepage #cbom-json failed ValidateCycloneDX17JSON:\n%v", err)
	}

	for _, required := range []string{
		`"version": "0.4.0"`,
		`"other/Curve25519"`,
		`"combiner"`,
		`"alg:AES-128-GCM"`,
		`"alg:SHA-256"`,
		`"dependencies"`,
		`"0x13"`,
		`"0x01"`,
		`"qaudit:telemetry:total_ms"`,
		`"qaudit:telemetry:coalesced_hits"`,
		`"qaudit:scan:coalesced_from"`,
		`"qaudit:pqc:mlkem1024_ready"`,
		`"qaudit:pqc:mldsa87_ready"`,
		`"qaudit:pqc:hybrid_kex_negotiated"`,
		`"qaudit:mtls:client_cert_requested"`,
		`"qaudit:transport:legacy_or_cleartext"`,
	} {
		if !strings.Contains(cbomJSON, required) {
			t.Errorf("homepage #cbom-json missing required CycloneDX 1.7 showcase token %s", required)
		}
	}

	// Validate downloadable sample CBOM fixture in site/assets/sample-cbom-v040.json.
	samplePath := filepath.Join("..", "..", "site", "assets", "sample-cbom-v040.json")
	sampleBytes, err := os.ReadFile(samplePath)
	if err != nil {
		t.Fatalf("read %s: %v", samplePath, err)
	}
	if err := governance.ValidateCycloneDX17JSON(sampleBytes); err != nil {
		t.Fatalf("site/assets/sample-cbom-v040.json failed ValidateCycloneDX17JSON:\n%v", err)
	}

	// 2. NFR-EDIT-06: Forbidden patterns in site/index.html.
	forbiddenSubstrings := []string{
		"<video",
		".mp4",
		".webm",
		".gif",
		".cast",
		"asciinema",
		"qaudit_compliance",
		`"Curve25519"`,
		`"Hybrid-KEM"`,
		`<script src="http`,
		"Montoya",
		"JSON-RPC 2.0",
		"\u2014", // em-dash
		"\u2013", // en-dash
	}
	for _, needle := range forbiddenSubstrings {
		if strings.Contains(rawHTML, needle) {
			t.Errorf("site/index.html contains forbidden string %q", needle)
		}
	}

	// No != inside <h1>..<h6>.
	for _, h := range reHeadingTag.FindAllString(rawHTML, -1) {
		if strings.Contains(h, "!=") {
			t.Errorf("heading contains '!=' instead of '≠': %s", h)
		}
	}

	// Banned terms (case-insensitive).
	lowerHTML := strings.ToLower(rawHTML)
	for _, banned := range []string{
		"phasorlock",
		"gridmap",
		"entityprobe",
		"secgraph",
		"cps 234",
		"cps 230",
		"aescsf",
		"cyber range",
	} {
		if strings.Contains(lowerHTML, banned) {
			t.Errorf("site/index.html contains banned term %q", banned)
		}
	}
	if match := reBannedWords.FindString(rawHTML); match != "" {
		t.Errorf("site/index.html contains banned acronym %q", match)
	}

	// 3. FR-WEB-01: Hero command appears exactly once in visible HTML (outside attributes).
	visibleText := reHTMLTag.ReplaceAllString(rawHTML, " ")
	const heroCmd = "qaudit scan example.com legacy.example.com"
	if count := strings.Count(visibleText, heroCmd); count != 1 {
		t.Errorf("expected hero command %q exactly once in visible HTML, found %d", heroCmd, count)
	}

	// 4. NFR-EDIT-06: Check site/assets/*.svg for stale references.
	svgPaths, err := filepath.Glob(filepath.Join("..", "..", "site", "assets", "*.svg"))
	if err != nil {
		t.Fatalf("glob site/assets/*.svg: %v", err)
	}
	if len(svgPaths) == 0 {
		t.Fatalf("expected SVG assets in site/assets/")
	}
	for _, p := range svgPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		svg := string(data)
		for _, forbidden := range []string{"qaudit_compliance", "Montoya", "JSON-RPC 2.0"} {
			if strings.Contains(svg, forbidden) {
				t.Errorf("%s contains forbidden reference %q", filepath.Base(p), forbidden)
			}
		}
	}
}
