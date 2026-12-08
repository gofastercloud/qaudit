package compiler

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func TestCompilerFeedParsers(t *testing.T) {
	kevJSON := `{"title":"CISA KEV","catalogVersion":"2026.12.09","dateReleased":"2026-12-09","count":1,"vulnerabilities":[{"cveID":"CVE-2026-123158","vendorProject":"OpenBSD","product":"OpenSSH","vulnerabilityName":"OpenSSH musl auth bypass","dateAdded":"2026-11-09","shortDescription":"desc","requiredAction":"Update","dueDate":"2026-11-12","knownRansomwareCampaignUse":"Known","forensicTriage":"Yes","cwes":["CWE-287"]}]}`
	kev, err := ParseKEVFeed(strings.NewReader(kevJSON))
	if err != nil || len(kev.Vulnerabilities) != 1 || kev.Vulnerabilities[0].ForensicTriage != "Yes" {
		t.Fatalf("ParseKEVFeed: %+v err=%v", kev, err)
	}

	epssCSV := "#model_version:v2026.06.15,score_date:2026-12-09T00:00:00+0000\ncve,epss,percentile\nCVE-2026-123158,0.65432,0.98765\n"
	epss, err := ParseEPSSCSV(strings.NewReader(epssCSV))
	if err != nil || epss.ModelVersion != "v2026.06.15" || epss.Scores["CVE-2026-123158"].Score != 0.65432 {
		t.Fatalf("ParseEPSSCSV: %+v err=%v", epss, err)
	}

	cve5JSON := `{"cveMetadata":{"cveId":"CVE-2026-123158","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"openbsd","product":"openssh","versions":[{"version":"9.0p1","lessThan":"10.6p2","status":"affected","versionType":"openssh"}]}]},"adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":{"type":"ssvc","content":{"options":[{"Exploitation":"active"},{"Automatable":"yes"},{"Technical Impact":"total"}]}}}]}]}}`
	c5, keep, err := ParseCVE5Record(strings.NewReader(cve5JSON))
	if err != nil || !keep || c5.SSVC == nil || c5.SSVC.Exploitation != "active" || c5.SSVC.TechnicalImpact != "total" {
		t.Fatalf("ParseCVE5Record: %+v keep=%v err=%v", c5, keep, err)
	}

	// Rejected CVE must be dropped
	_, keepRej, err := ParseCVE5Record(strings.NewReader(`{"cveMetadata":{"cveId":"CVE-2026-999999","state":"REJECTED"}}`))
	if err != nil || keepRej {
		t.Fatalf("expected REJECTED CVE to be dropped")
	}

	osvJSON := `{"id":"USN-6859-1","aliases":["CVE-2024-6387"],"affected":[{"package":{"ecosystem":"Ubuntu:24.04","name":"openssh"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.6p1-3ubuntu13.3"}]}]}]}`
	osvRecs, ok, err := ParseOSVRecord(strings.NewReader(osvJSON))
	if err != nil || !ok || osvRecs[0].PrimaryCVE != "CVE-2024-6387" || osvRecs[0].FixedVer != "1:9.6p1-3ubuntu13.3" {
		t.Fatalf("ParseOSVRecord: %+v ok=%v err=%v", osvRecs, ok, err)
	}

	csafJSON := `{"document":{"tracking":{"id":"RHSA-2024:4312"}},"vulnerabilities":[{"cve":"CVE-2024-6387","product_status":{"fixed":["openssh-8.7p1-38.el9_4.1"]}}]}`
	csafRecs, err := ParseRedHatCSAFVEX(strings.NewReader(csafJSON), nil)
	if err != nil || len(csafRecs) != 1 || csafRecs[0].Status != "fixed" {
		t.Fatalf("ParseRedHatCSAFVEX: %+v err=%v", csafRecs, err)
	}

	// Verify gzip wrapper unused check
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write([]byte(epssCSV))
	_ = gw.Close()
}
