package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/model"
)

func TestParseSingleTargetValidation(t *testing.T) {
	valid := []struct {
		raw      string
		inPort   uint16
		wantHost string
		wantPort uint16
	}{
		{"example.com", 0, "example.com", 443},
		{"EXAMPLE.COM.", 8443, "example.com", 8443},
		{"example.com:8443", 0, "example.com", 8443},
		{"1.1.1.1", 0, "1.1.1.1", 443},
		{"1.1.1.1:22", 0, "1.1.1.1", 22},
		{"2606:4700:4700::1111", 0, "2606:4700:4700::1111", 443},
		{"[::1]", 0, "::1", 443},
		{"[2606:4700:4700::1111]", 8443, "2606:4700:4700::1111", 8443},
		{"[2606:4700:4700::1111]:8443", 0, "2606:4700:4700::1111", 8443},
	}
	for _, tc := range valid {
		host, port, err := parseSingleTarget(tc.raw, tc.inPort)
		if err != nil {
			t.Errorf("parseSingleTarget(%q, %d) unexpected error: %v", tc.raw, tc.inPort, err)
			continue
		}
		if host != tc.wantHost || port != tc.wantPort {
			t.Errorf("parseSingleTarget(%q, %d) = (%q, %d), want (%q, %d)", tc.raw, tc.inPort, host, port, tc.wantHost, tc.wantPort)
		}
	}

	invalid := []string{
		"",
		"   ",
		"192.0.2.0/24",
		"https://example.com",
		"example.com/path",
		"example.com example.org",
		"example.com,example.org",
		"example.com:99999",
		"-badhost.example",
	}
	for _, raw := range invalid {
		if host, port, err := parseSingleTarget(raw, 0); err == nil {
			t.Errorf("parseSingleTarget(%q) expected error, got (%q, %d)", raw, host, port)
		}
	}
}

func TestQueueLifecycleMarkdownAndEmbeddedUI(t *testing.T) {
	host, port := startLocalTLSServerForAPI(t)

	scanner, err := engine.NewScanner(engine.Config{
		Timeout:         2 * time.Second,
		Offline:         true,
		SkipClassical:   true,
		SkipFingerprint: true,
		Policies:        []string{"cabf-2026", "nist-ir-8547"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()

	srv := NewServer("2026.12.0-ui-test", scanner, nil)
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := ts.Client()

	// 1. Embedded UI assets served at root
	for _, path := range []string{"/", "/styles.css", "/app.js", "/favicon.svg"} {
		resp, err := client.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(body) == 0 {
			t.Fatalf("GET %s status=%d len=%d", path, resp.StatusCode, len(body))
		}
		if path == "/" && !strings.Contains(string(body), "qaudit") {
			t.Fatalf("GET / missing qaudit markup")
		}
	}

	// 2. Reject invalid multi-target / CIDR input on queue
	badBody, _ := json.Marshal(map[string]any{"target": "192.0.2.0/24", "port": 443})
	resp, err := client.Post(ts.URL+"/api/v1/queue", "application/json", bytes.NewReader(badBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for CIDR target, got %d", resp.StatusCode)
	}

	// 3. Enqueue valid single IP target
	reqBody, _ := json.Marshal(map[string]any{"target": host, "port": port})
	resp, err = client.Post(ts.URL+"/api/v1/queue", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	var job ScanJob
	_ = json.NewDecoder(resp.Body).Decode(&job)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || job.ID == "" {
		t.Fatalf("POST /api/v1/queue failed: status=%d job=%+v", resp.StatusCode, job)
	}

	// 4. Poll job until completed
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		r, err := client.Get(ts.URL + "/api/v1/queue/" + job.ID)
		if err != nil {
			t.Fatal(err)
		}
		_ = json.NewDecoder(r.Body).Decode(&job)
		_ = r.Body.Close()
		if job.Status == JobStatusCompleted || job.Status == JobStatusFailed {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if job.Status != JobStatusCompleted || job.ScanID == "" {
		t.Fatalf("queued job did not complete cleanly: %+v", job)
	}

	// 5. Verify Markdown report export
	resp, err = client.Get(ts.URL + "/api/v1/scans/" + job.ScanID + "/markdown?download=1")
	if err != nil {
		t.Fatal(err)
	}
	mdBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /markdown status=%d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/markdown") {
		t.Fatalf("unexpected markdown Content-Type: %s", resp.Header.Get("Content-Type"))
	}
	if !strings.Contains(resp.Header.Get("Content-Disposition"), ".md") {
		t.Fatalf("expected attachment .md filename, got: %s", resp.Header.Get("Content-Disposition"))
	}
	md := string(mdBytes)
	if !strings.Contains(md, "# qaudit Cryptographic Audit Report") || !strings.Contains(md, "## Executive Summary") {
		t.Fatalf("unexpected markdown report content:\n%s", md)
	}

	// 6. Verify JSON and CycloneDX download headers
	resp, err = client.Get(ts.URL + "/api/v1/scans/" + job.ScanID + "?download=1")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Disposition"), ".json") {
		t.Fatalf("JSON download failed: status=%d cd=%s", resp.StatusCode, resp.Header.Get("Content-Disposition"))
	}

	resp, err = client.Get(ts.URL + "/api/v1/scans/" + job.ScanID + "/cbom?download=1")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Disposition"), ".cdx.json") {
		t.Fatalf("CycloneDX download failed: status=%d cd=%s", resp.StatusCode, resp.Header.Get("Content-Disposition"))
	}

	// 7. Verify SARIF download header
	resp, err = client.Get(ts.URL + "/api/v1/scans/" + job.ScanID + "/sarif?download=1")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Disposition"), ".sarif.json") {
		t.Fatalf("SARIF download failed: status=%d cd=%s", resp.StatusCode, resp.Header.Get("Content-Disposition"))
	}

	// 8. Unknown /api/* route returns JSON 404 instead of UI HTML
	resp, err = client.Get(ts.URL + "/api/v1/unknown")
	if err != nil {
		t.Fatal(err)
	}
	unknownBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("expected JSON 404 on /api/v1/unknown, got status=%d ct=%s body=%s",
			resp.StatusCode, resp.Header.Get("Content-Type"), string(unknownBody))
	}
	var errObj map[string]string
	if err := json.Unmarshal(unknownBody, &errObj); err != nil || errObj["error"] == "" {
		t.Fatalf("expected JSON error payload, got %q", string(unknownBody))
	}
}

func TestQueueSSEEventsAndPositionShift(t *testing.T) {
	srv := NewServer("2026.12.0-sse-test", nil, nil)
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/queue/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected SSE response: status=%d ct=%s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	type sseEvent struct {
		event string
		data  string
	}
	evCh := make(chan sseEvent, 16)
	go func() {
		scanner := bufio.NewScanner(resp.Body)
		var curEvent string
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "event: ") {
				curEvent = strings.TrimPrefix(line, "event: ")
			} else if strings.HasPrefix(line, "data: ") {
				evCh <- sseEvent{event: curEvent, data: strings.TrimPrefix(line, "data: ")}
				curEvent = ""
			}
		}
	}()

	// 1. Initial queue_snapshot
	select {
	case ev := <-evCh:
		if ev.event != "queue_snapshot" {
			t.Fatalf("expected initial queue_snapshot, got %q", ev.event)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for initial queue_snapshot")
	}

	// 2. Enqueue two jobs directly (worker not started, so both remain queued)
	j1 := srv.queue.enqueue("one.example", 443)
	j2 := srv.queue.enqueue("two.example", 443)
	if j1.Position != 1 || j2.Position != 2 {
		t.Fatalf("unexpected initial positions: j1=%d j2=%d", j1.Position, j2.Position)
	}

	// 3. Cancel j1 -> expect cancelled j1 and position-shifted j2 (Position=1)
	if _, code, err := srv.queue.cancel(j1.ID); err != nil || code != http.StatusOK {
		t.Fatalf("cancel j1 failed: code=%d err=%v", code, err)
	}

	var sawJ1Cancelled, sawJ2Shifted bool
	for !(sawJ1Cancelled && sawJ2Shifted) {
		select {
		case ev := <-evCh:
			if ev.event != "job_updated" {
				continue
			}
			var jb ScanJob
			if err := json.Unmarshal([]byte(ev.data), &jb); err != nil {
				t.Fatalf("invalid job_updated JSON: %v", err)
			}
			if jb.ID == j1.ID && jb.Status == JobStatusCancelled {
				sawJ1Cancelled = true
			}
			if jb.ID == j2.ID && jb.Status == JobStatusQueued && jb.Position == 1 {
				sawJ2Shifted = true
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for SSE events (j1Cancelled=%v, j2Shifted=%v)", sawJ1Cancelled, sawJ2Shifted)
		}
	}
}

func TestQueueRetentionBounded(t *testing.T) {
	q := newScanQueue()
	active := q.enqueue("active.example", 443)
	for i := 0; i < maxFinishedJobs+15; i++ {
		j := q.enqueue(fmt.Sprintf("host-%d.example", i), 443)
		if _, _, err := q.cancel(j.ID); err != nil {
			t.Fatal(err)
		}
	}
	jobs, queued, _ := q.list()
	if queued != 1 {
		t.Fatalf("expected active queued job to be preserved, got queued=%d", queued)
	}
	if _, ok := q.get(active.ID); !ok {
		t.Fatalf("active queued job %s was unexpectedly pruned", active.ID)
	}
	if len(jobs) != maxFinishedJobs+1 {
		t.Fatalf("expected %d jobs retained (%d finished + 1 queued), got %d", maxFinishedJobs+1, maxFinishedJobs, len(jobs))
	}
}

func TestWriteMarkdownReportComprehensive(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	res := model.ScanResult{
		ScanID:      "scan-md-1",
		StartedAt:   now.Add(-2 * time.Second),
		CompletedAt: now,
		Target: model.Target{
			FQDN:      "edge.example.com",
			IP:        "203.0.113.10",
			Port:      443,
			Transport: model.TransportTLS,
		},
		Summary: model.ScanSummary{
			TotalFindings: 1,
			MaxSeverity:   model.SeverityHigh,
			DurationMs:    125,
			BySeverity:    map[model.Severity]int{model.SeverityHigh: 1},
		},
		Findings: []model.Finding{
			{
				RuleID:      "PQC-001",
				Policy:      "nist-ir-8547",
				Severity:    model.SeverityHigh,
				Title:       "Missing ML-KEM",
				Description: "Endpoint lacks hybrid ML-KEM.",
				Clause:      "Section 3.1",
				SunsetDate:  "2030-12-31",
				Evidence:    "NegotiatedGroup=x25519",
				Remediation: "Enable X25519MLKEM768",
			},
		},
		Vulnerabilities: []model.VulnFinding{
			{
				CVEID:         "CVE-2024-6387",
				ComponentName: "OpenSSH",
				CVSSv3:        8.1,
				VEXState:      "affected",
				KEV: &model.KEVMetadata{
					DueDate:                    "2026-12-12",
					RequiredAction:             "Apply vendor patch",
					KnownRansomwareCampaignUse: "Unknown",
				},
				EPSS: &model.EPSSMetadata{
					Score:      0.85,
					Percentile: 0.99,
				},
				ApplicableSLAs: []model.RemediationSLA{
					{
						Framework:          "BOD 26-04",
						ControlID:          "KEV-1",
						MitigationWindow:   72 * time.Hour,
						PermanentFixWindow: 14 * 24 * time.Hour,
					},
				},
			},
		},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				NegotiatedVersion:      "TLS 1.3",
				NegotiatedCipher:       "TLS_AES_256_GCM_SHA384",
				NegotiatedGroup:        "X25519MLKEM768",
				SupportedVersions:      []string{"TLS 1.3", "TLS 1.2"},
				PQCSupportedGroups:     []string{"X25519MLKEM768"},
				PureMLKEMGroups:        []string{"MLKEM768"},
				MLDSASignatureSchemes:  []string{"mldsa65"},
				MTCSupported:           true,
				HRRPQCDowngrade:        true,
				MiddleboxProbe350BOK:   true,
				MiddleboxProbe1450BOK:  true,
				MiddleboxProbe1850BOK:  false,
				StartTLSProtocol:       "smtp",
				StartTLSSucceeded:      true,
				DelegatedCredentialAlg: "ecdsa_secp256r1_sha256",
				OCSPStapling:           true,
				OCSPStatus:             "good",
			},
			DTLS: &model.DTLSTranscript{
				NegotiatedVersion: "DTLS 1.2",
				NegotiatedCipher:  "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
				CookieExchange:    true,
				AlertDesc:         "close_notify",
			},
			QUIC: &model.QUICTranscript{
				Version:            "v1",
				NegotiatedCipher:   "TLS_AES_128_GCM_SHA256",
				NegotiatedGroup:    "X25519MLKEM768",
				PQCSupportedGroups: []string{"X25519MLKEM768"},
			},
			SSH: &model.SSHTranscript{
				Banner:             "SSH-2.0-OpenSSH_9.6p1",
				Terrapin:           model.TerrapinMitigated,
				StrictKexSupported: true,
				PQCKex:             []string{"mlkem768x25519-sha256"},
			},
			IKEv2: &model.IKEv2Transcript{
				SelectedProposal:    "AES_GCM_16_256-PRF_HMAC_SHA2_256-CURVE25519",
				ADDKEMLKEMSupported: []string{"ML-KEM-768"},
			},
			DNS: &model.DNSCryptoResult{
				FQDN:                 "edge.example.com",
				ARecords:             []string{"203.0.113.10"},
				CNAMEChain:           []string{"alias.example.com", "edge.example.com"},
				DNSSECAlgorithms:     []string{"ECDSAP256SHA256"},
				DNSSECWeakAlgorithms: []string{"RSASHA1"},
				MTASTS:               "v=STSv1; id=20261209",
				TLSRPT:               "v=TLSRPTv1; rua=mailto:tls@example.com",
				CAA: []model.CAARecord{
					{Flag: 0, Tag: "issue", Value: "letsencrypt.org", AccountURI: "https://acme.example/acct/1"},
				},
				TLSA: []model.TLSARecord{
					{Usage: 3, Selector: 1, MatchingType: 1, CertDataHex: "abcdef012345"},
				},
				HTTPS: []model.HTTPSRecord{
					{Priority: 1, Target: ".", ALPN: []string{"h3", "h2"}, HasECH: true, IPv4Hints: []string{"203.0.113.10"}},
				},
			},
		},
		Service: &model.DetectedService{
			Role:       model.ServiceRoleVPNSSL,
			Product:    "Cisco AnyConnect",
			Confidence: 0.95,
			Signals:    []string{"http_header=X-Aggregate-Auth", "path=/+CSCOE+/"},
		},
		EvaluatedPolicies: []string{"asd-ism-2030"},
		Fingerprint: model.FingerprintResult{
			JARM: "27d40d40d29d40d1dc42d43d00041d",
			JA4Plus: map[string]string{
				"ja4s": "t130200_1302_a56c5b993250",
			},
			AlertVectors: []model.AlertVector{
				{ProbeName: "bad_version", AlertLevel: 2, AlertDesc: 70, AlertName: "protocol_version", TCPCloseMode: "FIN"},
			},
		},
		Network: model.NetworkContext{
			ASN:                13335,
			ASName:             "CLOUDFLARENET",
			Vendor:             "Cloudflare",
			Service:            "CDN",
			Region:             "Global",
			IsAnycast:          true,
			EdgePoP:            "SJC",
			CountryCode:        "US",
			ContinentCode:      "NA",
			RPKIState:          "Valid",
			RPKIMaxLengthLoose: true,
		},
	}

	var buf bytes.Buffer
	if err := WriteMarkdownReport(&buf, "2026.12.0", res); err != nil {
		t.Fatalf("WriteMarkdownReport error: %v", err)
	}
	md := buf.String()

	checks := []string{
		"Mitigation 72h, Permanent Fix 14d",
		"85.0% (p99)",
		"Active (due 2026-12-12)",
		"## TLS Handshake Transcript",
		"Pure ML-KEM Groups",
		"ML-DSA Signature Schemes",
		"Merkle Tree Certificates (MTC)",
		"HRR PQC Downgrade",
		"Middlebox Size Probes",
		"STARTTLS",
		"Delegated Credential",
		"## DTLS Transcript",
		"Cookie Exchange",
		"## QUIC Transcript",
		"## SSH Transcript",
		"## IKEv2 Transcript",
		"## DNS Cryptographic Posture",
		"### DNS CAA Records",
		"### DNS TLSA / DANE Records",
		"### DNS HTTPS / SVCB Records",
		"DNSSEC Weak Algorithms",
		"MTA-STS",
		"TLS-RPT",
		"### TLS Alert Vectors",
		"protocol_version",
		"JA4+ (ja4s)",
		"Anycast | PoP `SJC`",
		"Valid (maxLength loose)",
		"Detected Service",
		"Evaluated Policies",
		"## Key Facts",
		"Overall Verdict / Max Severity",
		"Findings Breakdown",
		"PQC Key Exchange Posture",
		"HNDL / Mosca Priority & Crypto-Agility Tier",
		"Negotiated Protocol & Cipher",
		"Leaf Certificate Issuer & Validity Days",
		"Correlated CVEs & Active CISA KEV",
		"Domain Age & Threat Intel",
		"Detected Service & Evaluated Profiles",
		"## Authoritative Standards & Profile References",
		"https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism",
		"https://csrc.nist.gov/pubs/ir/8547/ipd",
		"https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/",
		"https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
		"https://www.cyber.gc.ca/en/guidance/preparing-your-organization-quantum-threat-cryptography-itsap00017",
		"https://www.nzism.gcsb.govt.nz/",
		"https://cabforum.org/working-groups/server/baseline-requirements/requirements/",
		"https://www.chromium.org/Home/chromium-security/root-ca-policy/",
		"https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
		"https://datatracker.ietf.org/doc/rfc8446/",
	}
	for _, want := range checks {
		if !strings.Contains(md, want) {
			t.Errorf("markdown report missing %q", want)
		}
	}
}

func TestQueueCancelPendingJob(t *testing.T) {
	q := newScanQueue()
	j := q.enqueue("example.com", 443)
	if j.Status != JobStatusQueued || j.Position != 1 {
		t.Fatalf("unexpected enqueued job: %+v", j)
	}

	cancelled, code, err := q.cancel(j.ID)
	if err != nil || code != http.StatusOK || cancelled.Status != JobStatusCancelled {
		t.Fatalf("cancel failed: code=%d err=%v job=%+v", code, err, cancelled)
	}

	// Cancelling again should conflict
	_, code, err = q.cancel(j.ID)
	if err == nil || code != http.StatusConflict {
		t.Fatalf("expected 409 conflict on double cancel, got code=%d err=%v", code, err)
	}
}

func TestQueueDiscoverAndAutoPolicy(t *testing.T) {
	host, port := startLocalTLSServerForAPI(t)

	sc, err := engine.NewScanner(engine.Config{
		Timeout:         2 * time.Second,
		Concurrency:     2,
		Offline:         true,
		SkipClassical:   true,
		SkipFingerprint: true,
	})
	if err != nil {
		t.Fatalf("NewScanner: %v", err)
	}
	defer sc.Close()

	srv := NewServer("2026.12.0-test", sc, nil)
	defer srv.Close()

	srv.DiscoverFunc = func(_ context.Context, _ string, _ engine.DiscoverOptions) ([]model.Target, error) {
		return []model.Target{
			{
				FQDN:      "queued.local",
				IP:        host,
				Port:      port,
				Transport: model.TransportTLS,
				Tags:      map[string]string{"discovered_hint": "vpn-ssl:Cisco AnyConnect"},
			},
		}, nil
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := ts.Client()

	resp, err := client.Post(ts.URL+"/api/v1/queue", "application/json", strings.NewReader(`{"target":"queued.local","discover":true,"policies":["auto"]}`))
	if err != nil {
		t.Fatal(err)
	}
	var enqueued ScanJob
	if err := json.NewDecoder(resp.Body).Decode(&enqueued); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusAccepted || !enqueued.Discover {
		t.Fatalf("POST /api/v1/queue discover failed: status=%d job=%+v", resp.StatusCode, enqueued)
	}

	deadline := time.Now().Add(5 * time.Second)
	var final ScanJob
	for time.Now().Before(deadline) {
		r, err := client.Get(ts.URL + "/api/v1/queue/" + enqueued.ID)
		if err != nil {
			t.Fatal(err)
		}
		_ = json.NewDecoder(r.Body).Decode(&final)
		_ = r.Body.Close()
		if final.Status == JobStatusCompleted || final.Status == JobStatusFailed {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if final.Status != JobStatusCompleted {
		t.Fatalf("queued discover job status = %s (err=%q), want completed", final.Status, final.Error)
	}
	if final.Summary == nil || !reflect.DeepEqual(final.Summary.Services, []string{"vpn-ssl"}) {
		t.Fatalf("expected summary.services=[vpn-ssl], got %+v", final.Summary)
	}
	if !reflect.DeepEqual(final.Summary.EvaluatedPolicies, []string{"nist-ir-8547"}) {
		t.Fatalf("expected summary.evaluated_policies=[nist-ir-8547], got %+v", final.Summary.EvaluatedPolicies)
	}
}

func TestUIEmbedServesDiscoverAndAutoPolicyControls(t *testing.T) {
	srv := NewServer("2026.12.0-test", nil, nil)
	defer srv.Close()

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`id="discover-toggle"`, `id="discover-preview-btn"`, `id="policy-select"`, `id="jurisdiction-select"`, `id="report-badges"`} {
		if !strings.Contains(body, want) {
			t.Errorf("GET / HTML missing %s", want)
		}
	}
}
