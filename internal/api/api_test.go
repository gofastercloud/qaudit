package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/internal/mcp"
	"github.com/gofastercloud/qaudit/internal/preflight"
	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/vuln/compiler"
	vulnengine "github.com/gofastercloud/qaudit/pkg/vuln/engine"
)

func startLocalTLSServerForAPI(t *testing.T) (string, uint16) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "api-target.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				fips140.WithoutEnforcement(func() {
					_ = conn.(*tls.Conn).Handshake()
				})
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, uint16(port)
}

func buildTestQDBMatcher(t *testing.T, withKEV bool) *vulnengine.Matcher {
	t.Helper()
	flags := compiler.FlagMinInclusive | compiler.FlagSSVCActive
	var kev *model.KEVMetadata
	if withKEV {
		flags |= compiler.FlagIsKEV | compiler.FlagForensicHold
		kev = &model.KEVMetadata{
			CatalogVersion:             "2026.12.09",
			DateAdded:                  "2026-12-09",
			DueDate:                    "2026-12-12",
			RequiredAction:             "Upgrade OpenSSH to >= 9.8p1",
			KnownRansomwareCampaignUse: "Known",
			ForensicTriageRequired:     true,
		}
	}
	rules := []compiler.BuildInputRule{
		{
			Ecosystem:  "openssh",
			Vendor:     "openbsd",
			Product:    "openssh",
			MinVersion: "8.5p1",
			MaxVersion: "9.8p1",
			Flags:      flags,
			CVEID:      "CVE-2024-6387",
			CVSSv3:     8.1,
			EPSSScore:  0.85,
			EPSSPct:    0.99,
			KEV:        kev,
			CWEs:       []string{"CWE-362"},
			SourceName: "CISA-KEV",
		},
	}
	raw, err := compiler.CompileQDB(time.Now().UTC(), "2026.12.09", "v2026.06.15", "2026-12-09", rules)
	if err != nil {
		t.Fatal(err)
	}
	m, err := vulnengine.NewMatcherFromQDBBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestStorePersistenceAndReevaluateKEV(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "qaudit.db")
	st, err := OpenStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	historical := model.ScanResult{
		ScanID:    "hist-ssh-1",
		StartedAt: time.Now().Add(-24 * time.Hour).UTC(),
		Target: model.Target{
			IP:        "203.0.113.20",
			Port:      22,
			Transport: model.TransportSSH,
		},
		Transcript: model.ProtocolTranscript{
			SSH: &model.SSHTranscript{
				Banner: "SSH-2.0-OpenSSH_9.6p1",
			},
		},
	}
	if err := st.SaveScan(historical); err != nil {
		t.Fatal(err)
	}

	got, ok, err := st.GetScan("hist-ssh-1")
	if err != nil || !ok || got.Transcript.SSH == nil || got.Transcript.SSH.Banner != "SSH-2.0-OpenSSH_9.6p1" {
		t.Fatalf("GetScan mismatch: ok=%v err=%v got=%+v", ok, err, got)
	}

	list, err := st.ListScans()
	if err != nil || len(list) != 1 || list[0].ScanID != "hist-ssh-1" {
		t.Fatalf("ListScans mismatch: len=%d err=%v", len(list), err)
	}

	// Phase 1: QDB without KEV flag
	mNoKEV := buildTestQDBMatcher(t, false)
	updated, newlyKEV, err := st.ReevaluateKEV(mNoKEV)
	if err != nil {
		t.Fatal(err)
	}
	if updated != 1 || newlyKEV != 0 {
		t.Fatalf("expected updated=1 newlyKEV=0 without KEV, got updated=%d newlyKEV=%d", updated, newlyKEV)
	}

	// Phase 2: KEV catalog changes -> CVE-2024-6387 becomes CISA KEV active
	mWithKEV := buildTestQDBMatcher(t, true)
	updated, newlyKEV, err = st.ReevaluateKEV(mWithKEV)
	if err != nil {
		t.Fatal(err)
	}
	if updated != 1 || newlyKEV != 1 {
		t.Fatalf("expected updated=1 newlyKEV=1 after KEV update, got updated=%d newlyKEV=%d", updated, newlyKEV)
	}

	reloaded, ok, err := st.GetScan("hist-ssh-1")
	if err != nil || !ok {
		t.Fatalf("GetScan after ReevaluateKEV failed: ok=%v err=%v", ok, err)
	}
	if !hasAnyKEV(reloaded.Vulnerabilities) {
		t.Fatalf("expected stored historical banner to be updated with KEV metadata, got %+v", reloaded.Vulnerabilities)
	}
}

func TestHTTP2RestSSEAndMountedMCP(t *testing.T) {
	host, port := startLocalTLSServerForAPI(t)

	dbPath := filepath.Join(t.TempDir(), "api.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Seed a historical SSH scan so /vulns/reevaluate exercises KEV re-evaluation end-to-end.
	if err := store.SaveScan(model.ScanResult{
		ScanID:    "hist-ssh-api",
		StartedAt: time.Now().Add(-time.Hour).UTC(),
		Target:    model.Target{IP: "203.0.113.30", Port: 22, Transport: model.TransportSSH},
		Transcript: model.ProtocolTranscript{
			SSH: &model.SSHTranscript{Banner: "SSH-2.0-OpenSSH_9.6p1"},
		},
	}); err != nil {
		t.Fatal(err)
	}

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

	mcpSrv := mcp.NewServer(mcp.Config{
		Version: "2026.12.0-test",
		Scope:   &mcp.ScopePolicy{AllowPrivate: true},
	})
	mcpHTTP, err := mcpSrv.HTTPHandler(mcp.HTTPOptions{
		BindAddress:          "127.0.0.1",
		AllowUnauthenticated: true,
		JSONResponse:         true,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer("2026.12.0-test", scanner, store)
	srv.Correlator = buildTestQDBMatcher(t, true)
	srv.MCPHandler = mcpHTTP

	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	client := ts.Client()

	// 1. GET /healthz over HTTP/2
	resp, err := client.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	var health map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&health)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		t.Fatalf("expected 200 HTTP/2 on /healthz, got status=%d proto=%s", resp.StatusCode, resp.Proto)
	}
	if health["status"] != "ok" || health["version"] != "2026.12.0-test" {
		t.Fatalf("unexpected health body: %v", health)
	}
	if health["fips_enforced"] != fips140.Enforced() {
		t.Fatalf("health fips_enforced=%v want=%v", health["fips_enforced"], fips140.Enforced())
	}

	// 2. POST /api/v1/scans
	scanReqBody, _ := json.Marshal(map[string]any{
		"targets": []string{host},
		"ports":   []uint16{port},
	})
	resp, err = client.Post(ts.URL+"/api/v1/scans", "application/json", bytes.NewReader(scanReqBody))
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		ScanID      string             `json:"scan_id"`
		TargetCount int                `json:"target_count"`
		Results     []model.ScanResult `json:"results"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&created)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || created.ScanID == "" || created.TargetCount != 1 {
		t.Fatalf("POST /api/v1/scans failed: status=%d body=%+v", resp.StatusCode, created)
	}

	// 3. GET /api/v1/scans and GET /api/v1/scans/{id}
	resp, err = client.Get(ts.URL + "/api/v1/scans/" + created.ScanID)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/scans/{id} status=%d", resp.StatusCode)
	}

	// 4. GET /api/v1/scans/{id}/cbom
	resp, err = client.Get(ts.URL + "/api/v1/scans/" + created.ScanID + "/cbom")
	if err != nil {
		t.Fatal(err)
	}
	cbomBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(cbomBytes), `"1.7"`) {
		t.Fatalf("GET /cbom failed: status=%d ct=%s body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), string(cbomBytes))
	}

	// 5. GET /api/v1/scans/{id}/sarif
	resp, err = client.Get(ts.URL + "/api/v1/scans/" + created.ScanID + "/sarif")
	if err != nil {
		t.Fatal(err)
	}
	sarifBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(sarifBytes), `"2.1.0"`) {
		t.Fatalf("GET /sarif failed: status=%d body=%s", resp.StatusCode, string(sarifBytes))
	}

	// 6. GET /api/v1/scans/{id}/events (SSE)
	resp, err = client.Get(ts.URL + "/api/v1/scans/" + created.ScanID + "/events")
	if err != nil {
		t.Fatal(err)
	}
	evBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(evBytes), "event: scan_completed") || !strings.Contains(string(evBytes), created.ScanID) {
		t.Fatalf("GET /events failed: status=%d ct=%s body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), string(evBytes))
	}

	// 7. POST /api/v1/cbom/diff
	var baseBuf bytes.Buffer
	if err := governance.WriteCycloneDX17(&baseBuf, governance.CBOMOptions{SpecVersion: "1.7"}, created.Results[0]); err != nil {
		t.Fatal(err)
	}
	diffReq, _ := json.Marshal(map[string]any{
		"baseline_json":    json.RawMessage(baseBuf.Bytes()),
		"current_json":     json.RawMessage(cbomBytes),
		"shelf_life_years": 6.0,
	})
	resp, err = client.Post(ts.URL+"/api/v1/cbom/diff", "application/json", bytes.NewReader(diffReq))
	if err != nil {
		t.Fatal(err)
	}
	var diffResp governance.CBOMDiffReport
	_ = json.NewDecoder(resp.Body).Decode(&diffResp)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || diffResp.ShelfLifeYears != 6.0 {
		t.Fatalf("POST /api/v1/cbom/diff failed: status=%d resp=%+v", resp.StatusCode, diffResp)
	}

	// 8. POST /api/v1/vulns/reevaluate
	resp, err = client.Post(ts.URL+"/api/v1/vulns/reevaluate", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	var reeval struct {
		UpdatedScans   int `json:"updated_scans"`
		NewlyKEVActive int `json:"newly_kev_active"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&reeval)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || reeval.UpdatedScans < 1 || reeval.NewlyKEVActive < 1 {
		t.Fatalf("POST /api/v1/vulns/reevaluate failed: status=%d resp=%+v", resp.StatusCode, reeval)
	}

	// 9. Mounted /mcp Streamable HTTP endpoint
	initPayload := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"api-test","version":"1.0"}}}`
	mcpReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(initPayload))
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpReq.Header.Set("Accept", "application/json, text/event-stream")
	resp, err = client.Do(mcpReq)
	if err != nil {
		t.Fatal(err)
	}
	mcpBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(mcpBody), `"qaudit"`) {
		t.Fatalf("mounted /mcp initialize failed: status=%d body=%s", resp.StatusCode, string(mcpBody))
	}
}

func TestHealthzFIPSEnforcedWhenGODEBUGFIPSOnly(t *testing.T) {
	if os.Getenv("QAUDIT_TEST_FIPS_SUBPROC") == "1" {
		if !fips140.Enforced() {
			t.Fatalf("expected fips140.Enforced() == true under GODEBUG=fips140=only")
		}
		srv := NewServer("fips-test", nil, nil)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		srv.Handler().ServeHTTP(rec, req)
		var health struct {
			FIPSEnforced bool `json:"fips_enforced"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
			t.Fatal(err)
		}
		if !health.FIPSEnforced {
			t.Fatalf("expected resp.fips_enforced == true, got %s", rec.Body.String())
		}
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestHealthzFIPSEnforcedWhenGODEBUGFIPSOnly$")
	env := preflight.ScrubRemovedGODEBUG(os.Environ())
	env = append(env, "GODEBUG=fips140=only", "QAUDIT_TEST_FIPS_SUBPROC=1")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("FIPS subprocess failed: %v\n%s", err, string(out))
	}
}

func TestAPIDiscoverAndAutoPolicyScans(t *testing.T) {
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

	srv.DiscoverFunc = func(_ context.Context, targetHost string, _ engine.DiscoverOptions) ([]model.Target, error) {
		return []model.Target{
			{
				FQDN:      targetHost,
				IP:        host,
				Port:      22,
				Transport: model.TransportSSH,
				Tags:      map[string]string{"discovered_hint": "ssh"},
			},
			{
				FQDN:      targetHost,
				IP:        host,
				Port:      8443,
				Transport: model.TransportTLS,
				Tags:      map[string]string{"discovered_hint": "vpn-ssl:Cisco AnyConnect"},
			},
			{
				FQDN:      targetHost,
				IP:        host,
				Port:      443,
				Transport: model.TransportTLS,
				Tags:      map[string]string{"discovered_hint": "web-public"},
			},
		}, nil
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := ts.Client()

	// 1. POST /api/v1/discover
	resp, err := client.Post(ts.URL+"/api/v1/discover", "application/json", strings.NewReader(`{"target":"https://vpn.example.test:443/login"}`))
	if err != nil {
		t.Fatal(err)
	}
	var discResp struct {
		Target   string `json:"target"`
		Count    int    `json:"count"`
		Services []struct {
			Target              model.Target           `json:"target"`
			Service             *model.DetectedService `json:"service"`
			RecommendedPolicies []string               `json:"recommended_policies"`
		} `json:"services"`
		WireGuardNote string `json:"wireguard_note"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&discResp); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/discover status = %d, want 200", resp.StatusCode)
	}
	if discResp.Target != "vpn.example.test" || discResp.Count != 3 {
		t.Fatalf("unexpected discover response: target=%q count=%d", discResp.Target, discResp.Count)
	}
	if !strings.Contains(discResp.WireGuardNote, "51820") {
		t.Fatalf("expected wireguard_note mentioning 51820, got %q", discResp.WireGuardNote)
	}

	gotRoles := []model.ServiceRole{
		discResp.Services[0].Service.Role,
		discResp.Services[1].Service.Role,
		discResp.Services[2].Service.Role,
	}
	wantRoles := []model.ServiceRole{
		model.ServiceRoleSSH,
		model.ServiceRoleVPNSSL,
		model.ServiceRoleWebPublic,
	}
	if !reflect.DeepEqual(gotRoles, wantRoles) {
		t.Fatalf("discovered roles = %v, want %v", gotRoles, wantRoles)
	}
	if discResp.Services[1].Service.Product != "Cisco AnyConnect" {
		t.Fatalf("expected Cisco AnyConnect product, got %q", discResp.Services[1].Service.Product)
	}
	if !reflect.DeepEqual(discResp.Services[0].RecommendedPolicies, []string{"nist-ir-8547"}) {
		t.Fatalf("SSH recommended policies = %v, want [nist-ir-8547]", discResp.Services[0].RecommendedPolicies)
	}
	if !reflect.DeepEqual(discResp.Services[2].RecommendedPolicies, []string{"cabf-2026", "chrome-164", "nist-ir-8547"}) {
		t.Fatalf("web-public recommended policies = %v, want [cabf-2026 chrome-164 nist-ir-8547]", discResp.Services[2].RecommendedPolicies)
	}

	// 2. POST /api/v1/scans with discover: true and policies: ["auto", "asd-ism-2030"]
	srv.DiscoverFunc = func(_ context.Context, _ string, _ engine.DiscoverOptions) ([]model.Target, error) {
		return []model.Target{
			{
				FQDN:      "edge.local",
				IP:        host,
				Port:      port,
				Transport: model.TransportTLS,
				Tags:      map[string]string{"discovered_hint": "vpn-ssl:Cisco AnyConnect"},
			},
		}, nil
	}
	resp, err = client.Post(ts.URL+"/api/v1/scans", "application/json", strings.NewReader(`{"targets":["edge.local"],"discover":true,"policies":["auto","asd-ism-2030"]}`))
	if err != nil {
		t.Fatal(err)
	}
	var scanResp struct {
		TargetCount int                `json:"target_count"`
		Results     []model.ScanResult `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&scanResp); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusCreated || scanResp.TargetCount != 1 {
		t.Fatalf("POST /api/v1/scans discover failed: status=%d count=%d", resp.StatusCode, scanResp.TargetCount)
	}
	if scanResp.Results[0].Service == nil || scanResp.Results[0].Service.Role != model.ServiceRoleVPNSSL {
		t.Fatalf("expected vpn-ssl service on scan result, got %+v", scanResp.Results[0].Service)
	}
	if !reflect.DeepEqual(scanResp.Results[0].EvaluatedPolicies, []string{"asd-ism-2030"}) {
		t.Fatalf("expected evaluated_policies=[asd-ism-2030], got %v", scanResp.Results[0].EvaluatedPolicies)
	}
}
