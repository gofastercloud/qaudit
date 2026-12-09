package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	bolt "go.etcd.io/bbolt"
)

func makeCertScanResult(scanID, fqdn, ip string, port uint16, transport model.TransportKind, spki string, alg string, bits int, curve string, notAfter time.Time, findings []model.Finding) model.ScanResult {
	now := time.Now().UTC().Truncate(time.Second)
	leaf := model.CertInfo{
		Index:        0,
		SHA256:       "cert-" + scanID,
		SPKISHA256:   spki,
		Subject:      "CN=" + fqdn,
		Issuer:       "CN=Test Intermediate CA",
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     notAfter,
		KeyAlgorithm: alg,
		KeyBits:      bits,
		Curve:        curve,
		IsCA:         false,
	}
	ca := model.CertInfo{
		Index:        1,
		SHA256:       "ca-cert",
		SPKISHA256:   "shared-ca-spki-should-be-ignored",
		Subject:      "CN=Test Intermediate CA",
		Issuer:       "CN=Test Root CA",
		NotBefore:    now.Add(-48 * time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyAlgorithm: "ECDSA",
		KeyBits:      384,
		Curve:        "P-384",
		IsCA:         true,
	}

	var transcript model.ProtocolTranscript
	switch transport {
	case model.TransportQUIC:
		transcript.QUIC = &model.QUICTranscript{Certificates: []model.CertInfo{leaf, ca}}
	case model.TransportDTLS:
		transcript.DTLS = &model.DTLSTranscript{Certificates: []model.CertInfo{leaf, ca}}
	default:
		transcript.TLS = &model.TLSTranscript{Certificates: []model.CertInfo{leaf, ca}}
	}

	return model.ScanResult{
		ScanID:      scanID,
		StartedAt:   now.Add(-time.Second),
		CompletedAt: now,
		Target: model.Target{
			IP:        ip,
			FQDN:      fqdn,
			Port:      port,
			Transport: transport,
		},
		Transcript: transcript,
		Findings:   findings,
	}
}

func TestKeyReuseSingleEndpointAndRescanNoFalsePositive(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "reuse.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	future := time.Now().UTC().Add(90 * 24 * time.Hour)
	res1 := makeCertScanResult("scan-1", "api.example.com", "192.0.2.10", 443, model.TransportTLS, "spki-aaa", "ECDSA", 256, "P-256", future, nil)
	if err := store.SaveScan(res1); err != nil {
		t.Fatalf("SaveScan 1: %v", err)
	}

	rep, err := store.FindKeyReuse(2)
	if err != nil {
		t.Fatalf("FindKeyReuse: %v", err)
	}
	if rep.TotalIndexedKeys != 1 {
		t.Fatalf("expected TotalIndexedKeys=1, got %d", rep.TotalIndexedKeys)
	}
	if rep.ReusedKeyCount != 0 || len(rep.Groups) != 0 {
		t.Fatalf("expected 0 reused keys for single endpoint, got count=%d groups=%d", rep.ReusedKeyCount, len(rep.Groups))
	}

	// Rescan the exact same endpoint with the same SPKI: must not double-count.
	res2 := makeCertScanResult("scan-2", "api.example.com", "192.0.2.10", 443, model.TransportTLS, "spki-aaa", "ECDSA", 256, "P-256", future, nil)
	if err := store.SaveScan(res2); err != nil {
		t.Fatalf("SaveScan 2: %v", err)
	}

	rep, err = store.FindKeyReuse(2)
	if err != nil {
		t.Fatalf("FindKeyReuse after rescan: %v", err)
	}
	if rep.TotalIndexedKeys != 1 || rep.ReusedKeyCount != 0 {
		t.Fatalf("expected TotalIndexedKeys=1 and ReusedKeyCount=0 after rescan, got %+v", rep)
	}
}

func TestKeyReuseHTTPAndSeverityTiers(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "reuse-http.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer store.Close()

	srv := NewServer("test", nil, store)
	defer srv.Close()
	h := srv.Handler()

	future := time.Now().UTC().Add(90 * 24 * time.Hour)
	past := time.Now().UTC().Add(-24 * time.Hour)

	// Group 1 (MEDIUM): 2 distinct endpoints sharing spki-med (one TLS, one QUIC).
	_ = store.SaveScan(makeCertScanResult("m1", "edge1.example.com", "192.0.2.1", 443, model.TransportTLS, "spki-med", "ECDSA", 256, "P-256", future, nil))
	_ = store.SaveScan(makeCertScanResult("m2", "edge2.example.com", "192.0.2.2", 443, model.TransportQUIC, "spki-med", "ECDSA", 256, "P-256", future, nil))

	// Group 2 (HIGH): 3 endpoints sharing spki-high.
	for i := 1; i <= 3; i++ {
		_ = store.SaveScan(makeCertScanResult(
			fmt.Sprintf("h%d", i),
			fmt.Sprintf("app%d.example.com", i),
			fmt.Sprintf("192.0.2.%d", 10+i),
			443,
			model.TransportTLS,
			"spki-high",
			"RSA",
			2048,
			"",
			future,
			nil,
		))
	}

	// Group 3 (CRITICAL via >=6 endpoints): 6 endpoints sharing spki-crit6.
	for i := 1; i <= 6; i++ {
		_ = store.SaveScan(makeCertScanResult(
			fmt.Sprintf("c%d", i),
			fmt.Sprintf("cdn%d.example.com", i),
			fmt.Sprintf("192.0.2.%d", 20+i),
			8443,
			model.TransportDTLS,
			"spki-crit6",
			"ECDSA",
			384,
			"P-384",
			future,
			nil,
		))
	}

	// Group 4 (CRITICAL via weak/expired cert across 2 endpoints).
	_ = store.SaveScan(makeCertScanResult("w1", "old1.example.com", "192.0.2.31", 443, model.TransportTLS, "spki-weak", "RSA", 1024, "", past, nil))
	_ = store.SaveScan(makeCertScanResult("w2", "old2.example.com", "192.0.2.32", 443, model.TransportTLS, "spki-weak", "RSA", 1024, "", past, nil))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/reuse", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/keys/reuse status=%d body=%s", rec.Code, rec.Body.String())
	}

	var rep KeyReuseReport
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if rep.ReusedKeyCount != 4 || len(rep.Groups) != 4 {
		t.Fatalf("expected 4 reused groups, got count=%d len=%d", rep.ReusedKeyCount, len(rep.Groups))
	}

	// Verify sort order: EndpointCount desc (6, 3, 2, 2), then SPKISHA256 asc (spki-med < spki-weak).
	if rep.Groups[0].SPKISHA256 != "spki-crit6" || rep.Groups[0].BlastRadiusSeverity != "CRITICAL" || rep.Groups[0].EndpointCount != 6 {
		t.Fatalf("unexpected group[0]: %+v", rep.Groups[0])
	}
	if rep.Groups[1].SPKISHA256 != "spki-high" || rep.Groups[1].BlastRadiusSeverity != "HIGH" || rep.Groups[1].EndpointCount != 3 {
		t.Fatalf("unexpected group[1]: %+v", rep.Groups[1])
	}
	if rep.Groups[2].SPKISHA256 != "spki-med" || rep.Groups[2].BlastRadiusSeverity != "MEDIUM" || rep.Groups[2].EndpointCount != 2 {
		t.Fatalf("unexpected group[2]: %+v", rep.Groups[2])
	}
	if rep.Groups[3].SPKISHA256 != "spki-weak" || rep.Groups[3].BlastRadiusSeverity != "CRITICAL" || rep.Groups[3].EndpointCount != 2 {
		t.Fatalf("unexpected group[3]: %+v", rep.Groups[3])
	}

	// Verify metadata on spki-med endpoints.
	if rep.Groups[2].Endpoints[0].Endpoint != "edge1.example.com:443" || rep.Groups[2].Endpoints[0].Subject != "CN=edge1.example.com" {
		t.Fatalf("unexpected endpoint metadata: %+v", rep.Groups[2].Endpoints[0])
	}

	// Verify ?min_endpoints=3 filters out 2-endpoint groups.
	req3 := httptest.NewRequest(http.MethodGet, "/api/v1/keys/reuse?min_endpoints=3", nil)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("status=%d", rec3.Code)
	}
	var rep3 KeyReuseReport
	if err := json.Unmarshal(rec3.Body.Bytes(), &rep3); err != nil {
		t.Fatalf("decode rep3: %v", err)
	}
	if rep3.ReusedKeyCount != 2 {
		t.Fatalf("expected 2 groups with min_endpoints=3, got %d", rep3.ReusedKeyCount)
	}

	// Verify invalid min_endpoints returns 400.
	reqBad := httptest.NewRequest(http.MethodGet, "/api/v1/keys/reuse?min_endpoints=notanumber", nil)
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid min_endpoints, got %d", recBad.Code)
	}
}

func TestKeyReuseLegacyBackfill(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	// Simulate a legacy bbolt DB that only has the "scans" bucket populated (no "spki_index").
	db, err := bolt.Open(dbPath, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("bolt.Open: %v", err)
	}
	future := time.Now().UTC().Add(60 * 24 * time.Hour)
	s1 := makeCertScanResult("leg-1", "a.legacy.local", "198.51.100.1", 443, model.TransportTLS, "spki-legacy", "ECDSA", 256, "P-256", future, nil)
	s2 := makeCertScanResult("leg-2", "b.legacy.local", "198.51.100.2", 443, model.TransportTLS, "spki-legacy", "ECDSA", 256, "P-256", future, nil)
	if err := db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(scansBucketName))
		if err != nil {
			return err
		}
		for _, r := range []model.ScanResult{s1, s2} {
			raw, err := json.Marshal(r)
			if err != nil {
				return err
			}
			if err := b.Put([]byte(r.ScanID), raw); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed legacy db: %v", err)
	}
	_ = db.Close()

	// Re-open with OpenStore; startup backfill should populate spki_index.
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore legacy db: %v", err)
	}
	defer store.Close()

	rep, err := store.FindKeyReuse(2)
	if err != nil {
		t.Fatalf("FindKeyReuse: %v", err)
	}
	if rep.ReusedKeyCount != 1 || len(rep.Groups) != 1 {
		t.Fatalf("expected 1 backfilled reused key group, got %+v", rep)
	}
	if rep.Groups[0].SPKISHA256 != "spki-legacy" || rep.Groups[0].EndpointCount != 2 {
		t.Fatalf("unexpected backfilled group: %+v", rep.Groups[0])
	}
}

func TestKeyReuseInMemoryServer(t *testing.T) {
	srv := NewServer("test", nil, nil)
	defer srv.Close()

	future := time.Now().UTC().Add(30 * 24 * time.Hour)
	srv.saveResult(makeCertScanResult("mem-1", "m1.local", "10.0.0.1", 443, model.TransportTLS, "spki-mem", "ECDSA", 256, "P-256", future, nil))
	srv.saveResult(makeCertScanResult("mem-2", "m2.local", "10.0.0.2", 443, model.TransportTLS, "spki-mem", "ECDSA", 256, "P-256", future, nil))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/reuse", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}

	var rep KeyReuseReport
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rep.ReusedKeyCount != 1 || len(rep.Groups) != 1 || rep.Groups[0].SPKISHA256 != "spki-mem" {
		t.Fatalf("unexpected in-memory key reuse report: %+v", rep)
	}
}
