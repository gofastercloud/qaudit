package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"filippo.io/sunlight"
	"github.com/gofastercloud/qaudit/pkg/model"
)

// buildTestMMDB constructs a minimal valid MMDB v2.0 binary mapping 0.0.0.0/0 to an IPinfo Lite record.
func buildTestMMDB(dbType string) []byte {
	encodeStr := func(s string) []byte {
		// MMDB UTF-8 string: type 2 -> control byte (2<<5)|len if len < 29
		return append([]byte{byte((2 << 5) | len(s))}, s...)
	}
	encodeUint32 := func(v uint32) []byte {
		// type 6 (uint32): 4 bytes
		var b [5]byte
		b[0] = byte((6 << 5) | 4)
		binary.BigEndian.PutUint32(b[1:], v)
		return b[:]
	}
	encodeUint16 := func(v uint16) []byte {
		// type 5 (uint16): 2 bytes
		return []byte{byte((5 << 5) | 2), byte(v >> 8), byte(v)}
	}
	encodeMap := func(kv [][]byte) []byte {
		n := len(kv) / 2
		out := []byte{byte((7 << 5) | n)}
		for _, item := range kv {
			out = append(out, item...)
		}
		return out
	}

	// Data section: map { "asn": "AS13335", "as_name": "Cloudflare", "as_domain": "cloudflare.com", "country_code": "AU", "continent_code": "OC" }
	dataSec := encodeMap([][]byte{
		encodeStr("asn"), encodeStr("AS13335"),
		encodeStr("as_name"), encodeStr("Cloudflare"),
		encodeStr("as_domain"), encodeStr("cloudflare.com"),
		encodeStr("country_code"), encodeStr("AU"),
		encodeStr("continent_code"), encodeStr("OC"),
	})

	// 1 node, 24-bit record size (6 bytes total).
	// Data section starts at nodeSize(6) + 16(null separator) = 22.
	// MMDB record value = nodeCount(1) + 16 + dataOffset(0) = 17.
	tree := []byte{0, 0, 17, 0, 0, 17}
	sep := make([]byte, 16)

	meta := encodeMap([][]byte{
		encodeStr("binary_format_major_version"), encodeUint16(2),
		encodeStr("binary_format_minor_version"), encodeUint16(0),
		encodeStr("build_epoch"), encodeUint32(1700000000),
		encodeStr("database_type"), encodeStr(dbType),
		encodeStr("ip_version"), encodeUint16(4),
		encodeStr("node_count"), encodeUint32(1),
		encodeStr("record_size"), encodeUint16(24),
	})

	marker := []byte("\xab\xcd\xefMaxMind.com")
	out := make([]byte, 0, len(tree)+len(sep)+len(dataSec)+len(marker)+len(meta))
	out = append(out, tree...)
	out = append(out, sep...)
	out = append(out, dataSec...)
	out = append(out, marker...)
	out = append(out, meta...)
	return out
}

func TestCloudTrieFeedsAndEdgePoP(t *testing.T) {
	ct := NewCloudTrie(true)

	if info, ok := ct.Lookup(netip.MustParseAddr("104.16.10.5")); !ok || info.Vendor != "Cloudflare" || !info.IsAnycast {
		t.Fatalf("expected Cloudflare match, got %+v ok=%v", info, ok)
	}

	awsJSON := `{"prefixes":[{"ip_prefix":"54.240.0.0/16","region":"ap-southeast-2","service":"EC2"}],"ipv6_prefixes":[{"ipv6_prefix":"2406:da1c::/36","region":"ap-southeast-2","service":"EC2"}]}`
	n, err := ct.LoadFeedJSON("aws", strings.NewReader(awsJSON))
	if err != nil || n != 2 {
		t.Fatalf("LoadFeedJSON aws n=%d err=%v", n, err)
	}
	if info, ok := ct.Lookup(netip.MustParseAddr("54.240.1.2")); !ok || info.Region != "ap-southeast-2" {
		t.Fatalf("expected AWS ap-southeast-2, got %+v", info)
	}

	pop := ExtractEdgePoP(map[string]string{"CF-Ray": "8f123456-SYD"})
	if pop != "SYD" {
		t.Fatalf("expected SYD PoP, got %q", pop)
	}
	if ExtractEdgePoP(map[string]string{"x-amz-cf-pop": "MEL50-P1"}) != "MEL50-P1" {
		t.Fatalf("expected CloudFront PoP")
	}
}

func TestMMDBCursorLookupIPInfo(t *testing.T) {
	raw := buildTestMMDB("ipinfo-lite")
	gr, err := OpenMMDBBytes(raw)
	if err != nil {
		t.Fatalf("OpenMMDBBytes: %v", err)
	}
	defer gr.Close()

	var nc model.NetworkContext
	found, err := gr.Lookup(netip.MustParseAddr("1.1.1.1"), &nc)
	if err != nil || !found {
		t.Fatalf("Lookup found=%v err=%v", found, err)
	}
	if nc.ASN != 13335 || nc.ASName != "Cloudflare" || nc.CountryCode != "AU" || !nc.IPInfoLoaded {
		t.Fatalf("unexpected MMDB NetworkContext: %+v", nc)
	}
}

func TestCTDiscoverBaselineDiffAndStaticCTTailer(t *testing.T) {
	// 1. Mock Cert Spotter failover server
	csSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"id":          "100",
				"cert_sha256": "aaa111",
				"dns_names":   []string{"new.example.com", "*.wildcard.example.com"},
				"not_before":  time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339),
				"issuer": map[string]any{
					"name":          "Unexpected CA",
					"pubkey_sha256": "unexpected-spki",
				},
			},
		})
	}))
	defer csSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "ct_baseline.db")
	disc := NewCTDiscoverer(csSrv.Client())
	res, err := disc.Discover(context.Background(), CTReviewOptions{
		Domain:              "example.com",
		CRTShDSN:            "postgres://127.0.0.1:1/none", // force immediate failover
		CertSpotterBaseURL:  csSrv.URL,
		BaselineDBPath:      dbPath,
		NewWithin:           24 * time.Hour,
		ExpectedIssuerSPKIs: []string{"expected-spki"},
	})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(res) != 2 {
		t.Fatalf("expected 2 discovered domains, got %d", len(res))
	}

	// 2. Test log_list.json with empty logs[] and non-empty tiled_logs[] + signature verification
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	llJSON := []byte(`{"version":"3.0","operators":[{"name":"Cloudflare","logs":[],"tiled_logs":[{"description":"Nimbus","log_id":"abc","key":"k","monitoring_url":"https://ct.example"}]}]}`)
	sum := sha256.Sum256(llJSON)
	sig, _ := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err := VerifyLogListSignature(llJSON, []byte(base64.StdEncoding.EncodeToString(sig)), &priv.PublicKey); err != nil {
		t.Fatalf("VerifyLogListSignature: %v", err)
	}
	ll, err := ParseLogListV3(llJSON)
	if err != nil || len(ll.Operators) != 1 || len(ll.Operators[0].TiledLogs) != 1 {
		t.Fatalf("ParseLogListV3 failed: %+v err=%v", ll, err)
	}

	// 3. Test Static CT gzipped tile parsing via filippo.io/sunlight
	certDER := createMinimalCertDER(t, "static-ct.example.com")
	leafBytes := sunlight.AppendTileLeaf(nil, &sunlight.LogEntry{
		Timestamp:   1700000000000,
		Certificate: certDER,
	})
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(leafBytes)
	_ = gw.Close()

	leaves, err := ParseStaticCTTile(gzBuf.Bytes())
	if err != nil || len(leaves) != 1 || len(leaves[0].DNSNames) != 1 || leaves[0].DNSNames[0] != "static-ct.example.com" {
		t.Fatalf("ParseStaticCTTile failed: %+v err=%v", leaves, err)
	}

	// 4. Atomic write check
	dst := filepath.Join(t.TempDir(), "feed.json")
	if err := AtomicWriteFile(dst, strings.NewReader(`{"ok":true}`), nil); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(dst); err != nil || string(data) != `{"ok":true}` {
		t.Fatalf("AtomicWriteFile mismatch: %q err=%v", string(data), err)
	}
}

func createMinimalCertDER(t *testing.T, cn string) []byte {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func BenchmarkBARTLookupIPv4(b *testing.B) {
	ct := NewCloudTrie(true)
	addr := netip.MustParseAddr("104.16.10.5")

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		info, ok := ct.Lookup(addr)
		runtime.KeepAlive(info)
		runtime.KeepAlive(ok)
	}
}

func BenchmarkMMDBCursorLookup(b *testing.B) {
	gr, err := OpenMMDBBytes(buildTestMMDB("ipinfo-lite"))
	if err != nil {
		b.Fatal(err)
	}
	defer gr.Close()

	addr := netip.MustParseAddr("1.1.1.1")
	var nc model.NetworkContext

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		nc = model.NetworkContext{}
		ok, err := gr.Lookup(addr, &nc)
		if err != nil || !ok {
			b.Fatal(err)
		}
		runtime.KeepAlive(nc)
	}
}

func FuzzCymruTXTParser(f *testing.F) {
	f.Add("13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11")
	f.Fuzz(func(t *testing.T, s string) {
		_, _, _, _ = ParseCymruOriginTXT(s)
		_ = ParseCymruASTXT(s)
	})
}

func FuzzStaticCTTileReader(f *testing.F) {
	f.Add([]byte{0x00, 0x01, 0x02})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseStaticCTTile(data)
	})
}
