package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"testing"
	"time"
)

func buildSerializedSCT(ver uint8, logIDByte byte, tsMs uint64, ext []byte, sig []byte) []byte {
	var body []byte
	body = append(body, ver)
	logID := make([]byte, 32)
	for i := range logID {
		logID[i] = logIDByte
	}
	body = append(body, logID...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], tsMs)
	body = append(body, ts[:]...)
	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(len(ext)))
	body = append(body, extLen[:]...)
	body = append(body, ext...)
	body = append(body, sig...)

	out := make([]byte, 2+len(body))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(body)))
	copy(out[2:], body)
	return out
}

func buildSCTListExtensionValue(scts ...[]byte) []byte {
	var listBody []byte
	for _, s := range scts {
		listBody = append(listBody, s...)
	}
	tlsList := make([]byte, 2+len(listBody))
	binary.BigEndian.PutUint16(tlsList[0:2], uint16(len(listBody)))
	copy(tlsList[2:], listBody)

	der, _ := asn1.Marshal(tlsList)
	return der
}

func TestMustStaple_SCTs_AIA_And_SPKIReuse(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	tlsFeatureVal, _ := asn1.Marshal([]int{5})
	sct1 := buildSerializedSCT(0, 0xAA, 1700000000000, nil, []byte{1, 2, 3, 4})
	sct2 := buildSerializedSCT(0, 0xBB, 1700000001000, []byte{0x01, 0x02}, []byte{5, 6, 7, 8})
	sct3DupLog := buildSerializedSCT(0, 0xAA, 1700000002000, nil, []byte{9, 10})
	sctExtVal := buildSCTListExtensionValue(sct1, sct2, sct3DupLog)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "inspect.example"},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		OCSPServer:            []string{"http://ocsp.example.test"},
		IssuingCertificateURL: []string{"https://ca.example.test/ca.crt", "ldap://dir.example.test/ca"},
		ExtraExtensions: []pkix.Extension{
			{Id: OIDTLSFeature, Value: tlsFeatureVal},
			{Id: OIDEmbeddedSCTList, Value: sctExtVal},
		},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	// 1. Must-Staple without OCSP staple -> non-compliant
	reportUnstapled, err := InspectCertificateExtensions(cert, false, 0)
	if err != nil {
		t.Fatalf("InspectCertificateExtensions: %v", err)
	}
	if !reportUnstapled.MustStaple.MustStaple || reportUnstapled.MustStaple.Compliant || reportUnstapled.MustStaple.RuleID != RuleMustStapleWithoutOCSP {
		t.Fatalf("expected Must-Staple violation when unstapled, got %+v", reportUnstapled.MustStaple)
	}

	// 2. Must-Staple with OCSP staple -> compliant
	reportStapled, err := InspectCertificateExtensions(cert, true, 1)
	if err != nil {
		t.Fatalf("InspectCertificateExtensions: %v", err)
	}
	if !reportStapled.MustStaple.Compliant {
		t.Fatalf("expected Must-Staple compliant when stapled, got %+v", reportStapled.MustStaple)
	}

	// 3. Embedded SCTs & combined count
	if !reportStapled.EmbeddedSCTs.Present || reportStapled.EmbeddedSCTs.ParseError != "" {
		t.Fatalf("expected clean embedded SCT parse, got %+v", reportStapled.EmbeddedSCTs)
	}
	if reportStapled.EmbeddedSCTs.SCTCount != 3 || len(reportStapled.EmbeddedSCTs.DistinctLogIDs) != 2 {
		t.Fatalf("unexpected SCT counts: count=%d distinct=%d", reportStapled.EmbeddedSCTs.SCTCount, len(reportStapled.EmbeddedSCTs.DistinctLogIDs))
	}
	if reportStapled.SCTCompliance.TotalCount != 4 || !reportStapled.SCTCompliance.MeetsMinimumTwoSCTs {
		t.Fatalf("unexpected combined SCT compliance: %+v", reportStapled.SCTCompliance)
	}

	// 4. AIA metadata
	if reportStapled.AIA.MissingAIA || reportStapled.AIA.MissingOCSP || reportStapled.AIA.MissingCAIssuers {
		t.Fatalf("unexpected missing AIA flags: %+v", reportStapled.AIA)
	}
	if len(reportStapled.AIA.HTTPOnlyURLs) != 1 || len(reportStapled.AIA.UnsafeSchemeURLs) != 1 {
		t.Fatalf("expected 1 http-only and 1 unsafe scheme URL, got %+v", reportStapled.AIA)
	}

	// 5. SPKI SHA-256 & cross-endpoint reuse
	fp := ComputeSPKISHA256(cert)
	if len(fp) != 64 || fp != reportStapled.SPKISHA256 {
		t.Fatalf("unexpected SPKI SHA-256: %q", fp)
	}
	groups := DetectSPKIReuse([]SPKIEntry{
		{Endpoint: "a.example:443", Hostname: "a.example", SPKISHA256: fp},
		{Endpoint: "b.example:443", Hostname: "b.example", SPKISHA256: fp},
		{Endpoint: "unique.example:443", Hostname: "unique.example", SPKISHA256: "0000"},
	})
	if len(groups) != 1 || groups[0].Count != 2 || groups[0].SPKISHA256 != fp {
		t.Fatalf("expected 1 SPKI reuse group of count 2, got %+v", groups)
	}
}

func TestParseEmbeddedSCTs_MalformedBoundsSafe(t *testing.T) {
	// Malformed TLS list: header claims 100 bytes, actual is 4 bytes.
	badTLSList := []byte{0x00, 0x64, 0x00, 0x02, 0x01, 0x02}
	der, _ := asn1.Marshal(badTLSList)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "bad-sct.example"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
		ExtraExtensions: []pkix.Extension{
			{Id: OIDEmbeddedSCTList, Value: der},
		},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	info := ParseEmbeddedSCTs(cert)
	if !info.Present || info.ParseError == "" || info.SCTCount != 0 {
		t.Fatalf("expected bounds-checked ParseError on malformed SCT list, got %+v", info)
	}
}
