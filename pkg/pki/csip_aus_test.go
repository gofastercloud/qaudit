package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"testing"
	"time"
)

func TestSFDIStandardVector(t *testing.T) {
	// IEEE 2030.5 §6.3.2 standard vector:
	// LFDI = 3E4F45AB31EDFE5B67E343E5E4562E31984E23E5
	// 36-bit 0x3E4F45AB3 = 16726121139, digit sum = 39, check digit = 1 -> "167261211391".
	lfdiBytes, err := hex.DecodeString("3E4F45AB31EDFE5B67E343E5E4562E31984E23E5")
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	var sum [32]byte
	copy(sum[:], lfdiBytes)
	got := sfdiFromSHA256(sum)
	const want = "167261211391"
	if got != want {
		t.Fatalf("sfdiFromSHA256() = %q, want %q", got, want)
	}
}

func buildCSIPAUSTestCert(t *testing.T, hwType asn1.ObjectIdentifier, hwSerial []byte, notAfter time.Time, criticalSAN bool) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	hwValBytes, err := asn1.Marshal(hardwareModuleNameASN1{
		HWType:      hwType,
		HWSerialNum: hwSerial,
	})
	if err != nil {
		t.Fatalf("marshal HardwareModuleName: %v", err)
	}

	// Build OtherName ::= SEQUENCE { type-id OID, value [0] EXPLICIT ANY }
	typeIDBytes, err := asn1.Marshal(OIDHardwareModuleName)
	if err != nil {
		t.Fatalf("marshal OID: %v", err)
	}
	explicitVal := asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      hwValBytes,
	}
	explicitValBytes, err := asn1.Marshal(explicitVal)
	if err != nil {
		t.Fatalf("marshal explicit value: %v", err)
	}
	otherNameBody := append(typeIDBytes, explicitValBytes...)
	generalName := asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      otherNameBody,
	}
	sanBytes, err := asn1.Marshal([]asn1.RawValue{generalName})
	if err != nil {
		t.Fatalf("marshal SAN sequence: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject: pkix.Name{
			CommonName: "csip-aus-device",
		},
		NotBefore:             time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{
			{
				Id:       OIDSubjectAltName,
				Critical: criticalSAN,
				Value:    sanBytes,
			},
		},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func TestParseCSIPAUSCert_CriticalSANAndIndefiniteValidity(t *testing.T) {
	hwType := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1, 2}
	cert := buildCSIPAUSTestCert(t, hwType, []byte("INV-2025-0001"), IndefiniteNotAfter, true)

	// Confirm Go stdlib marked 2.5.29.17 as unhandled critical extension before ParseCSIPAUSCert.
	if len(cert.UnhandledCriticalExtensions) == 0 {
		t.Fatalf("expected critical SAN with otherName to appear in UnhandledCriticalExtensions")
	}

	info, err := ParseCSIPAUSCert(cert)
	if err != nil {
		t.Fatalf("ParseCSIPAUSCert() error = %v", err)
	}
	if !info.HasHardwareModuleName {
		t.Fatalf("expected HasHardwareModuleName = true")
	}
	if info.HardwareModuleType != "1.3.6.1.4.1.55555.1.2" {
		t.Fatalf("HardwareModuleType = %q, want 1.3.6.1.4.1.55555.1.2", info.HardwareModuleType)
	}
	if info.HardwareModuleSerial != "INV-2025-0001" {
		t.Fatalf("HardwareModuleSerial = %q, want INV-2025-0001", info.HardwareModuleSerial)
	}
	if !info.IndefiniteValidity {
		t.Fatalf("expected IndefiniteValidity = true")
	}
	if len(info.LFDI) != 40 {
		t.Fatalf("LFDI length = %d, want 40 (%q)", len(info.LFDI), info.LFDI)
	}
	if len(info.SFDI) != 12 {
		t.Fatalf("SFDI length = %d, want 12 (%q)", len(info.SFDI), info.SFDI)
	}
	for _, oid := range cert.UnhandledCriticalExtensions {
		if oid.Equal(OIDSubjectAltName) {
			t.Fatalf("expected OID 2.5.29.17 to be stripped from UnhandledCriticalExtensions")
		}
	}
}

func TestParseCSIPAUSCert_NonPrintableSerialHex(t *testing.T) {
	hwType := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 2}
	cert := buildCSIPAUSTestCert(t, hwType, []byte{0x00, 0xAB, 0xCD, 0xFF}, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), false)

	info, err := ParseCSIPAUSCert(cert)
	if err != nil {
		t.Fatalf("ParseCSIPAUSCert() error = %v", err)
	}
	if info.HardwareModuleSerial != "00ABCDFF" {
		t.Fatalf("HardwareModuleSerial = %q, want 00ABCDFF", info.HardwareModuleSerial)
	}
	if info.IndefiniteValidity {
		t.Fatalf("expected IndefiniteValidity = false")
	}
}
