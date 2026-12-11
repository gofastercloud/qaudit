package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/gofastercloud/qaudit/pkg/pki/truststore"
)

func TestRFC10073CompositeSignVerifyAndFlipFailure(t *testing.T) {
	oid := "1.3.6.1.5.5.7.6.39" // MLDSA44-Ed25519-SHA512
	spec := compositeOIDRegistry[oid]

	mlPub, mlPriv, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mlPubBytes, _ := mlPub.MarshalBinary()

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	compSPKI, _ := asn1.Marshal([]asn1.BitString{
		{Bytes: mlPubBytes, BitLength: len(mlPubBytes) * 8},
		{Bytes: edPub, BitLength: len(edPub) * 8},
	})

	msg := []byte("tbs-certificate-test-payload")
	ph := sha512.Sum512(msg)
	mPrime := append([]byte(compositeDomainPrefix+spec.Label), 0x00)
	mPrime = append(mPrime, ph[:]...)

	var mlSig [mldsa44.SignatureSize]byte
	if err := mldsa44.SignTo(mlPriv, mPrime, nil, false, mlSig[:]); err != nil {
		t.Fatal(err)
	}
	edSig := ed25519.Sign(edPriv, mPrime)

	compSig, _ := asn1.Marshal([]asn1.BitString{
		{Bytes: mlSig[:], BitLength: len(mlSig) * 8},
		{Bytes: edSig, BitLength: len(edSig) * 8},
	})

	if err := VerifyCompositeSignature(oid, compSPKI, msg, compSig, nil); err != nil {
		t.Fatalf("VerifyCompositeSignature valid failed: %v", err)
	}

	// Flip 1 bit in ML-DSA half -> MUST fail
	badML := append([]byte(nil), mlSig[:]...)
	badML[10] ^= 0x01
	compSigBadML, _ := asn1.Marshal([]asn1.BitString{
		{Bytes: badML, BitLength: len(badML) * 8},
		{Bytes: edSig, BitLength: len(edSig) * 8},
	})
	if err := VerifyCompositeSignature(oid, compSPKI, msg, compSigBadML, nil); err == nil {
		t.Fatalf("expected failure when 1 bit flipped in ML-DSA half")
	}

	// Flip 1 bit in Ed25519 half -> MUST fail
	badEd := append([]byte(nil), edSig...)
	badEd[5] ^= 0x01
	compSigBadEd, _ := asn1.Marshal([]asn1.BitString{
		{Bytes: mlSig[:], BitLength: len(mlSig) * 8},
		{Bytes: badEd, BitLength: len(badEd) * 8},
	})
	if err := VerifyCompositeSignature(oid, compSPKI, msg, compSigBadEd, nil); err == nil {
		t.Fatalf("expected failure when 1 bit flipped in traditional Ed25519 half")
	}

	// Component reuse check
	comps, err := ParseCompositeKeyComponents(spec, compSPKI)
	if err != nil || len(comps) != 2 {
		t.Fatalf("ParseCompositeKeyComponents: %v", err)
	}
	reused := DetectStandaloneComponentReuse([]string{comps[0].SPKISHA256, comps[1].SPKISHA256}, []string{comps[1].SPKISHA256})
	if len(reused) != 1 || reused[0] != comps[1].SPKISHA256 {
		t.Fatalf("expected standalone reuse detection, got %v", reused)
	}
}

func TestRFC9881_9909_9935_ASN1Profiles(t *testing.T) {
	buildSyntheticCert := func(spkiOID asn1.ObjectIdentifier, spkiParams asn1.RawValue, sigOID asn1.ObjectIdentifier) []byte {
		tbs, _ := asn1.Marshal(struct {
			V   int `asn1:"optional,explicit,tag:0,default:0"`
			Ser *big.Int
			Sig pkix.AlgorithmIdentifier
			Iss pkix.RDNSequence
			Val struct {
				NotBefore, NotAfter time.Time
			}
			Sub pkix.RDNSequence
			Key asn1SPKI
		}{
			V:   2,
			Ser: big.NewInt(1),
			Sig: pkix.AlgorithmIdentifier{Algorithm: sigOID},
			Iss: pkix.RDNSequence{{pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "CA"}}},
			Val: struct{ NotBefore, NotAfter time.Time }{time.Now().Add(-time.Hour), time.Now().Add(time.Hour)},
			Sub: pkix.RDNSequence{{pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "Leaf"}}},
			Key: asn1SPKI{
				Algorithm: pkix.AlgorithmIdentifier{Algorithm: spkiOID, Parameters: spkiParams},
				PublicKey: asn1.BitString{Bytes: []byte{1, 2, 3, 4}, BitLength: 32},
			},
		})
		der, _ := asn1.Marshal(struct {
			TBS asn1.RawValue
			Sig pkix.AlgorithmIdentifier
			Val asn1.BitString
		}{
			TBS: asn1.RawValue{FullBytes: tbs},
			Sig: pkix.AlgorithmIdentifier{Algorithm: sigOID},
			Val: asn1.BitString{Bytes: []byte{5, 6}, BitLength: 16},
		})
		return der
	}

	// 1. RFC 9881 rejects HashML-DSA
	hashMLCert := buildSyntheticCert(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 32}, asn1.RawValue{}, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 32})
	inspHash, err := InspectPQCCertificate(hashMLCert)
	if err != nil || len(inspHash.Violations) == 0 {
		t.Fatalf("expected RFC 9881 HashML-DSA rejection, got %+v err=%v", inspHash, err)
	}

	// 2. RFC 9909 accepts HashSLH-DSA
	slhCert := buildSyntheticCert(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 35}, asn1.RawValue{}, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 35})
	inspSLH, err := InspectPQCCertificate(slhCert)
	if err != nil || inspSLH.Standard != "RFC9909" || len(inspSLH.Violations) != 0 {
		t.Fatalf("expected RFC 9909 HashSLH-DSA acceptance, got %+v err=%v", inspSLH, err)
	}

	// 3. RFC 9935 parses ML-KEM-768 SPKI signed by ML-DSA issuer
	kemCert := buildSyntheticCert(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}, asn1.RawValue{}, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19})
	inspKEM, err := InspectPQCCertificate(kemCert)
	if err != nil || inspKEM.Standard != "RFC9935" || inspKEM.AlgorithmName != "ML-KEM-768" || len(inspKEM.Violations) != 0 {
		t.Fatalf("expected RFC 9935 ML-KEM-768 parse, got %+v err=%v", inspKEM, err)
	}
}

func TestRFC9773CertID_ChromeV18EKU_And_TrustStore(t *testing.T) {
	// 1. RFC 9773 CertID with MSB >= 0x80 serial (leading 0x00 ASN.1 sign pad byte preserved)
	aki := []byte{0x01, 0x02, 0x03, 0x04}
	serialWithSignPad := []byte{0x00, 0x87, 0x65, 0x43}
	cid, err := BuildARICertID(aki, serialWithSignPad)
	if err != nil || strings.Contains(cid, "=") || !strings.HasPrefix(cid, "AQIDBA.AIdlQw") {
		t.Fatalf("unexpected RFC 9773 CertID: %q err=%v", cid, err)
	}

	ariSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "21600")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"suggestedWindow": map[string]any{
				"start": time.Now().Add(-2 * time.Hour).Format(time.RFC3339),
				"end":   time.Now().Add(-1 * time.Hour).Format(time.RFC3339),
			},
			"explanationURL": "https://ca.example/incident",
		})
	}))
	defer ariSrv.Close()

	ac := NewARIClient(ariSrv.Client(), 2)
	ariResp, err := ac.CheckRenewalInfo(context.Background(), ariSrv.URL, cid, time.Now().UTC())
	if err != nil || !ariResp.EmergencyActive {
		t.Fatalf("expected ARI EmergencyActive=true, got %+v err=%v", ariResp, err)
	}

	// 2. Chrome v1.8 clientAuth EKU boundary: 2027-03-14 warning vs 2027-03-15 CRITICAL vs Private PKI PASS
	priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	makeEKUCert := func(nb time.Time) *x509.Certificate {
		der, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "mtls.example.com"},
			NotBefore:    nb,
			NotAfter:     nb.Add(30 * 24 * time.Hour),
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}, &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "CA"},
		}, &priv.PublicKey, priv)
		c, _ := x509.ParseCertificate(der)
		return c
	}

	preLeaf := makeEKUCert(time.Date(2027, 3, 14, 23, 59, 59, 0, time.UTC))
	fPre := EvaluatePKIProfile(preLeaf.NotBefore, "mtls.example.com:443", []*x509.Certificate{preLeaf}, true, "", true, false)
	if len(fPre) == 0 || fPre[0].RuleID != "MTLS_PUBLIC_CERT_RENEWAL_BREAK" {
		t.Fatalf("expected MTLS_PUBLIC_CERT_RENEWAL_BREAK warning on 2027-03-14, got %+v", fPre)
	}

	postLeaf := makeEKUCert(time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC))
	fPost := EvaluatePKIProfile(postLeaf.NotBefore, "mtls.example.com:443", []*x509.Certificate{postLeaf}, true, "", true, false)
	if len(fPost) == 0 || fPost[0].RuleID != "CHROME-V18-LEAF-CLIENTAUTH" {
		t.Fatalf("expected CRITICAL CHROME-V18-LEAF-CLIENTAUTH on 2027-03-15, got %+v", fPost)
	}

	fPriv := EvaluatePKIProfile(postLeaf.NotBefore, "mtls.internal:443", []*x509.Certificate{postLeaf}, false, "", true, false)
	if len(fPriv) != 0 {
		t.Fatalf("expected private-PKI mTLS cert to pass, got %+v", fPriv)
	}

	// 3. 4-Store TrustStore + compromised CVE-2026-111943 SPKI block across all stores
	ts := truststore.NewTrustStore()
	spkiSum := sha256.Sum256(postLeaf.RawSubjectPublicKeyInfo)
	spkiHex := hex.EncodeToString(spkiSum[:])
	csvData := "Subject Public Key Info SHA-256,Chrome Status,Mozilla Status,Apple Status,Microsoft Status\n" +
		spkiHex + ",Included,Included,Included,Included\n"
	if n, err := ts.LoadCCADBCSV(strings.NewReader(csvData)); err != nil || n != 1 {
		t.Fatalf("LoadCCADBCSV n=%d err=%v", n, err)
	}
	vTrusted := ts.EvaluateChain([]*x509.Certificate{postLeaf})
	if !vTrusted.ChromeTrusted || !vTrusted.MozillaTrusted || !vTrusted.AppleTrusted || !vTrusted.MicrosoftTrusted {
		t.Fatalf("expected all 4 stores trusted, got %+v", vTrusted)
	}
	ts.AddCompromisedSPKI(spkiHex, "CVE-2026-111943 eMudhra P-384 compromise")
	vComp := ts.EvaluateChain([]*x509.Certificate{postLeaf})
	if !vComp.CompromisedKey || vComp.ChromeTrusted || vComp.MozillaTrusted || vComp.AppleTrusted || vComp.MicrosoftTrusted {
		t.Fatalf("expected compromised SPKI blocked across all 4 stores, got %+v", vComp)
	}
}

func TestAllRFC9881_9909_9935_OIDs(t *testing.T) {
	buildMinimalPQCCert := func(spkiOID, sigOID asn1.ObjectIdentifier, pubKey []byte) []byte {
		tbs, _ := asn1.Marshal(struct {
			V   int `asn1:"optional,explicit,tag:0,default:0"`
			Ser *big.Int
			Sig pkix.AlgorithmIdentifier
			Iss pkix.RDNSequence
			Val struct {
				NotBefore, NotAfter time.Time
			}
			Sub pkix.RDNSequence
			Key asn1SPKI
		}{
			V:   2,
			Ser: big.NewInt(1),
			Sig: pkix.AlgorithmIdentifier{Algorithm: sigOID},
			Iss: pkix.RDNSequence{{pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "CA"}}},
			Val: struct{ NotBefore, NotAfter time.Time }{time.Now().Add(-time.Hour), time.Now().Add(time.Hour)},
			Sub: pkix.RDNSequence{{pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "Leaf"}}},
			Key: asn1SPKI{
				Algorithm: pkix.AlgorithmIdentifier{Algorithm: spkiOID},
				PublicKey: asn1.BitString{Bytes: pubKey, BitLength: len(pubKey) * 8},
			},
		})
		der, _ := asn1.Marshal(struct {
			TBS asn1.RawValue
			Sig pkix.AlgorithmIdentifier
			Val asn1.BitString
		}{
			TBS: asn1.RawValue{FullBytes: tbs},
			Sig: pkix.AlgorithmIdentifier{Algorithm: sigOID},
			Val: asn1.BitString{Bytes: []byte{5, 6}, BitLength: 16},
		})
		return der
	}

	if len(PureMLDSAOIDs) != 3 {
		t.Fatalf("expected 3 PureMLDSAOIDs, got %d", len(PureMLDSAOIDs))
	}
	if len(ForbiddenHashMLDSAOIDs) != 3 {
		t.Fatalf("expected 3 ForbiddenHashMLDSAOIDs, got %d", len(ForbiddenHashMLDSAOIDs))
	}
	if len(SLHDSAOIDs) != 24 {
		t.Fatalf("expected 24 SLHDSAOIDs (12 pure + 12 HashSLH-DSA), got %d", len(SLHDSAOIDs))
	}
	if len(MLKEMSPKIOIDs) != 3 {
		t.Fatalf("expected 3 MLKEMSPKIOIDs, got %d", len(MLKEMSPKIOIDs))
	}

	for oidStr, wantName := range PureMLDSAOIDs {
		oid := mustParseOID(t, oidStr)
		der := buildMinimalPQCCert(oid, oid, []byte{0x01, 0x02, 0x03})
		insp, err := InspectPQCCertificate(der)
		if err != nil || insp.Standard != "RFC9881" || insp.AlgorithmName != wantName || len(insp.Violations) != 0 {
			t.Fatalf("PureMLDSA %s (%s): got %+v err=%v", oidStr, wantName, insp, err)
		}
	}

	for oidStr, wantName := range ForbiddenHashMLDSAOIDs {
		oid := mustParseOID(t, oidStr)
		der := buildMinimalPQCCert(oid, oid, []byte{0x01, 0x02, 0x03})
		insp, err := InspectPQCCertificate(der)
		if err != nil || insp.Standard != "RFC9881" || insp.AlgorithmName != wantName || len(insp.Violations) == 0 {
			t.Fatalf("ForbiddenHashMLDSA %s (%s): expected violation, got %+v err=%v", oidStr, wantName, insp, err)
		}
	}

	for oidStr, wantName := range SLHDSAOIDs {
		oid := mustParseOID(t, oidStr)
		der := buildMinimalPQCCert(oid, oid, []byte{0x01, 0x02, 0x03})
		insp, err := InspectPQCCertificate(der)
		if err != nil || insp.Standard != "RFC9909" || insp.AlgorithmName != wantName || len(insp.Violations) != 0 {
			t.Fatalf("SLHDSA %s (%s): got %+v err=%v", oidStr, wantName, insp, err)
		}
	}

	issuerSigOID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18} // ML-DSA-65
	for oidStr, wantName := range MLKEMSPKIOIDs {
		oid := mustParseOID(t, oidStr)
		der := buildMinimalPQCCert(oid, issuerSigOID, []byte{0x04, 0x05, 0x06})
		insp, err := InspectPQCCertificate(der)
		if err != nil || insp.Standard != "RFC9935" || insp.AlgorithmName != wantName || len(insp.Violations) != 0 {
			t.Fatalf("MLKEM SPKI %s (%s): got %+v err=%v", oidStr, wantName, insp, err)
		}
	}
}

func mustParseOID(t *testing.T, s string) asn1.ObjectIdentifier {
	t.Helper()
	parts := strings.Split(s, ".")
	oid := make(asn1.ObjectIdentifier, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			t.Fatalf("invalid OID part %q in %q: %v", p, s, err)
		}
		oid = append(oid, n)
	}
	return oid
}

func FuzzRFC10073CompositeASN1(f *testing.F) {
	f.Add([]byte{0x30, 0x06, 0x03, 0x01, 0x00, 0x03, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = InspectPQCCertificate(data)
		_ = VerifyCompositeSignature("1.3.6.1.5.5.7.6.39", data, []byte("m"), data, nil)
	})
}
