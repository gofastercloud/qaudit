package tlsraw

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"testing"
	"time"
)

func TestDeltaHRRCVE2673AndMLDSAExt50AndDowngrdAndRFC9345(t *testing.T) {
	// 1. CVE-2026-2673 HRR tuple-flattening detection
	p11EC := &ServerResponse{NegotiatedVersion: VersionTLS13, KeyShareGroup: GroupX25519MLKEM768}
	defClassical := &ServerResponse{NegotiatedVersion: VersionTLS13, KeyShareGroup: GroupX25519}
	defHRR := &ServerResponse{NegotiatedVersion: VersionTLS13, IsHelloRetryRequest: true, KeyShareGroup: GroupX25519MLKEM768}
	if !DetectHRRPQCDowngrade(p11EC, defClassical) {
		t.Fatal("expected DetectHRRPQCDowngrade to trigger when deferred probe skipped HRR")
	}
	if DetectHRRPQCDowngrade(p11EC, defHRR) {
		t.Fatal("unexpected DetectHRRPQCDowngrade when server properly sent HRR")
	}

	// 2. ML-DSA ext 0x0032 DPI drop detection
	baseOK := &ServerResponse{CipherSuite: 0x1302}
	if !DetectMLDSAExt50Drop(baseOK, &ServerResponse{TCPCloseMode: "rst"}, nil) {
		t.Fatal("expected DetectMLDSAExt50Drop on ext50 RST while baseline succeeded")
	}
	// Baseline templates MUST omit ML-DSA from 0x0032
	if len(TemplateMLDSAExt50.Head) == 0 {
		t.Fatal("TemplateMLDSAExt50 empty")
	}

	// 3. RFC 8446 §4.1.3 DOWNGRD sentinel detection
	r12NoSentinel := &ServerResponse{NegotiatedVersion: VersionTLS12, CipherSuite: 0xC02F}
	missing, active := CheckDowngradeSentinel(true, false, r12NoSentinel)
	if !missing || active {
		t.Fatalf("expected missing=true, active=false; got %v, %v", missing, active)
	}
	r12WithSentinel := &ServerResponse{NegotiatedVersion: VersionTLS12, CipherSuite: 0xC02F}
	copy(r12WithSentinel.ServerRandom[24:32], downgradeSentinelTLS12)
	missing, active = CheckDowngradeSentinel(false, true, r12WithSentinel)
	if missing || !active {
		t.Fatalf("expected active=true when TLS 1.3 failed and TLS 1.2 carried DOWNGRD\\x01; got %v, %v", missing, active)
	}

	// 4. RFC 9345 Delegated Credential under PQC/Composite leaf
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "pqc-leaf.example"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{
			Id:    OIDDelegationUsage,
			Value: []byte{0x05, 0x00},
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)

	// Encode Credential { valid_time(3600s), SigECDSASecp256r1SHA256, fake SPKI }
	var dcBuf []byte
	dcBuf = binary.BigEndian.AppendUint32(dcBuf, 3600)
	dcBuf = binary.BigEndian.AppendUint16(dcBuf, SigECDSASecp256r1SHA256)
	spki := []byte{0x30, 0x03, 0x01, 0x02, 0x03}
	dcBuf = append(dcBuf, 0x00, 0x00, byte(len(spki)))
	dcBuf = append(dcBuf, spki...)

	dcInfo, err := ParseDelegatedCredential(dcBuf, leaf)
	if err != nil {
		t.Fatal(err)
	}
	if !dcInfo.LeafHasDelegationOID || !dcInfo.LeafHasDigitalSigKU || !dcInfo.ValidLifetimeBoundOK {
		t.Fatalf("unexpected DC validation flags: %+v", dcInfo)
	}
}
