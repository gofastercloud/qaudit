package tlsraw

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/iobuf"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

func buildCSIPAUSTestCertDER(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	hwValBytes, err := asn1.Marshal(struct {
		HWType      asn1.ObjectIdentifier
		HWSerialNum []byte
	}{
		HWType:      asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1, 2},
		HWSerialNum: []byte("DER-998877"),
	})
	if err != nil {
		t.Fatalf("marshal hwModuleName: %v", err)
	}

	typeIDBytes, err := asn1.Marshal(pki.OIDHardwareModuleName)
	if err != nil {
		t.Fatalf("marshal OID: %v", err)
	}
	explicitValBytes, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      hwValBytes,
	})
	if err != nil {
		t.Fatalf("marshal explicit val: %v", err)
	}
	otherNameBytes := append(typeIDBytes, explicitValBytes...)
	sanBytes, err := asn1.Marshal([]asn1.RawValue{{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      otherNameBytes,
	}})
	if err != nil {
		t.Fatalf("marshal SAN: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: "csip-aus-utility.example"},
		NotBefore:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     pki.IndefiniteNotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{{
			Id:       pki.OIDSubjectAltName,
			Critical: true,
			Value:    sanBytes,
		}},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return der
}

// clientHelloOffersCipher parses a TLS record containing a ClientHello and checks if targetCipher is offered.
func clientHelloOffersCipher(rec []byte, targetCipher uint16) bool {
	if len(rec) < 4+38 || rec[0] != 0x01 {
		return false
	}
	pos := 4 + 2 + 32 // handshake hdr (4) + version (2) + random (32)
	if pos >= len(rec) {
		return false
	}
	sidLen := int(rec[pos])
	pos += 1 + sidLen
	if pos+2 > len(rec) {
		return false
	}
	csLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
	pos += 2
	if pos+csLen > len(rec) {
		return false
	}
	for i := 0; i+1 < csLen; i += 2 {
		if binary.BigEndian.Uint16(rec[pos+i:pos+i+2]) == targetCipher {
			return true
		}
	}
	return false
}

func buildTLS12CCM8ServerFlight(certDER []byte) []byte {
	// ServerHello: version=0x0303, random(32), sidLen=0, cipher=0xC0AE, comp=0, extLen=0
	shBody := make([]byte, 2+32+1+2+1+2)
	binary.BigEndian.PutUint16(shBody[0:2], VersionTLS12)
	// random[2:34] zeros (no TLS 1.3 downgrade sentinel)
	shBody[34] = 0 // session_id len
	binary.BigEndian.PutUint16(shBody[35:37], 0xC0AE)
	shBody[37] = 0 // compression null
	binary.BigEndian.PutUint16(shBody[38:40], 0)

	shMsg := make([]byte, 4+len(shBody))
	shMsg[0] = 0x02
	shMsg[1] = byte(len(shBody) >> 16)
	shMsg[2] = byte(len(shBody) >> 8)
	shMsg[3] = byte(len(shBody))
	copy(shMsg[4:], shBody)

	// Certificate message: 3-byte list len + 3-byte cert len + certDER
	certEntryLen := 3 + len(certDER)
	certBody := make([]byte, 3+certEntryLen)
	certBody[0] = byte(certEntryLen >> 16)
	certBody[1] = byte(certEntryLen >> 8)
	certBody[2] = byte(certEntryLen)
	certBody[3] = byte(len(certDER) >> 16)
	certBody[4] = byte(len(certDER) >> 8)
	certBody[5] = byte(len(certDER))
	copy(certBody[6:], certDER)

	certMsg := make([]byte, 4+len(certBody))
	certMsg[0] = 0x0b
	certMsg[1] = byte(len(certBody) >> 16)
	certMsg[2] = byte(len(certBody) >> 8)
	certMsg[3] = byte(len(certBody))
	copy(certMsg[4:], certBody)

	// ServerHelloDone: type=0x0e, len=0
	shdMsg := []byte{0x0e, 0x00, 0x00, 0x00}

	flight := append(shMsg, certMsg...)
	flight = append(flight, shdMsg...)

	rec := make([]byte, 5+len(flight))
	rec[0] = 0x16 // handshake
	binary.BigEndian.PutUint16(rec[1:3], VersionTLS12)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(flight)))
	copy(rec[5:], flight)
	return rec
}

func TestProbe_CSIPAUSTLS12CCM8Only(t *testing.T) {
	certDER := buildCSIPAUSTestCertDER(t)
	flight := buildTLS12CCM8ServerFlight(certDER)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				var hdr [5]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				if hdr[0] != 0x16 {
					// Not a TLS handshake record (e.g. SSLv2 probe)
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				if recLen > 16384 {
					return
				}
				body := make([]byte, recLen)
				if _, err := io.ReadFull(c, body); err != nil {
					return
				}
				if clientHelloOffersCipher(body, 0xC0AE) {
					_, _ = c.Write(flight)
				} else {
					// TLS 1.2 fatal handshake_failure alert
					_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
				}
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	kr, err := iobuf.NewKeyRing(16, time.Hour)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	defer kr.Close()

	dialer, err := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	if err != nil {
		t.Fatalf("NewUltraFastDialer: %v", err)
	}

	prober := NewProber(dialer, ProbeOptions{
		Timeout:      2 * time.Second,
		KeyRing:      kr,
		Slabs:        iobuf.NewSlabPool(),
		SkipSNICheck: true,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tx, err := prober.Probe(ctx, model.Target{
		FQDN:      "csip-aus-utility.example",
		IP:        host,
		Port:      uint16(port),
		Transport: model.TransportTLS,
		SNI:       "csip-aus-utility.example",
	})
	if err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if len(tx.Errors) != 0 {
		t.Fatalf("expected zero tx.Errors, got %v", tx.Errors)
	}
	if !tx.CSIPAUSTLSCCM8Supported {
		t.Fatalf("expected CSIPAUSTLSCCM8Supported = true")
	}
	if tx.NegotiatedVersion != "TLS 1.2" {
		t.Fatalf("NegotiatedVersion = %q, want TLS 1.2", tx.NegotiatedVersion)
	}
	if tx.NegotiatedCipherID != 0xC0AE {
		t.Fatalf("NegotiatedCipherID = 0x%04X, want 0xC0AE", tx.NegotiatedCipherID)
	}
	if tx.NegotiatedCipher != "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8" {
		t.Fatalf("NegotiatedCipher = %q, want TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", tx.NegotiatedCipher)
	}
	if len(tx.Certificates) != 1 {
		t.Fatalf("len(Certificates) = %d, want 1", len(tx.Certificates))
	}
	leaf := tx.Certificates[0]
	if leaf.HardwareModuleType != "1.3.6.1.4.1.55555.1.2" {
		t.Fatalf("HardwareModuleType = %q, want 1.3.6.1.4.1.55555.1.2", leaf.HardwareModuleType)
	}
	if leaf.HardwareModuleSerial != "DER-998877" {
		t.Fatalf("HardwareModuleSerial = %q, want DER-998877", leaf.HardwareModuleSerial)
	}
	if !leaf.IndefiniteValidity {
		t.Fatalf("expected IndefiniteValidity = true")
	}
	if len(leaf.LFDI) != 40 {
		t.Fatalf("LFDI len = %d, want 40 (%q)", len(leaf.LFDI), leaf.LFDI)
	}
	if len(leaf.SFDI) != 12 {
		t.Fatalf("SFDI len = %d, want 12 (%q)", len(leaf.SFDI), leaf.SFDI)
	}

	parsed, err := x509.ParseCertificate(leaf.RawDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if _, err := pki.ParseCSIPAUSCert(parsed); err != nil {
		t.Fatalf("ParseCSIPAUSCert: %v", err)
	}
	for _, oid := range parsed.UnhandledCriticalExtensions {
		if oid.Equal(pki.OIDSubjectAltName) {
			t.Fatalf("expected OID 2.5.29.17 stripped from UnhandledCriticalExtensions")
		}
	}
}
