package lab

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"time"

	"github.com/gofastercloud/qaudit/pkg/pki"
)

type labCerts struct {
	p384Gateway    tls.Certificate
	p256StartTLS   tls.Certificate
	ieeeLeaf       tls.Certificate
	ieeeClientCAs  *x509.CertPool
	expiringRSADER []byte
}

func generateLabCerts() (*labCerts, error) {
	var out *labCerts
	var genErr error

	fips140.WithoutEnforcement(func() {
		now := time.Now().UTC()

		p384GW, err := generateECDSAChain(elliptic.P384(), "gateway.lab.local", "Lab PQC Root CA", now, 30)
		if err != nil {
			genErr = err
			return
		}

		p256LDAP, err := generateECDSAChain(elliptic.P256(), "dir.lab.local", "Lab Directory Root CA", now, 90)
		if err != nil {
			genErr = err
			return
		}

		ieeeLeaf, ieeePool, err := generateIEEE20305Certs(now)
		if err != nil {
			genErr = err
			return
		}

		expDER, err := generateExpiringRSACertDER("legacy.lab.local", now, 5)
		if err != nil {
			genErr = err
			return
		}

		out = &labCerts{
			p384Gateway:    p384GW,
			p256StartTLS:   p256LDAP,
			ieeeLeaf:       ieeeLeaf,
			ieeeClientCAs:  ieeePool,
			expiringRSADER: expDER,
		}
	})

	return out, genErr
}

func generateECDSAChain(curve elliptic.Curve, leafCN, caCN string, now time.Time, validDays int) (tls.Certificate, error) {
	caKey, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: caCN, Organization: []string{"qaudit Lab"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}

	leafKey, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: leafCN, Organization: []string{"qaudit Lab"}},
		DNSNames:     []string{leafCN, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}, nil
}

func generateIEEE20305Certs(now time.Time) (tls.Certificate, *x509.CertPool, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "Utility DER Root CA", Organization: []string{"Grid Utility"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	// RFC 4108 id-on-hardwareModuleName critical SAN extension for IEEE 2030.5 LFDI/SFDI extraction.
	hwValBytes, err := asn1.Marshal(struct {
		HWType      asn1.ObjectIdentifier
		HWSerialNum []byte
	}{
		HWType:      asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1, 2},
		HWSerialNum: []byte("DER-LAB-998877"),
	})
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	typeIDBytes, err := asn1.Marshal(pki.OIDHardwareModuleName)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	explicitValBytes, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      hwValBytes,
	})
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	otherNameBytes := append(typeIDBytes, explicitValBytes...)
	sanBytes, err := asn1.Marshal([]asn1.RawValue{{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      otherNameBytes,
	}})
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: "der-gateway.utility.lab", Organization: []string{"Grid Utility"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     pki.IndefiniteNotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{{
			Id:       pki.OIDSubjectAltName,
			Critical: true,
			Value:    sanBytes,
		}},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}, pool, nil
}

func generateExpiringRSACertDER(cn string, now time.Time, validDays int) ([]byte, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2001),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Legacy Lab"}},
		DNSNames:     []string{cn, "localhost"},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
}
