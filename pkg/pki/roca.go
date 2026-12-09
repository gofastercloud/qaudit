package pki

import (
	"crypto/rsa"
	"crypto/x509"
	"math/big"
)

// rocaPrimes are the 17 odd primes (3..61) that divide every Infineon RSALib
// primorial (M_39, M_71, M_126) used in ROCA (CVE-2017-15361) key generation.
// Because every prime <= 61 fits in a uint64 bitmask, checking subgroup
// membership of N mod p in <65537> mod p is exact and O(1) per prime.
var rocaPrimes = [...]uint64{
	3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61,
}

var rocaMasks [len(rocaPrimes)]uint64

func init() {
	for i, p := range rocaPrimes {
		var mask uint64
		v := uint64(1)
		base := uint64(65537) % p
		for {
			bit := uint64(1) << v
			if mask&bit != 0 {
				break
			}
			mask |= bit
			v = (v * base) % p
		}
		rocaMasks[i] = mask
	}
}

// IsROCAWeakModulus tests whether an RSA modulus N exhibits the Infineon RSALib
// primorial fingerprint associated with ROCA (CVE-2017-15361).
// Pure local math with zero network I/O.
func IsROCAWeakModulus(n *big.Int) bool {
	if n == nil || n.Sign() <= 0 {
		return false
	}
	var rem big.Int
	var mod big.Int
	for i, p := range rocaPrimes {
		mod.SetUint64(p)
		rem.Mod(n, &mod)
		r := rem.Uint64()
		if rocaMasks[i]&(uint64(1)<<r) == 0 {
			return false
		}
	}
	return true
}

// IsROCAWeakCert reports whether cert carries an RSA public key vulnerable to
// ROCA (CVE-2017-15361).
func IsROCAWeakCert(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || pub == nil {
		return false
	}
	return IsROCAWeakModulus(pub.N)
}

// IsROCAWeakDER parses an ASN.1 DER X.509 certificate and tests its RSA modulus
// against the ROCA (CVE-2017-15361) fingerprint.
func IsROCAWeakDER(rawDER []byte) bool {
	if len(rawDER) == 0 {
		return false
	}
	cert, err := x509.ParseCertificate(rawDER)
	if err != nil {
		return false
	}
	return IsROCAWeakCert(cert)
}
