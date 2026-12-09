package pki

import (
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"testing"
)

func TestIsROCAWeakModulus(t *testing.T) {
	// Construct a synthetic ROCA-structured modulus: N = k * M + (65537^a mod M)
	// where M is the product of all rocaPrimes.
	M := big.NewInt(1)
	for _, p := range rocaPrimes {
		M.Mul(M, new(big.Int).SetUint64(p))
	}
	e := big.NewInt(65537)
	a := big.NewInt(1337)
	rem := new(big.Int).Exp(e, a, M)
	k := big.NewInt(424242)
	weakN := new(big.Int).Mul(k, M)
	weakN.Add(weakN, rem)

	if !IsROCAWeakModulus(weakN) {
		t.Fatal("expected synthetic ROCA-structured modulus to be flagged as weak")
	}

	// Standard randomly generated 2048-bit RSA key must not be flagged.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	if IsROCAWeakModulus(priv.PublicKey.N) {
		t.Fatal("unexpected ROCA false positive on freshly generated 2048-bit RSA key")
	}
}
