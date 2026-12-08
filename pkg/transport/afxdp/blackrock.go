// Package afxdp implements Tier-0 AF_XDP stateless SYN discovery primitives:
// BlackRock Feistel target permutation, SipHash-2-4 stateless SYN cookies,
// Stanford LZR win==0 middlebox instant filtering, and go-afxdp UMEM wrappers.
package afxdp

import "math"

// BlackRock implements a Feistel-network pseudorandom bijection over [0, n)
// using zero memory (O(1) space) for scan target permutation.
type BlackRock struct {
	n      uint64
	a      uint64
	b      uint64
	rounds int
	seed   uint64
}

// NewBlackRock constructs a BlackRock permutation over [0, domainSize).
func NewBlackRock(domainSize, seed uint64) *BlackRock {
	if domainSize == 0 {
		domainSize = 1
	}
	a := uint64(math.Ceil(math.Sqrt(float64(domainSize))))
	if a == 0 {
		a = 1
	}
	b := (domainSize + a - 1) / a
	return &BlackRock{
		n:      domainSize,
		a:      a,
		b:      b,
		rounds: 4,
		seed:   seed,
	}
}

// Permute maps index i in [0, n) bijectively to a pseudorandom value in [0, n).
func (br *BlackRock) Permute(i uint64) uint64 {
	if br.n <= 1 {
		return 0
	}
	if i >= br.n {
		i %= br.n
	}
	c := br.fe(i)
	for c >= br.n {
		c = br.fe(c)
	}
	return c
}

func (br *BlackRock) fe(m uint64) uint64 {
	L := m % br.a
	R := m / br.a
	for j := 0; j < br.rounds; j++ {
		f := roundHash(R, uint64(j), br.seed)
		if j%2 == 0 {
			L = (L + f) % br.a
			tmp := L
			L = R
			R = tmp
		} else {
			L = (L + f) % br.b
			tmp := L
			L = R
			R = tmp
		}
	}
	if br.rounds%2 == 1 {
		return br.a*L + R
	}
	return br.a*R + L
}

func roundHash(right, round, seed uint64) uint64 {
	// SplitMix64 mixing function
	x := right ^ (round * 0x9e3779b97f4a7c15) ^ seed
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}
