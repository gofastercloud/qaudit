// Package policy evaluates cryptographic transcripts and X.509 certificate chains
// against CA/B Forum SC-081v3, Chrome Root Program P-256 CA distrust,
// ZLint v3, and Five Eyes PQC compliance packs.
package policy

import (
	"crypto/fips140"
	"crypto/sha256"
	"sync"

	zcx509 "github.com/zmap/zcrypto/x509"
	"github.com/zmap/zlint/v3"
	"github.com/zmap/zlint/v3/lint"
)

// CachedLintSummary stores compact ZLint outcomes per unique DER certificate.
type CachedLintSummary struct {
	Errors   []string
	Warnings []string
	Fatals   []string
}

type memoShard struct {
	mu sync.RWMutex
	m  map[[32]byte]*CachedLintSummary
}

// CertMemoCache memoizes ZLint v3 evaluations keyed by sha256(rawCertDER).
type CertMemoCache struct {
	shards [64]memoShard
}

// NewCertMemoCache initializes a sharded DER SHA-256 memoization cache.
func NewCertMemoCache() *CertMemoCache {
	c := &CertMemoCache{}
	for i := range c.shards {
		c.shards[i].m = make(map[[32]byte]*CachedLintSummary)
	}
	return c
}

// LintDER returns cached ZLint findings for rawDER, computing and caching on a miss.
// Cache hits perform zero allocations.
func (c *CertMemoCache) LintDER(rawDER []byte) (*CachedLintSummary, error) {
	if len(rawDER) == 0 {
		return nil, nil
	}
	sum := sha256.Sum256(rawDER)
	return c.LintByHash(sum, rawDER)
}

// LintByHash looks up by precomputed SHA-256 digest with zero allocations on cache hit.
func (c *CertMemoCache) LintByHash(sum [32]byte, rawDER []byte) (*CachedLintSummary, error) {
	sh := &c.shards[sum[0]&63]
	sh.mu.RLock()
	if hit, ok := sh.m[sum]; ok {
		sh.mu.RUnlock()
		return hit, nil
	}
	sh.mu.RUnlock()

	var cert *zcx509.Certificate
	var err error
	var rs *zlint.ResultSet
	fips140.WithoutEnforcement(func() {
		cert, err = zcx509.ParseCertificate(rawDER)
		if err != nil {
			return
		}
		rs = zlint.LintCertificate(cert)
	})
	if err != nil {
		return nil, err
	}
	summary := &CachedLintSummary{}
	for name, res := range rs.Results {
		if res == nil {
			continue
		}
		switch res.Status {
		case lint.Fatal:
			summary.Fatals = append(summary.Fatals, name)
		case lint.Error:
			summary.Errors = append(summary.Errors, name)
		case lint.Warn:
			summary.Warnings = append(summary.Warnings, name)
		}
	}

	sh.mu.Lock()
	sh.m[sum] = summary
	sh.mu.Unlock()
	return summary, nil
}
