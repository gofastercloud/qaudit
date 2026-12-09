package intel

import (
	"bufio"
	"crypto/fips140"
	"crypto/sha1"
	"encoding/hex"
	"io"
	"os"
	"strings"
)

// DefaultSSLBLURL is the free CC0 abuse.ch SSL Blacklist CSV feed.
const DefaultSSLBLURL = "https://sslbl.abuse.ch/blacklist/sslblacklist.csv"

// SSLBLEntry represents a single malicious TLS certificate fingerprint from abuse.ch SSLBL.
type SSLBLEntry struct {
	SHA1        string `json:"sha1"`
	ListingDate string `json:"listing_date,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// SSLBLStore provides zero-network-IO O(1) lookup of malicious TLS certificate SHA-1 hashes.
type SSLBLStore struct {
	entries map[string]SSLBLEntry
}

// ParseSSLBLCSV parses an abuse.ch SSLBL CSV stream (# Listingdate,SHA1,Listingreason).
func ParseSSLBLCSV(r io.Reader) (*SSLBLStore, error) {
	store := &SSLBLStore{
		entries: make(map[string]SSLBLEntry),
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ",", 3)
		if len(parts) < 2 {
			continue
		}
		sha1Hex := strings.ToLower(strings.TrimSpace(parts[1]))
		if len(sha1Hex) != 40 {
			continue
		}
		if _, err := hex.DecodeString(sha1Hex); err != nil {
			continue
		}
		reason := ""
		if len(parts) == 3 {
			reason = strings.TrimSpace(parts[2])
		}
		store.entries[sha1Hex] = SSLBLEntry{
			SHA1:        sha1Hex,
			ListingDate: strings.TrimSpace(parts[0]),
			Reason:      reason,
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return store, nil
}

// LoadSSLBLFile loads an offline abuse.ch SSLBL CSV file from disk.
func LoadSSLBLFile(path string) (*SSLBLStore, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseSSLBLCSV(f)
}

// Count returns the number of loaded certificate SHA-1 entries.
func (s *SSLBLStore) Count() int {
	if s == nil {
		return 0
	}
	return len(s.entries)
}

// LookupSHA1 looks up a 40-character hex SHA-1 fingerprint (case-insensitive).
func (s *SSLBLStore) LookupSHA1(hexSHA1 string) (SSLBLEntry, bool) {
	if s == nil || len(s.entries) == 0 {
		return SSLBLEntry{}, false
	}
	entry, ok := s.entries[strings.ToLower(strings.TrimSpace(hexSHA1))]
	return entry, ok
}

// LookupDER hashes a raw X.509 DER certificate with SHA-1 inside a scoped
// fips140.WithoutEnforcement closure and checks it against the offline SSLBL store.
func (s *SSLBLStore) LookupDER(rawDER []byte) (SSLBLEntry, bool) {
	if s == nil || len(s.entries) == 0 || len(rawDER) == 0 {
		return SSLBLEntry{}, false
	}
	var sum [sha1.Size]byte
	fips140.WithoutEnforcement(func() {
		sum = sha1.Sum(rawDER)
	})
	return s.LookupSHA1(hex.EncodeToString(sum[:]))
}
