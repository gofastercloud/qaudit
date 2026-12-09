package intel

import (
	"crypto/fips140"
	"crypto/sha1"
	"encoding/hex"
	"strings"
	"testing"
)

func TestSSLBLParseAndLookup(t *testing.T) {
	fakeDER := []byte("synthetic-malicious-certificate-der")
	var sum [sha1.Size]byte
	fips140.WithoutEnforcement(func() {
		sum = sha1.Sum(fakeDER)
	})
	fp := hex.EncodeToString(sum[:])

	csvData := strings.Join([]string{
		"# abuse.ch SSLBL SSL Certificate Blacklist (CC0)",
		"# Listingdate,SHA1,Listingreason",
		"2026-12-01 09:00:00," + strings.ToUpper(fp) + ",CobaltStrike C2",
		"2026-12-02 10:00:00,invalid-short-hash,Ignored",
	}, "\n")

	store, err := ParseSSLBLCSV(strings.NewReader(csvData))
	if err != nil {
		t.Fatalf("ParseSSLBLCSV: %v", err)
	}
	if store.Count() != 1 {
		t.Fatalf("expected 1 valid entry, got %d", store.Count())
	}

	entry, ok := store.LookupDER(fakeDER)
	if !ok {
		t.Fatalf("expected DER lookup to match SHA-1 %s", fp)
	}
	if entry.Reason != "CobaltStrike C2" {
		t.Fatalf("unexpected reason %q", entry.Reason)
	}

	if _, ok := store.LookupDER([]byte("benign-cert-der")); ok {
		t.Fatal("unexpected match for benign certificate DER")
	}
}
