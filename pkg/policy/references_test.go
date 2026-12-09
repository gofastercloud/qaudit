package policy

import (
	"strings"
	"testing"
)

func TestProfileReferencesCanonicalAndCopy(t *testing.T) {
	refs := ProfileReferences()
	if len(refs) != 10 {
		t.Fatalf("len(ProfileReferences()) = %d, want 10", len(refs))
	}

	expectedOrder := []string{
		"asd-ism-2030",
		"nist-ir-8547",
		"nsa-cnsa-2.0",
		"uk-ncsc-2035",
		"canada-itsm-40-001",
		"nzism-pqc",
		"cabf-2026",
		"chrome-164",
		"cisa-kev",
		"ietf-tls13",
	}
	for i, wantID := range expectedOrder {
		if refs[i].ID != wantID {
			t.Errorf("refs[%d].ID = %q, want %q", i, refs[i].ID, wantID)
		}
		if !strings.HasPrefix(refs[i].URL, "https://") {
			t.Errorf("refs[%d].URL = %q, want https:// prefix", i, refs[i].URL)
		}
		if refs[i].Authority == "" || refs[i].Title == "" || refs[i].Summary == "" {
			t.Errorf("refs[%d] has empty field: %+v", i, refs[i])
		}
	}

	// Mutating returned slice must not affect subsequent calls.
	refs[0].ID = "mutated"
	again := ProfileReferences()
	if again[0].ID != "asd-ism-2030" {
		t.Fatalf("ProfileReferences() did not return a copy; got %q", again[0].ID)
	}
}

func TestLookupProfileReference(t *testing.T) {
	cases := []struct {
		input  string
		wantID string
		wantOK bool
	}{
		{input: "asd-ism-2030", wantID: "asd-ism-2030", wantOK: true},
		{input: "NIST-IR-8547", wantID: "nist-ir-8547", wantOK: true},
		{input: "  nsa-cnsa-2.0  ", wantID: "nsa-cnsa-2.0", wantOK: true},
		{input: "cisa-bod-26-04", wantID: "cisa-kev", wantOK: true},
		{input: "ASD-ISM-2026-12", wantID: "asd-ism-2030", wantOK: true},
		{input: "rfc8446", wantID: "ietf-tls13", wantOK: true},
		{input: "RFC10024", wantID: "ietf-tls13", wantOK: true},
		{input: "", wantOK: false},
		{input: "unknown-profile", wantOK: false},
	}

	for _, tc := range cases {
		got, ok := LookupProfileReference(tc.input)
		if ok != tc.wantOK {
			t.Errorf("LookupProfileReference(%q) ok = %v, want %v", tc.input, ok, tc.wantOK)
			continue
		}
		if ok && got.ID != tc.wantID {
			t.Errorf("LookupProfileReference(%q).ID = %q, want %q", tc.input, got.ID, tc.wantID)
		}
	}
}
