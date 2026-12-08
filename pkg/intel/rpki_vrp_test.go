package intel

import (
	"net/netip"
	"testing"
)

func TestVRPRPKIMaxLengthAndROVStates(t *testing.T) {
	raw := []byte(`{
		"roas": [
			{"prefix": "203.0.113.0/20", "maxLength": 24, "asn": "AS64512", "ta": "arin"},
			{"prefix": "198.51.100.0/24", "maxLength": 24, "asn": 64513, "ta": "ripe"}
		]
	}`)
	vt, err := LoadVRPJSON(raw)
	if err != nil || vt.Count() != 2 {
		t.Fatalf("LoadVRPJSON failed: count=%d err=%v", vt.Count(), err)
	}

	// Loose maxLength (/20 announced inside /20 ROA with maxLength=24)
	r1 := vt.EvaluateROV(netip.MustParsePrefix("203.0.113.0/20"), 64512)
	if r1.State != "Valid" || !r1.LooseMaxLength {
		t.Fatalf("expected Valid + LooseMaxLength=true, got %+v", r1)
	}

	// Tight maxLength (/24 announced inside /24 ROA maxLength=24)
	r2 := vt.EvaluateROV(netip.MustParsePrefix("198.51.100.0/24"), 64513)
	if r2.State != "Valid" || r2.LooseMaxLength {
		t.Fatalf("expected Valid + LooseMaxLength=false, got %+v", r2)
	}

	// Wrong origin ASN -> Invalid
	r3 := vt.EvaluateROV(netip.MustParsePrefix("198.51.100.0/24"), 65000)
	if r3.State != "Invalid" {
		t.Fatalf("expected Invalid, got %+v", r3)
	}

	// Uncovered prefix -> NotFound
	r4 := vt.EvaluateROV(netip.MustParsePrefix("9.9.9.0/24"), 19281)
	if r4.State != "NotFound" {
		t.Fatalf("expected NotFound, got %+v", r4)
	}
}
