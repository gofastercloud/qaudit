package intel

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/gaissmai/bart"
)

// VRPRecord models a signed Validated ROA Payload entry (Routinator / rpki-client / Cloudflare rpki.json).
type VRPRecord struct {
	Prefix    netip.Prefix `json:"prefix"`
	MaxLength int          `json:"maxLength"`
	ASN       uint32       `json:"asn"`
	TA        string       `json:"ta,omitempty"`
}

// ROVResult represents RFC 6811 Route Origin Validation & RFC 9582 maxLength exposure.
type ROVResult struct {
	State          string // "Valid", "Invalid", "NotFound"
	LooseMaxLength bool   // True if Valid and VRP.MaxLength > BGPPrefix.Bits()
	CoveringVRP    *VRPRecord
}

// VRPTable indexes RPKI Validated ROA Payloads inside a zero-alloc bart routing table.
type VRPTable struct {
	table *bart.Table[[]VRPRecord]
	count int
}

type rpkiJSONFeed struct {
	ROAs []struct {
		Prefix    string `json:"prefix"`
		MaxLength int    `json:"maxLength"`
		ASN       any    `json:"asn"` // supports "AS13335" string or 13335 integer
		TA        string `json:"ta,omitempty"`
	} `json:"roas"`
}

// NewVRPTable creates an empty VRPTable.
func NewVRPTable() *VRPTable {
	return &VRPTable{table: &bart.Table[[]VRPRecord]{}}
}

// LoadVRPJSON parses Routinator / rpki-client / Cloudflare rpki.json bytes into a VRPTable.
func LoadVRPJSON(raw []byte) (*VRPTable, error) {
	var feed rpkiJSONFeed
	if err := json.Unmarshal(raw, &feed); err != nil {
		return nil, fmt.Errorf("rpki vrp parse: %w", err)
	}
	vt := NewVRPTable()
	for _, r := range feed.ROAs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(r.Prefix))
		if err != nil {
			continue
		}
		asn, ok := parseASN(r.ASN)
		if !ok {
			continue
		}
		maxLen := r.MaxLength
		if maxLen < pfx.Bits() {
			maxLen = pfx.Bits()
		}
		vt.Insert(VRPRecord{
			Prefix:    pfx.Masked(),
			MaxLength: maxLen,
			ASN:       asn,
			TA:        r.TA,
		})
	}
	return vt, nil
}

// LoadVRPFile loads an rpki.json file from disk.
func LoadVRPFile(path string) (*VRPTable, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return LoadVRPJSON(raw)
}

// Count returns total indexed VRP entries.
func (v *VRPTable) Count() int {
	if v == nil {
		return 0
	}
	return v.count
}

// Insert adds one VRP record into the BART trie.
func (v *VRPTable) Insert(rec VRPRecord) {
	if v == nil || !rec.Prefix.IsValid() {
		return
	}
	pfx := rec.Prefix.Masked()
	existing, _ := v.table.LookupPrefix(pfx)
	updated := append(append([]VRPRecord(nil), existing...), rec)
	v.table.Insert(pfx, updated)
	v.count++
}

// EvaluateROV evaluates RFC 6811 Route Origin Validation for an observed BGP route (prefix, originASN).
func (v *VRPTable) EvaluateROV(routePrefix netip.Prefix, originASN uint32) ROVResult {
	if v == nil || !routePrefix.IsValid() || originASN == 0 {
		return ROVResult{State: "NotFound"}
	}
	routePrefix = routePrefix.Masked()
	routeBits := routePrefix.Bits()

	var matched bool
	var invalidCandidate *VRPRecord

	// Traverse all supernets covering routePrefix to gather every covering VRP.
	for _, vrps := range v.table.Supernets(routePrefix) {
		for i := range vrps {
			rec := vrps[i]
			matched = true
			if rec.ASN == originASN && routeBits <= rec.MaxLength {
				cp := rec
				return ROVResult{
					State:          "Valid",
					LooseMaxLength: rec.MaxLength > routeBits,
					CoveringVRP:    &cp,
				}
			}
			if invalidCandidate == nil {
				cp := rec
				invalidCandidate = &cp
			}
		}
	}
	if !matched {
		return ROVResult{State: "NotFound"}
	}
	return ROVResult{
		State:       "Invalid",
		CoveringVRP: invalidCandidate,
	}
}

func parseASN(v any) (uint32, bool) {
	switch t := v.(type) {
	case float64:
		if t < 0 {
			return 0, false
		}
		return uint32(t), true
	case string:
		s := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(t)), "AS")
		var n uint32
		if _, err := fmt.Sscanf(s, "%d", &n); err == nil {
			return n, true
		}
	}
	return 0, false
}
