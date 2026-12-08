package quicdtls

import (
	"errors"
	"sort"
)

const (
	maxCryptoBuf  = 64 * 1024
	maxFragments  = 64
)

// IntervalReassembler merges disjoint or out-of-order QUIC CRYPTO frames
// over [offset, offset+len) bounds with strict 64 KiB and 64-fragment caps.
type IntervalReassembler struct {
	spans []CryptoFragment
	total int
}

// NewIntervalReassembler constructs a bounded CRYPTO frame interval reassembler.
func NewIntervalReassembler() *IntervalReassembler {
	return &IntervalReassembler{}
}

// Add inserts an incoming CRYPTO frame slice and returns an error if bounds are exceeded.
func (r *IntervalReassembler) Add(offset uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	end := offset + uint64(len(data))
	if end < offset || end > maxCryptoBuf {
		return errors.New("quic: CRYPTO offset/length exceeds 64 KiB cap")
	}
	if len(r.spans) >= maxFragments {
		return errors.New("quic: too many disjoint CRYPTO fragments (>64)")
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	r.spans = append(r.spans, CryptoFragment{Offset: offset, Data: cp})
	r.merge()
	return nil
}

func (r *IntervalReassembler) merge() {
	if len(r.spans) <= 1 {
		return
	}
	sort.Slice(r.spans, func(i, j int) bool {
		if r.spans[i].Offset != r.spans[j].Offset {
			return r.spans[i].Offset < r.spans[j].Offset
		}
		return len(r.spans[i].Data) > len(r.spans[j].Data)
	})
	merged := make([]CryptoFragment, 0, len(r.spans))
	cur := r.spans[0]
	for i := 1; i < len(r.spans); i++ {
		nxt := r.spans[i]
		curEnd := cur.Offset + uint64(len(cur.Data))
		nxtEnd := nxt.Offset + uint64(len(nxt.Data))
		if nxt.Offset <= curEnd {
			if nxtEnd > curEnd {
				overlap := int(curEnd - nxt.Offset)
				combined := make([]byte, len(cur.Data)+len(nxt.Data[overlap:]))
				copy(combined, cur.Data)
				copy(combined[len(cur.Data):], nxt.Data[overlap:])
				cur.Data = combined
			}
		} else {
			merged = append(merged, cur)
			cur = nxt
		}
	}
	merged = append(merged, cur)
	r.spans = merged
	r.total = len(r.spans)
}

// ContiguousFromZero returns the contiguous prefix starting at offset 0 if non-empty.
func (r *IntervalReassembler) ContiguousFromZero() ([]byte, bool) {
	if len(r.spans) == 0 || r.spans[0].Offset != 0 {
		return nil, false
	}
	out := make([]byte, len(r.spans[0].Data))
	copy(out, r.spans[0].Data)
	return out, true
}

// ReassembleStrict returns the full contiguous stream if all intervals merge into one zero-based span.
func (r *IntervalReassembler) ReassembleStrict() ([]byte, error) {
	if len(r.spans) == 0 {
		return nil, errors.New("quic: no CRYPTO frames")
	}
	if r.spans[0].Offset != 0 {
		return nil, errors.New("quic: missing CRYPTO offset 0")
	}
	if len(r.spans) > 1 {
		return nil, errors.New("quic: disjoint gap in CRYPTO stream")
	}
	out := make([]byte, len(r.spans[0].Data))
	copy(out, r.spans[0].Data)
	return out, nil
}
