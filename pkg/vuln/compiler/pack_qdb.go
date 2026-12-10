package compiler

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/klauspost/compress/zstd"
)

const (
	QDBMagic         = "QAUDVDB1"
	QDBSchemaVersion = 1
	qdbHeaderSize    = 128
	qdbProductSize   = 24
	qdbRangeSize     = 32
	qdbCVERecSize    = 32
)

// RangeFlag bits encoded in VersionRangeRecord.Flags.
const (
	FlagMinInclusive      uint32 = 1 << 0
	FlagMaxInclusive      uint32 = 1 << 1
	FlagIsKEV             uint32 = 1 << 2
	FlagForensicHold      uint32 = 1 << 3
	FlagRansomware        uint32 = 1 << 4
	FlagSSVCActive        uint32 = 1 << 5
	FlagSSVCPoC           uint32 = 1 << 6
	FlagSSVCAuto          uint32 = 1 << 7
	FlagSSVCTotal         uint32 = 1 << 8
	FlagRequiresMusl      uint32 = 1 << 9
	FlagNoPAM             uint32 = 1 << 10
	FlagFeatureCMS        uint32 = 1 << 11
	FlagFeatureClientOnly uint32 = 1 << 12
)

var ErrCorruptDB = errors.New("vulndb: corrupt or truncated qdb binary")

// BuildInputRule defines one normalized vulnerability range to pack into vulndb.qdb.
type BuildInputRule struct {
	Ecosystem    string
	Vendor       string
	Product      string
	MinVersion   string
	MaxVersion   string
	FixedVersion string
	DistroHint   string // e.g., "ubuntu", "debian", "alpine", "rhel"
	Flags        uint32
	CVEID        string
	CVSSv4       float32
	CVSSv3       float32
	EPSSScore    float64
	EPSSPct      float64
	KEV          *model.KEVMetadata
	CWEs         []string
	Aliases      []string
	SourceName   string
	SourceURL    string
}

// QDBMetadataJSON holds extended per-CVE fields stored in the compressed string arena.
type QDBMetadataJSON struct {
	Aliases      []string `json:"a,omitempty"`
	SourceName   string   `json:"sn,omitempty"`
	SourceURL    string   `json:"su,omitempty"`
	ReqAction    string   `json:"ra,omitempty"`
	KEVCatalog   string   `json:"kc,omitempty"`
	KEVDateAdded string   `json:"kd,omitempty"`
	KEVDueDate   string   `json:"ke,omitempty"`
}

// ProductEntry is a 24-byte index record sorted by KeyHash.
type ProductEntry struct {
	KeyHash    uint64
	NameOff    uint32
	NameLen    uint32
	RangeStart uint32
	RangeCount uint32
}

// RangeEntry is a 32-byte contiguous version range record.
type RangeEntry struct {
	MinVerOff     uint32
	MinVerLen     uint16
	MaxVerOff     uint32
	MaxVerLen     uint16
	FixedAdvOff   uint32
	FixedAdvLen   uint16
	Flags         uint32
	CVERecordIdx  uint32
	DistroHintOff uint32
	DistroHintLen uint16
}

// CVERecord is a 32-byte record storing numeric CVSS/EPSS/KEV/CWE references.
type CVERecord struct {
	CVEIDOff   uint32
	CVEIDLen   uint16
	CVSSv4x10  uint8
	CVSSv3x10  uint8
	EPSSu32    uint32
	EPSSPctU32 uint32
	KEVAddDay  uint16
	KEVDueDay  uint16
	CWEOff     uint32
	CWELen     uint16
	MetaOff    uint32
	MetaLen    uint16
}

// ProductKeyHash computes the FNV-1a 64-bit hash for (ecosystem, vendor, product).
func asciiLower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func fnv1aLower(h uint64, s string) uint64 {
	const prime64 = 1099511628211
	for i := 0; i < len(s); i++ {
		h ^= uint64(asciiLower(s[i]))
		h *= prime64
	}
	return h
}

func ProductKeyHash(ecosystem, vendor, product string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := fnv1aLower(offset64, ecosystem)
	h ^= '|'
	h *= prime64
	h = fnv1aLower(h, vendor)
	h ^= '|'
	h *= prime64
	return fnv1aLower(h, product)
}

func equalProductKey(name, ecosystem, vendor, product string) bool {
	if len(name) != len(ecosystem)+1+len(vendor)+1+len(product) {
		return false
	}
	off := 0
	for i := 0; i < len(ecosystem); i++ {
		if name[off+i] != asciiLower(ecosystem[i]) {
			return false
		}
	}
	off += len(ecosystem)
	if name[off] != '|' {
		return false
	}
	off++
	for i := 0; i < len(vendor); i++ {
		if name[off+i] != asciiLower(vendor[i]) {
			return false
		}
	}
	off += len(vendor)
	if name[off] != '|' {
		return false
	}
	off++
	for i := 0; i < len(product); i++ {
		if name[off+i] != asciiLower(product[i]) {
			return false
		}
	}
	return true
}

// CompileQDB builds a deterministic vulndb.qdb binary blob from rules and metadata.
func CompileQDB(buildTime time.Time, kevCatalogVer, epssModelVer, epssScoreDate string, rules []BuildInputRule) ([]byte, error) {
	if buildTime.IsZero() {
		buildTime = time.Now().UTC()
	}

	var strPool bytes.Buffer
	strCache := make(map[string]struct{ off, ln uint32 })
	intern := func(s string) (uint32, uint32) {
		if s == "" {
			return 0, 0
		}
		if hit, ok := strCache[s]; ok {
			return hit.off, hit.ln
		}
		off := uint32(strPool.Len())
		strPool.WriteString(s)
		ln := uint32(len(s))
		strCache[s] = struct{ off, ln uint32 }{off, ln}
		return off, ln
	}

	// Group rules by product key
	type prodGroup struct {
		keyStr string
		hash   uint64
		rules  []BuildInputRule
	}
	byKey := make(map[string]*prodGroup)
	for _, r := range rules {
		k := strings.ToLower(r.Ecosystem) + "|" + strings.ToLower(r.Vendor) + "|" + strings.ToLower(r.Product)
		g, ok := byKey[k]
		if !ok {
			g = &prodGroup{
				keyStr: k,
				hash:   ProductKeyHash(r.Ecosystem, r.Vendor, r.Product),
			}
			byKey[k] = g
		}
		g.rules = append(g.rules, r)
	}

	groups := make([]*prodGroup, 0, len(byKey))
	for _, g := range byKey {
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].hash != groups[j].hash {
			return groups[i].hash < groups[j].hash
		}
		return groups[i].keyStr < groups[j].keyStr
	})

	var products []ProductEntry
	var ranges []RangeEntry
	var cves []CVERecord
	cveIdxMap := make(map[string]uint32)

	for _, g := range groups {
		nameOff, nameLen := intern(g.keyStr)
		rStart := uint32(len(ranges))
		for _, r := range g.rules {
			cIdx, ok := cveIdxMap[r.CVEID]
			if !ok {
				cIdx = uint32(len(cves))
				cveIdxMap[r.CVEID] = cIdx
				idOff, idLen := intern(r.CVEID)
				cweOff, cweLen := intern(strings.Join(r.CWEs, ","))
				meta := QDBMetadataJSON{
					Aliases:    r.Aliases,
					SourceName: r.SourceName,
					SourceURL:  r.SourceURL,
				}
				var addDay, dueDay uint16
				if r.KEV != nil {
					meta.ReqAction = r.KEV.RequiredAction
					meta.KEVCatalog = r.KEV.CatalogVersion
					meta.KEVDateAdded = r.KEV.DateAdded
					meta.KEVDueDate = r.KEV.DueDate
					addDay = epochDay(r.KEV.DateAdded)
					dueDay = epochDay(r.KEV.DueDate)
				}
				metaBytes, _ := json.Marshal(meta)
				mOff, mLen := intern(string(metaBytes))
				cves = append(cves, CVERecord{
					CVEIDOff:   idOff,
					CVEIDLen:   uint16(idLen),
					CVSSv4x10:  uint8(r.CVSSv4 * 10),
					CVSSv3x10:  uint8(r.CVSSv3 * 10),
					EPSSu32:    uint32(r.EPSSScore * 1e9),
					EPSSPctU32: uint32(r.EPSSPct * 1e9),
					KEVAddDay:  addDay,
					KEVDueDay:  dueDay,
					CWEOff:     cweOff,
					CWELen:     uint16(cweLen),
					MetaOff:    mOff,
					MetaLen:    uint16(mLen),
				})
			}

			minOff, minLen := intern(r.MinVersion)
			maxOff, maxLen := intern(r.MaxVersion)
			fixOff, fixLen := intern(r.FixedVersion)
			distOff, distLen := intern(r.DistroHint)
			ranges = append(ranges, RangeEntry{
				MinVerOff:     minOff,
				MinVerLen:     uint16(minLen),
				MaxVerOff:     maxOff,
				MaxVerLen:     uint16(maxLen),
				FixedAdvOff:   fixOff,
				FixedAdvLen:   uint16(fixLen),
				Flags:         r.Flags,
				CVERecordIdx:  cIdx,
				DistroHintOff: distOff,
				DistroHintLen: uint16(distLen),
			})
		}
		products = append(products, ProductEntry{
			KeyHash:    g.hash,
			NameOff:    nameOff,
			NameLen:    nameLen,
			RangeStart: rStart,
			RangeCount: uint32(len(g.rules)),
		})
	}

	enc, err := zstd.NewWriter(nil)
	if err != nil {
		return nil, err
	}
	compressedStrings := enc.EncodeAll(strPool.Bytes(), nil)
	_ = enc.Close()

	prodOff := uint32(qdbHeaderSize)
	rangeOff := prodOff + uint32(len(products)*qdbProductSize)
	cveOff := rangeOff + uint32(len(ranges)*qdbRangeSize)
	strOff := cveOff + uint32(len(cves)*qdbCVERecSize)
	totalLen := int(strOff) + len(compressedStrings)

	out := make([]byte, totalLen)
	copy(out[0:8], QDBMagic)
	binary.LittleEndian.PutUint32(out[8:12], QDBSchemaVersion)
	binary.LittleEndian.PutUint64(out[12:20], uint64(buildTime.Unix()))
	binary.LittleEndian.PutUint32(out[20:24], uint32(len(products)))
	binary.LittleEndian.PutUint32(out[24:28], uint32(len(ranges)))
	binary.LittleEndian.PutUint32(out[28:32], uint32(len(cves)))
	binary.LittleEndian.PutUint32(out[32:36], prodOff)
	binary.LittleEndian.PutUint32(out[36:40], rangeOff)
	binary.LittleEndian.PutUint32(out[40:44], cveOff)
	binary.LittleEndian.PutUint32(out[44:48], strOff)
	binary.LittleEndian.PutUint32(out[48:52], uint32(len(compressedStrings)))
	copy(out[84:104], kevCatalogVer)
	copy(out[104:116], epssModelVer)
	copy(out[116:128], epssScoreDate)

	for i, p := range products {
		b := out[int(prodOff)+i*qdbProductSize:]
		binary.LittleEndian.PutUint64(b[0:8], p.KeyHash)
		binary.LittleEndian.PutUint32(b[8:12], p.NameOff)
		binary.LittleEndian.PutUint32(b[12:16], p.NameLen)
		binary.LittleEndian.PutUint32(b[16:20], p.RangeStart)
		binary.LittleEndian.PutUint32(b[20:24], p.RangeCount)
	}
	for i, r := range ranges {
		b := out[int(rangeOff)+i*qdbRangeSize:]
		binary.LittleEndian.PutUint32(b[0:4], r.MinVerOff)
		binary.LittleEndian.PutUint16(b[4:6], r.MinVerLen)
		binary.LittleEndian.PutUint32(b[6:10], r.MaxVerOff)
		binary.LittleEndian.PutUint16(b[10:12], r.MaxVerLen)
		binary.LittleEndian.PutUint32(b[12:16], r.FixedAdvOff)
		binary.LittleEndian.PutUint16(b[16:18], r.FixedAdvLen)
		binary.LittleEndian.PutUint32(b[18:22], r.Flags)
		binary.LittleEndian.PutUint32(b[22:26], r.CVERecordIdx)
		binary.LittleEndian.PutUint32(b[26:30], r.DistroHintOff)
		binary.LittleEndian.PutUint16(b[30:32], r.DistroHintLen)
	}
	for i, c := range cves {
		b := out[int(cveOff)+i*qdbCVERecSize:]
		binary.LittleEndian.PutUint32(b[0:4], c.CVEIDOff)
		binary.LittleEndian.PutUint16(b[4:6], c.CVEIDLen)
		b[6] = c.CVSSv4x10
		b[7] = c.CVSSv3x10
		binary.LittleEndian.PutUint32(b[8:12], c.EPSSu32)
		binary.LittleEndian.PutUint32(b[12:16], c.EPSSPctU32)
		binary.LittleEndian.PutUint16(b[16:18], c.KEVAddDay)
		binary.LittleEndian.PutUint16(b[18:20], c.KEVDueDay)
		binary.LittleEndian.PutUint32(b[20:24], c.CWEOff)
		binary.LittleEndian.PutUint16(b[24:26], c.CWELen)
		binary.LittleEndian.PutUint32(b[26:30], c.MetaOff)
		binary.LittleEndian.PutUint16(b[30:32], c.MetaLen)
	}
	copy(out[strOff:], compressedStrings)

	sum := sha256.Sum256(out[qdbHeaderSize:])
	copy(out[52:84], sum[:])
	return out, nil
}

// SignQDB signs compiled vulndb.qdb bytes with an Ed25519 private key.
func SignQDB(qdb []byte, priv ed25519.PrivateKey) []byte {
	return ed25519.Sign(priv, qdb)
}

// VerifyQDBSignature checks an Ed25519 signature over vulndb.qdb bytes.
func VerifyQDBSignature(qdb, sig []byte, pub ed25519.PublicKey) bool {
	if len(sig) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, qdb, sig)
}

// QDBReader provides bounds-checked, zero-I/O read access to a compiled vulndb.qdb.
type QDBReader struct {
	Header   model.DBHeader
	raw      []byte
	products []ProductEntry
	ranges   []RangeEntry
	cves     []CVERecord
	meta     []QDBMetadataJSON
	cwes     [][]string
	epss     []*model.EPSSMetadata
	kevs     []*model.KEVMetadata
	ssvcs    []*model.SSVCVector
	strings  string
}

// OpenQDBBytes validates and parses raw vulndb.qdb bytes, returning ErrCorruptDB
// on any header, checksum, offset, or decompression error without panicking.
func OpenQDBBytes(raw []byte) (*QDBReader, error) {
	if len(raw) < qdbHeaderSize {
		return nil, ErrCorruptDB
	}
	if string(raw[0:8]) != QDBMagic {
		return nil, fmt.Errorf("%w: bad magic", ErrCorruptDB)
	}
	schemaVer := binary.LittleEndian.Uint32(raw[8:12])
	if schemaVer != QDBSchemaVersion {
		return nil, fmt.Errorf("%w: unsupported schema %d", ErrCorruptDB, schemaVer)
	}
	ts := int64(binary.LittleEndian.Uint64(raw[12:20]))
	prodCount := binary.LittleEndian.Uint32(raw[20:24])
	rangeCount := binary.LittleEndian.Uint32(raw[24:28])
	cveCount := binary.LittleEndian.Uint32(raw[28:32])
	prodOff := binary.LittleEndian.Uint32(raw[32:36])
	rangeOff := binary.LittleEndian.Uint32(raw[36:40])
	cveOff := binary.LittleEndian.Uint32(raw[40:44])
	strOff := binary.LittleEndian.Uint32(raw[44:48])
	strLen := binary.LittleEndian.Uint32(raw[48:52])

	wantSum := raw[52:84]
	gotSum := sha256.Sum256(raw[qdbHeaderSize:])
	if !bytes.Equal(wantSum, gotSum[:]) {
		return nil, fmt.Errorf("%w: checksum mismatch", ErrCorruptDB)
	}

	checkSection := func(off, count, elemSize uint32) bool {
		end := uint64(off) + uint64(count)*uint64(elemSize)
		return uint64(off) >= qdbHeaderSize && end <= uint64(len(raw))
	}
	if !checkSection(prodOff, prodCount, qdbProductSize) ||
		!checkSection(rangeOff, rangeCount, qdbRangeSize) ||
		!checkSection(cveOff, cveCount, qdbCVERecSize) ||
		uint64(strOff)+uint64(strLen) > uint64(len(raw)) || uint64(strOff) < qdbHeaderSize {
		return nil, fmt.Errorf("%w: out-of-bounds section", ErrCorruptDB)
	}

	dec, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(128<<20))
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	strBytes, err := dec.DecodeAll(raw[strOff:strOff+strLen], nil)
	if err != nil {
		return nil, fmt.Errorf("%w: zstd string table: %v", ErrCorruptDB, err)
	}

	products := make([]ProductEntry, prodCount)
	for i := range products {
		b := raw[int(prodOff)+i*qdbProductSize:]
		products[i] = ProductEntry{
			KeyHash:    binary.LittleEndian.Uint64(b[0:8]),
			NameOff:    binary.LittleEndian.Uint32(b[8:12]),
			NameLen:    binary.LittleEndian.Uint32(b[12:16]),
			RangeStart: binary.LittleEndian.Uint32(b[16:20]),
			RangeCount: binary.LittleEndian.Uint32(b[20:24]),
		}
		if uint64(products[i].RangeStart)+uint64(products[i].RangeCount) > uint64(rangeCount) {
			return nil, fmt.Errorf("%w: invalid range slice", ErrCorruptDB)
		}
	}

	ranges := make([]RangeEntry, rangeCount)
	for i := range ranges {
		b := raw[int(rangeOff)+i*qdbRangeSize:]
		re := RangeEntry{
			MinVerOff:     binary.LittleEndian.Uint32(b[0:4]),
			MinVerLen:     binary.LittleEndian.Uint16(b[4:6]),
			MaxVerOff:     binary.LittleEndian.Uint32(b[6:10]),
			MaxVerLen:     binary.LittleEndian.Uint16(b[10:12]),
			FixedAdvOff:   binary.LittleEndian.Uint32(b[12:16]),
			FixedAdvLen:   binary.LittleEndian.Uint16(b[16:18]),
			Flags:         binary.LittleEndian.Uint32(b[18:22]),
			CVERecordIdx:  binary.LittleEndian.Uint32(b[22:26]),
			DistroHintOff: binary.LittleEndian.Uint32(b[26:30]),
			DistroHintLen: binary.LittleEndian.Uint16(b[30:32]),
		}
		if re.CVERecordIdx >= cveCount {
			return nil, fmt.Errorf("%w: invalid cve index", ErrCorruptDB)
		}
		ranges[i] = re
	}

	cves := make([]CVERecord, cveCount)
	strTable := string(strBytes)
	metas := make([]QDBMetadataJSON, cveCount)
	cwes := make([][]string, cveCount)
	epss := make([]*model.EPSSMetadata, cveCount)
	epssModelVer := strings.TrimRight(string(raw[104:116]), "\x00")
	epssScoreDate := strings.TrimRight(string(raw[116:128]), "\x00")
	for i := range cves {
		b := raw[int(cveOff)+i*qdbCVERecSize:]
		cves[i] = CVERecord{
			CVEIDOff:   binary.LittleEndian.Uint32(b[0:4]),
			CVEIDLen:   binary.LittleEndian.Uint16(b[4:6]),
			CVSSv4x10:  b[6],
			CVSSv3x10:  b[7],
			EPSSu32:    binary.LittleEndian.Uint32(b[8:12]),
			EPSSPctU32: binary.LittleEndian.Uint32(b[12:16]),
			KEVAddDay:  binary.LittleEndian.Uint16(b[16:18]),
			KEVDueDay:  binary.LittleEndian.Uint16(b[18:20]),
			CWEOff:     binary.LittleEndian.Uint32(b[20:24]),
			CWELen:     binary.LittleEndian.Uint16(b[24:26]),
			MetaOff:    binary.LittleEndian.Uint32(b[26:30]),
			MetaLen:    binary.LittleEndian.Uint16(b[30:32]),
		}
		if cves[i].CWELen > 0 {
			end := uint64(cves[i].CWEOff) + uint64(cves[i].CWELen)
			if end <= uint64(len(strTable)) {
				cwes[i] = strings.Split(strTable[cves[i].CWEOff:end], ",")
			}
		}
		if cves[i].EPSSu32 > 0 {
			epss[i] = &model.EPSSMetadata{
				Score:        float64(cves[i].EPSSu32) / 1e9,
				Percentile:   float64(cves[i].EPSSPctU32) / 1e9,
				ModelVersion: epssModelVer,
				ScoreDate:    epssScoreDate,
			}
		}
		if cves[i].MetaLen > 0 {
			end := uint64(cves[i].MetaOff) + uint64(cves[i].MetaLen)
			if end <= uint64(len(strTable)) {
				_ = json.Unmarshal([]byte(strTable[cves[i].MetaOff:end]), &metas[i])
			}
		}
	}

	kevs := make([]*model.KEVMetadata, rangeCount)
	ssvcs := make([]*model.SSVCVector, rangeCount)
	for i, rng := range ranges {
		meta := metas[rng.CVERecordIdx]
		if (rng.Flags & FlagIsKEV) != 0 {
			rw := "Unknown"
			if (rng.Flags & FlagRansomware) != 0 {
				rw = "Known"
			}
			kevs[i] = &model.KEVMetadata{
				CatalogVersion:             meta.KEVCatalog,
				DateAdded:                  meta.KEVDateAdded,
				DueDate:                    meta.KEVDueDate,
				RequiredAction:             meta.ReqAction,
				KnownRansomwareCampaignUse: rw,
				ForensicTriageRequired:     (rng.Flags & FlagForensicHold) != 0,
			}
		}
		if (rng.Flags & (FlagSSVCActive | FlagSSVCPoC | FlagSSVCAuto | FlagSSVCTotal)) != 0 {
			exp := "none"
			if (rng.Flags & FlagSSVCActive) != 0 {
				exp = "active"
			} else if (rng.Flags & FlagSSVCPoC) != 0 {
				exp = "poc"
			}
			auto := "no"
			if (rng.Flags & FlagSSVCAuto) != 0 {
				auto = "yes"
			}
			imp := "partial"
			if (rng.Flags & FlagSSVCTotal) != 0 {
				imp = "total"
			}
			ssvcs[i] = &model.SSVCVector{
				Exploitation:    exp,
				Automatable:     auto,
				TechnicalImpact: imp,
			}
		}
	}

	return &QDBReader{
		Header: model.DBHeader{
			Magic:          QDBMagic,
			SchemaVersion:  schemaVer,
			BuildTimestamp: time.Unix(ts, 0).UTC(),
			KEVCatalogVer:  strings.TrimRight(string(raw[84:104]), "\x00"),
			EPSSModelVer:   epssModelVer,
			EPSSScoreDate:  epssScoreDate,
			RecordCount:    cveCount,
			SHA256:         hex.EncodeToString(gotSum[:]),
		},
		raw:      raw,
		products: products,
		ranges:   ranges,
		cves:     cves,
		meta:     metas,
		cwes:     cwes,
		epss:     epss,
		kevs:     kevs,
		ssvcs:    ssvcs,
		strings:  strTable,
	}, nil
}

// LookupProductRangeBounds returns the start index and RangeEntry slice for
// (ecosystem, vendor, product) in O(log P) with zero allocations.
func (r *QDBReader) LookupProductRangeBounds(ecosystem, vendor, product string) (uint32, []RangeEntry) {
	if r == nil || len(r.products) == 0 {
		return 0, nil
	}
	h := ProductKeyHash(ecosystem, vendor, product)
	idx := sort.Search(len(r.products), func(i int) bool {
		return r.products[i].KeyHash >= h
	})
	for i := idx; i < len(r.products) && r.products[i].KeyHash == h; i++ {
		p := r.products[i]
		name, ok := r.ReadString(p.NameOff, p.NameLen)
		if ok && equalProductKey(name, ecosystem, vendor, product) {
			return p.RangeStart, r.ranges[p.RangeStart : p.RangeStart+p.RangeCount]
		}
	}
	return 0, nil
}

// GetRangeKEV returns pre-decoded KEV metadata for absolute RangeEntry index in O(1).
func (r *QDBReader) GetRangeKEV(rangeIdx uint32) *model.KEVMetadata {
	if int(rangeIdx) >= len(r.kevs) {
		return nil
	}
	return r.kevs[rangeIdx]
}

// GetRangeSSVC returns pre-decoded SSVC metadata for absolute RangeEntry index in O(1).
func (r *QDBReader) GetRangeSSVC(rangeIdx uint32) *model.SSVCVector {
	if int(rangeIdx) >= len(r.ssvcs) {
		return nil
	}
	return r.ssvcs[rangeIdx]
}

// GetCWESlice returns pre-split CWE identifiers for CVERecord idx in O(1) with zero allocations.
func (r *QDBReader) GetCWESlice(idx uint32) []string {
	if int(idx) >= len(r.cwes) {
		return nil
	}
	return r.cwes[idx]
}

// GetEPSS returns pre-decoded EPSS metadata for CVERecord idx in O(1) with zero allocations.
func (r *QDBReader) GetEPSS(idx uint32) *model.EPSSMetadata {
	if int(idx) >= len(r.epss) {
		return nil
	}
	return r.epss[idx]
}

// GetCVEMeta returns pre-decoded extended metadata for CVERecord idx in O(1).
func (r *QDBReader) GetCVEMeta(idx uint32) QDBMetadataJSON {
	if int(idx) >= len(r.meta) {
		return QDBMetadataJSON{}
	}
	return r.meta[idx]
}

// LookupProductRanges finds all RangeEntry items for (ecosystem, vendor, product) in O(log P).
func (r *QDBReader) LookupProductRanges(ecosystem, vendor, product string) []RangeEntry {
	if r == nil || len(r.products) == 0 {
		return nil
	}
	h := ProductKeyHash(ecosystem, vendor, product)
	idx := sort.Search(len(r.products), func(i int) bool {
		return r.products[i].KeyHash >= h
	})
	for i := idx; i < len(r.products) && r.products[i].KeyHash == h; i++ {
		p := r.products[i]
		name, ok := r.ReadString(p.NameOff, p.NameLen)
		if ok && equalProductKey(name, ecosystem, vendor, product) {
			return r.ranges[p.RangeStart : p.RangeStart+p.RangeCount]
		}
	}
	return nil
}

// GetCVE returns the CVERecord at idx.
func (r *QDBReader) GetCVE(idx uint32) (CVERecord, bool) {
	if int(idx) >= len(r.cves) {
		return CVERecord{}, false
	}
	return r.cves[idx], true
}

// ReadString safely slices the decompressed string table with bounds checking.
func (r *QDBReader) ReadString(off, ln uint32) (string, bool) {
	if ln == 0 {
		return "", true
	}
	end := uint64(off) + uint64(ln)
	if end > uint64(len(r.strings)) {
		return "", false
	}
	return r.strings[off:end], true
}

func epochDay(dateStr string) uint16 {
	t, err := time.Parse("2006-01-02", strings.TrimSpace(dateStr))
	if err != nil {
		return 0
	}
	d := t.Unix() / 86400
	if d < 0 || d > 65535 {
		return 0
	}
	return uint16(d)
}
