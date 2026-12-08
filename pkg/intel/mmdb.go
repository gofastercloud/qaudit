package intel

import (
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/oschwald/maxminddb-golang/v2"
	"github.com/oschwald/maxminddb-golang/v2/mmdbdata"
)

var mmdbRecPool = sync.Pool{
	New: func() any { return &mmdbRecord{} },
}

// GeoReader provides thread-safe, zero-reflection MaxMind DB (.mmdb) lookups
// supporting IPinfo Lite and MaxMind GeoLite2/GeoIP2 schemas.
type GeoReader struct {
	reader *maxminddb.Reader
	isIPInfo bool
}

// OpenMMDB opens a local .mmdb file via memory-mapped maxminddb-golang/v2.
func OpenMMDB(path string) (*GeoReader, error) {
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	dbType := strings.ToLower(r.Metadata.DatabaseType)
	return &GeoReader{
		reader:   r,
		isIPInfo: strings.Contains(dbType, "ipinfo"),
	}, nil
}

// OpenMMDBBytes opens an in-memory .mmdb buffer (useful for unit tests and embedded fixtures).
func OpenMMDBBytes(buf []byte) (*GeoReader, error) {
	r, err := maxminddb.OpenBytes(buf)
	if err != nil {
		return nil, err
	}
	dbType := strings.ToLower(r.Metadata.DatabaseType)
	return &GeoReader{
		reader:   r,
		isIPInfo: strings.Contains(dbType, "ipinfo"),
	}, nil
}

// Close closes the underlying memory-mapped reader.
func (g *GeoReader) Close() error {
	if g == nil || g.reader == nil {
		return nil
	}
	return g.reader.Close()
}

// mmdbRecord implements mmdbdata.CursorUnmarshaler for zero-reflection decoding
// of both IPinfo Lite and MaxMind GeoLite2/GeoIP2 schemas.
type mmdbRecord struct {
	ASN           uint32
	ASName        string
	ASDomain      string
	CountryCode   string
	ContinentCode string
	SawIPInfoKeys bool
}

func (rec *mmdbRecord) UnmarshalMaxMindDBCursor(cursor mmdbdata.Cursor) (mmdbdata.Cursor, error) {
	mc, err := cursor.Map()
	if err != nil {
		return mmdbdata.Cursor{}, err
	}
	var next mmdbdata.Cursor
	for {
		keyBytes, valCur, ok := mc.Next(next)
		if !ok {
			break
		}
		switch string(keyBytes) {
		case "asn":
			rec.SawIPInfoKeys = true
			k, kerr := valCur.Kind()
			if kerr == nil && k == mmdbdata.KindString {
				var s string
				s, next, err = valCur.ReadString()
				if err == nil {
					rec.ASN = parseASNUint(s)
				}
			} else {
				var u uint64
				u, next, err = valCur.ReadUint()
				if err == nil {
					rec.ASN = uint32(u)
				}
			}
		case "as_name":
			rec.SawIPInfoKeys = true
			rec.ASName, next, err = valCur.ReadString()
		case "as_domain":
			rec.SawIPInfoKeys = true
			rec.ASDomain, next, err = valCur.ReadString()
		case "country_code":
			rec.SawIPInfoKeys = true
			rec.CountryCode, next, err = valCur.ReadString()
		case "continent_code":
			rec.SawIPInfoKeys = true
			rec.ContinentCode, next, err = valCur.ReadString()
		case "autonomous_system_number":
			var u uint64
			u, next, err = valCur.ReadUint()
			if err == nil {
				rec.ASN = uint32(u)
			}
		case "autonomous_system_organization":
			rec.ASName, next, err = valCur.ReadString()
		case "country":
			var sub mmdbdata.MapCursor
			sub, err = valCur.Map()
			if err == nil {
				var subNext mmdbdata.Cursor
				for {
					sk, sv, sok := sub.Next(subNext)
					if !sok {
						break
					}
					if string(sk) == "iso_code" {
						rec.CountryCode, subNext, err = sv.ReadString()
					} else {
						subNext, err = sv.Skip()
					}
					if err != nil {
						break
					}
				}
				if err == nil {
					next, err = sub.End()
				}
			}
		case "continent":
			var sub mmdbdata.MapCursor
			sub, err = valCur.Map()
			if err == nil {
				var subNext mmdbdata.Cursor
				for {
					sk, sv, sok := sub.Next(subNext)
					if !sok {
						break
					}
					if string(sk) == "code" {
						rec.ContinentCode, subNext, err = sv.ReadString()
					} else {
						subNext, err = sv.Skip()
					}
					if err != nil {
						break
					}
				}
				if err == nil {
					next, err = sub.End()
				}
			}
		default:
			next, err = valCur.Skip()
		}
		if err != nil {
			return mmdbdata.Cursor{}, err
		}
	}
	return mc.End()
}

// Lookup enriches ctx with ASN, ASName, ASDomain, CountryCode, ContinentCode, and IPInfoLoaded.
func (g *GeoReader) Lookup(addr netip.Addr, ctx *model.NetworkContext) (bool, error) {
	if g == nil || g.reader == nil || !addr.IsValid() {
		return false, nil
	}
	res := g.reader.Lookup(addr.Unmap())
	if err := res.Err(); err != nil {
		return false, err
	}
	if !res.Found() {
		return false, nil
	}
	rec := mmdbRecPool.Get().(*mmdbRecord)
	*rec = mmdbRecord{}
	defer mmdbRecPool.Put(rec)
	if err := res.Decode(rec); err != nil {
		return false, err
	}
	if rec.ASN != 0 {
		ctx.ASN = rec.ASN
	}
	if rec.ASName != "" {
		ctx.ASName = rec.ASName
	}
	if rec.ASDomain != "" {
		ctx.ASDomain = rec.ASDomain
	}
	if rec.CountryCode != "" {
		ctx.CountryCode = rec.CountryCode
	}
	if rec.ContinentCode != "" {
		ctx.ContinentCode = rec.ContinentCode
	}
	if g.isIPInfo || rec.SawIPInfoKeys {
		ctx.IPInfoLoaded = true
		ctx.Source = "ipinfo-mmdb"
	} else {
		ctx.Source = "maxmind-mmdb"
	}
	return true, nil
}

func parseASNUint(s string) uint32 {
	s = strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(s), "AS"))
	v, _ := strconv.ParseUint(s, 10, 32)
	return uint32(v)
}
