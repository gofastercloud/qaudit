// Package intel provides 9ns longest-prefix Cloud/CDN/WAF matching (bart),
// zero-reflection MMDB GeoIP/ASN lookups, Team Cymru/RDAP live fallbacks,
// atomic database updates, and dual-protocol CT discovery/tailing.
package intel

import (
	"encoding/json"
	"io"
	"net/netip"
	"strings"
	"sync"

	"github.com/gaissmai/bart"
)

// CloudInfo describes the cloud/CDN/WAF operator owning an IP prefix.
type CloudInfo struct {
	Vendor    string `json:"vendor"`
	Category  string `json:"category"` // cdn | waf | compute | lb
	Service   string `json:"service"`
	Region    string `json:"region"`
	IsAnycast bool   `json:"is_anycast"`
}

// CloudTrie indexes IPv4/IPv6 cloud, CDN, and WAF prefixes in a BART routing table.
type CloudTrie struct {
	mu    sync.RWMutex
	table *bart.Table[CloudInfo]
}

// NewCloudTrie creates a CloudTrie optionally pre-seeded with well-known CDN/Cloud ranges.
func NewCloudTrie(seedDefaults bool) *CloudTrie {
	ct := &CloudTrie{table: &bart.Table[CloudInfo]{}}
	if seedDefaults {
		ct.seedDefaultRanges()
	}
	return ct
}

func (ct *CloudTrie) seedDefaultRanges() {
	defaults := []struct {
		cidr string
		info CloudInfo
	}{
		{"104.16.0.0/13", CloudInfo{Vendor: "Cloudflare", Category: "cdn", Service: "CDN/WAF", Region: "GLOBAL", IsAnycast: true}},
		{"104.24.0.0/14", CloudInfo{Vendor: "Cloudflare", Category: "cdn", Service: "CDN/WAF", Region: "GLOBAL", IsAnycast: true}},
		{"172.64.0.0/13", CloudInfo{Vendor: "Cloudflare", Category: "cdn", Service: "CDN/WAF", Region: "GLOBAL", IsAnycast: true}},
		{"1.1.1.0/24", CloudInfo{Vendor: "Cloudflare", Category: "cdn", Service: "DNS", Region: "GLOBAL", IsAnycast: true}},
		{"2606:4700::/32", CloudInfo{Vendor: "Cloudflare", Category: "cdn", Service: "CDN/WAF", Region: "GLOBAL", IsAnycast: true}},
		{"151.101.0.0/16", CloudInfo{Vendor: "Fastly", Category: "cdn", Service: "CDN", Region: "GLOBAL", IsAnycast: true}},
		{"199.232.0.0/16", CloudInfo{Vendor: "Fastly", Category: "cdn", Service: "CDN", Region: "GLOBAL", IsAnycast: true}},
		{"13.32.0.0/15", CloudInfo{Vendor: "AWS", Category: "cdn", Service: "CLOUDFRONT", Region: "GLOBAL", IsAnycast: true}},
		{"52.84.0.0/15", CloudInfo{Vendor: "AWS", Category: "cdn", Service: "CLOUDFRONT", Region: "GLOBAL", IsAnycast: true}},
		{"34.64.0.0/10", CloudInfo{Vendor: "GCP", Category: "compute", Service: "Google Cloud", Region: "GLOBAL", IsAnycast: false}},
		{"20.0.0.0/11", CloudInfo{Vendor: "Azure", Category: "compute", Service: "AzureCloud", Region: "GLOBAL", IsAnycast: false}},
	}
	for _, d := range defaults {
		if pfx, err := netip.ParsePrefix(d.cidr); err == nil {
			ct.table.Insert(pfx, d.info)
		}
	}
}

// Insert adds a prefix entry into the trie.
func (ct *CloudTrie) Insert(pfx netip.Prefix, info CloudInfo) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	ct.table.Insert(pfx, info)
}

// Lookup performs a lock-free/zero-alloc longest-prefix match for addr.
// Unmaps IPv4-mapped IPv6 addresses automatically for BART performance.
func (ct *CloudTrie) Lookup(addr netip.Addr) (CloudInfo, bool) {
	if !addr.IsValid() {
		return CloudInfo{}, false
	}
	addr = addr.Unmap()
	return ct.table.Lookup(addr)
}

// LoadFeedJSON parses official AWS, GCP, Azure, Cloudflare, Fastly, or OCI JSON feeds.
func (ct *CloudTrie) LoadFeedJSON(vendor string, r io.Reader) (int, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 64<<20))
	if err != nil {
		return 0, err
	}
	added := 0
	v := strings.ToLower(strings.TrimSpace(vendor))

	ct.mu.Lock()
	defer ct.mu.Unlock()

	switch v {
	case "aws":
		var feed struct {
			Prefixes []struct {
				IPPrefix string `json:"ip_prefix"`
				Region   string `json:"region"`
				Service  string `json:"service"`
			} `json:"prefixes"`
			IPv6Prefixes []struct {
				IPv6Prefix string `json:"ipv6_prefix"`
				Region     string `json:"region"`
				Service    string `json:"service"`
			} `json:"ipv6_prefixes"`
		}
		if err := json.Unmarshal(raw, &feed); err != nil {
			return 0, err
		}
		for _, p := range feed.Prefixes {
			if pfx, err := netip.ParsePrefix(p.IPPrefix); err == nil {
				cat := "compute"
				anycast := false
				if strings.EqualFold(p.Service, "CLOUDFRONT") {
					cat = "cdn"
					anycast = true
				}
				ct.table.Insert(pfx, CloudInfo{Vendor: "AWS", Category: cat, Service: p.Service, Region: p.Region, IsAnycast: anycast})
				added++
			}
		}
		for _, p := range feed.IPv6Prefixes {
			if pfx, err := netip.ParsePrefix(p.IPv6Prefix); err == nil {
				cat := "compute"
				anycast := strings.EqualFold(p.Service, "CLOUDFRONT")
				if anycast {
					cat = "cdn"
				}
				ct.table.Insert(pfx, CloudInfo{Vendor: "AWS", Category: cat, Service: p.Service, Region: p.Region, IsAnycast: anycast})
				added++
			}
		}
	case "gcp":
		var feed struct {
			Prefixes []struct {
				IPv4Prefix string `json:"ipv4Prefix"`
				IPv6Prefix string `json:"ipv6Prefix"`
				Service    string `json:"service"`
				Scope      string `json:"scope"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(raw, &feed); err != nil {
			return 0, err
		}
		for _, p := range feed.Prefixes {
			cidr := p.IPv4Prefix
			if cidr == "" {
				cidr = p.IPv6Prefix
			}
			if pfx, err := netip.ParsePrefix(cidr); err == nil {
				ct.table.Insert(pfx, CloudInfo{Vendor: "GCP", Category: "compute", Service: p.Service, Region: p.Scope})
				added++
			}
		}
	case "azure":
		var feed struct {
			Values []struct {
				Name       string `json:"name"`
				Properties struct {
					Region          string   `json:"region"`
					SystemService   string   `json:"systemService"`
					AddressPrefixes []string `json:"addressPrefixes"`
				} `json:"properties"`
			} `json:"values"`
		}
		if err := json.Unmarshal(raw, &feed); err != nil {
			return 0, err
		}
		for _, val := range feed.Values {
			svc := val.Properties.SystemService
			if svc == "" {
				svc = val.Name
			}
			for _, cidr := range val.Properties.AddressPrefixes {
				if pfx, err := netip.ParsePrefix(cidr); err == nil {
					ct.table.Insert(pfx, CloudInfo{Vendor: "Azure", Category: "compute", Service: svc, Region: val.Properties.Region})
					added++
				}
			}
		}
	case "cloudflare":
		var feed struct {
			Result struct {
				IPv4CIDRs []string `json:"ipv4_cidrs"`
				IPv6CIDRs []string `json:"ipv6_cidrs"`
			} `json:"result"`
		}
		if err := json.Unmarshal(raw, &feed); err != nil {
			return 0, err
		}
		for _, cidr := range append(feed.Result.IPv4CIDRs, feed.Result.IPv6CIDRs...) {
			if pfx, err := netip.ParsePrefix(cidr); err == nil {
				ct.table.Insert(pfx, CloudInfo{Vendor: "Cloudflare", Category: "cdn", Service: "CDN/WAF", Region: "GLOBAL", IsAnycast: true})
				added++
			}
		}
	case "fastly":
		var feed struct {
			Addresses     []string `json:"addresses"`
			IPv6Addresses []string `json:"ipv6_addresses"`
		}
		if err := json.Unmarshal(raw, &feed); err != nil {
			return 0, err
		}
		for _, cidr := range append(feed.Addresses, feed.IPv6Addresses...) {
			if pfx, err := netip.ParsePrefix(cidr); err == nil {
				ct.table.Insert(pfx, CloudInfo{Vendor: "Fastly", Category: "cdn", Service: "CDN", Region: "GLOBAL", IsAnycast: true})
				added++
			}
		}
	case "oci":
		var feed struct {
			Regions []struct {
				Region string `json:"region"`
				CIDRs  []struct {
					CIDR string   `json:"cidr"`
					Tags []string `json:"tags"`
				} `json:"cidrs"`
			} `json:"regions"`
		}
		if err := json.Unmarshal(raw, &feed); err != nil {
			return 0, err
		}
		for _, reg := range feed.Regions {
			for _, c := range reg.CIDRs {
				if pfx, err := netip.ParsePrefix(c.CIDR); err == nil {
					ct.table.Insert(pfx, CloudInfo{Vendor: "OCI", Category: "compute", Service: strings.Join(c.Tags, ","), Region: reg.Region})
					added++
				}
			}
		}
	}
	return added, nil
}

// ExtractEdgePoP extracts physical anycast edge PoP codes from HTTP/TLS edge headers
// (cf-ray, x-amz-cf-pop, x-served-by).
func ExtractEdgePoP(headers map[string]string) string {
	for k, v := range headers {
		lk := strings.ToLower(k)
		switch lk {
		case "cf-ray":
			if idx := strings.LastIndex(v, "-"); idx >= 0 && idx+1 < len(v) {
				return strings.ToUpper(strings.TrimSpace(v[idx+1:]))
			}
		case "x-amz-cf-pop":
			return strings.TrimSpace(v)
		case "x-served-by":
			if idx := strings.LastIndex(v, "cache-"); idx >= 0 {
				rest := v[idx+len("cache-"):]
				if dash := strings.IndexAny(rest, "- "); dash > 0 {
					return strings.ToUpper(rest[:dash])
				}
				return strings.ToUpper(strings.TrimSpace(rest))
			}
		}
	}
	return ""
}
