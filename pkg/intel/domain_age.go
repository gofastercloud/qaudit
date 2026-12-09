package intel

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/openrdap/rdap"
	"golang.org/x/net/publicsuffix"
)

// DefaultNewDomainThresholdDays is the domain registration age threshold (in days)
// below which a domain is flagged as newly registered.
const DefaultNewDomainThresholdDays = 30

// DomainAgeInfo holds the registration metadata derived from IANA-bootstrapped RDAP.
type DomainAgeInfo struct {
	RegistrableDomain string
	RegisteredAt      time.Time
	AgeDays           int
	NewlyRegistered   bool
}

// DomainAgeLookupFunc resolves a registrable domain's registration timestamp.
type DomainAgeLookupFunc func(ctx context.Context, domain string) (time.Time, bool, error)

// DomainAgeChecker queries IANA-bootstrapped RDAP for domain registration dates
// and caches results per registrable domain (eTLD+1) to avoid duplicate lookups.
type DomainAgeChecker struct {
	thresholdDays int
	timeout       time.Duration
	lookup        DomainAgeLookupFunc

	mu    sync.RWMutex
	cache map[string]cachedDomainAge
}

type cachedDomainAge struct {
	found        bool
	registeredAt time.Time
	fetchedAt    time.Time
}

// NewDomainAgeChecker constructs a DomainAgeChecker backed by IANA-bootstrapped RDAP.
func NewDomainAgeChecker(timeout time.Duration, thresholdDays int) *DomainAgeChecker {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if thresholdDays <= 0 {
		thresholdDays = DefaultNewDomainThresholdDays
	}
	client := &rdap.Client{}
	return &DomainAgeChecker{
		thresholdDays: thresholdDays,
		timeout:       timeout,
		cache:         make(map[string]cachedDomainAge),
		lookup: func(ctx context.Context, domain string) (time.Time, bool, error) {
			req := rdap.NewDomainRequest(domain).WithContext(ctx)
			req.Timeout = timeout
			resp, err := client.Do(req)
			if err != nil {
				return time.Time{}, false, err
			}
			dom, ok := resp.Object.(*rdap.Domain)
			if !ok || dom == nil {
				return time.Time{}, false, nil
			}
			t, found := ParseRDAPRegistration(dom.Events)
			return t, found, nil
		},
	}
}

// NewDomainAgeCheckerWithLookup constructs a DomainAgeChecker with a custom lookup
// function (for deterministic unit testing or custom RDAP proxies).
func NewDomainAgeCheckerWithLookup(thresholdDays int, fn DomainAgeLookupFunc) *DomainAgeChecker {
	if thresholdDays <= 0 {
		thresholdDays = DefaultNewDomainThresholdDays
	}
	return &DomainAgeChecker{
		thresholdDays: thresholdDays,
		timeout:       3 * time.Second,
		lookup:        fn,
		cache:         make(map[string]cachedDomainAge),
	}
}

// RegistrableDomain extracts the eTLD+1 registrable domain from host.
// Returns ("", false) for IP addresses, single-label hosts, and reserved/local suffixes.
func RegistrableDomain(host string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if h == "" || !strings.Contains(h, ".") {
		return "", false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", false
	}
	for _, reserved := range []string{".local", ".localhost", ".internal", ".lan", ".arpa", ".example", ".test", ".invalid"} {
		if strings.HasSuffix(h, reserved) {
			return "", false
		}
	}
	etld1, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil || etld1 == "" {
		return "", false
	}
	return etld1, true
}

// ParseRDAPRegistration extracts the registration event timestamp from RDAP events.
func ParseRDAPRegistration(events []rdap.Event) (time.Time, bool) {
	for _, ev := range events {
		if !strings.EqualFold(strings.TrimSpace(ev.Action), "registration") {
			continue
		}
		raw := strings.TrimSpace(ev.Date)
		if raw == "" {
			continue
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02"} {
			if t, err := time.Parse(layout, raw); err == nil {
				return t.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

// Check resolves the registrable domain's age relative to now.
func (c *DomainAgeChecker) Check(ctx context.Context, host string, now time.Time) (DomainAgeInfo, bool, error) {
	if c == nil || c.lookup == nil {
		return DomainAgeInfo{}, false, nil
	}
	domain, ok := RegistrableDomain(host)
	if !ok {
		return DomainAgeInfo{}, false, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	c.mu.RLock()
	entry, cached := c.cache[domain]
	c.mu.RUnlock()

	if !cached || now.Sub(entry.fetchedAt) > 15*time.Minute {
		qctx, cancel := context.WithTimeout(ctx, c.timeout)
		regAt, found, err := c.lookup(qctx, domain)
		cancel()
		if err != nil {
			return DomainAgeInfo{}, false, err
		}
		entry = cachedDomainAge{
			found:        found,
			registeredAt: regAt,
			fetchedAt:    now,
		}
		c.mu.Lock()
		c.cache[domain] = entry
		c.mu.Unlock()
	}

	if !entry.found || entry.registeredAt.IsZero() {
		return DomainAgeInfo{RegistrableDomain: domain}, false, nil
	}

	ageDays := int(now.Sub(entry.registeredAt).Hours() / 24)
	if ageDays < 0 {
		ageDays = 0
	}
	return DomainAgeInfo{
		RegistrableDomain: domain,
		RegisteredAt:      entry.registeredAt,
		AgeDays:           ageDays,
		NewlyRegistered:   ageDays < c.thresholdDays,
	}, true, nil
}
