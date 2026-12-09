package intel

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openrdap/rdap"
)

func TestRegistrableDomain(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"api.sub.example.com", "example.com", true},
		{"portal.service.gov.au.", "service.gov.au", true},
		{"127.0.0.1", "", false},
		{"2001:db8::1", "", false},
		{"localhost", "", false},
		{"smtp.forge.local", "", false},
		{"app.corp.internal", "", false},
		{"test.example", "", false},
	}
	for _, tc := range cases {
		got, ok := RegistrableDomain(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("RegistrableDomain(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseRDAPRegistration(t *testing.T) {
	events := []rdap.Event{
		{Action: "last changed", Date: "2026-12-08T00:00:00Z"},
		{Action: "registration", Date: "2026-11-25T10:15:00Z"},
	}
	got, ok := ParseRDAPRegistration(events)
	if !ok {
		t.Fatal("expected registration event to be parsed")
	}
	want := time.Date(2026, 11, 25, 10, 15, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestDomainAgeCheckerCachesAndFlagsUnder30Days(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	var calls atomic.Int32

	checker := NewDomainAgeCheckerWithLookup(30, func(_ context.Context, domain string) (time.Time, bool, error) {
		calls.Add(1)
		switch domain {
		case "fresh-pqc.org":
			return now.Add(-10 * 24 * time.Hour), true, nil
		case "mature-pqc.org":
			return now.Add(-400 * 24 * time.Hour), true, nil
		default:
			return time.Time{}, false, nil
		}
	})

	info, ok, err := checker.Check(context.Background(), "www.fresh-pqc.org", now)
	if err != nil || !ok {
		t.Fatalf("expected fresh domain lookup to succeed, got ok=%v err=%v", ok, err)
	}
	if !info.NewlyRegistered || info.AgeDays != 10 || info.RegistrableDomain != "fresh-pqc.org" {
		t.Fatalf("unexpected fresh domain info: %+v", info)
	}

	// Second subdomain under same eTLD+1 must hit cache.
	info2, ok, err := checker.Check(context.Background(), "api.fresh-pqc.org", now)
	if err != nil || !ok || !info2.NewlyRegistered {
		t.Fatalf("expected cached fresh domain info, got %+v ok=%v err=%v", info2, ok, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 RDAP lookup due to cache, got %d", calls.Load())
	}

	// Mature domain should not be flagged.
	mature, ok, err := checker.Check(context.Background(), "cdn.mature-pqc.org", now)
	if err != nil || !ok {
		t.Fatalf("expected mature domain lookup to succeed, got ok=%v err=%v", ok, err)
	}
	if mature.NewlyRegistered || mature.AgeDays != 400 {
		t.Fatalf("unexpected mature domain info: %+v", mature)
	}
}
