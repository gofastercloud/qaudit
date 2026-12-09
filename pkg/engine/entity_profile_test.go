package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/gofastercloud/qaudit/pkg/model"
	secgraphcontracts "github.com/gofastercloud/secgraph-contracts"
	"github.com/gofastercloud/secgraph-contracts/pkg/contracts"
	"github.com/gofastercloud/secgraph-contracts/pkg/validate"
)

const testEntityProfileJSON = `{
  "schema_version": "0.1.0",
  "entity_id": "urn:uuid:01945000-0000-7000-8000-000000000001",
  "australian_registration": {
    "abn": "51824753556",
    "acn": "004085616",
    "legal_name": "GridOps Australia Pty Ltd",
    "entity_type": "Australian Private Company",
    "gst_active": true,
    "state": "NSW",
    "postcode": "2000"
  },
  "corporate_hierarchy": [],
  "sanctions_and_foci": {
    "dfat_match": false,
    "ofac_sdn_match": false,
    "matched_list_refs": [],
    "ultimate_parent_country": "AU",
    "foci_risk_tier": "NONE",
    "foci_triggers": []
  },
  "digital_footprint": {
    "verified_domains": [
      {
        "domain": "gridops.com.au",
        "verification_method": "AUDA_WHOIS_ABN_MATCH",
        "registrant_abn_mismatch": false
      }
    ],
    "endpoints": [
      {
        "fqdn": "api.gridops.com.au",
        "ip": "203.0.113.10",
        "port": 443,
        "service_role": "API_DATA_PLANE",
        "asn": 1221,
        "asn_org": "Telstra",
        "hosting_country_iso2": "AU",
        "discovery_source": "CT_LIVE"
      },
      {
        "fqdn": "bastion.gridops.com.au",
        "ip": "203.0.113.11",
        "port": 22,
        "service_role": "REMOTE_SUPPORT_JUMP",
        "asn": 1221,
        "asn_org": "Telstra",
        "hosting_country_iso2": "AU",
        "discovery_source": "CRT_SH"
      }
    ]
  }
}`

func TestLoadEntityProfile_Valid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(path, []byte(testEntityProfileJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	ep, targets, err := LoadEntityProfile(path)
	if err != nil {
		t.Fatalf("LoadEntityProfile: %v", err)
	}
	if ep.EntityID != "urn:uuid:01945000-0000-7000-8000-000000000001" {
		t.Fatalf("unexpected entity_id: %q", ep.EntityID)
	}
	if len(targets) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(targets))
	}

	if targets[0].FQDN != "api.gridops.com.au" || targets[0].SNI != "api.gridops.com.au" {
		t.Errorf("unexpected target[0] FQDN/SNI: %+v", targets[0])
	}
	if targets[0].IP != "203.0.113.10" || targets[0].Port != 443 || targets[0].Transport != model.TransportTLS {
		t.Errorf("unexpected target[0] network fields: %+v", targets[0])
	}
	if targets[0].Tags["entity_id"] != ep.EntityID || targets[0].Tags["service_role"] != "API_DATA_PLANE" {
		t.Errorf("unexpected target[0] tags: %+v", targets[0].Tags)
	}

	if targets[1].Port != 22 || targets[1].Transport != model.TransportSSH {
		t.Errorf("expected port 22 SSH transport, got %+v", targets[1])
	}
	if targets[1].Tags["service_role"] != "REMOTE_SUPPORT_JUMP" {
		t.Errorf("unexpected target[1] tags: %+v", targets[1].Tags)
	}
}

func TestLoadEntityProfile_Invalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(path, []byte(`{"schema_version": "0.1.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadEntityProfile(path); err == nil {
		t.Fatal("expected validation error for incomplete entity profile")
	}
	if _, _, err := LoadEntityProfile(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestTargetsFromEntityProfile_DefaultPort(t *testing.T) {
	ep := contracts.EntityProfile{
		EntityID: "urn:uuid:01945000-0000-7000-8000-000000000001",
		DigitalFootprint: contracts.DigitalFootprint{
			Endpoints: []contracts.DiscoveredEndpoint{
				{FQDN: "vpn.example.com", IP: "198.51.100.5", Port: 0},
			},
		},
	}
	targets := TargetsFromEntityProfile(ep)
	if len(targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(targets))
	}
	if targets[0].Port != 443 || targets[0].Transport != model.TransportTLS {
		t.Errorf("expected default port 443 TLS, got port=%d transport=%s", targets[0].Port, targets[0].Transport)
	}
	if _, ok := targets[0].Tags["service_role"]; ok {
		t.Errorf("expected no service_role tag when empty, got %+v", targets[0].Tags)
	}
}

func TestLoadEntityProfile_V011ServiceRoles(t *testing.T) {
	const v011ProfileJSON = `{
  "schema_version": "0.1.1",
  "entity_id": "urn:uuid:01945000-0000-7000-8000-000000000011",
  "australian_registration": {
    "abn": "51824753556",
    "acn": "004085616",
    "legal_name": "Critical Infra Australia Pty Ltd",
    "entity_type": "Australian Private Company",
    "gst_active": true,
    "state": "NSW",
    "postcode": "2000"
  },
  "corporate_hierarchy": [],
  "sanctions_and_foci": {
    "dfat_match": false,
    "ofac_sdn_match": false,
    "matched_list_refs": [],
    "ultimate_parent_country": "AU",
    "foci_risk_tier": "NONE",
    "foci_triggers": []
  },
  "digital_footprint": {
    "verified_domains": [
      {
        "domain": "critinfra.com.au",
        "verification_method": "AUDA_WHOIS_ABN_MATCH",
        "registrant_abn_mismatch": false
      }
    ],
    "endpoints": [
      {
        "fqdn": "sig.critinfra.com.au",
        "ip": "203.0.113.20",
        "port": 443,
        "service_role": "TELCO_SIGNALLING_MGMT",
        "asn": 1221,
        "asn_org": "Telstra",
        "hosting_country_iso2": "AU",
        "discovery_source": "CT_LIVE"
      },
      {
        "fqdn": "smpp.critinfra.com.au",
        "ip": "203.0.113.21",
        "port": 2775,
        "service_role": "SMS_MESSAGING_GATEWAY",
        "asn": 1221,
        "asn_org": "Telstra",
        "hosting_country_iso2": "AU",
        "discovery_source": "CT_LIVE"
      },
      {
        "fqdn": "b2b.critinfra.com.au",
        "ip": "203.0.113.22",
        "port": 443,
        "service_role": "AEMO_MARKET_B2B_GATEWAY",
        "asn": 1221,
        "asn_org": "Telstra",
        "hosting_country_iso2": "AU",
        "discovery_source": "CT_LIVE"
      },
      {
        "fqdn": "fmi.critinfra.com.au",
        "ip": "203.0.113.23",
        "port": 443,
        "service_role": "FMI_PAYMENT_SETTLEMENT",
        "asn": 1221,
        "asn_org": "Telstra",
        "hosting_country_iso2": "AU",
        "discovery_source": "CT_LIVE"
      }
    ]
  }
}`
	dir := t.TempDir()
	path := filepath.Join(dir, "v011.json")
	if err := os.WriteFile(path, []byte(v011ProfileJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	ep, targets, err := LoadEntityProfile(path)
	if err != nil {
		t.Fatalf("LoadEntityProfile(v0.1.1) error = %v", err)
	}
	if ep.SchemaVersion != "0.1.1" {
		t.Fatalf("SchemaVersion = %q, want 0.1.1", ep.SchemaVersion)
	}
	wantRoles := []string{
		"TELCO_SIGNALLING_MGMT",
		"SMS_MESSAGING_GATEWAY",
		"AEMO_MARKET_B2B_GATEWAY",
		"FMI_PAYMENT_SETTLEMENT",
	}
	if len(targets) != len(wantRoles) {
		t.Fatalf("expected %d targets, got %d", len(wantRoles), len(targets))
	}
	for i, want := range wantRoles {
		if got := targets[i].Tags["service_role"]; got != want {
			t.Errorf("target[%d] service_role = %q, want %q", i, got, want)
		}
	}
}

func TestTargetsFromEntityProfile_PreservesArbitraryRoleTags(t *testing.T) {
	ep := contracts.EntityProfile{
		EntityID: "urn:uuid:01945000-0000-7000-8000-000000000099",
		DigitalFootprint: contracts.DigitalFootprint{
			Endpoints: []contracts.DiscoveredEndpoint{
				{FQDN: "future.example.com", IP: "198.51.100.10", Port: 8443, ServiceRole: "  CUSTOM_FUTURE_ROLE_V9  "},
				{FQDN: "blank.example.com", IP: "198.51.100.11", Port: 443, ServiceRole: "   "},
			},
		},
	}
	targets := TargetsFromEntityProfile(ep)
	if len(targets) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(targets))
	}
	if got := targets[0].Tags["service_role"]; got != "CUSTOM_FUTURE_ROLE_V9" {
		t.Errorf("target[0] service_role = %q, want CUSTOM_FUTURE_ROLE_V9", got)
	}
	if _, exists := targets[1].Tags["service_role"]; exists {
		t.Errorf("expected whitespace-only service_role to be omitted, got %q", targets[1].Tags["service_role"])
	}
}

func TestGoldenEntities_GF01ToGF16_ValidateAndConvertTargets(t *testing.T) {
	v, err := validate.New()
	if err != nil {
		t.Fatalf("validate.New() error = %v", err)
	}

	for i := 1; i <= 16; i++ {
		name := fmt.Sprintf("testdata/golden/entities/GF-%02d.json", i)
		t.Run(fmt.Sprintf("GF-%02d", i), func(t *testing.T) {
			raw, err := secgraphcontracts.GoldenFS.ReadFile(name)
			if err != nil {
				t.Fatalf("GoldenFS.ReadFile(%s) error = %v", name, err)
			}
			ep, err := v.ValidateEntityProfile(raw)
			if err != nil {
				t.Fatalf("ValidateEntityProfile(%s) error = %v", name, err)
			}
			targets := TargetsFromEntityProfile(ep)
			if len(targets) != len(ep.DigitalFootprint.Endpoints) {
				t.Fatalf("TargetsFromEntityProfile(%s) returned %d targets, want %d", name, len(targets), len(ep.DigitalFootprint.Endpoints))
			}
			for j, dep := range ep.DigitalFootprint.Endpoints {
				if dep.ServiceRole != "" && targets[j].Tags["service_role"] != dep.ServiceRole {
					t.Errorf("endpoint[%d] service_role = %q, want %q", j, targets[j].Tags["service_role"], dep.ServiceRole)
				}
			}
		})
	}
}
