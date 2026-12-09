package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/secgraph-contracts/pkg/contracts"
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
