package engine

import (
	"fmt"
	"os"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/secgraph-contracts/pkg/contracts"
	"github.com/gofastercloud/secgraph-contracts/pkg/validate"
)

// LoadEntityProfile reads a secgraph EntityProfile JSON file, validates it
// against the secgraph-contracts schema and semantic invariants, and converts
// its discovered endpoints into qaudit scan targets.
func LoadEntityProfile(path string) (contracts.EntityProfile, []model.Target, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return contracts.EntityProfile{}, nil, fmt.Errorf("read entity profile %s: %w", path, err)
	}
	v, err := validate.New()
	if err != nil {
		return contracts.EntityProfile{}, nil, fmt.Errorf("init secgraph validator: %w", err)
	}
	ep, err := v.ValidateEntityProfile(raw)
	if err != nil {
		return contracts.EntityProfile{}, nil, fmt.Errorf("validate entity profile %s: %w", path, err)
	}
	return ep, TargetsFromEntityProfile(ep), nil
}

// TargetsFromEntityProfile converts a validated EntityProfile's discovered
// endpoints into qaudit scan targets.
func TargetsFromEntityProfile(ep contracts.EntityProfile) []model.Target {
	endpoints := ep.DigitalFootprint.Endpoints
	targets := make([]model.Target, 0, len(endpoints))
	for _, dep := range endpoints {
		port := uint16(443)
		if dep.Port > 0 && dep.Port <= 65535 {
			port = uint16(dep.Port)
		}
		transport := model.TransportTLS
		if port == 22 {
			transport = model.TransportSSH
		}
		tags := make(map[string]string)
		if ep.EntityID != "" {
			tags["entity_id"] = ep.EntityID
		}
		if role := strings.TrimSpace(dep.ServiceRole); role != "" {
			tags["service_role"] = role
		}
		t := model.Target{
			IP:        dep.IP,
			FQDN:      dep.FQDN,
			SNI:       dep.FQDN,
			Port:      port,
			Transport: transport,
		}
		if len(tags) > 0 {
			t.Tags = tags
		}
		targets = append(targets, t)
	}
	return targets
}
