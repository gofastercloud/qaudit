package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/model"
	bolt "go.etcd.io/bbolt"
)

const (
	scansBucketName = "scans"
)

// Store persists ScanResult history in bbolt for REST/SSE retrieval, CBOM export,
// and retroactive zero-I/O CISA KEV / EPSS re-evaluation.
type Store struct {
	db *bolt.DB
}

// OpenStore opens or creates a bbolt scan database at path.
func OpenStore(path string) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, err
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(scansBucketName))
		return err
	}); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close closes the underlying bbolt database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// SaveScan stores or updates a ScanResult keyed by ScanID.
func (s *Store) SaveScan(res model.ScanResult) error {
	if res.ScanID == "" {
		return errors.New("api store: empty ScanID")
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(scansBucketName))
		return b.Put([]byte(res.ScanID), raw)
	})
}

// GetScan retrieves a persisted ScanResult by ScanID.
func (s *Store) GetScan(scanID string) (model.ScanResult, bool, error) {
	var res model.ScanResult
	var found bool
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(scansBucketName))
		v := b.Get([]byte(scanID))
		if v == nil {
			return nil
		}
		found = true
		return json.Unmarshal(v, &res)
	})
	return res, found, err
}

// ListScans returns all persisted ScanResults (latest or iteration order).
func (s *Store) ListScans() ([]model.ScanResult, error) {
	var out []model.ScanResult
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(scansBucketName))
		return b.ForEach(func(_, v []byte) error {
			var r model.ScanResult
			if err := json.Unmarshal(v, &r); err == nil {
				out = append(out, r)
			}
			return nil
		})
	})
	return out, err
}

// ReevaluateKEV retroactively re-evaluates all stored ScanResults against a freshly loaded
// VulnCorrelator without any network probing, returning (updatedCount, newlyFlaggedKEV).
func (s *Store) ReevaluateKEV(correlator engine.VulnCorrelator) (int, int, error) {
	if correlator == nil {
		return 0, 0, errors.New("api store: nil VulnCorrelator")
	}
	var updated, newlyFlaggedKEV int
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(scansBucketName))
		type kv struct {
			k, v []byte
		}
		var writes []kv
		if err := b.ForEach(func(k, v []byte) error {
			var res model.ScanResult
			if err := json.Unmarshal(v, &res); err != nil {
				return nil
			}
			hadKEV := hasAnyKEV(res.Vulnerabilities)
			addr, _ := netip.ParseAddr(res.Target.IP)
			vulns, warn, cerr := correlator.CorrelateResult(addr, res.Target.Port, res.Target.FQDN, &res.Transcript, &res.Fingerprint)
			if cerr != nil {
				return nil
			}
			hasKEVNow := hasAnyKEV(vulns)
			if hasKEVNow && !hadKEV {
				newlyFlaggedKEV++
			}
			res.Vulnerabilities = vulns
			res.VulnDBWarning = warn
			enc, err := json.Marshal(res)
			if err != nil {
				return err
			}
			if !bytes.Equal(enc, v) {
				writes = append(writes, kv{k: append([]byte(nil), k...), v: enc})
			}
			return nil
		}); err != nil {
			return err
		}
		for _, w := range writes {
			if err := b.Put(w.k, w.v); err != nil {
				return fmt.Errorf("update scan %s: %w", string(w.k), err)
			}
			updated++
		}
		return nil
	})
	return updated, newlyFlaggedKEV, err
}

func hasAnyKEV(vulns []model.VulnFinding) bool {
	for _, v := range vulns {
		if v.KEV != nil && !v.Suppressed {
			return true
		}
	}
	return false
}
