package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/model"
	bolt "go.etcd.io/bbolt"
)

const (
	scansBucketName     = "scans"
	spkiIndexBucketName = "spki_index"
)

// KeyEndpointRef identifies a single scanned endpoint presenting a given SPKI.
type KeyEndpointRef struct {
	Endpoint     string    `json:"endpoint"`
	ScanID       string    `json:"scan_id"`
	FQDN         string    `json:"fqdn,omitempty"`
	IP           string    `json:"ip,omitempty"`
	Port         uint16    `json:"port"`
	Transport    string    `json:"transport,omitempty"`
	Subject      string    `json:"subject,omitempty"`
	Issuer       string    `json:"issuer,omitempty"`
	KeyAlgorithm string    `json:"key_algorithm,omitempty"`
	KeyBits      int       `json:"key_bits,omitempty"`
	Curve        string    `json:"curve,omitempty"`
	NotAfter     time.Time `json:"not_after,omitempty"`
	LastSeenAt   time.Time `json:"last_seen_at"`
	WeakOrROCA   bool      `json:"weak_or_roca,omitempty"`
}

// KeyReuseGroup aggregates all endpoints sharing a single SPKI SHA-256 fingerprint.
type KeyReuseGroup struct {
	SPKISHA256          string           `json:"spki_sha256"`
	KeyAlgorithm        string           `json:"key_algorithm,omitempty"`
	KeyBits             int              `json:"key_bits,omitempty"`
	Curve               string           `json:"curve,omitempty"`
	EndpointCount       int              `json:"endpoint_count"`
	Endpoints           []KeyEndpointRef `json:"endpoints"`
	BlastRadiusSeverity string           `json:"blast_radius_severity"`
	Summary             string           `json:"summary"`
}

// KeyReuseReport summarizes cross-endpoint SPKI key reuse across stored scans.
type KeyReuseReport struct {
	TotalIndexedKeys int             `json:"total_indexed_keys"`
	ReusedKeyCount   int             `json:"reused_key_count"`
	Groups           []KeyReuseGroup `json:"groups"`
}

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
		scansB, err := tx.CreateBucketIfNotExists([]byte(scansBucketName))
		if err != nil {
			return err
		}
		idxB, err := tx.CreateBucketIfNotExists([]byte(spkiIndexBucketName))
		if err != nil {
			return err
		}
		idxFirst, _ := idxB.Cursor().First()
		scansFirst, _ := scansB.Cursor().First()
		if idxFirst == nil && scansFirst != nil {
			return backfillSPKIIndexTx(scansB, idxB)
		}
		return nil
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
		if err := b.Put([]byte(res.ScanID), raw); err != nil {
			return err
		}
		idxB := tx.Bucket([]byte(spkiIndexBucketName))
		if idxB == nil {
			var err error
			idxB, err = tx.CreateBucketIfNotExists([]byte(spkiIndexBucketName))
			if err != nil {
				return err
			}
		}
		return indexScanSPKITx(idxB, res)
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

// FindKeyReuse returns SPKI SHA-256 keys observed across at least minEndpoints distinct endpoints.
func (s *Store) FindKeyReuse(minEndpoints int) (KeyReuseReport, error) {
	if s == nil || s.db == nil {
		return KeyReuseReport{Groups: []KeyReuseGroup{}}, errors.New("api store: nil store")
	}
	if minEndpoints <= 1 {
		minEndpoints = 2
	}
	index := make(map[string]map[string]KeyEndpointRef)
	err := s.db.View(func(tx *bolt.Tx) error {
		idxB := tx.Bucket([]byte(spkiIndexBucketName))
		if idxB == nil {
			return nil
		}
		return idxB.ForEach(func(k, v []byte) error {
			var refs map[string]KeyEndpointRef
			if err := json.Unmarshal(v, &refs); err != nil {
				return err
			}
			index[string(k)] = refs
			return nil
		})
	})
	if err != nil {
		return KeyReuseReport{}, err
	}
	return buildKeyReuseReport(index, minEndpoints, time.Now().UTC()), nil
}

func backfillSPKIIndexTx(scansB, idxB *bolt.Bucket) error {
	index := make(map[string]map[string]KeyEndpointRef)
	if err := scansB.ForEach(func(_, v []byte) error {
		var res model.ScanResult
		if err := json.Unmarshal(v, &res); err != nil {
			return nil
		}
		collectScanSPKI(index, res)
		return nil
	}); err != nil {
		return err
	}
	for spki, refs := range index {
		enc, err := json.Marshal(refs)
		if err != nil {
			return err
		}
		if err := idxB.Put([]byte(spki), enc); err != nil {
			return err
		}
	}
	return nil
}

func indexScanSPKITx(idxB *bolt.Bucket, res model.ScanResult) error {
	extracted := make(map[string]map[string]KeyEndpointRef)
	collectScanSPKI(extracted, res)
	for spki, newRefs := range extracted {
		refs := make(map[string]KeyEndpointRef)
		if existing := idxB.Get([]byte(spki)); existing != nil {
			if err := json.Unmarshal(existing, &refs); err != nil {
				return err
			}
		}
		for ep, ref := range newRefs {
			refs[ep] = ref
		}
		enc, err := json.Marshal(refs)
		if err != nil {
			return err
		}
		if err := idxB.Put([]byte(spki), enc); err != nil {
			return err
		}
	}
	return nil
}

func collectScanSPKI(index map[string]map[string]KeyEndpointRef, res model.ScanResult) {
	endpoint := formatScanEndpoint(res.Target)
	if endpoint == "" {
		endpoint = res.ScanID
	}
	if endpoint == "" {
		return
	}
	lastSeen := res.CompletedAt
	if lastSeen.IsZero() {
		lastSeen = res.StartedAt
	}
	if lastSeen.IsZero() {
		lastSeen = time.Now().UTC()
	}

	addCerts := func(proto string, certs []model.CertInfo) {
		transportName := string(res.Target.Transport)
		if transportName == "" {
			transportName = proto
		}
		for _, c := range certs {
			spki := strings.TrimSpace(c.SPKISHA256)
			if c.Index != 0 || c.IsCA || spki == "" {
				continue
			}
			refs := index[spki]
			if refs == nil {
				refs = make(map[string]KeyEndpointRef)
				index[spki] = refs
			}
			refs[endpoint] = KeyEndpointRef{
				Endpoint:     endpoint,
				ScanID:       res.ScanID,
				FQDN:         res.Target.FQDN,
				IP:           res.Target.IP,
				Port:         res.Target.Port,
				Transport:    transportName,
				Subject:      c.Subject,
				Issuer:       c.Issuer,
				KeyAlgorithm: c.KeyAlgorithm,
				KeyBits:      c.KeyBits,
				Curve:        c.Curve,
				NotAfter:     c.NotAfter,
				LastSeenAt:   lastSeen,
				WeakOrROCA:   isWeakOrROCACert(c, res.Findings),
			}
		}
	}

	if res.Transcript.TLS != nil {
		addCerts("tls", res.Transcript.TLS.Certificates)
	}
	if res.Transcript.QUIC != nil {
		addCerts("quic", res.Transcript.QUIC.Certificates)
	}
	if res.Transcript.DTLS != nil {
		addCerts("dtls", res.Transcript.DTLS.Certificates)
	}
}

func formatScanEndpoint(t model.Target) string {
	host := strings.TrimSpace(t.FQDN)
	if host == "" {
		host = strings.TrimSpace(t.IP)
	}
	if host == "" {
		return strings.TrimSpace(t.ID)
	}
	return net.JoinHostPort(host, strconv.Itoa(int(t.Port)))
}

func isWeakOrROCACert(c model.CertInfo, findings []model.Finding) bool {
	alg := strings.ToUpper(strings.TrimSpace(c.KeyAlgorithm))
	switch alg {
	case "RSA":
		if c.KeyBits > 0 && c.KeyBits < 2048 {
			return true
		}
	case "DSA":
		return true
	case "ECDSA":
		if c.KeyBits > 0 && c.KeyBits < 224 {
			return true
		}
		curve := strings.ToUpper(strings.TrimSpace(c.Curve))
		if curve == "P-192" || curve == "SECP192R1" || curve == "P-160" {
			return true
		}
	}
	for _, f := range findings {
		text := strings.ToUpper(f.RuleID + " " + f.Title)
		if strings.Contains(text, "ROCA") || strings.Contains(text, "WEAK-KEY") || strings.Contains(text, "WEAK_KEY") {
			return true
		}
	}
	return false
}

func buildKeyReuseReport(index map[string]map[string]KeyEndpointRef, minEndpoints int, now time.Time) KeyReuseReport {
	if minEndpoints <= 1 {
		minEndpoints = 2
	}
	report := KeyReuseReport{
		TotalIndexedKeys: len(index),
		Groups:           []KeyReuseGroup{},
	}
	for spki, refsMap := range index {
		if len(refsMap) < minEndpoints {
			continue
		}
		endpoints := make([]KeyEndpointRef, 0, len(refsMap))
		for _, ref := range refsMap {
			endpoints = append(endpoints, ref)
		}
		sort.Slice(endpoints, func(i, j int) bool {
			return endpoints[i].Endpoint < endpoints[j].Endpoint
		})
		rep := endpoints[0]
		severity, hasWeakOrExpired := classifyBlastRadius(endpoints, now)
		report.Groups = append(report.Groups, KeyReuseGroup{
			SPKISHA256:          spki,
			KeyAlgorithm:        rep.KeyAlgorithm,
			KeyBits:             rep.KeyBits,
			Curve:               rep.Curve,
			EndpointCount:       len(endpoints),
			Endpoints:           endpoints,
			BlastRadiusSeverity: severity,
			Summary:             formatKeyReuseSummary(spki, rep, len(endpoints), hasWeakOrExpired),
		})
	}
	sort.Slice(report.Groups, func(i, j int) bool {
		if report.Groups[i].EndpointCount != report.Groups[j].EndpointCount {
			return report.Groups[i].EndpointCount > report.Groups[j].EndpointCount
		}
		return report.Groups[i].SPKISHA256 < report.Groups[j].SPKISHA256
	})
	report.ReusedKeyCount = len(report.Groups)
	return report
}

func classifyBlastRadius(endpoints []KeyEndpointRef, now time.Time) (string, bool) {
	hasWeakOrExpired := false
	for _, ep := range endpoints {
		if ep.WeakOrROCA || (!ep.NotAfter.IsZero() && ep.NotAfter.Before(now)) {
			hasWeakOrExpired = true
			break
		}
	}
	n := len(endpoints)
	switch {
	case hasWeakOrExpired || n >= 6:
		return "CRITICAL", hasWeakOrExpired
	case n >= 3:
		return "HIGH", false
	default:
		return "MEDIUM", false
	}
}

func formatKeyReuseSummary(spki string, rep KeyEndpointRef, count int, hasWeakOrExpired bool) string {
	shortSPKI := spki
	if len(shortSPKI) > 16 {
		shortSPKI = shortSPKI[:16] + "..."
	}
	keyDesc := rep.KeyAlgorithm
	switch {
	case rep.Curve != "" && rep.KeyAlgorithm != "":
		keyDesc = rep.KeyAlgorithm + " " + rep.Curve
	case rep.KeyBits > 0 && rep.KeyAlgorithm != "":
		keyDesc = fmt.Sprintf("%s-%d", rep.KeyAlgorithm, rep.KeyBits)
	case keyDesc == "":
		keyDesc = "unknown-key"
	}
	msg := fmt.Sprintf("SPKI %s (%s) is shared across %d endpoints", shortSPKI, keyDesc, count)
	if hasWeakOrExpired {
		msg += "; includes weak/ROCA or expired certificate"
	}
	return msg
}
