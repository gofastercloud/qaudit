package intel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/jackc/pgx/v5"
	bolt "go.etcd.io/bbolt"
)

const (
	DefaultCRTShDSN         = "postgres://guest@crt.sh:5432/certwatch?connect_timeout=5"
	DefaultCertSpotterBase  = "https://api.certspotter.com"
	ctBaselineBucket        = "ct_baseline"
)

// CTReviewOptions configures historical CT discovery and baseline diffing.
type CTReviewOptions struct {
	Domain               string        `json:"domain"`
	NewWithin            time.Duration `json:"new_within"`
	ExpectedIssuerSPKIs  []string      `json:"expected_issuer_spkis,omitempty"`
	CertSpotterToken     string        `json:"cert_spotter_token,omitempty"`
	CRTShDSN             string        `json:"crt_sh_dsn,omitempty"`
	CertSpotterBaseURL   string        `json:"cert_spotter_base_url,omitempty"`
	BaselineDBPath       string        `json:"baseline_db_path,omitempty"`
	CheckDanglingCNAMEFn func(ctx context.Context, fqdn string) bool `json:"-"`
}

// CTIssuance represents a deduplicated certificate issuance observation.
type CTIssuance struct {
	ID               string
	CertSHA256       string
	IssuerSPKISHA256 string
	IssuerCN         string
	NotBefore        time.Time
	DNSNames         []string
	IsPrecert        bool
	Source           string
}

type baselineEntry struct {
	FQDN             string    `json:"fqdn"`
	FirstSeenAt      time.Time `json:"first_seen_at"`
	IssuerSPKISHA256 string    `json:"issuer_spki_sha256"`
}

// BaselineStore persists (fqdn, first_seen_at, issuer_spki_sha256) in bbolt.
type BaselineStore struct {
	db *bolt.DB
}

// OpenBaselineStore opens or creates a bbolt CT baseline database.
func OpenBaselineStore(path string) (*BaselineStore, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, err
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(ctBaselineBucket))
		return err
	}); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &BaselineStore{db: db}, nil
}

// Close closes the underlying bbolt database.
func (s *BaselineStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// CTDiscoverer queries crt.sh PostgreSQL with automatic Cert Spotter failover
// and diffs issuances against a local bbolt baseline.
type CTDiscoverer struct {
	httpClient *http.Client
}

// NewCTDiscoverer creates a CTDiscoverer.
func NewCTDiscoverer(httpClient *http.Client) *CTDiscoverer {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &CTDiscoverer{httpClient: httpClient}
}

// Discover queries crt.sh (failing over automatically to Cert Spotter),
// deduplicates precert/leaf pairs, and emits baseline diff alerts.
func (d *CTDiscoverer) Discover(ctx context.Context, opts CTReviewOptions) ([]model.DiscoveredDomain, error) {
	if opts.Domain == "" {
		return nil, errors.New("ct_discover: domain is required")
	}
	if opts.NewWithin <= 0 {
		opts.NewWithin = 7 * 24 * time.Hour
	}

	issuances, err := d.queryCRTShWithRetry(ctx, opts.CRTShDSN, opts.Domain)
	if err != nil || len(issuances) == 0 {
		csBase := opts.CertSpotterBaseURL
		if csBase == "" {
			csBase = DefaultCertSpotterBase
		}
		csIss, csErr := d.QueryCertSpotter(ctx, csBase, opts.Domain, opts.CertSpotterToken)
		if csErr != nil && err != nil {
			return nil, fmt.Errorf("crt.sh failed (%v); certspotter failed (%w)", err, csErr)
		}
		if len(csIss) > 0 {
			issuances = csIss
		}
	}

	deduped := DeduplicateIssuances(issuances)

	var store *BaselineStore
	if opts.BaselineDBPath != "" {
		st, err := OpenBaselineStore(opts.BaselineDBPath)
		if err != nil {
			return nil, err
		}
		defer st.Close()
		store = st
	}

	return EvaluateBaselineDiff(ctx, deduped, store, opts), nil
}

func (d *CTDiscoverer) queryCRTShWithRetry(ctx context.Context, dsn, domain string) ([]CTIssuance, error) {
	if dsn == "" {
		dsn = DefaultCRTShDSN
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		res, err := queryCRTShOnce(qCtx, dsn, domain)
		cancel()
		if err == nil {
			return res, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func queryCRTShOnce(ctx context.Context, dsn, domain string) ([]CTIssuance, error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, err
	}
	defer conn.Close(context.Background())

	if _, err := conn.Exec(ctx, "SET statement_timeout = '8000ms'"); err != nil {
		return nil, err
	}

	const q = `
		SELECT c.id::text,
		       encode(digest(c.certificate, 'sha256'), 'hex') AS cert_sha256,
		       coalesce(x509_subjectName(c.certificate), '') AS subject,
		       coalesce(x509_notBefore(c.certificate), now()) AS not_before,
		       ARRAY(SELECT name_value FROM certificate_identity ci WHERE ci.certificate_id = c.id AND ci.name_type = 'dNSName') AS dns_names
		FROM certificate c
		JOIN certificate_identity ci ON ci.certificate_id = c.id
		WHERE lower(ci.name_value) LIKE $1
		ORDER BY c.id DESC
		LIMIT 500`

	rows, err := conn.Query(ctx, q, "%."+strings.ToLower(domain))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CTIssuance
	for rows.Next() {
		var item CTIssuance
		var names []string
		if err := rows.Scan(&item.ID, &item.CertSHA256, &item.IssuerCN, &item.NotBefore, &names); err != nil {
			return out, err
		}
		item.DNSNames = names
		item.Source = "crt.sh"
		out = append(out, item)
	}
	return out, rows.Err()
}

// QueryCertSpotter paginates SSLMate Cert Spotter /v1/issuances using after=<id>.
func (d *CTDiscoverer) QueryCertSpotter(ctx context.Context, baseURL, domain, bearerToken string) ([]CTIssuance, error) {
	var all []CTIssuance
	afterID := ""

	for page := 0; page < 10; page++ {
		u := fmt.Sprintf("%s/v1/issuances?domain=%s&include_subdomains=true&match_wildcards=true&expand=dns_names&expand=issuer",
			strings.TrimRight(baseURL, "/"), url.QueryEscape(domain))
		if afterID != "" {
			u += "&after=" + url.QueryEscape(afterID)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return all, err
		}
		if bearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+bearerToken)
		}
		resp, err := d.httpClient.Do(req)
		if err != nil {
			return all, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		_ = resp.Body.Close()
		if err != nil {
			return all, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return all, fmt.Errorf("certspotter HTTP %s", resp.Status)
		}

		var items []struct {
			ID         string   `json:"id"`
			CertSHA256 string   `json:"cert_sha256"`
			DNSNames   []string `json:"dns_names"`
			NotBefore  string   `json:"not_before"`
			Issuer     struct {
				Name          string `json:"name"`
				PubKeySHA256  string `json:"pubkey_sha256"`
			} `json:"issuer"`
		}
		if err := json.Unmarshal(body, &items); err != nil {
			return all, err
		}
		if len(items) == 0 {
			break
		}
		for _, it := range items {
			nb, _ := time.Parse(time.RFC3339, it.NotBefore)
			all = append(all, CTIssuance{
				ID:               it.ID,
				CertSHA256:       it.CertSHA256,
				IssuerSPKISHA256: it.Issuer.PubKeySHA256,
				IssuerCN:         it.Issuer.Name,
				NotBefore:        nb,
				DNSNames:         it.DNSNames,
				Source:           "certspotter",
			})
			afterID = it.ID
		}
		if len(items) < 100 {
			break
		}
	}
	return all, nil
}

// DeduplicateIssuances collapses precertificate/leaf pairs sharing SAN sets and timestamps.
func DeduplicateIssuances(in []CTIssuance) []CTIssuance {
	seen := make(map[string]CTIssuance, len(in))
	var order []string
	for _, it := range in {
		key := it.CertSHA256
		if key == "" {
			key = strings.Join(it.DNSNames, ",") + "|" + it.IssuerSPKISHA256 + "|" + it.NotBefore.UTC().Format("2006-01-02T15:04")
		}
		if existing, ok := seen[key]; ok {
			if existing.IsPrecert && !it.IsPrecert {
				seen[key] = it
			}
			continue
		}
		seen[key] = it
		order = append(order, key)
	}
	out := make([]CTIssuance, 0, len(order))
	for _, k := range order {
		out = append(out, seen[k])
	}
	return out
}

// EvaluateBaselineDiff compares deduplicated issuances against store and emits
// NEW_DOMAIN_FIRST_SEEN, UNEXPECTED_CA_ISSUER, NEW_WILDCARD_SCOPE, and DANGLING_CNAME_IN_CT alerts.
func EvaluateBaselineDiff(ctx context.Context, issuances []CTIssuance, store *BaselineStore, opts CTReviewOptions) []model.DiscoveredDomain {
	now := time.Now().UTC()
	expectedIssuers := make(map[string]bool, len(opts.ExpectedIssuerSPKIs))
	for _, spki := range opts.ExpectedIssuerSPKIs {
		expectedIssuers[strings.ToLower(spki)] = true
	}

	byFQDN := make(map[string]*model.DiscoveredDomain)
	var fqdnOrder []string

	for _, iss := range issuances {
		for _, rawName := range iss.DNSNames {
			fqdn := strings.ToLower(strings.TrimSpace(rawName))
			if fqdn == "" {
				continue
			}
			d, exists := byFQDN[fqdn]
			if !exists {
				firstSeen := iss.NotBefore
				if firstSeen.IsZero() {
					firstSeen = now
				}
				d = &model.DiscoveredDomain{
					FQDN:             fqdn,
					FirstSeenAt:      firstSeen,
					IssuerSPKISHA256: iss.IssuerSPKISHA256,
					IssuerCN:         iss.IssuerCN,
					CertSHA256:       iss.CertSHA256,
					SANs:             append([]string(nil), iss.DNSNames...),
					Source:           iss.Source,
				}
				byFQDN[fqdn] = d
				fqdnOrder = append(fqdnOrder, fqdn)
			}

			var prev *baselineEntry
			isNewInDB := true
			if store != nil {
				_ = store.db.View(func(tx *bolt.Tx) error {
					b := tx.Bucket([]byte(ctBaselineBucket))
					if b == nil {
						return nil
					}
					v := b.Get([]byte(fqdn))
					if v != nil {
						var be baselineEntry
						if json.Unmarshal(v, &be) == nil {
							prev = &be
							isNewInDB = false
							d.FirstSeenAt = be.FirstSeenAt
						}
					}
					return nil
				})
				if isNewInDB {
					_ = store.db.Update(func(tx *bolt.Tx) error {
						b := tx.Bucket([]byte(ctBaselineBucket))
						raw, _ := json.Marshal(baselineEntry{
							FQDN:             fqdn,
							FirstSeenAt:      d.FirstSeenAt,
							IssuerSPKISHA256: iss.IssuerSPKISHA256,
						})
						return b.Put([]byte(fqdn), raw)
					})
				}
			}

			if isNewInDB && (opts.NewWithin <= 0 || now.Sub(d.FirstSeenAt) <= opts.NewWithin) {
				appendAlertUnique(&d.Alerts, "NEW_DOMAIN_FIRST_SEEN")
				if strings.HasPrefix(fqdn, "*.") {
					appendAlertUnique(&d.Alerts, "NEW_WILDCARD_SCOPE")
				}
			}
			if iss.IssuerSPKISHA256 != "" {
				if len(expectedIssuers) > 0 && !expectedIssuers[strings.ToLower(iss.IssuerSPKISHA256)] {
					appendAlertUnique(&d.Alerts, "UNEXPECTED_CA_ISSUER")
				} else if prev != nil && prev.IssuerSPKISHA256 != "" && !strings.EqualFold(prev.IssuerSPKISHA256, iss.IssuerSPKISHA256) {
					appendAlertUnique(&d.Alerts, "UNEXPECTED_CA_ISSUER")
				}
			}
			if opts.CheckDanglingCNAMEFn != nil && opts.CheckDanglingCNAMEFn(ctx, fqdn) {
				appendAlertUnique(&d.Alerts, "DANGLING_CNAME_IN_CT")
			}
		}
	}

	out := make([]model.DiscoveredDomain, 0, len(fqdnOrder))
	for _, f := range fqdnOrder {
		out = append(out, *byFQDN[f])
	}
	return out
}

func appendAlertUnique(dst *[]string, a string) {
	for _, cur := range *dst {
		if cur == a {
			return
		}
	}
	*dst = append(*dst, a)
}
