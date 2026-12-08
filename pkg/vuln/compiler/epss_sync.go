package compiler

import (
	"bufio"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// EmpiricalSecurityEPSSURL is the authorized daily bulk CSV gzip endpoint.
// Never bulk-query api.first.org/data/v1/epss.
const EmpiricalSecurityEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

// EPSSRecord stores one parsed EPSS v5 score entry.
type EPSSRecord struct {
	CVEID      string
	Score      float64
	Percentile float64
}

// EPSSDataset holds all parsed EPSS scores and model metadata.
type EPSSDataset struct {
	ModelVersion string
	ScoreDate    string
	Scores       map[string]EPSSRecord
}

// ParseEPSSCSV streams an EPSS CSV (stripping the leading `#model_version:...,score_date:...` comment).
func ParseEPSSCSV(r io.Reader) (*EPSSDataset, error) {
	ds := &EPSSDataset{
		ModelVersion: "v2026.06.15",
		Scores:       make(map[string]EPSSRecord, 1024),
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			// e.g. #model_version:v2026.06.15,score_date:2026-12-09T00:00:00+0000
			for _, part := range strings.Split(strings.TrimPrefix(line, "#"), ",") {
				kv := strings.SplitN(strings.TrimSpace(part), ":", 2)
				if len(kv) != 2 {
					continue
				}
				switch strings.TrimSpace(kv[0]) {
				case "model_version":
					ds.ModelVersion = strings.TrimSpace(kv[1])
				case "score_date":
					sd := strings.TrimSpace(kv[1])
					if len(sd) >= 10 {
						ds.ScoreDate = sd[:10]
					} else {
						ds.ScoreDate = sd
					}
				}
			}
			continue
		}
		if strings.HasPrefix(line, "cve,") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 3 {
			continue
		}
		cve := strings.TrimSpace(parts[0])
		score, err1 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
		pct, err2 := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
		if err1 != nil || err2 != nil || cve == "" {
			continue
		}
		ds.Scores[cve] = EPSSRecord{CVEID: cve, Score: score, Percentile: pct}
	}
	return ds, sc.Err()
}

// FetchEPSSGzip downloads and decompresses Empirical Security's daily epss_scores-current.csv.gz.
func FetchEPSSGzip(ctx context.Context, client *http.Client, endpoint string) (*EPSSDataset, error) {
	if endpoint == "" {
		endpoint = EmpiricalSecurityEPSSURL
	}
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("epss HTTP %s", resp.Status)
	}
	gr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	return ParseEPSSCSV(gr)
}
