package intel

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// AtomicWriteFile writes r to a temporary file in dstPath's directory, calls
// optional verify(tmpPath), fsyncs, and atomically renames over dstPath.
func AtomicWriteFile(dstPath string, r io.Reader, verify func(tmpPath string) error) error {
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".qaudit-db-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	n, err := io.Copy(tmp, r)
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("atomic update: empty payload for %s", dstPath)
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if verify != nil {
		if err := verify(tmpPath); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// DownloadAtomic fetches url with httpClient and stores it atomically at dstPath.
func DownloadAtomic(ctx context.Context, httpClient *http.Client, url, dstPath string, verify func(string) error) error {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("download %s: HTTP %s", url, resp.Status)
	}
	return AtomicWriteFile(dstPath, resp.Body, verify)
}
