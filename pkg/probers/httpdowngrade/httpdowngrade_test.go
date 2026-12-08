package httpdowngrade

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbeHTTPSDowngradeAndHSTS(t *testing.T) {
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		w.Header().Set("Require-PQ-Auth", "1")
		w.Header().Set("CF-Ray", "8f0000-SYD")
		w.WriteHeader(http.StatusOK)
	}))
	defer httpsSrv.Close()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://example.com/")
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	defer httpSrv.Close()

	res, err := ProbeHTTPS(context.Background(), httpsSrv.URL, httpSrv.URL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !res.HTTPRedirectsToHTTPS || !res.HSTSIncludeSub || !res.HSTSPreload || !res.AltSvcHasH3 || res.RequirePQAuth != "1" {
		t.Fatalf("unexpected HTTP downgrade audit result: %+v", res)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings, got %v", res.Findings)
	}
}
