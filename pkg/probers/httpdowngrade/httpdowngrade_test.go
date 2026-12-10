package httpdowngrade

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/transport"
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
	if !res.HTTPRedirectsToHTTPS || !res.HSTSIncludeSub || !res.HSTSPreload || !res.AltSvcHasH3 || res.AltSvcH3Port != 443 || res.RequirePQAuth != "1" {
		t.Fatalf("unexpected HTTP downgrade audit result: %+v", res)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings, got %v", res.Findings)
	}
}

func TestParseAltSvcH3Ports(t *testing.T) {
	cases := []struct {
		header string
		want   []uint16
	}{
		{`h3=":443"; ma=86400`, []uint16{443}},
		{`h3-29=":8443"; ma=3600, h3=":443"`, []uint16{8443, 443}},
		{`h3="edge.local:9443"; ma=86400, h3=":9443"`, []uint16{9443}},
		{`h2=":443"; ma=86400`, nil},
		{`clear`, nil},
		{`h3=":99999"`, nil},
	}
	for _, tc := range cases {
		got := ParseAltSvcH3Ports(tc.header)
		if !slices.Equal(got, tc.want) {
			t.Fatalf("ParseAltSvcH3Ports(%q) = %v, want %v", tc.header, got, tc.want)
		}
	}
}

func TestAltSvcQUICBlackholeDetection(t *testing.T) {
	// Silent/blackholed UDP socket that never replies to QUIC Initial packets.
	blackholeUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackholeUDP.Close()

	_, udpPortStr, _ := net.SplitHostPort(blackholeUDP.LocalAddr().String())
	udpPort, _ := strconv.Atoi(udpPortStr)

	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%d"; ma=86400`, udpPort))
		w.WriteHeader(http.StatusOK)
	}))
	defer httpsSrv.Close()

	dialer, err := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	if err != nil {
		t.Fatal(err)
	}

	res, err := ProbeHTTPSWithQUICCrossCheck(context.Background(), dialer, httpsSrv.URL, "", 400*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if !res.AltSvcHasH3 || res.AltSvcH3Port != uint16(udpPort) {
		t.Fatalf("expected AltSvcH3Port=%d, got %+v", udpPort, res)
	}
	if !res.QUICBlackholeDetected {
		t.Fatalf("expected QUICBlackholeDetected=true, got %+v", res)
	}
	if !slices.Contains(res.Findings, RuleQUICBlackhole) {
		t.Fatalf("expected %s in Findings, got %v", RuleQUICBlackhole, res.Findings)
	}
}
