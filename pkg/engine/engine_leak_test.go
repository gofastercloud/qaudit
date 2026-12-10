package engine

import (
	"bytes"
	"context"
	"runtime"
	"runtime/pprof"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
)

func waitForGoroutineSettle(t *testing.T, baseline int, scenario string) {
	t.Helper()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		runtime.Gosched()
		runtime.GC()
		if pprof.Lookup("goroutine").Count() <= baseline {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	cur := pprof.Lookup("goroutine").Count()
	if cur > baseline {
		var buf bytes.Buffer
		_ = pprof.Lookup("goroutine").WriteTo(&buf, 1)
		t.Fatalf("%s: goroutine leak detected: baseline=%d after=%d\n%s", scenario, baseline, cur, buf.String())
	}
}

func TestEngine_ZeroGoroutineLeaks(t *testing.T) {
	ip, port, stop := startTestTLSServer(t)
	defer stop()

	// 1. Zero-target short-circuit
	t.Run("zero_target", func(t *testing.T) {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		baseline := pprof.Lookup("goroutine").Count()

		s, err := NewScanner(Config{Timeout: time.Second, Offline: true})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = s.RunScan(context.Background(), nil)
		s.Close()
		waitForGoroutineSettle(t, baseline, "zero_target")
	})

	// 2. Normal local scan
	t.Run("normal_local_scan", func(t *testing.T) {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		baseline := pprof.Lookup("goroutine").Count()

		s, err := NewScanner(Config{
			Timeout:         2 * time.Second,
			Offline:         true,
			SkipClassical:   true,
			SkipFingerprint: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = s.RunScan(context.Background(), []model.Target{
			{IP: ip, FQDN: "engine.local", Port: port, Transport: model.TransportTLS},
		})
		s.Close()
		waitForGoroutineSettle(t, baseline, "normal_local_scan")
	})

	// 3. Coalesced scan
	t.Run("coalesced_scan", func(t *testing.T) {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		baseline := pprof.Lookup("goroutine").Count()

		coalesceOn := true
		s, err := NewScanner(Config{
			Timeout:         2 * time.Second,
			Offline:         true,
			SkipClassical:   true,
			SkipFingerprint: true,
			Coalesce:        &coalesceOn,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = s.RunScan(context.Background(), []model.Target{
			{IP: ip, FQDN: "a.engine.local", Port: port, Transport: model.TransportTLS},
			{IP: ip, FQDN: "b.engine.local", Port: port, Transport: model.TransportTLS},
			{IP: ip, FQDN: "c.engine.local", Port: port, Transport: model.TransportTLS},
		})
		s.Close()
		waitForGoroutineSettle(t, baseline, "coalesced_scan")
	})

	// 4. Cancelled-context scan
	t.Run("cancelled_context", func(t *testing.T) {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		baseline := pprof.Lookup("goroutine").Count()

		s, err := NewScanner(Config{
			Timeout:         2 * time.Second,
			Offline:         true,
			SkipClassical:   true,
			SkipFingerprint: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, _ = s.RunScan(ctx, []model.Target{
			{IP: ip, FQDN: "a.engine.local", Port: port, Transport: model.TransportTLS},
			{IP: ip, FQDN: "b.engine.local", Port: port, Transport: model.TransportTLS},
		})
		s.Close()
		waitForGoroutineSettle(t, baseline, "cancelled_context")
	})

	// 5. Mid-flight cancellation with Concurrency=1 and >=3 targets (deadlock regression)
	t.Run("cancelled_midflight_concurrency_1", func(t *testing.T) {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		baseline := pprof.Lookup("goroutine").Count()

		coalesceOff := false
		s, err := NewScanner(Config{
			Timeout:         2 * time.Second,
			Offline:         true,
			Concurrency:     1,
			SkipClassical:   true,
			SkipFingerprint: true,
			Coalesce:        &coalesceOff,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		timer := time.AfterFunc(2*time.Millisecond, cancel)
		defer timer.Stop()

		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = s.RunScan(ctx, []model.Target{
				{IP: ip, FQDN: "a.engine.local", Port: port, Transport: model.TransportTLS},
				{IP: ip, FQDN: "b.engine.local", Port: port, Transport: model.TransportTLS},
				{IP: ip, FQDN: "c.engine.local", Port: port, Transport: model.TransportTLS},
			})
		}()

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			s.Close()
			t.Fatal("RunScan deadlocked on mid-flight cancellation with Concurrency=1")
		}
		s.Close()
		waitForGoroutineSettle(t, baseline, "cancelled_midflight_concurrency_1")
	})
}
