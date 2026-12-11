package transport

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestDialUDPLimiterAcquireAndRelease(t *testing.T) {
	d, err := NewUltraFastDialer(DialOptions{
		Timeout:       2 * time.Second,
		MaxConnsPerIP: 2,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	pc1, _, err := d.DialUDP(ctx, "127.0.0.1:500")
	if err != nil {
		t.Fatalf("first DialUDP failed: %v", err)
	}
	pc2, _, err := d.DialUDP(ctx, "127.0.0.1:4500")
	if err != nil {
		_ = pc1.Close()
		t.Fatalf("second DialUDP failed: %v", err)
	}

	// Third concurrent UDP dial to the same IP must block until timeout.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer shortCancel()
	if _, _, err := d.DialUDP(shortCtx, "127.0.0.1:500"); !errors.Is(err, context.DeadlineExceeded) {
		_ = pc1.Close()
		_ = pc2.Close()
		t.Fatalf("expected context.DeadlineExceeded when IP slots full, got %v", err)
	}

	// Concurrent Close calls must release the slot exactly once without panicking.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = pc1.Close()
		}()
	}
	wg.Wait()

	// Exactly one slot should now be free; a 3rd dial succeeds while a 4th still blocks.
	pc3, _, err := d.DialUDP(ctx, "127.0.0.1:500")
	if err != nil {
		_ = pc2.Close()
		t.Fatalf("DialUDP after release failed: %v", err)
	}

	shortCtx2, shortCancel2 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer shortCancel2()
	if _, _, err := d.DialUDP(shortCtx2, "127.0.0.1:500"); !errors.Is(err, context.DeadlineExceeded) {
		_ = pc2.Close()
		_ = pc3.Close()
		t.Fatalf("expected exactly one slot freed (not double-released), got %v", err)
	}

	_ = pc2.Close()
	_ = pc3.Close()
}
