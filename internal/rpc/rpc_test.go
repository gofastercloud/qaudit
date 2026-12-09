package rpc

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestJSONRPCStreamAndUnixSocket(t *testing.T) {
	sc, err := engine.NewScanner(engine.Config{Timeout: time.Second, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	h := &Handler{Version: "test-1.0", Scanner: sc}

	// 1. Stream round-trip
	in := bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"health"}` + "\n")
	var out bytes.Buffer
	if err := h.ServeStream(context.Background(), in, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"status":"ok"`) {
		t.Fatalf("unexpected health output: %s", out.String())
	}

	// 2. Unix Domain Socket round-trip (keep path short for macOS 104-byte sun_path limit)
	sockDir, err := os.MkdirTemp("/tmp", "qaudit-rpc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "qaudit.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = h.ListenAndServeUnix(ctx, sock) }()

	var c net.Conn
	for i := 0; i < 20; i++ {
		c, err = net.Dial("unix", sock)
		if err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("failed dialing UDS: %v", err)
	}
	defer c.Close()

	_, _ = c.Write([]byte(`{"jsonrpc":"2.0","id":2,"method":"health"}` + "\n"))
	buf := make([]byte, 256)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	n, err := c.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), `"test-1.0"`) {
		t.Fatalf("unexpected UDS JSON-RPC reply: %q err=%v", string(buf[:n]), err)
	}
}

func TestGRPCRoundTripWithJSONCodec(t *testing.T) {
	sc, err := engine.NewScanner(engine.Config{Timeout: time.Second, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	h := &Handler{Version: "grpc-test", Scanner: sc}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := NewGRPCServer(h)
	defer gs.Stop()
	go func() { _ = gs.Serve(ln) }()

	cc, err := grpc.NewClient(
		ln.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(jsonCodec{})),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()

	var resp HealthResponse
	if err := cc.Invoke(context.Background(), "/qaudit.v1.QAuditService/Health", &HealthRequest{}, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "ok" || resp.Version != "grpc-test" {
		t.Fatalf("unexpected gRPC HealthResponse: %+v", resp)
	}
}
