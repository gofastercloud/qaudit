package transport

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestUltraFastDialerAndLimiter(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	d, err := NewUltraFastDialer(DialOptions{
		Timeout:       2 * time.Second,
		MaxConnsPerIP: 2,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	c1, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	RearmQuickACK(c1)
	c2, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	// Third concurrent connection must block until timeout while c1 & c2 are open.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer shortCancel()
	if _, err := d.DialContext(shortCtx, "tcp", ln.Addr().String()); err == nil {
		t.Fatalf("expected IPLimiter to block 3rd concurrent connection")
	}

	_ = d.CloseConn(c1, false)
	_ = d.CloseConn(c2, true)
}

func TestHTTPConnectProxyDialer(t *testing.T) {
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()

	go func() {
		c, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "hello-via-proxy")
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	var sawConnect atomic.Bool
	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if strings.HasPrefix(line, "CONNECT ") {
			sawConnect.Store(true)
		}
		for {
			h, err := br.ReadString('\n')
			if err != nil || h == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		remote, err := net.Dial("tcp", targetLn.Addr().String())
		if err != nil {
			return
		}
		defer remote.Close()
		_, _ = io.Copy(c, remote)
	}()

	d, err := NewUltraFastDialer(DialOptions{
		Timeout:  2 * time.Second,
		ProxyURL: "http://" + proxyLn.Addr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}

	c, err := d.DialContext(context.Background(), "tcp", targetLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if !sawConnect.Load() || string(got) != "hello-via-proxy" {
		t.Fatalf("unexpected proxy output: sawConnect=%v got=%q", sawConnect.Load(), string(got))
	}
}

func TestHTTPConnectProxyDialerCoalescedRead(t *testing.T) {
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		for {
			h, err := br.ReadString('\n')
			if err != nil || h == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\nhello-coalesced"))
	}()

	d, err := NewProxyDialer("http://"+proxyLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	c, err := d.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello-coalesced" {
		t.Fatalf("unexpected coalesced proxy output: got=%q, want %q", string(got), "hello-coalesced")
	}
}

func TestUDPBatchConn(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	bc := NewUDPBatchConn(cli)
	n, err := bc.WriteBatch(srv.LocalAddr(), [][]byte{[]byte("ping-1"), []byte("ping-2")})
	if err != nil || n != 2 {
		t.Fatalf("WriteBatch n=%d err=%v", n, err)
	}

	srvBC := NewUDPBatchConn(srv)
	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	bufs := [][]byte{make([]byte, 64), make([]byte, 64)}
	rn, sizes, _, err := srvBC.ReadBatch(bufs)
	if err != nil || rn < 1 || sizes[0] != 6 {
		t.Fatalf("ReadBatch rn=%d sizes=%v err=%v", rn, sizes, err)
	}
}

func TestMPTCPDisabledOnSocketsAndProxyV2ZeroAllocAndZone(t *testing.T) {
	lc := NewHardenedListenConfig()
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvReceived := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if tc, ok := unwrapTCPConn(c); ok {
			if mptcp, err := tc.MultipathTCP(); err == nil && mptcp {
				t.Errorf("server listener had MultipathTCP=true, expected false")
			}
		}
		buf := make([]byte, 128)
		n, _ := c.Read(buf)
		srvReceived <- buf[:n]
	}()

	d, err := NewUltraFastDialer(DefaultDialOptions())
	if err != nil {
		t.Fatal(err)
	}
	pp := &ProxyProtoDialer{
		Base:         d,
		AuthoritySNI: "origin.internal",
	}
	c, err := pp.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Check MultipathTCP=false on outbound dialer
	if tc, ok := c.(*proxyProtoConn).Conn.(*trackedConn); ok {
		if inner, ok := tc.Conn.(*net.TCPConn); ok {
			if mptcp, err := inner.MultipathTCP(); err == nil && mptcp {
				t.Fatalf("outbound socket had MultipathTCP=true, expected false")
			}
		}
	}

	if _, err := c.Write([]byte("HELLO")); err != nil {
		t.Fatal(err)
	}
	got := <-srvReceived
	if !bytes.HasPrefix(got, proxyV2Sig[:]) || !bytes.HasSuffix(got, []byte("HELLO")) || !bytes.Contains(got, []byte("origin.internal")) {
		t.Fatalf("coalesced PROXY v2 frame invalid: %x", got)
	}

	// Preserve IPv6 %zone across ParseAddrKeepZone + FormatHostPortPreserveZone
	zAddr, err := ParseAddrKeepZone("fe80::1%eth0")
	if err != nil || zAddr.Zone() != "eth0" {
		t.Fatalf("zone lost: addr=%v err=%v", zAddr, err)
	}
	if hp := FormatHostPortPreserveZone(zAddr, 443); hp != "[fe80::1%eth0]:443" {
		t.Fatalf("unexpected formatted zone endpoint: %q", hp)
	}
}

func BenchmarkProxyV2Encode(b *testing.B) {
	var scratch [128]byte
	src := netip.MustParseAddrPort("192.0.2.10:54321")
	dst := netip.MustParseAddrPort("192.0.2.20:443")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		hdr, err := EncodeProxyV2(scratch[:], false, src, dst, "api.example.com")
		if err != nil || len(hdr) < 28 {
			b.Fatal(err)
		}
	}
}
