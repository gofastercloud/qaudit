package uring

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestBatchSenderAndFallback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	received := make(chan string, 2)
	go func() {
		for i := 0; i < 2; i++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				b, _ := io.ReadAll(conn)
				received <- string(b)
			}(c)
		}
	}()

	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	bs := NewBatchSender(64)
	defer bs.Close()

	errs := bs.SendBatch([]SendRequest{
		{Conn: c1, Payload: []byte("hello-1")},
		{Conn: c2, Payload: []byte("hello-2")},
	})
	_ = c1.Close()
	_ = c2.Close()

	for i, e := range errs {
		if e != nil {
			t.Fatalf("SendBatch[%d] error: %v", i, e)
		}
	}

	var got [2]string
	for i := range got {
		select {
		case got[i] = <-received:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for payload %d (possible leaked socket FD in BatchSender)", i+1)
		}
	}
	got1, got2 := got[0], got[1]
	if (got1 != "hello-1" && got1 != "hello-2") || (got2 != "hello-1" && got2 != "hello-2") || got1 == got2 {
		t.Fatalf("unexpected received payloads: %q, %q", got1, got2)
	}
}
