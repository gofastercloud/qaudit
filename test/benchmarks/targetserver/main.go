// Command targetserver starts a deterministic local TLS loopback server suite
// for reproducible scanner benchmarks.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type endpointProfile struct {
	offset    int
	name      string
	tlsConfig *tls.Config
}

func defaultPortBase() int {
	if raw := os.Getenv("BENCH_PORT_BASE"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			return v
		}
	}
	return 18443
}

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate ECDSA key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "localhost",
			Organization: []string{"qaudit-benchmark"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "host.docker.internal"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

func buildProfiles(cert tls.Certificate) []endpointProfile {
	pqcConfig := func() *tls.Config {
		return &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			NextProtos:       []string{"http/1.1"},
		}
	}

	classicalConfig := func() *tls.Config {
		return &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
			NextProtos:       []string{"http/1.1"},
		}
	}

	profiles := []endpointProfile{
		{offset: 0, name: "tls13-x25519mlkem768", tlsConfig: pqcConfig()},
		{offset: 1, name: "classical-tls12-13", tlsConfig: classicalConfig()},
	}

	for offset := 2; offset <= 11; offset++ {
		if offset%2 == 0 {
			profiles = append(profiles, endpointProfile{
				offset:    offset,
				name:      fmt.Sprintf("batch-%02d-tls13-x25519mlkem768", offset-2),
				tlsConfig: pqcConfig(),
			})
		} else {
			profiles = append(profiles, endpointProfile{
				offset:    offset,
				name:      fmt.Sprintf("batch-%02d-classical-tls12-13", offset-2),
				tlsConfig: classicalConfig(),
			})
		}
	}

	return profiles
}

func handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return
	}
	if err := tlsConn.Handshake(); err != nil {
		return
	}

	// Briefly wait for an optional HTTP request so HTTP-probing scanners receive
	// a clean 200 OK instead of an abrupt EOF, without stalling pure TLS probes.
	_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, io.EOF) {
		return
	}
	if n > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
	}
}

func main() {
	bind := flag.String("bind", "127.0.0.1", "IP address to bind listeners to (e.g. 127.0.0.1 or 0.0.0.0)")
	portBase := flag.Int("port-base", defaultPortBase(), "Base TCP port; serves port_base+0..port_base+11")
	flag.Parse()

	if *portBase <= 0 || *portBase+11 > 65535 {
		fmt.Fprintf(os.Stderr, "invalid --port-base %d: must allow ports +0..+11 within 1..65535\n", *portBase)
		os.Exit(2)
	}

	cert, err := generateSelfSignedCert()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to generate certificate: %v\n", err)
		os.Exit(1)
	}

	profiles := buildProfiles(cert)
	listeners := make([]net.Listener, 0, len(profiles))

	var wg sync.WaitGroup
	for _, prof := range profiles {
		addr := net.JoinHostPort(*bind, strconv.Itoa(*portBase+prof.offset))
		ln, err := tls.Listen("tcp", addr, prof.tlsConfig)
		if err != nil {
			for _, open := range listeners {
				_ = open.Close()
			}
			fmt.Fprintf(os.Stderr, "failed to listen on %s (%s): %v\n", addr, prof.name, err)
			os.Exit(1)
		}
		listeners = append(listeners, ln)

		wg.Add(1)
		go func(l net.Listener) {
			defer wg.Done()
			for {
				conn, err := l.Accept()
				if err != nil {
					if errors.Is(err, net.ErrClosed) {
						return
					}
					continue
				}
				go handleConn(conn)
			}
		}(ln)
	}

	fmt.Printf("READY bind=%s port_base=%d ports=%d..%d\n", *bind, *portBase, *portBase, *portBase+11)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	for _, ln := range listeners {
		_ = ln.Close()
	}
	wg.Wait()
}
