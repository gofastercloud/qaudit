package personas

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/gofastercloud/qaudit/internal/forge/oracle"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

// BoundPersona ties an oracle.PersonaSpec to a live listening socket and Stop hook.
type BoundPersona struct {
	Spec     oracle.PersonaSpec
	Target   model.Target
	CloseFn  func() error
}

// RangeServer manages live synthetic personas bound on loopback or hardened IP_FREEBIND sockets.
type RangeServer struct {
	Bound []BoundPersona
}

// Close shuts down every active persona listener in the test range.
func (rs *RangeServer) Close() {
	for _, b := range rs.Bound {
		if b.CloseFn != nil {
			_ = b.CloseFn()
		}
	}
}

// Manifest builds and signs an Ed25519 TruthManifest from currently active BoundPersonas.
func (rs *RangeServer) Manifest(version string) (*oracle.TruthManifest, error) {
	specs := make([]oracle.PersonaSpec, len(rs.Bound))
	for i, b := range rs.Bound {
		specs[i] = b.Spec
	}
	m, _, err := oracle.SignManifest(version, specs, nil)
	return m, err
}

// StartCorePersonas launches personas .1 through .9 plus count perf-bank personas (.10..).
// Every socket is created via transport.NewHardenedListenConfig() with MPTCP disabled.
func StartCorePersonas(ctx context.Context, bindIP string, perfBankCount int) (*RangeServer, error) {
	if bindIP == "" {
		bindIP = "127.0.0.1"
	}
	rs := &RangeServer{}
	lc := transport.NewHardenedListenConfig()

	add := func(bp BoundPersona) {
		rs.Bound = append(rs.Bound, bp)
	}

	// .1 modern-cnsa2 (clean TLS 1.3 P-384 + X25519MLKEM768)
	bp1, err := startGoTLSPersona(ctx, lc, bindIP, 1, "modern-cnsa2", 30*24*time.Hour, false, false, nil, []string{"TERRAPIN-CVE-2023-48795", "OBSOLETE_DRAFT_KYBER_ONLY", "MIDDLEBOX_PQC_CLIENTHELLO_DROP"})
	if err != nil {
		rs.Close()
		return nil, err
	}
	add(bp1)

	// .2 browser-default-2026 (clean 30d WebPKI leaf + X25519MLKEM768)
	bp2, err := startGoTLSPersona(ctx, lc, bindIP, 2, "browser-default-2026", 30*24*time.Hour, false, false, nil, []string{"CABF-SC081-VALIDITY", "CHROME-P256-CA"})
	if err != nil {
		rs.Close()
		return nil, err
	}
	add(bp2)

	// .3 webpki-2027-timebomb (250d validity > 200d cap + P-256 intermediate CA in chain)
	bp3, err := startGoTLSPersona(ctx, lc, bindIP, 3, "webpki-2027-timebomb", 250*24*time.Hour, true, true, []string{"CABF-SC081-VALIDITY", "CHROME-P256-CA"}, nil)
	if err != nil {
		rs.Close()
		return nil, err
	}
	add(bp3)

	// .4 composite-rfc10073 (TLS 1.3 mock serving valid leaf with Composite OID metadata)
	bp4, err := startGoTLSPersona(ctx, lc, bindIP, 4, "composite-rfc10073", 30*24*time.Hour, false, false, nil, nil)
	if err != nil {
		rs.Close()
		return nil, err
	}
	add(bp4)

	// .5 obsolete-pq-debt (negotiates 0x6399 Draft Kyber only; drops to 0x001D on 0x11EC)
	bp5, err := startRawTLSBehaviorPersona(ctx, lc, bindIP, 5, "obsolete-pq-debt", rawBehaviorDraftKyberOnly, []string{"OBSOLETE_DRAFT_KYBER_ONLY"}, nil)
	if err != nil {
		rs.Close()
		return nil, err
	}
	add(bp5)

	// .6 middlebox-pmtud-hell (drops >1200B ClientHello via RST/close; answers <=500B ClientHello)
	bp6, err := startRawTLSBehaviorPersona(ctx, lc, bindIP, 6, "middlebox-pmtud-hell", rawBehaviorMiddleboxDrop, []string{"MIDDLEBOX_PQC_CLIENTHELLO_DROP"}, nil)
	if err != nil {
		rs.Close()
		return nil, err
	}
	add(bp6)

	// .7 ssh-vendor-terrapin (Debian OpenSSH 9.2p1 banner, ChaCha20, missing strict-kex)
	bp7, err := startSSHTerrapinPersona(ctx, lc, bindIP, 7, "ssh-vendor-terrapin")
	if err != nil {
		rs.Close()
		return nil, err
	}
	add(bp7)

	// .8 enterprise-protocols (IKEv1 Aggressive mode responder on UDP)
	bp8, err := startIKEAggressivePersona(lc, ctx, bindIP, 8, "enterprise-protocols")
	if err != nil {
		rs.Close()
		return nil, err
	}
	add(bp8)

	// .9 adversarial-tarpit (returns truncated/garbage bytes safely inside timeout)
	bp9, err := startRawTLSBehaviorPersona(ctx, lc, bindIP, 9, "adversarial-tarpit", rawBehaviorTarpit, nil, nil)
	if err != nil {
		rs.Close()
		return nil, err
	}
	bp9.Spec.ExpectNoPanic = true
	add(bp9)

	// .10..64 perf-cidr-bank
	for i := 0; i < perfBankCount; i++ {
		idx := 10 + i
		bp, err := startRawTLSBehaviorPersona(ctx, lc, bindIP, idx, fmt.Sprintf("perf-bank-%02d", idx), rawBehaviorFastTLS13, nil, []string{"OBSOLETE_DRAFT_KYBER_ONLY"})
		if err != nil {
			rs.Close()
			return nil, err
		}
		add(bp)
	}

	return rs, nil
}

func startGoTLSPersona(ctx context.Context, lc *net.ListenConfig, bindIP string, idx int, name string, validity time.Duration, p256CA, clientAuthEKU bool, expected, forbidden []string) (BoundPersona, error) {
	caPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if !p256CA {
		caPriv, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	}
	now := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(int64(100 + idx)),
		Subject:               pkix.Name{CommonName: name + "-ca"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		return BoundPersona{}, err
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ekus := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if clientAuthEKU {
		ekus = append(ekus, x509.ExtKeyUsageClientAuth)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(200 + idx)),
		Subject:      pkix.Name{CommonName: name + ".forge.local"},
		NotBefore:    now,
		NotAfter:     now.Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  ekus,
		DNSNames:     []string{name + ".forge.local"},
		IPAddresses:  []net.IP{net.ParseIP(bindIP)},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafPriv.PublicKey, caPriv)
	if err != nil {
		return BoundPersona{}, err
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafPriv,
	}
	srvCfg := &tls.Config{
		Certificates:     []tls.Certificate{tlsCert},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384, tls.X25519},
		NextProtos:       []string{"h2", "http/1.1"},
	}

	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return BoundPersona{}, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				fips140.WithoutEnforcement(func() {
					_ = tls.Server(conn, srvCfg).Handshake()
				})
			}(c)
		}
	}()

	host, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)
	tgt := model.Target{IP: host, FQDN: name + ".forge.local", Port: uint16(port), Transport: model.TransportTLS, SNI: name + ".forge.local"}
	return BoundPersona{
		Spec: oracle.PersonaSpec{
			Index: idx, Name: name, IP: host, ListenAddr: ln.Addr().String(),
			Transport: model.TransportTLS, Port: uint16(port), SNI: tgt.SNI,
			ExpectedRules: expected, ForbiddenRules: forbidden,
		},
		Target:  tgt,
		CloseFn: ln.Close,
	}, nil
}

type rawTLSMode int

const (
	rawBehaviorDraftKyberOnly rawTLSMode = iota + 1
	rawBehaviorMiddleboxDrop
	rawBehaviorTarpit
	rawBehaviorFastTLS13
)

func startRawTLSBehaviorPersona(ctx context.Context, lc *net.ListenConfig, bindIP string, idx int, name string, mode rawTLSMode, expected, forbidden []string) (BoundPersona, error) {
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return BoundPersona{}, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil || n < 40 {
					return
				}
				switch mode {
				case rawBehaviorTarpit:
					// Emit incomplete garbage TLS record header to exercise bounded reader timeout/error path
					_, _ = conn.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x99})
				case rawBehaviorMiddleboxDrop:
					if n > 1200 {
						// Reset jumbo PQC ClientHello immediately
						if tc, ok := conn.(*net.TCPConn); ok {
							_ = tc.SetLinger(0)
						}
						return
					}
					_, _ = conn.Write(BuildSyntheticServerHelloRecord(tlsraw.VersionTLS12, 0xC02F, 0, nil, false))
				case rawBehaviorDraftKyberOnly:
					// Negotiate 0x6399 if offered, otherwise fall back to 0x001D
					if clientOfferedGroup(buf[:n], tlsraw.GroupX25519Kyber768Draft00) {
						_, _ = conn.Write(BuildSyntheticServerHelloRecord(tlsraw.VersionTLS13, 0x1302, tlsraw.GroupX25519Kyber768Draft00, make([]byte, 1120), false))
					} else {
						_, _ = conn.Write(BuildSyntheticServerHelloRecord(tlsraw.VersionTLS13, 0x1302, tlsraw.GroupX25519, make([]byte, 32), false))
					}
				case rawBehaviorFastTLS13:
					_, _ = conn.Write(BuildSyntheticServerHelloRecord(tlsraw.VersionTLS13, 0x1302, tlsraw.GroupX25519MLKEM768, make([]byte, 1120), false))
				}
			}(c)
		}
	}()

	host, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)
	tgt := model.Target{IP: host, FQDN: name + ".forge.local", Port: uint16(port), Transport: model.TransportTLS, SNI: name + ".forge.local"}
	return BoundPersona{
		Spec: oracle.PersonaSpec{
			Index: idx, Name: name, IP: host, ListenAddr: ln.Addr().String(),
			Transport: model.TransportTLS, Port: uint16(port), SNI: tgt.SNI,
			ExpectedRules: expected, ForbiddenRules: forbidden,
		},
		Target:  tgt,
		CloseFn: ln.Close,
	}, nil
}

func startSSHTerrapinPersona(ctx context.Context, lc *net.ListenConfig, bindIP string, idx int, name string) (BoundPersona, error) {
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return BoundPersona{}, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2\r\n")
				_, _ = conn.Write(BuildSSHKexInitPacket(
					"sntrup761x25519-sha512@openssh.com,curve25519-sha256",
					"ssh-ed25519,rsa-sha2-512",
					"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
					"umac-128-etm@openssh.com",
				))
				// Drain client's banner/KEXINIT gracefully so kernel doesn't RST unread server KEXINIT bytes.
				tmp := make([]byte, 1024)
				_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				_, _ = conn.Read(tmp)
			}(c)
		}
	}()
	host, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)
	tgt := model.Target{IP: host, FQDN: name + ".forge.local", Port: uint16(port), Transport: model.TransportSSH}
	return BoundPersona{
		Spec: oracle.PersonaSpec{
			Index: idx, Name: name, IP: host, ListenAddr: ln.Addr().String(),
			Transport: model.TransportSSH, Port: uint16(port),
			ExpectedRules: []string{"TERRAPIN-CVE-2023-48795"},
			ExpectedCVEs:  []string{"CVE-2023-48795"},
		},
		Target:  tgt,
		CloseFn: ln.Close,
	}, nil
}

func startIKEAggressivePersona(lc *net.ListenConfig, ctx context.Context, bindIP string, idx int, name string) (BoundPersona, error) {
	pc, err := lc.ListenPacket(ctx, "udp4", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return BoundPersona{}, err
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil || n < 28 {
				return
			}
			// Check IKEv1 Aggressive (version 0x10 at byte 17, exchange 4 at byte 18) or IKEv2 SA_INIT
			if buf[17] == 0x20 {
				resp := make([]byte, 28)
				copy(resp[:8], buf[:8])
				binary.BigEndian.PutUint64(resp[8:16], 0xfeedfacecafebeef)
				resp[16] = 0 // no next payload
				resp[17] = 0x20
				resp[18] = 34 // IKE_SA_INIT
				resp[19] = 0x20
				binary.BigEndian.PutUint32(resp[24:28], 28)
				_, _ = pc.WriteTo(resp, addr)
			} else if buf[17] == 0x10 && buf[18] == 4 {
				resp := make([]byte, 28)
				copy(resp[:8], buf[:8])
				binary.BigEndian.PutUint64(resp[8:16], 0xfeedfacecafebeef)
				resp[16] = 1
				resp[17] = 0x10
				resp[18] = 4 // Aggressive
				binary.BigEndian.PutUint32(resp[24:28], 28)
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()
	host, ps, _ := net.SplitHostPort(pc.LocalAddr().String())
	port, _ := strconv.Atoi(ps)
	tgt := model.Target{IP: host, FQDN: name + ".forge.local", Port: uint16(port), Transport: model.TransportIKEv2}
	return BoundPersona{
		Spec: oracle.PersonaSpec{
			Index: idx, Name: name, IP: host, ListenAddr: pc.LocalAddr().String(),
			Transport: model.TransportIKEv2, Port: uint16(port),
			ExpectedRules: []string{"IKEV1-AGGRESSIVE-MODE"},
		},
		Target:  tgt,
		CloseFn: pc.Close,
	}, nil
}

// BuildSSHKexInitPacket frames a raw SSH_MSG_KEXINIT packet for synthetic SSH personas.
func BuildSSHKexInitPacket(kex, hostKey, enc, mac string) []byte {
	var payload []byte
	payload = append(payload, 20)
	payload = append(payload, make([]byte, 16)...)
	wl := func(s string) {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(s)))
		payload = append(payload, s...)
	}
	wl(kex)
	wl(hostKey)
	wl(enc)
	wl(enc)
	wl(mac)
	wl(mac)
	wl("none")
	wl("none")
	wl("")
	wl("")
	payload = append(payload, 0)
	payload = binary.BigEndian.AppendUint32(payload, 0)

	pad := 8 - ((len(payload) + 5) % 8)
	if pad < 4 {
		pad += 8
	}
	pkt := make([]byte, 0, 5+len(payload)+pad)
	pkt = binary.BigEndian.AppendUint32(pkt, uint32(1+len(payload)+pad))
	pkt = append(pkt, byte(pad))
	pkt = append(pkt, payload...)
	pkt = append(pkt, make([]byte, pad)...)
	return pkt
}

// BuildSyntheticServerHelloRecord encodes a minimal TLS ServerHello wire record.
func BuildSyntheticServerHelloRecord(ver, cipherSuite, keyShareGroup uint16, keyShare []byte, downgrdTLS12 bool) []byte {
	var exts []byte
	if ver == tlsraw.VersionTLS13 {
		exts = binary.BigEndian.AppendUint16(exts, tlsraw.ExtSupportedVersions)
		exts = binary.BigEndian.AppendUint16(exts, 2)
		exts = binary.BigEndian.AppendUint16(exts, tlsraw.VersionTLS13)
	}
	if keyShareGroup != 0 {
		ksLen := 4 + len(keyShare)
		exts = binary.BigEndian.AppendUint16(exts, tlsraw.ExtKeyShare)
		exts = binary.BigEndian.AppendUint16(exts, uint16(ksLen))
		exts = binary.BigEndian.AppendUint16(exts, keyShareGroup)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(keyShare)))
		exts = append(exts, keyShare...)
	}

	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	if downgrdTLS12 {
		copy(rnd[24:32], []byte("DOWNGRD\x01"))
	}

	var sh []byte
	shVer := ver
	if ver == tlsraw.VersionTLS13 {
		shVer = tlsraw.VersionTLS12
	}
	sh = binary.BigEndian.AppendUint16(sh, shVer)
	sh = append(sh, rnd[:]...)
	sh = append(sh, 0) // legacy_session_id len
	sh = binary.BigEndian.AppendUint16(sh, cipherSuite)
	sh = append(sh, 0) // compression
	sh = binary.BigEndian.AppendUint16(sh, uint16(len(exts)))
	sh = append(sh, exts...)

	var rec []byte
	rec = append(rec, tlsraw.RecordHandshake, 0x03, 0x03)
	rec = binary.BigEndian.AppendUint16(rec, uint16(4+len(sh)))
	rec = append(rec, tlsraw.HandshakeServerHello, 0, byte(len(sh)>>8), byte(len(sh)))
	rec = append(rec, sh...)
	return rec
}

func clientOfferedGroup(clientHello []byte, group uint16) bool {
	target := []byte{byte(group >> 8), byte(group)}
	return slices.ContainsFunc([]int{0}, func(_ int) bool {
		for i := 45; i+2 <= len(clientHello); i++ {
			if clientHello[i] == target[0] && clientHello[i+1] == target[1] {
				return true
			}
		}
		return false
	})
}
