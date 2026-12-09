package personas

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"
	"context"

	"github.com/gofastercloud/qaudit/internal/forge/oracle"
	"github.com/gofastercloud/qaudit/pkg/intel"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/quicdtls"
	"github.com/gofastercloud/qaudit/pkg/probers/sshraw"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

// DeltaPersonaResult bundles live delta personas (10.254.0.65..68) and any mock VRP table.
type DeltaPersonaBundle struct {
	Bound              []BoundPersona
	VRPTable           *intel.VRPTable
	SSHUserAuthSeen    *atomic.Bool
	ProxyV2HeaderSeen  *atomic.Bool
	CloseFns           []func() error
}

// Close shuts down all delta persona listeners cleanly.
func (d *DeltaPersonaBundle) Close() {
	for _, fn := range d.CloseFns {
		if fn != nil {
			_ = fn()
		}
	}
}

// StartDeltaPersonas launches the 4 QAUDIT-SPEC-2026.12-DELTA edge-case personas (10.254.0.65..68)
// bound on bindIP:0 via hardened non-MPTCP listeners.
func StartDeltaPersonas(ctx context.Context, bindIP string) (*DeltaPersonaBundle, error) {
	if bindIP == "" {
		bindIP = "127.0.0.1"
	}
	lc := transport.NewHardenedListenConfig()
	bundle := &DeltaPersonaBundle{
		SSHUserAuthSeen:   &atomic.Bool{},
		ProxyV2HeaderSeen: &atomic.Bool{},
	}

	// .65: CVE-2026-2673 HRR PQC tuple downgrade + ext 0x0032 ML-DSA DPI RST
	bp65, err := startPersona65CVE2673AndExt50(ctx, lc, bindIP)
	if err != nil {
		bundle.Close()
		return nil, err
	}
	bundle.Bound = append(bundle.Bound, bp65)
	bundle.CloseFns = append(bundle.CloseFns, bp65.CloseFn)

	// .66a: QUIC v2 (0x6b3343cf) shuffled 4-fragment CRYPTO responder + .66b TLS stripped DOWNGRD\x01
	bp66q, bp66t, err := startPersona66QUICv2AndTLS(ctx, lc, bindIP)
	if err != nil {
		bundle.Close()
		return nil, err
	}
	bundle.Bound = append(bundle.Bound, bp66q, bp66t)
	bundle.CloseFns = append(bundle.CloseFns, bp66q.CloseFn, bp66t.CloseFn)

	// .67: SSH server advertising ssh-rsa inside encrypted SSH_MSG_EXT_INFO server-sig-algs
	// while verifying ZERO SSH_MSG_SERVICE_REQUEST("ssh-userauth") is ever sent.
	bp67, err := startPersona67SSHExtInfo(ctx, lc, bindIP, bundle.SSHUserAuthSeen)
	if err != nil {
		bundle.Close()
		return nil, err
	}
	bundle.Bound = append(bundle.Bound, bp67)
	bundle.CloseFns = append(bundle.CloseFns, bp67.CloseFn)

	// .68: PROXY-v2-gated TLS listener (AIA http://169.254.169.254/ca.crt), SPIFFE SVID listener, + mock VRP /20 maxLength:24
	bp68Proxy, bp68SPIFFE, vrp, err := startPersona68ProxyV2SpiffeRPKI(ctx, lc, bindIP, bundle.ProxyV2HeaderSeen)
	if err != nil {
		bundle.Close()
		return nil, err
	}
	bundle.Bound = append(bundle.Bound, bp68Proxy, bp68SPIFFE)
	bundle.VRPTable = vrp
	bundle.CloseFns = append(bundle.CloseFns, bp68Proxy.CloseFn, bp68SPIFFE.CloseFn)

	// .69: Live SMTP STARTTLS -> TLS 1.3 with 250d cert + P-256 CA
	bp69, err := startPersona69StartTLSSMTP(ctx, lc, bindIP)
	if err != nil {
		bundle.Close()
		return nil, err
	}
	bundle.Bound = append(bundle.Bound, bp69)
	bundle.CloseFns = append(bundle.CloseFns, bp69.CloseFn)

	// .70: Live UDP DTLS 1.2 responder with HelloVerifyRequest cookie exchange
	bp70, err := startPersona70DTLS12Cookie(ctx, lc, bindIP)
	if err != nil {
		bundle.Close()
		return nil, err
	}
	bundle.Bound = append(bundle.Bound, bp70)
	bundle.CloseFns = append(bundle.CloseFns, bp70.CloseFn)

	// .71: Deprecated TLS 1.0 + weak CBC suite responder
	bp71, err := startPersona71LegacyTLS10CBC(ctx, lc, bindIP)
	if err != nil {
		bundle.Close()
		return nil, err
	}
	bundle.Bound = append(bundle.Bound, bp71)
	bundle.CloseFns = append(bundle.CloseFns, bp71.CloseFn)

	return bundle, nil
}

func startPersona65CVE2673AndExt50(ctx context.Context, lc *net.ListenConfig, bindIP string) (BoundPersona, error) {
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
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil || n < 45 {
					return
				}
				ch := buf[:n]
				// 1. If ClientHello contains ext 0x0032 + mldsa44 (0x0904), emulate DPI RST immediately
				if clientContainsSigAlgsCertMLDSA(ch) {
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
					return
				}
				// 2. If ClientHello offers 0x11EC in key_share (>1200B), negotiate 0x11EC cleanly
				if n > 1200 && clientOfferedGroup(ch, tlsraw.GroupX25519MLKEM768) {
					_, _ = conn.Write(BuildSyntheticServerHelloRecord(tlsraw.VersionTLS13, 0x1302, tlsraw.GroupX25519MLKEM768, make([]byte, 1120), false))
					return
				}
				// 3. If deferred HRR probe offers supported_groups=[0x11EC, 0x001D] with only x25519 key_share,
				// emulate CVE-2026-2673 by directly selecting 0x001D without HRR.
				_, _ = conn.Write(BuildSyntheticServerHelloRecord(tlsraw.VersionTLS13, 0x1302, tlsraw.GroupX25519, make([]byte, 32), false))
			}(c)
		}
	}()
	host, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)
	tgt := model.Target{IP: host, FQDN: "delta65.forge.local", Port: uint16(port), Transport: model.TransportTLS, SNI: "delta65.forge.local"}
	return BoundPersona{
		Spec: oracle.PersonaSpec{
			Index: 65, Name: "delta-cve2673-ext50", IP: host, ListenAddr: ln.Addr().String(),
			Transport: model.TransportTLS, Port: uint16(port), SNI: tgt.SNI,
			ExpectedRules: []string{"TLS13_HRR_PQC_TUPLE_DOWNGRADE", "MIDDLEBOX_MLDSA_SIGALGS_CERT_DROP"},
			ExpectedCVEs:  []string{"CVE-2026-2673"},
		},
		Target:  tgt,
		CloseFn: ln.Close,
	}, nil
}

func startPersona66QUICv2AndTLS(ctx context.Context, lc *net.ListenConfig, bindIP string) (BoundPersona, BoundPersona, error) {
	// 66a: QUIC v2 responder emitting 4 out-of-order CRYPTO fragments carrying TLS 1.3 0x11EC ServerHello
	pc, err := lc.ListenPacket(ctx, "udp4", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return BoundPersona{}, BoundPersona{}, err
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}
			pkt := buf[:n]
			if (pkt[0] & 0x80) == 0 {
				continue
			}
			ver := binary.BigEndian.Uint32(pkt[1:5])
			if ver != quicdtls.QUICVersion2 {
				continue
			}
			dlen := int(pkt[5])
			if 6+dlen >= n {
				continue
			}
			dcid := pkt[6 : 6+dlen]
			var scid [8]byte
			_, _ = rand.Read(scid[:])
			shRec := BuildSyntheticServerHelloRecord(tlsraw.VersionTLS13, 0x1302, tlsraw.GroupX25519MLKEM768, make([]byte, 1120), false)
			shHS := shRec[5:]
			// Emit shuffled multi-datagram server Initial carrying QUICv2 ServerHello (chaos=true emits shuffled 3+ chunks)
			dgrams, derr := quicdtls.BuildVersionedServerInitialDatagrams(quicdtls.QUICVersion2, dcid, scid[:], shHS, 1200, true)
			if derr == nil {
				// Shuffle back-to-front so IntervalReassembler stitches out-of-order frames
				for i := len(dgrams) - 1; i >= 0; i-- {
					_, _ = pc.WriteTo(dgrams[i], addr)
				}
			}
		}
	}()
	qHost, qPs, _ := net.SplitHostPort(pc.LocalAddr().String())
	qPort, _ := strconv.Atoi(qPs)
	bp66q := BoundPersona{
		Spec: oracle.PersonaSpec{
			Index: 66, Name: "delta-quicv2", IP: qHost, ListenAddr: pc.LocalAddr().String(),
			Transport: model.TransportQUIC, Port: uint16(qPort),
		},
		Target:  model.Target{IP: qHost, FQDN: "delta66.forge.local", Port: uint16(qPort), Transport: model.TransportQUIC, SNI: "delta66.forge.local"},
		CloseFn: pc.Close,
	}

	// 66b: TLS listener stripping DOWNGRD\x01 on TLS 1.2 while supporting TLS 1.3
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		_ = pc.Close()
		return BoundPersona{}, BoundPersona{}, err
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
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil || n < 45 {
					return
				}
				if clientOfferedGroup(buf[:n], tlsraw.GroupX25519MLKEM768) {
					_, _ = conn.Write(BuildSyntheticServerHelloRecord(tlsraw.VersionTLS13, 0x1302, tlsraw.GroupX25519MLKEM768, make([]byte, 1120), false))
					return
				}
				// On TLS 1.2 probe: reply WITHOUT RFC 8446 DOWNGRD\x01 sentinel!
				_, _ = conn.Write(BuildSyntheticServerHelloRecord(tlsraw.VersionTLS12, 0xC02F, 0, nil, false))
			}(c)
		}
	}()
	tHost, tPs, _ := net.SplitHostPort(ln.Addr().String())
	tPort, _ := strconv.Atoi(tPs)
	bp66t := BoundPersona{
		Spec: oracle.PersonaSpec{
			Index: 166, Name: "delta-tls-missing-downgrd", IP: tHost, ListenAddr: ln.Addr().String(),
			Transport: model.TransportTLS, Port: uint16(tPort), SNI: "delta66.forge.local",
			ExpectedRules: []string{"TLS13_MISSING_DOWNGRADE_SENTINEL"},
		},
		Target:  model.Target{IP: tHost, FQDN: "delta66.forge.local", Port: uint16(tPort), Transport: model.TransportTLS, SNI: "delta66.forge.local"},
		CloseFn: ln.Close,
	}
	return bp66q, bp66t, nil
}

func startPersona67SSHExtInfo(ctx context.Context, lc *net.ListenConfig, bindIP string, userAuthSeen *atomic.Bool) (BoundPersona, error) {
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return BoundPersona{}, err
	}
	serverBanner := "SSH-2.0-OpenSSH_9.8p1"
	serverKexPayload := BuildSSHKexInitPacket("curve25519-sha256,kex-strict-s-v00@openssh.com", "rsa-sha2-512", "aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com")
	// Unframe to extract payload starting at 20
	srvPayLen := int(binary.BigEndian.Uint32(serverKexPayload[0:4])) - 1 - int(serverKexPayload[4])
	iS := serverKexPayload[5 : 5+srvPayLen]

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = io.WriteString(conn, serverBanner+"\r\n")
				_, _ = conn.Write(serverKexPayload)

				br := bufio.NewReader(conn)
				vCLine, err := br.ReadString('\n')
				if err != nil {
					return
				}
				vC := string(bytes.TrimRight([]byte(vCLine), "\r\n"))
				iC, err := readClearSSHPkt(br)
				if err != nil {
					return
				}
				init30, err := readClearSSHPkt(br)
				if err != nil || len(init30) < 37 || init30[0] != 30 {
					return
				}
				qCLen := int(binary.BigEndian.Uint32(init30[1:5]))
				if 5+qCLen > len(init30) {
					return
				}
				qC := init30[5 : 5+qCLen]

				var srvPriv *ecdh.PrivateKey
				var shared []byte
				fips140.WithoutEnforcement(func() {
					srvPriv, err = ecdh.X25519().GenerateKey(rand.Reader)
					if err != nil {
						return
					}
					cliPub, perr := ecdh.X25519().NewPublicKey(qC)
					if perr != nil {
						err = perr
						return
					}
					shared, err = srvPriv.ECDH(cliPub)
				})
				if err != nil || len(shared) == 0 {
					return
				}
				qS := srvPriv.PublicKey().Bytes()
				kS := buildMinimalRSAPubBlob()
				// Reply 31: KEX_ECDH_REPLY
				var rep []byte
				rep = append(rep, 31)
				ws := func(b []byte) {
					rep = binary.BigEndian.AppendUint32(rep, uint32(len(b)))
					rep = append(rep, b...)
				}
				ws(kS)
				ws(qS)
				ws([]byte("sig"))
				_, _ = conn.Write(frameClearSSHPkt(rep))
				_, _ = conn.Write(frameClearSSHPkt([]byte{21})) // NEWKEYS

				nk, err := readClearSSHPkt(br)
				if err != nil || len(nk) == 0 || nk[0] != 21 {
					return
				}

				h := computeCurve25519H(vC, serverBanner, iC, iS, kS, qC, qS, shared)
				encExtInfo, err := sshraw.WrapEXTInfoPacketForTest(shared, h, "aes256-gcm@openssh.com", "rsa-sha2-512,ssh-rsa,ssh-mldsa44-ed25519")
				if err != nil {
					return
				}
				_, _ = conn.Write(encExtInfo)

				// Read briefly to ensure client NEVER sends SSH_MSG_SERVICE_REQUEST ("ssh-userauth")
				extra := make([]byte, 128)
				_ = conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
				if rn, _ := br.Read(extra); rn > 0 {
					userAuthSeen.Store(true)
				}
			}(c)
		}
	}()

	host, ps, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(ps)
	tgt := model.Target{IP: host, FQDN: "delta67.forge.local", Port: uint16(port), Transport: model.TransportSSH}
	return BoundPersona{
		Spec: oracle.PersonaSpec{
			Index: 67, Name: "delta-ssh-extinfo", IP: host, ListenAddr: ln.Addr().String(),
			Transport: model.TransportSSH, Port: uint16(port),
			ExpectedRules: []string{"SSH_EXT_INFO_WEAK_USER_AUTH"},
		},
		Target:  tgt,
		CloseFn: ln.Close,
	}, nil
}

func startPersona68ProxyV2SpiffeRPKI(ctx context.Context, lc *net.ListenConfig, bindIP string, proxySeen *atomic.Bool) (BoundPersona, BoundPersona, *intel.VRPTable, error) {
	// Build single-cert leaf with AIA http://169.254.169.254/ca.crt (non-self-signed -> incomplete wire chain + blocked AIA)
	caPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	now := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(6801), Subject: pkix.Name{CommonName: "hidden-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	caCert, _ := x509.ParseCertificate(caDER)

	leafPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(6802), Subject: pkix.Name{CommonName: "proxyv2.forge.local"},
		NotBefore: now, NotAfter: now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"proxyv2.forge.local"},
		IssuingCertificateURL: []string{"http://169.254.169.254/ca.crt"},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafPriv.PublicKey, caPriv)

	ln68a, err := lc.Listen(ctx, "tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		return BoundPersona{}, BoundPersona{}, nil, err
	}
	proxySig := []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}
	go func() {
		for {
			c, err := ln68a.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil || n < 28 || !bytes.HasPrefix(buf[:n], proxySig) {
					return
				}
				proxySeen.Store(true)
				// Respond ServerHello + Certificate (single non-self-signed leaf) on TLS 1.2 probe
				sh := BuildSyntheticServerHelloRecord(tlsraw.VersionTLS12, 0xC02F, 0, nil, false)
				certMsg := buildTLSCertificateRecord(leafDER)
				doneMsg := []byte{22, 0x03, 0x03, 0, 4, 14, 0, 0, 0}
				_, _ = conn.Write(append(append(sh, certMsg...), doneMsg...))
			}(c)
		}
	}()
	hA, psA, _ := net.SplitHostPort(ln68a.Addr().String())
	portA, _ := strconv.Atoi(psA)
	bp68Proxy := BoundPersona{
		Spec: oracle.PersonaSpec{
			Index: 68, Name: "delta-proxyv2-aia", IP: hA, ListenAddr: ln68a.Addr().String(),
			Transport: model.TransportTLS, Port: uint16(portA), ProxyProto: "v2", SNI: "proxyv2.forge.local",
			ExpectedRules: []string{"TLS_INCOMPLETE_CERT_CHAIN_WIRE"},
		},
		Target:  model.Target{IP: hA, FQDN: "proxyv2.forge.local", Port: uint16(portA), Transport: model.TransportTLS, ProxyProto: "v2", SNI: "proxyv2.forge.local"},
		CloseFn: ln68a.Close,
	}

	// 68b: SPIFFE X.509-SVID listener (spiffe://prod.mesh/ns/payments/sa/api)
	spiffeURI, _ := url.Parse("spiffe://prod.mesh/ns/payments/sa/api")
	svidTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(6803), Subject: pkix.Name{CommonName: "spiffe-api"},
		NotBefore: now, NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		URIs: []*url.URL{spiffeURI},
	}
	svidDER, _ := x509.CreateCertificate(rand.Reader, svidTmpl, svidTmpl, &leafPriv.PublicKey, leafPriv)
	ln68b, err := lc.Listen(ctx, "tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		_ = ln68a.Close()
		return BoundPersona{}, BoundPersona{}, nil, err
	}
	go func() {
		for {
			c, err := ln68b.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 4096)
				if n, err := conn.Read(buf); err != nil || n < 40 {
					return
				}
				sh := BuildSyntheticServerHelloRecord(tlsraw.VersionTLS12, 0xC02F, 0, nil, false)
				certMsg := buildTLSCertificateRecord(svidDER)
				doneMsg := []byte{22, 0x03, 0x03, 0, 4, 14, 0, 0, 0}
				_, _ = conn.Write(append(append(sh, certMsg...), doneMsg...))
			}(c)
		}
	}()
	hB, psB, _ := net.SplitHostPort(ln68b.Addr().String())
	portB, _ := strconv.Atoi(psB)
	bp68SPIFFE := BoundPersona{
		Spec: oracle.PersonaSpec{
			Index: 168, Name: "delta-spiffe-svid", IP: hB, ListenAddr: ln68b.Addr().String(),
			Transport: model.TransportTLS, Port: uint16(portB), SNI: "spiffe.forge.local",
			ForbiddenRules: []string{"CABF-ZLINT-ERRORS", "TLS_INCOMPLETE_CERT_CHAIN_WIRE"},
		},
		Target:  model.Target{IP: hB, FQDN: "spiffe.forge.local", Port: uint16(portB), Transport: model.TransportTLS, SNI: "spiffe.forge.local"},
		CloseFn: ln68b.Close,
	}

	// Mock RPKI VRP table (/16 with maxLength: 24 covering /20 announcement)
	vrp := intel.NewVRPTable()
	vrp.Insert(intel.VRPRecord{
		Prefix:    netip.MustParsePrefix("10.254.0.0/16"),
		MaxLength: 24,
		ASN:       64512,
		TA:        "forge-test",
	})

	return bp68Proxy, bp68SPIFFE, vrp, nil
}

func clientContainsSigAlgsCertMLDSA(ch []byte) bool {
	// Search extension header 0x00 0x32 followed by 0x09 0x04 anywhere in ClientHello
	hasExt50 := bytes.Contains(ch, []byte{0x00, 0x32})
	hasMLDSA := bytes.Contains(ch, []byte{0x09, 0x04})
	return hasExt50 && hasMLDSA
}

func buildTLSCertificateRecord(certDER []byte) []byte {
	cLen := len(certDER)
	listLen := 3 + cLen
	hsLen := 3 + listLen
	rec := make([]byte, 0, 5+4+hsLen)
	rec = append(rec, tlsraw.RecordHandshake, 0x03, 0x03)
	rec = binary.BigEndian.AppendUint16(rec, uint16(4+hsLen))
	rec = append(rec, tlsraw.HandshakeCertificate, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	rec = append(rec, byte(listLen>>16), byte(listLen>>8), byte(listLen))
	rec = append(rec, byte(cLen>>16), byte(cLen>>8), byte(cLen))
	rec = append(rec, certDER...)
	return rec
}

func frameClearSSHPkt(payload []byte) []byte {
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

func readClearSSHPkt(br *bufio.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	pktLen := binary.BigEndian.Uint32(hdr[0:4])
	padLen := hdr[4]
	if pktLen < 2 || pktLen > 65536 {
		return nil, io.ErrUnexpectedEOF
	}
	body := make([]byte, int(pktLen)-1)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, err
	}
	return body[:len(body)-int(padLen)], nil
}

func buildMinimalRSAPubBlob() []byte {
	var b []byte
	ws := func(v []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	ws([]byte("ssh-rsa"))
	ws([]byte{0x01, 0x00, 0x01})
	ws(make([]byte, 128))
	return b
}

func computeCurve25519H(vC, vS string, iC, iS, kS, qC, qS, shared []byte) []byte {
	h := sha256.New()
	ws := func(b []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		_, _ = h.Write(l[:])
		_, _ = h.Write(b)
	}
	ws([]byte(vC))
	ws([]byte(vS))
	ws(iC)
	ws(iS)
	ws(kS)
	ws(qC)
	ws(qS)
	i := 0
	for i < len(shared) && shared[i] == 0 {
		i++
	}
	t := shared[i:]
	if len(t) > 0 && t[0]&0x80 != 0 {
		t = append([]byte{0}, t...)
	}
	ws(t)
	return h.Sum(nil)
}
