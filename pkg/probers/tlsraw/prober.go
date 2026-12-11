package tlsraw

import (
	"context"
	"crypto/fips140"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/gofastercloud/qaudit/pkg/iobuf"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
	"github.com/gofastercloud/qaudit/pkg/transport"
	"github.com/gofastercloud/qaudit/pkg/transport/starttls"
)

// ProbeOptions controls TLS probing behaviour.
type ProbeOptions struct {
	Timeout       time.Duration
	Gentle        bool
	SkipClassical bool
	SkipMiddlebox bool
	SkipSNICheck  bool
	SkipVulns     bool
	KeyRing       *iobuf.KeyRing
	Slabs         *iobuf.SlabPool
}

// ExtendedResult holds the canonical TLSTranscript alongside Wave 2A wire-level
// cipher enumeration, preference check, and vulnerability probe results for
// downstream engine and CBOM wiring.
type ExtendedResult struct {
	Transcript        *model.TLSTranscript
	EnumeratedCiphers []uint16
	CipherEnumFlights int
	PrefCheckFlights  int
	Vulns             VulnProbeResults
	ECHSupported      bool
	EarlyDataMaxSize  uint32
}

var errAbortAfterCert = errors.New("tlsraw: abort immediately after certificate capture")

// Prober performs non-authenticating wire-level TLS/PQC/middlebox/hygiene probes.
type Prober struct {
	dialer transport.Dialer
	opts   ProbeOptions
}

// NewProber constructs a tlsraw.Prober.
func NewProber(dialer transport.Dialer, opts ProbeOptions) *Prober {
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.Slabs == nil {
		opts.Slabs = iobuf.DefaultSlabs
	}
	return &Prober{dialer: dialer, opts: opts}
}

// Probe executes the full TLS PQC, draft-Kyber, middlebox differential,
// SNI vs no-SNI, certificate capture, and classical hygiene matrix against target.
func (p *Prober) Probe(ctx context.Context, target model.Target) (*model.TLSTranscript, error) {
	ext, err := p.ProbeExtended(ctx, target)
	if err != nil {
		return nil, err
	}
	return ext.Transcript, nil
}

// ProbeExtended executes the full TLS probe and returns the TLSTranscript
// together with enumerated cipher suites, flight counts, and active vuln results.
func (p *Prober) ProbeExtended(ctx context.Context, target model.Target) (*ExtendedResult, error) {
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	if target.IP == "" && target.FQDN != "" {
		addr = net.JoinHostPort(target.FQDN, fmt.Sprintf("%d", target.Port))
	}
	sni := target.SNI
	if sni == "" {
		sni = target.FQDN
	}

	tx := &model.TLSTranscript{
		StartTLSProtocol: target.StartTLS,
	}
	ext := &ExtendedResult{
		Transcript: tx,
	}

	var mu sync.Mutex
	var wg sync.WaitGroup

	var resp11EC, resp350B, resp11ED, resp11EB, respDraft, respPureMLKEM, respMTC, respHRRDef, respExt50 *ServerResponse
	var err11EC, err350B, err11ED, errExt50 error
	var startTLSSucceeded bool

	runWire := func(tpl *ClientHelloTemplate, useSNI string, shareFn func(*iobuf.KeySlot) []byte, out **ServerResponse, outErr *error) {
		defer wg.Done()
		r, stlsOK, err := p.probeTemplate(ctx, addr, target.StartTLS, useSNI, tpl, shareFn)
		mu.Lock()
		*out = r
		if outErr != nil {
			*outErr = err
		}
		if stlsOK {
			startTLSSucceeded = true
		}
		mu.Unlock()
	}

	wg.Add(9)
	go runWire(TemplateX25519MLKEM768, sni, func(k *iobuf.KeySlot) []byte { return k.X25519MLKEM768Share[:] }, &resp11EC, &err11EC)
	go runWire(TemplateClassical350B, sni, func(k *iobuf.KeySlot) []byte { return k.X25519Pub[:] }, &resp350B, &err350B)
	go runWire(TemplateSecP384r1MLKEM1024, sni, func(k *iobuf.KeySlot) []byte { return k.SecP384r1MLKEM1024Share[:] }, &resp11ED, &err11ED)
	go runWire(TemplateSecP256r1MLKEM768, sni, func(k *iobuf.KeySlot) []byte { return k.SecP256r1MLKEM768Share[:] }, &resp11EB, nil)
	go runWire(TemplateDraftKyber, sni, func(k *iobuf.KeySlot) []byte { return k.X25519MLKEM768Share[:] }, &respDraft, nil)
	go runWire(TemplatePureMLKEM768, sni, func(k *iobuf.KeySlot) []byte { return k.MLKEM768EK[:] }, &respPureMLKEM, nil)
	go runWire(TemplateMTC, sni, func(k *iobuf.KeySlot) []byte { return k.X25519MLKEM768Share[:] }, &respMTC, nil)
	go runWire(TemplateHRRDeferredPQC, sni, func(k *iobuf.KeySlot) []byte { return k.X25519Pub[:] }, &respHRRDef, nil)
	go runWire(TemplateMLDSAExt50, sni, func(k *iobuf.KeySlot) []byte { return k.X25519Pub[:] }, &respExt50, &errExt50)

	var certRes certCaptureResult
	var certErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		res, err := p.captureCertificates(ctx, addr, target.StartTLS, sni)
		mu.Lock()
		certRes = res
		certErr = err
		mu.Unlock()
	}()

	var certNoSNI []model.CertInfo
	if !p.opts.SkipSNICheck && sni != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, _ := p.captureCertificates(ctx, addr, target.StartTLS, "")
			mu.Lock()
			certNoSNI = res.certs
			mu.Unlock()
		}()
	}

	var echSupported bool
	if !p.opts.SkipVulns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := p.ProbeECHSupport(ctx, addr, target.StartTLS, sni); err == nil && ok {
				mu.Lock()
				echSupported = true
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	tx.StartTLSSucceeded = startTLSSucceeded
	ext.ECHSupported = echSupported

	certWithSNI := certRes.certs
	ocspStapled := certRes.ocsp
	alpnProto := certRes.alpn
	sctCount := certRes.sctCount

	primary := resp11EC
	if primary == nil || primary.CipherSuite == 0 {
		primary = resp350B
	}
	tlsSucceeded := (primary != nil && primary.CipherSuite != 0) || len(certWithSNI) > 0
	if !tlsSucceeded {
		probeErrs := []error{err11EC, err350B, err11ED, errExt50, certErr}
		if status, handled := classifyFailedProbe(target, startTLSSucceeded, probeErrs); handled {
			tx.ProbeStatus = status
			return ext, nil
		}
	} else {
		tx.ProbeStatus = model.ProbeStatusOK
	}
	if primary != nil && primary.CipherSuite != 0 {
		tx.NegotiatedVersion = VersionName(primary.NegotiatedVersion)
		tx.NegotiatedCipherID = primary.CipherSuite
		tx.NegotiatedCipher = LookupCipherSuite(primary.CipherSuite).Name
		tx.NegotiatedGroupID = primary.KeyShareGroup
		tx.NegotiatedGroup = GroupName(primary.KeyShareGroup)
		tx.ServerExtensions = append([]uint16(nil), primary.Extensions...)
		tx.HelloRetryRequired = primary.IsHelloRetryRequest
		tx.CompressionEnabled = primary.CompressionMethod != 0
		tx.SecureRenegotiation = primary.SecureRenegotiation
		tx.EarlyDataAccepted = primary.EarlyDataAccepted
		ext.EarlyDataMaxSize = primary.EarlyDataMaxSize
		tx.MTCSupported = primary.MTCSupported || (respMTC != nil && respMTC.MTCSupported)
		if primary.ALPN != "" {
			tx.ALPN = primary.ALPN
		}
		if primary.OCSPStapled {
			tx.OCSPStapling = true
		}
		if primary.CertRequestReceived {
			mergeCertRequestAudit(tx, primary.CertRequestAudit)
		}
	}
	if certRes.mtlsRequested {
		tx.MTLSClientCertRequested = true
		if certRes.mtlsRequired {
			tx.MTLSClientCertRequired = true
		}
		mergeCertRequestAudit(tx, &certRes.mtlsAudit)
	} else if tx.NegotiatedVersion == "TLS 1.3" {
		if phaAud, err := p.ProbeTLS13PostHandshakeAuth(ctx, addr, target.StartTLS, sni); err == nil && phaAud != nil {
			mergeCertRequestAudit(tx, phaAud)
		}
	}

	if len(certWithSNI) > 0 {
		tx.Certificates = certWithSNI
		tx.SNILeafSHA256 = certWithSNI[0].SHA256
	} else if primary != nil && len(primary.Certificates) > 0 {
		tx.Certificates = primary.Certificates
		tx.SNILeafSHA256 = primary.Certificates[0].SHA256
	}

	if ocspStapled {
		tx.OCSPStapling = true
		tx.OCSPStatus = "stapled"
	}
	if alpnProto != "" && tx.ALPN == "" {
		tx.ALPN = alpnProto
	}
	if len(tx.Certificates) > 0 && sctCount > 0 && tx.Certificates[0].SCTCount == 0 {
		tx.Certificates[0].SCTCount = sctCount
	}

	if len(certNoSNI) > 0 {
		tx.NoSNILeafSHA256 = certNoSNI[0].SHA256
		if tx.SNILeafSHA256 != "" && tx.NoSNILeafSHA256 != tx.SNILeafSHA256 {
			tx.DefaultVhostLeak = true
		}
	}

	seenPQC := make(map[uint16]bool)
	recordGroup := func(r *ServerResponse) {
		if r == nil || r.AlertReceived || r.CipherSuite == 0 {
			return
		}
		g := r.KeyShareGroup
		if g == 0 || !IsPQCGroup(g) || seenPQC[g] {
			return
		}
		seenPQC[g] = true
		if g == GroupMLKEM512 || g == GroupMLKEM768 || g == GroupMLKEM1024 {
			tx.PureMLKEMGroups = append(tx.PureMLKEMGroups, GroupName(g))
		} else {
			tx.PQCSupportedGroups = append(tx.PQCSupportedGroups, GroupName(g))
		}
	}
	recordGroup(resp11EC)
	recordGroup(resp11EB)
	recordGroup(resp11ED)
	recordGroup(respPureMLKEM)

	if respDraft != nil && !respDraft.AlertReceived && IsDraftKyberGroup(respDraft.KeyShareGroup) {
		tx.DraftKyberSupported = true
		if len(tx.PQCSupportedGroups) == 0 {
			tx.ObsoleteDraftKyberOnly = true
		}
	}

	tx.MiddleboxProbe350BOK = err350B == nil && resp350B != nil && resp350B.CipherSuite != 0
	tx.MiddleboxProbe1450BOK = err11EC == nil && resp11EC != nil && resp11EC.CipherSuite != 0
	tx.MiddleboxProbe1850BOK = err11ED == nil && resp11ED != nil && resp11ED.CipherSuite != 0
	if !p.opts.SkipMiddlebox && DetectPQCMTUDrop(
		tx.MiddleboxProbe350BOK,
		tx.MiddleboxProbe1450BOK,
		tx.MiddleboxProbe1850BOK,
		resp11EC, err11EC,
		resp11ED, err11ED,
	) {
		tx.MiddleboxPQCClientDrop = true
	}

	if DetectHRRPQCDowngrade(resp11EC, respHRRDef) {
		tx.HRRPQCDowngrade = true
	}
	if !p.opts.SkipMiddlebox && DetectMLDSAExt50Drop(resp350B, respExt50, errExt50) {
		tx.MLDSAExt50MiddleboxDrop = true
	}
	if len(tx.Certificates) == 1 && !tx.Certificates[0].IsSelfSigned {
		tx.IncompleteCertChainWire = true
	}
	if primary != nil {
		if rawDC, ok := primary.ExtensionData[ExtDelegatedCredential]; ok && len(rawDC) > 0 {
			var leafCert *x509.Certificate
			if len(tx.Certificates) > 0 && len(tx.Certificates[0].RawDER) > 0 {
				leafCert, _ = x509.ParseCertificate(tx.Certificates[0].RawDER)
			}
			if dcInfo, err := ParseDelegatedCredential(rawDC, leafCert); err == nil {
				tx.DelegatedCredentialAlg = dcInfo.ExpectedAlgName
				tx.DelegatedCredentialValidS = dcInfo.ValidTimeSeconds
				tx.DelegatedCredentialClassic = dcInfo.ClassicalUnderPQCLeaf
			}
		}
	}

	if !p.opts.SkipClassical {
		p.runClassicalSweeps(ctx, addr, target.StartTLS, sni, ext)
	}

	collectRuleIDs(ext)

	if len(tx.Certificates) == 0 && certErr != nil {
		tx.Errors = append(tx.Errors, certErr.Error())
	}
	if (tx.NegotiatedCipherID == 0xC0AE || tx.CSIPAUSTLSCCM8Supported) && len(tx.Certificates) > 0 && len(tx.Certificates[0].RawDER) > 0 {
		if tx.Certificates[0].LFDI == "" {
			tx.Certificates[0].LFDI = pki.ComputeLFDI(tx.Certificates[0].RawDER)
		}
		if tx.Certificates[0].SFDI == "" {
			tx.Certificates[0].SFDI = pki.ComputeSFDI(tx.Certificates[0].RawDER)
		}
	}

	if tx.ProbeStatus == "" {
		if tx.NegotiatedCipherID != 0 || len(tx.Certificates) > 0 {
			tx.ProbeStatus = model.ProbeStatusOK
		} else if len(tx.Errors) > 0 {
			tx.ProbeStatus = model.ProbeStatusError
		}
	}

	return ext, nil
}

func (p *Prober) probeTemplate(ctx context.Context, addr, startTLSProto, sni string, tpl *ClientHelloTemplate, shareFn func(*iobuf.KeySlot) []byte) (*ServerResponse, bool, error) {
	return p.probeTemplateWithSlab(ctx, addr, startTLSProto, sni, tpl, shareFn, false)
}

func (p *Prober) probeTemplateWithSlab(ctx context.Context, addr, startTLSProto, sni string, tpl *ClientHelloTemplate, shareFn func(*iobuf.KeySlot) []byte, use16K bool) (*ServerResponse, bool, error) {
	conn, stlsOK, err := p.dialWithStartTLS(ctx, addr, startTLSProto, sni)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = p.dialer.CloseConn(conn, p.opts.Gentle) }()

	var slab *iobuf.Slab
	if use16K {
		slab = p.opts.Slabs.Get16K()
	} else {
		slab = p.opts.Slabs.Get4K()
	}
	defer slab.Release(false)

	var random [32]byte
	_, _ = rand.Read(random[:])

	var keyShare []byte
	if tpl.HasKeyShare {
		if p.opts.KeyRing != nil {
			keyShare = shareFn(p.opts.KeyRing.Next())
		} else {
			keyShare = make([]byte, tpl.KeyShareSize)
			_, _ = rand.Read(keyShare)
		}
	}

	n, err := tpl.PatchClientHello(slab.Bytes(), random, sni, keyShare)
	if err != nil {
		return nil, stlsOK, err
	}

	deadline := time.Now().Add(p.opts.Timeout)
	_ = conn.SetWriteDeadline(deadline)
	if _, err := conn.Write(slab.Slice(n)); err != nil {
		return nil, stlsOK, err
	}

	resp, err := ReadServerHandshake(conn, deadline)
	return resp, stlsOK, err
}

func (p *Prober) dialWithStartTLS(ctx context.Context, addr, startTLSProto, sni string) (net.Conn, bool, error) {
	probeCtx, cancel := context.WithTimeout(ctx, p.opts.Timeout)
	defer cancel()

	conn, err := p.dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return nil, false, &dialError{err: err}
	}
	if startTLSProto != "" {
		upgraded, err := starttls.Upgrade(conn, startTLSProto, sni, p.opts.Timeout)
		if err != nil {
			_ = p.dialer.CloseConn(conn, p.opts.Gentle)
			return nil, false, &starttlsUpgradeError{err: err}
		}
		return upgraded, true, nil
	}
	return conn, false, nil
}

type certCaptureResult struct {
	certs         []model.CertInfo
	ocsp          bool
	alpn          string
	sctCount      int
	mtlsRequested bool
	mtlsRequired  bool
	mtlsAudit     CertificateRequestAudit
}

func isTLSAlertError(err error) bool {
	if err == nil {
		return false
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "remote error: tls:")
}

func appendUniqueStr(slice []string, item string) []string {
	if item == "" {
		return slice
	}
	for _, existing := range slice {
		if existing == item {
			return slice
		}
	}
	return append(slice, item)
}

func mergeCertRequestAudit(tx *model.TLSTranscript, aud *CertificateRequestAudit) {
	if aud == nil {
		return
	}
	tx.MTLSClientCertRequested = true
	if aud.PostHandshakeAuth {
		tx.MTLSPostHandshakeAuth = true
	}
	if aud.InternalCADisclosed {
		tx.MTLSInternalCADisclosed = true
	}
	for _, dn := range aud.AuthorityDNs {
		tx.MTLSAcceptableCADNs = appendUniqueStr(tx.MTLSAcceptableCADNs, dn)
	}
	for _, sig := range aud.SignatureSchemes {
		tx.MTLSClientSigAlgs = appendUniqueStr(tx.MTLSClientSigAlgs, SignatureSchemeName(sig))
	}
}

// captureCertificates runs a non-authenticating TLS handshake, capturing server
// certificates and any mTLS CertificateRequest / post-handshake auth parameters
// without sending a client private key.
func (p *Prober) captureCertificates(ctx context.Context, addr, startTLSProto, sni string) (certCaptureResult, error) {
	var res certCaptureResult
	conn, _, err := p.dialWithStartTLS(ctx, addr, startTLSProto, sni)
	if err != nil {
		return res, err
	}
	defer func() { _ = p.dialer.CloseConn(conn, p.opts.Gentle) }()

	_ = conn.SetDeadline(time.Now().Add(p.opts.Timeout))
	var captured [][]byte
	var phaPhase bool
	cfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.X25519MLKEM768},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			captured = rawCerts
			return nil
		},
		GetClientCertificate: func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			res.mtlsRequested = true
			schemes := make([]uint16, len(cri.SignatureSchemes))
			for i, s := range cri.SignatureSchemes {
				schemes[i] = uint16(s)
			}
			aud := AuditClientCertRequestInfo(cri.AcceptableCAs, schemes, phaPhase)
			if aud.PostHandshakeAuth {
				res.mtlsAudit.PostHandshakeAuth = true
			}
			if aud.InternalCADisclosed {
				res.mtlsAudit.InternalCADisclosed = true
			}
			res.mtlsAudit.AuthorityDNs = append(res.mtlsAudit.AuthorityDNs, aud.AuthorityDNs...)
			res.mtlsAudit.SignatureSchemes = append(res.mtlsAudit.SignatureSchemes, aud.SignatureSchemes...)
			res.mtlsAudit.WeakSigAccepted = res.mtlsAudit.WeakSigAccepted || aud.WeakSigAccepted
			res.mtlsAudit.PQCSigAccepted = res.mtlsAudit.PQCSigAccepted || aud.PQCSigAccepted
			return &tls.Certificate{}, nil
		},
	}

	tconn := tls.Client(conn, cfg)
	var hsErr error
	fips140.WithoutEnforcement(func() {
		hsErr = tconn.HandshakeContext(ctx)
	})
	st := tconn.ConnectionState()
	res.ocsp = len(st.OCSPResponse) > 0
	res.alpn = st.NegotiatedProtocol
	res.sctCount = len(st.SignedCertificateTimestamps)

	if res.mtlsRequested {
		if hsErr != nil {
			if isTLSAlertError(hsErr) {
				res.mtlsRequired = true
			}
		} else if st.Version == tls.VersionTLS13 {
			waitDur := min(150*time.Millisecond, p.opts.Timeout)
			if waitDur > 0 {
				_ = tconn.SetReadDeadline(time.Now().Add(waitDur))
				phaPhase = true
				var one [1]byte
				if _, readErr := tconn.Read(one[:]); isTLSAlertError(readErr) {
					res.mtlsRequired = true
				}
			}
		}
	}

	if len(captured) > 0 {
		for idx, raw := range captured {
			if info, ok := ParseX509Info(raw, idx); ok {
				res.certs = append(res.certs, info)
			}
		}
		return res, nil
	}
	if hsErr != nil && !errors.Is(hsErr, errAbortAfterCert) {
		return res, hsErr
	}
	return res, nil
}

func (p *Prober) runClassicalSweeps(ctx context.Context, addr, startTLSProto, sni string, ext *ExtendedResult) {
	tx := ext.Transcript
	var mu sync.Mutex
	var wg sync.WaitGroup

	supportedMap := make(map[string]bool)
	versionResps := make(map[string]*ServerResponse)
	versionErrs := make(map[string]error)
	var respCCM8 *ServerResponse

	// SSLv2 check
	wg.Add(1)
	go func() {
		defer wg.Done()
		if p.probeSSLv2(ctx, addr, startTLSProto, sni) {
			mu.Lock()
			supportedMap["SSL 2.0"] = true
			mu.Unlock()
		}
	}()

	// Version probes (TLS 1.0–1.3, SSLv3)
	for _, vp := range prebuiltVersionProbes {
		vp := vp
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, _, err := p.probeTemplate(ctx, addr, startTLSProto, sni, vp.tpl, func(k *iobuf.KeySlot) []byte { return k.X25519Pub[:] })
			mu.Lock()
			versionResps[vp.name] = r
			versionErrs[vp.name] = err
			if err == nil && r != nil && !r.AlertReceived && r.CipherSuite != 0 && r.NegotiatedVersion == vp.ver {
				supportedMap[vp.name] = true
				if r.FFDHEBits > 0 {
					if tx.FFDHEMinBits == 0 || r.FFDHEBits < tx.FFDHEMinBits {
						tx.FFDHEMinBits = r.FFDHEBits
					}
					if r.FFDHEBits > ext.Vulns.FFDHEMaxBits {
						ext.Vulns.FFDHEMaxBits = r.FFDHEBits
					}
					if r.FFDHEBits >= 4096 {
						ext.Vulns.DHEatVulnerable = true
					}
				}
				if r.ExtendedMasterSecret {
					ext.Vulns.EMSSupported = true
				}
				if r.EncryptThenMAC {
					ext.Vulns.EncryptThenMACSupported = true
				}
			}
			mu.Unlock()
		}()
	}

	// O(K) batch-rejection cipher enumeration + 1-flight cipher preference check
	// replace the legacy 2-flight preference probe and single-shot weak suite probe.
	var tls13Suites, tls12Suites []uint16
	var enumFlights int
	if !p.opts.Gentle {
		wg.Add(2)
		go func() {
			defer wg.Done()
			s13, f13, _ := p.EnumerateCipherSuites(ctx, addr, startTLSProto, sni, VersionTLS13, AllKnownTLS13Suites())
			mu.Lock()
			tls13Suites = s13
			enumFlights += f13
			mu.Unlock()
		}()
		go func() {
			defer wg.Done()
			s12, f12, _ := p.EnumerateCipherSuites(ctx, addr, startTLSProto, sni, VersionTLS12, AllKnownTLS12Suites())
			mu.Lock()
			tls12Suites = s12
			enumFlights += f12
			mu.Unlock()
		}()
	} else {
		// In Gentle mode, run a single bounded weak-suite check instead of full enumeration.
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, _, err := p.probeTemplate(ctx, addr, startTLSProto, sni, tplWeakSuites, nil)
			if err == nil && r != nil && !r.AlertReceived && r.CipherSuite != 0 {
				mu.Lock()
				tls12Suites = append(tls12Suites, r.CipherSuite)
				enumFlights++
				mu.Unlock()
			}
		}()
	}

	// TLS_FALLBACK_SCSV check (send TLS 1.2 + SCSV to a TLS 1.3 capable server -> expects alert 86 inappropriate_fallback)
	wg.Add(1)
	go func() {
		defer wg.Done()
		r, _, err := p.probeTemplate(ctx, addr, startTLSProto, sni, tplFallbackSCSV, nil)
		if err == nil && r != nil && r.AlertReceived && (r.AlertDesc == 86 || r.AlertDesc == 70) {
			mu.Lock()
			tx.FallbackSCSVSupported = true
			mu.Unlock()
		}
	}()

	// Lightweight CSIP-AUS / IEEE 2030.5 TLS 1.2 0xC0AE (AES-128-CCM-8) probe
	wg.Add(1)
	go func() {
		defer wg.Done()
		r, _, err := p.probeTemplate(ctx, addr, startTLSProto, sni, tplCSIPAUSCCM8, nil)
		if err == nil && r != nil && !r.AlertReceived && r.CipherSuite == 0xC0AE {
			mu.Lock()
			respCCM8 = r
			tx.CSIPAUSTLSCCM8Supported = true
			supportedMap["TLS 1.2"] = true
			mu.Unlock()
		}
	}()

	wg.Wait()

	ext.CipherEnumFlights = enumFlights
	ext.EnumeratedCiphers = append(ext.EnumeratedCiphers, tls13Suites...)
	ext.EnumeratedCiphers = append(ext.EnumeratedCiphers, tls12Suites...)

	var staticRSASuite uint16
	var hasCBC bool
	for _, cs := range ext.EnumeratedCiphers {
		meta := LookupCipherSuite(cs)
		if meta.Weak {
			tx.WeakSuites = appendUniqueStr(tx.WeakSuites, meta.Name)
		}
		if IsStaticRSASuite(cs) && staticRSASuite == 0 {
			staticRSASuite = cs
		}
		if IsCBCSuite(cs) {
			hasCBC = true
		}
		switch meta.WeakReason {
		case "3DES_SWEET32":
			ext.Vulns.Sweet32Supported = true
		case "RC4":
			ext.Vulns.RC4Supported = true
		case "NULL":
			ext.Vulns.NULLSupported = true
		case "ANON":
			ext.Vulns.ANONSupported = true
		case "EXPORT":
			ext.Vulns.EXPORTSupported = true
		}
	}
	if hasCBC && !ext.Vulns.EncryptThenMACSupported {
		ext.Vulns.LUCKY13Vulnerable = true
	}

	// 1-flight server cipher preference check using suites discovered above.
	var prefVer, suiteA, suiteB uint16
	switch {
	case len(tls13Suites) >= 2:
		prefVer, suiteA, suiteB = VersionTLS13, tls13Suites[0], tls13Suites[1]
	case len(tls12Suites) >= 2:
		prefVer, suiteA, suiteB = VersionTLS12, tls12Suites[0], tls12Suites[1]
	}
	if prefVer != 0 {
		if serverPref, pf, err := p.CheckCipherPreference1Flight(ctx, addr, startTLSProto, sni, prefVer, suiteA, suiteB); err == nil {
			tx.ServerCipherPreference = serverPref
			ext.PrefCheckFlights = pf
		}
	}

	// Active pre-auth vulnerability probes (gated by SkipVulns and Gentle).
	if !p.opts.SkipVulns {
		var vwg sync.WaitGroup
		vwg.Add(4)
		go func() {
			defer vwg.Done()
			if ok, err := p.ProbeHeartbleed(ctx, addr, startTLSProto, sni); err == nil && ok {
				mu.Lock()
				ext.Vulns.HeartbleedVulnerable = true
				mu.Unlock()
			}
		}()
		go func() {
			defer vwg.Done()
			if ok, err := p.ProbeCCSInjection(ctx, addr, startTLSProto, sni); err == nil && ok {
				mu.Lock()
				ext.Vulns.CCSInjectionVulnerable = true
				mu.Unlock()
			}
		}()
		go func() {
			defer vwg.Done()
			if ok, err := p.ProbeTicketbleed(ctx, addr, startTLSProto, sni); err == nil && ok {
				mu.Lock()
				ext.Vulns.TicketbleedVulnerable = true
				mu.Unlock()
			}
		}()
		go func() {
			defer vwg.Done()
			if ok, err := p.ProbeCRIME(ctx, addr, startTLSProto, sni); err == nil && ok {
				mu.Lock()
				ext.Vulns.CRIMEVulnerable = true
				tx.CompressionEnabled = true
				mu.Unlock()
			}
		}()
		if staticRSASuite != 0 && !p.opts.Gentle {
			rsaModBytes := 256
			if len(tx.Certificates) > 0 && tx.Certificates[0].KeyBits > 0 {
				rsaModBytes = (tx.Certificates[0].KeyBits + 7) / 8
			}
			vwg.Add(1)
			go func() {
				defer vwg.Done()
				if ok, err := p.ProbeROBOT(ctx, addr, startTLSProto, sni, staticRSASuite, rsaModBytes); err == nil && ok {
					mu.Lock()
					ext.Vulns.ROBOTVulnerable = true
					mu.Unlock()
				}
			}()
		}
		vwg.Wait()
	}

	ccm8Resp := respCCM8
	if r12 := versionResps["TLS 1.2"]; r12 != nil && !r12.AlertReceived && r12.CipherSuite == 0xC0AE {
		tx.CSIPAUSTLSCCM8Supported = true
		if ccm8Resp == nil || len(ccm8Resp.Certificates) == 0 {
			ccm8Resp = r12
		}
	}
	if ccm8Resp != nil {
		if ccm8Resp.CertRequestReceived {
			mergeCertRequestAudit(tx, ccm8Resp.CertRequestAudit)
		}
		if tx.NegotiatedVersion == "" || tx.NegotiatedCipherID == 0 {
			tx.NegotiatedVersion = "TLS 1.2"
			tx.NegotiatedCipherID = 0xC0AE
			tx.NegotiatedCipher = LookupCipherSuite(0xC0AE).Name
		}
		if len(tx.Certificates) == 0 && len(ccm8Resp.Certificates) > 0 {
			tx.Certificates = ccm8Resp.Certificates
			tx.SNILeafSHA256 = ccm8Resp.Certificates[0].SHA256
			if len(tx.Certificates) == 1 && !tx.Certificates[0].IsSelfSigned {
				tx.IncompleteCertChainWire = true
			}
		}
	}
	if r12 := versionResps["TLS 1.2"]; r12 != nil {
		if r12.CertRequestReceived {
			mergeCertRequestAudit(tx, r12.CertRequestAudit)
		}
		if len(tx.Certificates) == 0 && len(r12.Certificates) > 0 {
			tx.Certificates = r12.Certificates
			tx.SNILeafSHA256 = r12.Certificates[0].SHA256
			if len(tx.Certificates) == 1 && !tx.Certificates[0].IsSelfSigned {
				tx.IncompleteCertChainWire = true
			}
		}
	}

	for _, order := range []string{"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"} {
		if supportedMap[order] {
			tx.SupportedVersions = append(tx.SupportedVersions, order)
		}
	}
	ext.Vulns.DROWNSupported = supportedMap["SSL 2.0"]
	ext.Vulns.POODLESupported = supportedMap["SSL 3.0"]

	supportsTLS13 := supportedMap["TLS 1.3"] || tx.NegotiatedVersion == "TLS 1.3"
	tls13Failed := !supportsTLS13 && versionErrs["TLS 1.3"] != nil
	for _, vName := range []string{"TLS 1.2", "TLS 1.1", "TLS 1.0"} {
		if r := versionResps[vName]; r != nil {
			missing, active := CheckDowngradeSentinel(supportsTLS13, tls13Failed, r)
			if missing {
				tx.MissingDowngradeSentinel = true
			}
			if active {
				tx.ActiveTLS13Downgrade = true
			}
		}
	}
}

func (p *Prober) probeSSLv2(ctx context.Context, addr, startTLSProto, sni string) bool {
	conn, _, err := p.dialWithStartTLS(ctx, addr, startTLSProto, sni)
	if err != nil {
		return false
	}
	defer func() { _ = p.dialer.CloseConn(conn, p.opts.Gentle) }()

	// Classic SSLv2 ClientHello (RC4_128_WITH_MD5 + DES_192_EDE3_CBC_WITH_MD5)
	ssl2Hello := []byte{
		0x80, 0x1c, // 2-byte record header, length 28
		0x01,       // CLIENT-HELLO
		0x00, 0x02, // SSL 2.0
		0x00, 0x06, // cipher specs len = 6
		0x00, 0x00, // session id len = 0
		0x00, 0x10, // challenge len = 16
		0x01, 0x00, 0x80, // SSL_CK_RC4_128_WITH_MD5
		0x07, 0x00, 0xc0, // SSL_CK_DES_192_EDE3_CBC_WITH_MD5
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
	}
	_ = conn.SetDeadline(time.Now().Add(p.opts.Timeout))
	if _, err := conn.Write(ssl2Hello); err != nil {
		return false
	}
	var hdr [3]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return false
	}
	// SSLv2 SERVER-HELLO has high bit set in byte 0 and msg_type == 0x04 at byte 2.
	if (hdr[0]&0x80) != 0 && hdr[2] == 0x04 {
		recLen := int(binary.BigEndian.Uint16(hdr[:2]) & 0x7fff)
		return recLen > 10
	}
	return false
}

type versionProbeSpec struct {
	ver  uint16
	name string
	tpl  *ClientHelloTemplate
}

var (
	prebuiltVersionProbes = func() []versionProbeSpec {
		versions := []struct {
			ver  uint16
			name string
		}{
			{VersionSSLv3, "SSL 3.0"},
			{VersionTLS10, "TLS 1.0"},
			{VersionTLS11, "TLS 1.1"},
			{VersionTLS12, "TLS 1.2"},
			{VersionTLS13, "TLS 1.3"},
		}
		out := make([]versionProbeSpec, len(versions))
		ciphers := allClassicalAnd13Ciphers()
		for i, v := range versions {
			out[i] = versionProbeSpec{
				ver:  v.ver,
				name: v.name,
				tpl: BuildTemplate(TemplateConfig{
					Name:                  "ver_" + v.name,
					MaxVersion:            v.ver,
					CipherSuites:          ciphers,
					SupportedVersions:     []uint16{v.ver},
					SupportedGroups:       []uint16{GroupX25519, GroupSecp256r1, GroupFFDHE2048},
					SignatureSchemes:      defaultSigSchemes,
					IncludeRenegInfo:      true,
					IncludeEMS:            v.ver != VersionTLS13,
					IncludeEncryptThenMAC: v.ver != VersionTLS13,
					IncludePSKModes:       v.ver == VersionTLS13,
					IncludeKeyShare:       v.ver == VersionTLS13,
					KeyShareGroup:         GroupX25519,
					KeyShareSize:          32,
				}),
			}
		}
		return out
	}()

	tplWeakSuites = BuildTemplate(TemplateConfig{
		Name:       "weak_suites",
		MaxVersion: VersionTLS12,
		CipherSuites: []uint16{
			0x0000, 0x0001, 0x0003, 0x0018, 0x003A,
			0x0004, 0x0005, 0xC011,
			0x000A, 0xC012,
			0x002F, 0x0035, 0x009C, 0x009D,
			0xC013, 0xC014, 0xC027, 0xC028,
		},
		SupportedGroups:  []uint16{GroupSecp256r1, GroupFFDHE2048},
		SignatureSchemes: defaultSigSchemes,
	})

	tplFallbackSCSV = BuildTemplate(TemplateConfig{
		Name:             "fallback_scsv",
		MaxVersion:       VersionTLS12,
		CipherSuites:     append(allClassicalAnd13Ciphers(), TLSFallbackSCSV),
		SupportedGroups:  []uint16{GroupX25519, GroupSecp256r1},
		SignatureSchemes: defaultSigSchemes,
	})

	tplCSIPAUSCCM8 = BuildTemplate(TemplateConfig{
		Name:              "csip_aus_ccm8",
		MaxVersion:        VersionTLS12,
		CipherSuites:      []uint16{0xC0AE},
		SupportedVersions: []uint16{VersionTLS12},
		SupportedGroups:   []uint16{GroupSecp256r1, GroupX25519},
		SignatureSchemes:  defaultSigSchemes,
		IncludeRenegInfo:  true,
	})
)

func allClassicalAnd13Ciphers() []uint16 {
	return []uint16{
		0x1302, 0x1303, 0x1301,
		0xC02C, 0xC030, 0xC02B, 0xC02F,
		0xC0AE,
		0xCCA8, 0xCCA9,
		0x009E, 0x009F,
		0xC013, 0xC014, 0x002F, 0x0035, 0x000A,
	}
}

func collectRuleIDs(ext *ExtendedResult) {
	tx := ext.Transcript
	v := &ext.Vulns
	add := func(rule string) {
		v.RuleIDs = appendUniqueStr(v.RuleIDs, rule)
	}
	if tx.DraftKyberSupported || tx.ObsoleteDraftKyberOnly {
		add(RuleDeprecatedDraftPQC)
	}
	if tx.MiddleboxPQCClientDrop {
		add(RulePQCMTU)
	}
	if tx.HRRPQCDowngrade {
		add(RuleHRRPQCDowngrade)
	}
	if v.HeartbleedVulnerable {
		add(RuleHeartbleed)
	}
	if v.CCSInjectionVulnerable {
		add(RuleCCSInjection)
	}
	if v.ROBOTVulnerable {
		add(RuleROBOT)
	}
	if v.TicketbleedVulnerable {
		add(RuleTicketbleed)
	}
	if v.DROWNSupported {
		add(RuleDROWN)
	}
	if v.POODLESupported {
		add(RulePOODLE)
	}
	if v.CRIMEVulnerable || tx.CompressionEnabled {
		add(RuleCRIME)
	}
	if v.LUCKY13Vulnerable {
		add(RuleLUCKY13)
	}
	if tx.FFDHEMinBits > 0 && tx.FFDHEMinBits < 2048 {
		add(RuleLogjam)
	}
	if v.DHEatVulnerable || v.FFDHEMaxBits >= 4096 {
		add(RuleDHEat)
	}
	if v.Sweet32Supported {
		add(RuleSweet32)
	}
	if len(tx.WeakSuites) > 0 {
		add(RuleWeakCipher)
	}
	if tx.NegotiatedVersion != "" && tx.NegotiatedVersion != "TLS 1.3" && !v.EMSSupported {
		add(RuleMissingEMS)
	}
	for _, sv := range tx.SupportedVersions {
		if sv == "SSL 2.0" || sv == "SSL 3.0" || sv == "TLS 1.0" || sv == "TLS 1.1" {
			add(RuleDeprecatedTLS)
			break
		}
	}
	if tx.EarlyDataAccepted {
		add(RuleEarlyData)
	}
	hasTLS13 := tx.NegotiatedVersion == "TLS 1.3" || appendUniqueContains(tx.SupportedVersions, "TLS 1.3")
	hasLowerTLS := appendUniqueContains(tx.SupportedVersions, "TLS 1.2") ||
		appendUniqueContains(tx.SupportedVersions, "TLS 1.1") ||
		appendUniqueContains(tx.SupportedVersions, "TLS 1.0") ||
		appendUniqueContains(tx.SupportedVersions, "SSL 3.0")
	if !tx.FallbackSCSVSupported && hasTLS13 && hasLowerTLS {
		add(RuleMissingFallbackSCSV)
	}
}

func appendUniqueContains(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}
