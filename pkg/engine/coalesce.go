package engine

import (
	"context"
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

type coalescePlan struct {
	anchors       []model.Target
	anchorIdxByID []int // maps original target index -> index in anchors
	coalescedFrom []int // maps original target index -> original anchor target index (-1 if anchor itself)
}

func (s *Scanner) buildCoalescePlan(ctx context.Context, targets []model.Target) coalescePlan {
	plan := coalescePlan{
		anchorIdxByID: make([]int, len(targets)),
		coalescedFrom: make([]int, len(targets)),
	}
	for i := range plan.coalescedFrom {
		plan.coalescedFrom[i] = -1
	}

	keys := make([]string, len(targets))
	conc := s.cfg.Concurrency
	if conc <= 0 {
		conc = 32
	}
	if conc > len(targets) {
		conc = len(targets)
	}

	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i, tgt := range targets {
		if ctx.Err() != nil {
			break
		}
		// Only coalesce direct TLS endpoints without StartTLS; other transports run as singletons.
		if (tgt.Transport != "" && tgt.Transport != model.TransportTLS) || tgt.StartTLS != "" {
			continue
		}
		wg.Add(1)
		go func(idx int, t model.Target) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			keys[idx] = s.computeEquivKey(ctx, t)
		}(i, tgt)
	}
	wg.Wait()

	byKey := make(map[string]int, len(targets)) // equiv_key -> original anchor index
	for i, tgt := range targets {
		key := keys[i]
		if key != "" {
			if origAnchorIdx, ok := byKey[key]; ok {
				plan.anchorIdxByID[i] = plan.anchorIdxByID[origAnchorIdx]
				plan.coalescedFrom[i] = origAnchorIdx
				continue
			}
			byKey[key] = i
		}
		anchorPos := len(plan.anchors)
		plan.anchors = append(plan.anchors, tgt)
		plan.anchorIdxByID[i] = anchorPos
	}
	return plan
}

// computeEquivKey performs a 1-RTT anchor handshake and returns:
// sha256(resolved_ip||port||protocol||server_version||selected_cipher||leaf_spki_sha256||server_ext_fingerprint).
func (s *Scanner) computeEquivKey(ctx context.Context, target model.Target) string {
	key, _ := s.computeEquivKeyDetail(ctx, target)
	return key
}

func (s *Scanner) computeEquivKeyDetail(ctx context.Context, target model.Target) (string, error) {
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	if target.IP == "" && target.FQDN != "" {
		addr = net.JoinHostPort(target.FQDN, fmt.Sprintf("%d", target.Port))
	}
	sni := target.SNI
	if sni == "" {
		sni = target.FQDN
	}

	dialer := s.dialer
	if target.ProxyProto == "v2" || target.ProxyProto == "v2-local" {
		dialer = &transport.ProxyProtoDialer{
			Base:         s.dialer,
			LocalMode:    target.ProxyProto == "v2-local",
			AuthoritySNI: target.SNI,
		}
	}

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	closed := false
	closeConn := func() {
		if !closed {
			closed = true
			_ = dialer.CloseConn(conn, s.cfg.Gentle)
		}
	}
	defer closeConn()

	tpl := tlsraw.TemplateClassical350B
	buf := make([]byte, 4096)
	var random [32]byte
	_, _ = rand.Read(random[:])

	var keyShare []byte
	if tpl.HasKeyShare {
		if s.cfg.KeyRing != nil {
			keyShare = s.cfg.KeyRing.Next().X25519Pub[:]
		} else {
			keyShare = make([]byte, tpl.KeyShareSize)
			_, _ = rand.Read(keyShare)
		}
	}

	n, err := tpl.PatchClientHello(buf, random, sni, keyShare)
	if err != nil {
		return "", err
	}

	deadline := time.Now().Add(s.cfg.Timeout)
	_ = conn.SetWriteDeadline(deadline)
	if _, err := conn.Write(buf[:n]); err != nil {
		return "", err
	}

	resp, err := tlsraw.ReadServerHandshake(conn, deadline)
	// Release the per-IP dialer slot before any fallback TLS dial.
	closeConn()
	var negotiatedVer, cipherSuite uint16
	var leafSPKI, extFP string
	if err == nil && resp != nil && resp.NegotiatedVersion != 0 {
		negotiatedVer = resp.NegotiatedVersion
		cipherSuite = resp.CipherSuite
		extFP = formatExtFingerprint(resp.Extensions)
		if len(resp.Certificates) > 0 {
			leafSPKI = resp.Certificates[0].SPKISHA256
		}
		if leafSPKI == "" {
			leafSPKI = fetchLeafSPKI(ctx, dialer, addr, sni, s.cfg.Timeout, s.cfg.Gentle)
		}
	} else {
		// Fall back to standard library TLS handshake (e.g. FIPS-only servers rejecting X25519).
		negotiatedVer, cipherSuite, leafSPKI = fetchAnchorTLSState(ctx, dialer, addr, sni, s.cfg.Timeout, s.cfg.Gentle)
		if negotiatedVer == 0 {
			if err != nil {
				return "", err
			}
			return "", errors.New("anchor handshake failed")
		}
	}
	proto := string(target.Transport)
	if proto == "" {
		proto = string(model.TransportTLS)
	}
	resolvedIP := target.IP
	if resolvedIP == "" {
		resolvedIP = target.FQDN
	}

	raw := fmt.Sprintf("%s||%d||%s||0x%04x||0x%04x||%s||%s",
		resolvedIP, target.Port, proto, negotiatedVer, cipherSuite, leafSPKI, extFP)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:]), nil
}

func fetchLeafSPKI(ctx context.Context, dialer transport.Dialer, addr, sni string, timeout time.Duration, gentle bool) string {
	_, _, spki := fetchAnchorTLSState(ctx, dialer, addr, sni, timeout, gentle)
	return spki
}

func fetchAnchorTLSState(ctx context.Context, dialer transport.Dialer, addr, sni string, timeout time.Duration, gentle bool) (uint16, uint16, string) {
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, 0, ""
	}
	defer func() { _ = dialer.CloseConn(conn, gentle) }()

	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tconn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // Non-authenticating anchor inspection
		ServerName:         sni,
		MinVersion:         tls.VersionTLS12,
	})
	var herr error
	fips140.WithoutEnforcement(func() {
		herr = tconn.HandshakeContext(hctx)
	})
	if herr != nil {
		return 0, 0, ""
	}
	state := tconn.ConnectionState()
	var spki string
	if len(state.PeerCertificates) > 0 {
		sum := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
		spki = hex.EncodeToString(sum[:])
	}
	return state.Version, state.CipherSuite, spki
}

func formatExtFingerprint(exts []uint16) string {
	if len(exts) == 0 {
		return ""
	}
	cp := append([]uint16(nil), exts...)
	slices.Sort(cp)
	parts := make([]string, len(cp))
	for i, e := range cp {
		parts[i] = fmt.Sprintf("%04x", e)
	}
	return strings.Join(parts, ",")
}

func cloneCoalescedResult(anchor model.ScanResult, target model.Target, anchorLabel string, seq uint64) model.ScanResult {
	now := time.Now().UTC()
	out := anchor
	out.ScanID = fmt.Sprintf("qaudit-%d-%d", now.UnixMilli(), seq)
	out.StartedAt = now
	out.CompletedAt = now
	out.Target = target
	out.CoalescedFrom = anchorLabel

	targetLabel := target.FQDN
	if targetLabel == "" {
		targetLabel = target.IP
	}
	if len(anchor.Findings) > 0 {
		out.Findings = make([]model.Finding, len(anchor.Findings))
		for i, f := range anchor.Findings {
			if f.Target != "" && targetLabel != "" {
				f.Target = targetLabel
			}
			out.Findings[i] = f
		}
	}
	if len(anchor.Vulnerabilities) > 0 {
		out.Vulnerabilities = append([]model.VulnFinding(nil), anchor.Vulnerabilities...)
	}
	return out
}
