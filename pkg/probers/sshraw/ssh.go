// Package sshraw implements a non-authenticating wire-level SSH-1/2 prober
// capturing server identification banners, SSH_MSG_KEXINIT algorithms,
// PQC KEX/host-key support, vendor non-intersection risks, and Terrapin (CVE-2023-48795).
package sshraw

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

const (
	sshMsgKexInit    uint8 = 20
	maxKexPacketSize       = 64 * 1024
)

// KEXPosture classifies an SSH server's RFC 10042 / RFC 9941 KEX offering posture.
type KEXPosture string

const (
	KEXPosturePQStrict         KEXPosture = "PQStrict"
	KEXPostureHybridPermissive KEXPosture = "HybridPermissive"
	KEXPostureClassicalOnly    KEXPosture = "ClassicalOnly"
)

// AuditResult wraps model.SSHTranscript with Wave 1B KEX posture, composite PQC
// host-key, obsolete OpenSSH PQ draft, and legacy SSHv1 classifications.
type AuditResult struct {
	Transcript                *model.SSHTranscript `json:"transcript"`
	KEXPosture                KEXPosture           `json:"kex_posture"`
	CompositePQCHostKeys      []string             `json:"composite_pqc_host_keys,omitempty"`
	ObsoleteOpenSSHAlgorithms []string             `json:"obsolete_openssh_algorithms,omitempty"`
	HasObsoleteOpenSSHPQ      bool                 `json:"has_obsolete_openssh_pq,omitempty"`
	LegacySSHv1               bool                 `json:"legacy_sshv1,omitempty"`
}

// Prober probes SSH endpoints and aborts immediately after SSH_MSG_KEXINIT.
type Prober struct {
	dialer  transport.Dialer
	timeout time.Duration
	gentle  bool
}

// NewProber constructs an sshraw.Prober.
func NewProber(dialer transport.Dialer, timeout time.Duration, gentle bool) *Prober {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &Prober{dialer: dialer, timeout: timeout, gentle: gentle}
}

// Probe connects to target, exchanges SSH identification banners, parses
// SSH_MSG_KEXINIT, and immediately tears down the socket.
func (p *Prober) Probe(ctx context.Context, target model.Target) (*model.SSHTranscript, error) {
	addr := net.JoinHostPort(target.IP, fmt.Sprintf("%d", target.Port))
	if target.IP == "" && target.FQDN != "" {
		addr = net.JoinHostPort(target.FQDN, fmt.Sprintf("%d", target.Port))
	}

	probeCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	conn, err := p.dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = p.dialer.CloseConn(conn, p.gentle) }()

	_ = conn.SetDeadline(time.Now().Add(p.timeout))

	br := bufio.NewReader(conn)
	var banner string
	for i := 0; i < 16; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("ssh banner read: %w", err)
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, "SSH-") {
			banner = trimmed
			break
		}
	}
	if banner == "" {
		return nil, errors.New("ssh: server did not send SSH- banner")
	}

	tx := &model.SSHTranscript{
		Banner:        banner,
		SSH1Supported: strings.HasPrefix(banner, "SSH-1."),
	}
	if tx.SSH1Supported && !strings.HasPrefix(banner, "SSH-1.99-") {
		return tx, nil
	}

	// Send client identification + read server SSH_MSG_KEXINIT, then abort (or fetch pre-auth EXT_INFO).
	clientBanner := "SSH-2.0-qaudit_1.0"
	if _, err := io.WriteString(conn, clientBanner+"\r\n"); err != nil {
		tx.Errors = append(tx.Errors, err.Error())
		return tx, err
	}
	clientKexPayload := buildClientKexInitPayload()
	if _, err := conn.Write(frameClearSSHPacket(clientKexPayload)); err != nil {
		tx.Errors = append(tx.Errors, err.Error())
		return tx, err
	}

	var pktHdr [5]byte
	if _, err := io.ReadFull(br, pktHdr[:]); err != nil {
		tx.Errors = append(tx.Errors, err.Error())
		return tx, err
	}
	pktLen := binary.BigEndian.Uint32(pktHdr[0:4])
	padLen := pktHdr[4]
	if pktLen < 2 || pktLen > maxKexPacketSize {
		return tx, fmt.Errorf("ssh: invalid packet length %d", pktLen)
	}
	payloadLen := int(pktLen) - 1 - int(padLen)
	if payloadLen <= 0 {
		return tx, errors.New("ssh: invalid payload length")
	}

	body := make([]byte, int(pktLen)-1)
	if _, err := io.ReadFull(br, body); err != nil {
		tx.Errors = append(tx.Errors, err.Error())
		return tx, err
	}

	parsed, err := ParseKexInitPayload(body[:payloadLen])
	if err != nil {
		tx.Errors = append(tx.Errors, err.Error())
		return tx, err
	}
	parsed.Banner = tx.Banner
	parsed.SSH1Supported = tx.SSH1Supported
	parsed.NegotiatedKex = negotiateFirstMatch(clientKexAlgorithms, parsed.KexAlgorithms)
	parsed.NegotiatedHostKey = negotiateFirstMatch(clientHostKeyAlgorithms, parsed.HostKeyAlgorithms)

	// FR-DELTA-06: Attempt pre-auth RFC 8308 SSH_MSG_EXT_INFO strictly before SSH_MSG_SERVICE_REQUEST.
	negotiatePreAuthExtInfo(conn, br, clientBanner, tx.Banner, clientKexPayload, body[:payloadLen], parsed)
	return parsed, nil
}

// ProbeAudit runs Probe and returns an AuditResult with KEX posture, composite
// PQC host keys, obsolete OpenSSH PQ draft algorithms, and legacy SSHv1 status.
func (p *Prober) ProbeAudit(ctx context.Context, target model.Target) (*AuditResult, error) {
	tx, err := p.Probe(ctx, target)
	if tx == nil {
		return nil, err
	}
	return ClassifyAuditResult(tx), err
}

// ClassifyAuditResult derives Wave 1B posture and algorithm classifications from a parsed SSHTranscript.
func ClassifyAuditResult(tx *model.SSHTranscript) *AuditResult {
	if tx == nil {
		return &AuditResult{KEXPosture: KEXPostureClassicalOnly}
	}
	res := &AuditResult{
		Transcript:  tx,
		KEXPosture:  ClassifyKEXPosture(tx.KexAlgorithms),
		LegacySSHv1: tx.SSH1Supported,
	}
	for _, k := range tx.KexAlgorithms {
		if isObsoleteOpenSSHPQ(k) && !slices.Contains(res.ObsoleteOpenSSHAlgorithms, k) {
			res.ObsoleteOpenSSHAlgorithms = append(res.ObsoleteOpenSSHAlgorithms, k)
		}
	}
	for _, hk := range tx.HostKeyAlgorithms {
		if isCompositePQCHostKey(hk) && !slices.Contains(res.CompositePQCHostKeys, hk) {
			res.CompositePQCHostKeys = append(res.CompositePQCHostKeys, hk)
		}
		if isObsoleteOpenSSHPQ(hk) && !slices.Contains(res.ObsoleteOpenSSHAlgorithms, hk) {
			res.ObsoleteOpenSSHAlgorithms = append(res.ObsoleteOpenSSHAlgorithms, hk)
		}
	}
	res.HasObsoleteOpenSSHPQ = len(res.ObsoleteOpenSSHAlgorithms) > 0
	return res
}

// ClassifyKEXPosture classifies an SSH server's KEX algorithm list as PQStrict,
// HybridPermissive, or ClassicalOnly, ignoring SSH KEX pseudo-algorithms.
func ClassifyKEXPosture(kexAlgs []string) KEXPosture {
	var hasPQC, hasClassical bool
	for _, k := range kexAlgs {
		if isSSHMetaKexAlgorithm(k) || k == "" {
			continue
		}
		if isPQCKexAlgorithm(k) {
			hasPQC = true
		} else {
			hasClassical = true
		}
	}
	switch {
	case hasPQC && !hasClassical:
		return KEXPosturePQStrict
	case hasPQC && hasClassical:
		return KEXPostureHybridPermissive
	default:
		return KEXPostureClassicalOnly
	}
}

func isSSHMetaKexAlgorithm(k string) bool {
	switch k {
	case "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com", "ext-info-s", "ext-info-c":
		return true
	default:
		return false
	}
}

// negotiateFirstMatch implements RFC 4253 section 7.1 deterministic first-match
// negotiation, skipping SSH KEX pseudo-algorithms.
func negotiateFirstMatch(clientOffered, serverOffered []string) string {
	for _, c := range clientOffered {
		if c == "" || isSSHMetaKexAlgorithm(c) {
			continue
		}
		if slices.Contains(serverOffered, c) {
			return c
		}
	}
	return ""
}

func isPQCKexAlgorithm(k string) bool {
	switch k {
	case "mlkem768x25519-sha256",
		"mlkem768nistp256-sha256",
		"mlkem1024nistp384-sha384",
		"mlkem512-sha256",
		"sntrup761x25519-sha512",
		"sntrup761x25519-sha512@openssh.com",
		"mlkem768x25519-sha256@openssh.com",
		"mlkem768nistp256-sha256@openssh.com",
		"mlkem1024nistp384-sha384@openssh.com":
		return true
	default:
		return false
	}
}

func isCompositePQCHostKey(hk string) bool {
	switch hk {
	case "ssh-mldsa44-ed25519", "ssh-mldsa65-ed25519", "ssh-mldsa87-p384":
		return true
	default:
		return false
	}
}

func isObsoleteOpenSSHPQ(alg string) bool {
	if !strings.HasSuffix(alg, "@openssh.com") {
		return false
	}
	return strings.Contains(alg, "sntrup") || strings.Contains(alg, "mlkem") || strings.Contains(alg, "kyber")
}

// ParseKexInitPayload parses an unpadded SSH_MSG_KEXINIT payload (starting at msg type 20)
// and classifies PQC algorithms, vendor non-intersection risks, and Terrapin status.
func ParseKexInitPayload(payload []byte) (*model.SSHTranscript, error) {
	if len(payload) < 17 {
		return nil, errors.New("ssh: truncated KEXINIT")
	}
	if payload[0] != sshMsgKexInit {
		return nil, fmt.Errorf("ssh: expected SSH_MSG_KEXINIT (20), got %d", payload[0])
	}

	off := 17 // 1B type + 16B cookie
	readNameList := func() ([]string, error) {
		if off+4 > len(payload) {
			return nil, errors.New("ssh: truncated name-list length")
		}
		n := int(binary.BigEndian.Uint32(payload[off : off+4]))
		off += 4
		if n < 0 || off+n > len(payload) {
			return nil, errors.New("ssh: truncated name-list body")
		}
		raw := string(payload[off : off+n])
		off += n
		if raw == "" {
			return nil, nil
		}
		return strings.Split(raw, ","), nil
	}

	var err error
	tx := &model.SSHTranscript{}
	if tx.KexAlgorithms, err = readNameList(); err != nil {
		return nil, err
	}
	if tx.HostKeyAlgorithms, err = readNameList(); err != nil {
		return nil, err
	}
	if tx.EncryptionC2S, err = readNameList(); err != nil {
		return nil, err
	}
	if tx.EncryptionS2C, err = readNameList(); err != nil {
		return nil, err
	}
	if tx.MACC2S, err = readNameList(); err != nil {
		return nil, err
	}
	if tx.MACS2C, err = readNameList(); err != nil {
		return nil, err
	}
	if tx.CompressionC2S, err = readNameList(); err != nil {
		return nil, err
	}
	if tx.CompressionS2C, err = readNameList(); err != nil {
		return nil, err
	}
	_, _ = readNameList() // languages_c2s
	_, _ = readNameList() // languages_s2c

	classifySSHTranscript(tx)
	return tx, nil
}

func classifySSHTranscript(tx *model.SSHTranscript) {
	var hasMLKEM768, hasMLKEM1024NistP384 bool
	for _, k := range tx.KexAlgorithms {
		switch k {
		case "mlkem768x25519-sha256":
			hasMLKEM768 = true
			tx.PQCKex = append(tx.PQCKex, k)
		case "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
			"mlkem768nistp256-sha256", "mlkem512-sha256",
			"mlkem768x25519-sha256@openssh.com",
			"mlkem768nistp256-sha256@openssh.com",
			"mlkem1024nistp384-sha384@openssh.com":
			tx.PQCKex = append(tx.PQCKex, k)
		case "mlkem1024nistp384-sha384":
			hasMLKEM1024NistP384 = true
			tx.PQCKex = append(tx.PQCKex, k)
		case "kex-strict-s-v00@openssh.com":
			tx.StrictKexSupported = true
		case "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
			"diffie-hellman-group-exchange-sha1":
			tx.DeprecatedAlgorithms = append(tx.DeprecatedAlgorithms, k)
		}
	}
	if hasMLKEM1024NistP384 && !hasMLKEM768 {
		tx.VendorNonIntersection = true
		tx.NonIntersectionDetail = "offers mlkem1024nistp384-sha384 without mlkem768x25519-sha256 (OpenSSH default client fallback risk)"
	}

	for _, hk := range tx.HostKeyAlgorithms {
		if strings.Contains(hk, "mldsa") {
			tx.PQCHostKeys = append(tx.PQCHostKeys, hk)
		}
		if hk == "ssh-rsa" || hk == "ssh-dss" {
			tx.DeprecatedAlgorithms = append(tx.DeprecatedAlgorithms, hk)
		}
	}

	for _, enc := range append(append([]string(nil), tx.EncryptionC2S...), tx.EncryptionS2C...) {
		if enc == "3des-cbc" || enc == "arcfour" || enc == "arcfour128" || enc == "arcfour256" {
			if !slices.Contains(tx.DeprecatedAlgorithms, enc) {
				tx.DeprecatedAlgorithms = append(tx.DeprecatedAlgorithms, enc)
			}
		}
	}
	for _, mac := range append(append([]string(nil), tx.MACC2S...), tx.MACS2C...) {
		if mac == "hmac-md5" || mac == "hmac-md5-96" || mac == "hmac-sha1" || mac == "hmac-sha1-96" {
			if !slices.Contains(tx.DeprecatedAlgorithms, mac) {
				tx.DeprecatedAlgorithms = append(tx.DeprecatedAlgorithms, mac)
			}
		}
	}

	// Terrapin CVE-2023-48795 evaluation
	if tx.StrictKexSupported {
		tx.Terrapin = model.TerrapinMitigated
		return
	}
	hasChaCha := slices.Contains(tx.EncryptionC2S, "chacha20-poly1305@openssh.com") ||
		slices.Contains(tx.EncryptionS2C, "chacha20-poly1305@openssh.com")
	hasCBCEtM := (hasSuffixAny(tx.EncryptionC2S, "-cbc") && hasSuffixAny(tx.MACC2S, "-etm@openssh.com")) ||
		(hasSuffixAny(tx.EncryptionS2C, "-cbc") && hasSuffixAny(tx.MACS2C, "-etm@openssh.com"))
	if hasChaCha || hasCBCEtM {
		tx.Terrapin = model.TerrapinVulnerable
	} else {
		tx.Terrapin = model.TerrapinNotAffected
	}
}

func hasSuffixAny(items []string, suffix string) bool {
	for _, it := range items {
		if strings.HasSuffix(it, suffix) {
			return true
		}
	}
	return false
}

var (
	clientKexAlgorithms = []string{
		"mlkem768x25519-sha256",
		"sntrup761x25519-sha512",
		"sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group14-sha256",
		"diffie-hellman-group16-sha512",
		"diffie-hellman-group-exchange-sha256",
		"ext-info-c",
		"kex-strict-c-v00@openssh.com",
	}

	clientHostKeyAlgorithms = []string{
		"ssh-mldsa44-ed25519",
		"ssh-ed25519",
		"ecdsa-sha2-nistp256",
		"ecdsa-sha2-nistp384",
		"rsa-sha2-512",
		"rsa-sha2-256",
		"ssh-rsa",
	}
)

func buildClientKexInitPayload() []byte {
	var cookie [16]byte
	_, _ = rand.Read(cookie[:])

	var payload []byte
	payload = append(payload, sshMsgKexInit)
	payload = append(payload, cookie[:]...)

	writeList := func(s string) {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(s)))
		payload = append(payload, s...)
	}
	writeList(strings.Join(clientKexAlgorithms, ","))
	writeList(strings.Join(clientHostKeyAlgorithms, ","))
	writeList("chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com")
	writeList("chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com")
	writeList("hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com")
	writeList("hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com")
	writeList("none")
	writeList("none")
	writeList("")
	writeList("")
	payload = append(payload, 0x00)                     // first_kex_packet_follows = false
	payload = binary.BigEndian.AppendUint32(payload, 0) // reserved
	return payload
}

func buildClientKexInitPacket() []byte {
	return frameClearSSHPacket(buildClientKexInitPayload())
}
