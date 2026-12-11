package tlsraw

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/iobuf"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
)

var (
	ErrTruncatedRecord = errors.New("tlsraw: truncated TLS record")
	ErrLimitExceeded   = errors.New("tlsraw: read exceeded bounded limit")
)

// ServerResponse captures the parsed TLS records from a single handshake attempt.
type ServerResponse struct {
	RecordVersion          uint16
	HandshakeVersion       uint16
	NegotiatedVersion      uint16
	CipherSuite            uint16
	CompressionMethod      uint8
	ServerRandom           [32]byte
	IsHelloRetryRequest    bool
	KeyShareGroup          uint16
	KeyShareLen            int
	KeyShareBytes          []byte
	Extensions             []uint16
	ExtensionData          map[uint16][]byte
	ALPN                   string
	SecureRenegotiation    bool
	ExtendedMasterSecret   bool
	EncryptThenMAC         bool
	SessionTicketReceived  bool
	SessionTicketSupported bool
	OCSPStapled            bool
	OCSPStatus             string
	EarlyDataAccepted      bool
	EarlyDataMaxSize       uint32
	CompressCertAlgs       []uint16
	MTCSupported           bool
	FFDHEBits              int
	Certificates           []model.CertInfo
	RawCertChain           [][]byte
	SCTCount               int
	CertRequestReceived    bool
	CertRequestAudit       *CertificateRequestAudit
	AlertReceived          bool
	AlertLevel             uint8
	AlertDesc              uint8
	TCPCloseMode           string
	ServerHelloHash        string
	RawServerHello         []byte
}

// ReadServerHandshake reads TLS records up to ServerHelloDone / Certificate / Alert
// within bounded size and deadline, never hanging on tarpit servers.
func ReadServerHandshake(conn net.Conn, deadline time.Time) (*ServerResponse, error) {
	if !deadline.IsZero() {
		_ = conn.SetReadDeadline(deadline)
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	}

	resp := &ServerResponse{}

	slab := iobuf.DefaultSlabs.Get16K()
	defer slab.Release(false)

	hsBuf := slab.Buf[:0]
	inSlab := true
	totalRead := 0
	const maxTotalHandshakeBytes = MaxCertChainBytes + 32768

	for totalRead < maxTotalHandshakeBytes {
		var recHdr [5]byte
		if _, err := io.ReadFull(conn, recHdr[:]); err != nil {
			if resp.CipherSuite != 0 || resp.AlertReceived {
				if errors.Is(err, io.EOF) {
					resp.TCPCloseMode = "FIN"
				} else {
					resp.TCPCloseMode = "RST_OR_TIMEOUT"
				}
				return resp, nil
			}
			if len(hsBuf) > 0 {
				return resp, ErrTruncatedRecord
			}
			return resp, err
		}

		recType := recHdr[0]
		recVer := binary.BigEndian.Uint16(recHdr[1:3])
		recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
		if recLen <= 0 || recLen > MaxRecordPayload {
			return resp, fmt.Errorf("tlsraw: invalid record length %d", recLen)
		}
		totalRead += 5 + recLen
		if totalRead > maxTotalHandshakeBytes {
			return resp, ErrLimitExceeded
		}

		var payload []byte
		if recLen <= cap(hsBuf)-len(hsBuf) {
			oldLen := len(hsBuf)
			payload = hsBuf[oldLen : oldLen+recLen]
		} else if inSlab && len(hsBuf)+recLen <= cap(slab.Buf) {
			n := copy(slab.Buf, hsBuf)
			hsBuf = slab.Buf[:n]
			payload = hsBuf[n : n+recLen]
		} else {
			payload = make([]byte, recLen)
		}
		if _, err := io.ReadFull(conn, payload); err != nil {
			return resp, err
		}
		if resp.RecordVersion == 0 {
			resp.RecordVersion = recVer
		}

		switch recType {
		case RecordAlert:
			if len(payload) >= 2 {
				resp.AlertReceived = true
				resp.AlertLevel = payload[0]
				resp.AlertDesc = payload[1]
				return resp, nil
			}
		case RecordChangeCipherSpec:
			// TLS 1.3 middlebox compatibility CCS; continue reading.
			continue
		case RecordApplicationData:
			// In TLS 1.3, EncryptedExtensions + Certificate follow ServerHello encrypted.
			// Stop immediately after ServerHello was observed.
			if resp.NegotiatedVersion >= VersionTLS13 {
				return resp, nil
			}
			return resp, nil
		case RecordHandshake:
			if len(hsBuf)+recLen <= cap(hsBuf) && &payload[0] == &hsBuf[:cap(hsBuf)][len(hsBuf)] {
				hsBuf = hsBuf[:len(hsBuf)+recLen]
			} else {
				hsBuf = append(hsBuf, payload...)
				inSlab = false
			}
			done, err := drainHandshakeMessages(&hsBuf, resp)
			if err != nil {
				return resp, err
			}
			if done {
				return resp, nil
			}
			if len(hsBuf) == 0 && inSlab {
				hsBuf = slab.Buf[:0]
			}
		default:
			return resp, fmt.Errorf("tlsraw: unexpected record type %d", recType)
		}
	}

	return resp, ErrLimitExceeded
}

func drainHandshakeMessages(buf *[]byte, resp *ServerResponse) (bool, error) {
	for len(*buf) >= 4 {
		hsType := (*buf)[0]
		hsLen := int((*buf)[1])<<16 | int((*buf)[2])<<8 | int((*buf)[3])
		if hsLen < 0 || hsLen > MaxCertChainBytes {
			return true, ErrLimitExceeded
		}
		if len(*buf) < 4+hsLen {
			return false, nil
		}

		msg := (*buf)[4 : 4+hsLen]
		*buf = (*buf)[4+hsLen:]

		switch hsType {
		case HandshakeServerHello:
			if err := ParseServerHelloBody(msg, resp); err != nil {
				return true, err
			}
			// For TLS 1.3 (unless HRR), subsequent records are encrypted; stop on ServerHello.
			if resp.NegotiatedVersion >= VersionTLS13 && !resp.IsHelloRetryRequest {
				return true, nil
			}
			if resp.IsHelloRetryRequest {
				return true, nil
			}
		case HandshakeServerKeyExchange:
			parseServerKeyExchange(msg, resp)
		case HandshakeCertificate:
			parseCertificateMessage(msg, resp)
		case HandshakeCertificateStatus:
			parseCertificateStatus(msg, resp)
		case HandshakeCertificateRequest:
			var aud CertificateRequestAudit
			var err error
			if resp.NegotiatedVersion >= VersionTLS13 {
				aud, err = ParseCertificateRequest(msg)
			} else {
				aud, err = ParseTLS12CertificateRequest(msg)
			}
			if err == nil {
				resp.CertRequestReceived = true
				resp.CertRequestAudit = &aud
			}
		case HandshakeServerHelloDone:
			return true, nil
		}
	}
	return false, nil
}

// ParseServerHelloBody parses a TLS ServerHello handshake payload (excluding 4-byte header).
// Exported for fuzzing and unit tests.
func ParseServerHelloBody(body []byte, resp *ServerResponse) error {
	if len(body) < 38 {
		return ErrTruncatedRecord
	}

	resp.HandshakeVersion = binary.BigEndian.Uint16(body[0:2])
	resp.NegotiatedVersion = resp.HandshakeVersion
	copy(resp.ServerRandom[:], body[2:34])
	if bytes.Equal(resp.ServerRandom[:], HelloRetryRequestRandom[:]) {
		resp.IsHelloRetryRequest = true
	}

	off := 34
	sidLen := int(body[off])
	off++
	if off+sidLen+3 > len(body) {
		return ErrTruncatedRecord
	}
	off += sidLen

	resp.CipherSuite = binary.BigEndian.Uint16(body[off : off+2])
	resp.CompressionMethod = body[off+2]
	off += 3

	if off == len(body) {
		return nil
	}
	if off+2 > len(body) {
		return ErrTruncatedRecord
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extTotalLen > len(body) {
		return ErrTruncatedRecord
	}

	extEnd := off + extTotalLen
	if off+4 <= extEnd && resp.ExtensionData == nil {
		resp.ExtensionData = make(map[uint16][]byte, 8)
	}
	for off+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[off : off+2])
		extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+extLen > extEnd {
			return ErrTruncatedRecord
		}
		extData := body[off : off+extLen]
		off += extLen

		resp.Extensions = append(resp.Extensions, extType)
		resp.ExtensionData[extType] = append([]byte(nil), extData...)

		switch extType {
		case ExtSupportedVersions:
			if len(extData) >= 2 {
				resp.NegotiatedVersion = binary.BigEndian.Uint16(extData[:2])
			}
		case ExtKeyShare:
			if len(extData) >= 2 {
				resp.KeyShareGroup = binary.BigEndian.Uint16(extData[:2])
				if len(extData) >= 4 {
					ksLen := int(binary.BigEndian.Uint16(extData[2:4]))
					resp.KeyShareLen = ksLen
				}
			}
		case ExtALPN:
			if len(extData) >= 3 {
				pLen := int(extData[2])
				if 3+pLen <= len(extData) {
					resp.ALPN = string(extData[3 : 3+pLen])
				}
			}
		case ExtRenegotiationInfo:
			resp.SecureRenegotiation = true
		case ExtExtendedMasterSecret:
			resp.ExtendedMasterSecret = true
		case ExtEncryptThenMAC:
			resp.EncryptThenMAC = true
		case ExtSessionTicket:
			resp.SessionTicketSupported = true
		case ExtStatusRequest:
			resp.OCSPStapled = true
		case ExtEarlyData:
			resp.EarlyDataAccepted = true
			if len(extData) >= 4 {
				resp.EarlyDataMaxSize = binary.BigEndian.Uint32(extData[:4])
			}
		case ExtCompressCertificate:
			if len(extData) >= 3 {
				listLen := int(extData[0])
				for i := 1; i+1 < len(extData) && i < 1+listLen; i += 2 {
					resp.CompressCertAlgs = append(resp.CompressCertAlgs, binary.BigEndian.Uint16(extData[i:i+2]))
				}
			}
		case ExtMTCTrustAnchors:
			resp.MTCSupported = true
		case ExtSCT:
			resp.SCTCount += countSCTs(extData)
		}
	}
	return nil
}

func parseServerKeyExchange(msg []byte, resp *ServerResponse) {
	// Classic ServerDHParams: opaque dh_p<1..2^16-1>; opaque dh_g<1..2^16-1>; opaque dh_Ys<1..2^16-1>
	// Note: heuristic check only for DHE suites to detect <2048-bit Logjam primes.
	if len(msg) < 6 {
		return
	}
	meta := LookupCipherSuite(resp.CipherSuite)
	if !strings.Contains(meta.Name, "_DHE_") {
		return
	}
	pLen := int(binary.BigEndian.Uint16(msg[0:2]))
	if pLen > 0 && 2+pLen <= len(msg) {
		p := new(big.Int).SetBytes(msg[2 : 2+pLen])
		resp.FFDHEBits = p.BitLen()
	}
}

func parseCertificateMessage(msg []byte, resp *ServerResponse) {
	if len(msg) < 3 {
		return
	}
	listLen := int(msg[0])<<16 | int(msg[1])<<8 | int(msg[2])
	off := 3
	if off+listLen > len(msg) {
		listLen = len(msg) - off
	}
	end := off + listLen
	idx := 0
	for off+3 <= end {
		certLen := int(msg[off])<<16 | int(msg[off+1])<<8 | int(msg[off+2])
		off += 3
		if certLen <= 0 || off+certLen > end {
			break
		}
		raw := msg[off : off+certLen]
		off += certLen
		resp.RawCertChain = append(resp.RawCertChain, append([]byte(nil), raw...))
		if info, ok := ParseX509Info(raw, idx); ok {
			resp.Certificates = append(resp.Certificates, info)
			resp.SCTCount += info.SCTCount
		}
		idx++
	}
}

func parseCertificateStatus(msg []byte, resp *ServerResponse) {
	if len(msg) < 4 || msg[0] != 1 {
		return
	}
	resp.OCSPStapled = true
	resp.OCSPStatus = "stapled"
}

func countSCTs(extData []byte) int {
	if len(extData) < 2 {
		return 0
	}
	total := int(binary.BigEndian.Uint16(extData[0:2]))
	off := 2
	end := min(len(extData), 2+total)
	count := 0
	for off+2 <= end {
		itemLen := int(binary.BigEndian.Uint16(extData[off : off+2]))
		off += 2
		if itemLen <= 0 || off+itemLen > end {
			break
		}
		count++
		off += itemLen
	}
	return count
}

// ParseX509Info extracts model.CertInfo from DER bytes without failing on minor quirks.
func ParseX509Info(der []byte, index int) (model.CertInfo, bool) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return model.CertInfo{}, false
	}
	sum := sha256.Sum256(der)
	spkiSum := sha256.Sum256(c.RawSubjectPublicKeyInfo)

	keyAlg, keyBits, curve := describePublicKey(c)
	sans := make([]string, 0, len(c.DNSNames)+len(c.IPAddresses))
	sans = append(sans, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		sans = append(sans, ip.String())
	}

	// Count embedded SCT extension (OID 1.3.6.1.4.1.11129.2.4.2) if present.
	sctCount := 0
	for _, ext := range c.Extensions {
		if ext.Id.String() == "1.3.6.1.4.1.11129.2.4.2" && len(ext.Value) > 4 {
			// ASN.1 OCTET STRING wrapping SignedCertificateTimestampList
			val := ext.Value
			if val[0] == 0x04 {
				// Skip tag + length
				if val[1]&0x80 == 0 && len(val) > 2 {
					sctCount += countSCTs(val[2:])
				} else if val[1] == 0x81 && len(val) > 3 {
					sctCount += countSCTs(val[3:])
				} else if val[1] == 0x82 && len(val) > 4 {
					sctCount += countSCTs(val[4:])
				}
			}
		}
	}

	var pkiScope string
	if isSVID, _ := pki.IsSPIFFESVID(c); isSVID {
		pkiScope = pki.PKIScopeSPIFFESVID
	}

	csipInfo, _ := pki.ParseCSIPAUSCert(c)

	return model.CertInfo{
		Index:                index,
		SHA256:               hex.EncodeToString(sum[:]),
		SPKISHA256:           hex.EncodeToString(spkiSum[:]),
		Subject:              c.Subject.String(),
		Issuer:               c.Issuer.String(),
		SerialNumber:         c.SerialNumber.String(),
		NotBefore:            c.NotBefore.UTC(),
		NotAfter:             c.NotAfter.UTC(),
		ValidityDays:         c.NotAfter.Sub(c.NotBefore).Hours() / 24.0,
		KeyAlgorithm:         keyAlg,
		KeyBits:              keyBits,
		Curve:                curve,
		SignatureAlgorithm:   c.SignatureAlgorithm.String(),
		IsCA:                 c.IsCA,
		IsSelfSigned:         bytes.Equal(c.RawSubject, c.RawIssuer),
		SANs:                 sans,
		SCTCount:             sctCount,
		PKIScope:             pkiScope,
		HardwareModuleType:   csipInfo.HardwareModuleType,
		HardwareModuleSerial: csipInfo.HardwareModuleSerial,
		IndefiniteValidity:   csipInfo.IndefiniteValidity,
		LFDI:                 csipInfo.LFDI,
		SFDI:                 csipInfo.SFDI,
		RawDER:               append([]byte(nil), der...),
	}, true
}

func describePublicKey(c *x509.Certificate) (alg string, bits int, curve string) {
	switch c.PublicKeyAlgorithm {
	case x509.RSA:
		alg = "RSA"
		if pub, ok := c.PublicKey.(interface{ Size() int }); ok {
			bits = pub.Size() * 8
		}
	case x509.ECDSA:
		alg = "ECDSA"
		if pub, ok := c.PublicKey.(interface {
			ECDH() (*ecdh.PublicKey, error)
		}); ok {
			if epk, err := pub.ECDH(); err == nil {
				switch epk.Curve() {
				case ecdh.P256():
					bits = 256
					curve = "P-256"
				case ecdh.P384():
					bits = 384
					curve = "P-384"
				case ecdh.P521():
					bits = 521
					curve = "P-521"
				}
			}
		}
	case x509.Ed25519:
		alg = "Ed25519"
		bits = 256
		curve = "Ed25519"
	default:
		alg = c.PublicKeyAlgorithm.String()
	}
	return alg, bits, curve
}

// ValidateX25519SharedSecret enforces RFC 9846 / RFC 7748 all-zero shared secret rejection.
// Returns true if the shared secret is valid (non-zero), false if all-zero (illegal_parameter).
func ValidateX25519SharedSecret(shared []byte) bool {
	if len(shared) != 32 {
		return false
	}
	var acc byte
	for _, b := range shared {
		acc |= b
	}
	return acc != 0
}
