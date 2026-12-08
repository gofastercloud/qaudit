package appframing

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

// ControlPlaneProtocol identifies specialized encrypted control-plane protocols.
type ControlPlaneProtocol string

const (
	ProtoNTSKE     ControlPlaneProtocol = "nts-ke"     // TCP 4460, ALPN ntske/1 (RFC 8915)
	ProtoRadSec    ControlPlaneProtocol = "radsec"     // TCP/UDP 2083 (RFC 9765)
	ProtoSNMPTLSTM ControlPlaneProtocol = "snmp-tlstm" // TCP/UDP 10161-10162 (RFC 6353 / 9456)
	ProtoDoQ       ControlPlaneProtocol = "doq"        // UDP 853, ALPN doq (RFC 9250)
	ProtoSMBQUIC   ControlPlaneProtocol = "smb-quic"   // UDP 443, ALPN smb
	ProtoOracleTCPS ControlPlaneProtocol = "oracle-tcps" // TCP 2484
)

// MandatoryALPN returns the required ALPN token for proto (if any).
func MandatoryALPN(proto ControlPlaneProtocol) string {
	switch proto {
	case ProtoNTSKE:
		return "ntske/1"
	case ProtoDoQ:
		return "doq"
	case ProtoSMBQUIC:
		return "smb"
	default:
		return ""
	}
}

var errStopAfterCapture = errors.New("appframing: stop after TLS handshake metadata capture")

// ProbeControlPlaneTLS probes NTS-KE, RadSec, SNMP TLSTM, or Oracle TCPS without
// transmitting any application-layer payload or credentials.
func ProbeControlPlaneTLS(ctx context.Context, dialer transport.Dialer, addr, sni string, proto ControlPlaneProtocol, timeout time.Duration) (*model.TLSTranscript, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := dialer.DialContext(pCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dialer.CloseConn(conn, false) }()

	alpn := MandatoryALPN(proto)
	var nextProtos []string
	if alpn != "" {
		nextProtos = []string{alpn}
	}

	var captured [][]byte
	cfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS13,
		NextProtos:         nextProtos,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			captured = rawCerts
			return errStopAfterCapture
		},
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))
	tc := tls.Client(conn, cfg)
	hsErr := tc.HandshakeContext(pCtx)
	st := tc.ConnectionState()

	tx := &model.TLSTranscript{
		NegotiatedVersion:  tlsraw.VersionName(st.Version),
		NegotiatedCipherID: st.CipherSuite,
		NegotiatedCipher:   tlsraw.LookupCipherSuite(st.CipherSuite).Name,
		ALPN:               st.NegotiatedProtocol,
		OCSPStapling:       len(st.OCSPResponse) > 0,
	}
	for i, raw := range captured {
		if info, ok := tlsraw.ParseX509Info(raw, i); ok {
			tx.Certificates = append(tx.Certificates, info)
		}
	}
	if hsErr != nil && !errors.Is(hsErr, errStopAfterCapture) && len(tx.Certificates) == 0 {
		tx.Errors = append(tx.Errors, hsErr.Error())
		return tx, hsErr
	}
	return tx, nil
}
