package engine

import (
	"testing"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
)

func TestClassifyService(t *testing.T) {
	cases := []struct {
		name        string
		target      model.Target
		tx          *model.ProtocolTranscript
		fp          *model.FingerprintResult
		wantRole    model.ServiceRole
		wantProduct string
	}{
		{
			name:   "ssh_openssh",
			target: model.Target{IP: "192.0.2.10", Port: 22, Transport: model.TransportSSH},
			tx: &model.ProtocolTranscript{
				SSH: &model.SSHTranscript{Banner: "SSH-2.0-OpenSSH_9.9"},
			},
			wantRole:    model.ServiceRoleSSH,
			wantProduct: "OpenSSH",
		},
		{
			name:   "ssh_cisco",
			target: model.Target{IP: "192.0.2.11", Port: 22, Transport: model.TransportSSH},
			tx: &model.ProtocolTranscript{
				SSH: &model.SSHTranscript{Banner: "SSH-2.0-Cisco-1.25"},
			},
			wantRole:    model.ServiceRoleSSH,
			wantProduct: "Cisco SSH",
		},
		{
			name:   "vpn_ikev2_cisco",
			target: model.Target{IP: "192.0.2.20", Port: 500, Transport: model.TransportIKEv2},
			tx: &model.ProtocolTranscript{
				IKEv2: &model.IKEv2Transcript{VendorIDs: []string{"Cisco Unity"}},
			},
			wantRole:    model.ServiceRoleVPNIKEv2,
			wantProduct: "Cisco",
		},
		{
			name:   "vpn_ikev2_strongswan",
			target: model.Target{IP: "192.0.2.21", Port: 4500, Transport: model.TransportIKEv2},
			tx: &model.ProtocolTranscript{
				IKEv2: &model.IKEv2Transcript{VendorIDs: []string{"strongSwan 5.9"}},
			},
			wantRole:    model.ServiceRoleVPNIKEv2,
			wantProduct: "strongSwan",
		},
		{
			name:   "database_starttls_postgres",
			target: model.Target{IP: "192.0.2.30", Port: 5432, Transport: model.TransportTLS, StartTLS: "postgres"},
			tx: &model.ProtocolTranscript{
				TLS: &model.TLSTranscript{
					StartTLSProtocol: "postgres",
					Certificates:     []model.CertInfo{{IsSelfSigned: true}},
				},
			},
			wantRole:    model.ServiceRoleDatabase,
			wantProduct: "PostgreSQL",
		},
		{
			name:   "database_port_mysql",
			target: model.Target{IP: "192.0.2.31", Port: 3306, Transport: model.TransportTLS},
			tx: &model.ProtocolTranscript{
				TLS: &model.TLSTranscript{},
			},
			wantRole:    model.ServiceRoleDatabase,
			wantProduct: "MySQL",
		},
		{
			name:   "database_discovered_hint_mongodb",
			target: model.Target{IP: "192.0.2.32", Port: 27017, Transport: model.TransportTLS, Tags: map[string]string{"discovered_hint": "mongodb"}},
			tx:     &model.ProtocolTranscript{},
			wantRole:    model.ServiceRoleDatabase,
			wantProduct: "MongoDB",
		},
		{
			name:   "mail_starttls_smtp",
			target: model.Target{IP: "192.0.2.40", Port: 587, Transport: model.TransportTLS, StartTLS: "smtp"},
			tx: &model.ProtocolTranscript{
				TLS: &model.TLSTranscript{StartTLSProtocol: "smtp"},
			},
			wantRole:    model.ServiceRoleMail,
			wantProduct: "SMTP",
		},
		{
			name:   "mail_implicit_imaps",
			target: model.Target{IP: "192.0.2.41", Port: 993, Transport: model.TransportTLS},
			tx: &model.ProtocolTranscript{
				TLS: &model.TLSTranscript{Certificates: []model.CertInfo{{PKIScope: string(pki.ScopePrivatePKI)}}},
			},
			wantRole:    model.ServiceRoleMail,
			wantProduct: "IMAPS",
		},
		{
			name:   "vpn_ssl_cisco_anyconnect_header",
			target: model.Target{IP: "192.0.2.50", Port: 443, Transport: model.TransportTLS},
			tx: &model.ProtocolTranscript{
				TLS: &model.TLSTranscript{
					ALPN:         "http/1.1",
					EdgeHeaders:  []string{"Location: /+CSCOE+/logon.html", "X-Aggregate-Auth: 1"},
					Certificates: []model.CertInfo{{PKIScope: string(pki.ScopeWebPKI)}},
				},
			},
			wantRole:    model.ServiceRoleVPNSSL,
			wantProduct: "Cisco AnyConnect",
		},
		{
			name:   "vpn_ssl_fortigate_header",
			target: model.Target{IP: "192.0.2.51", Port: 8443, Transport: model.TransportTLS},
			tx: &model.ProtocolTranscript{
				TLS: &model.TLSTranscript{
					EdgeHeaders: []string{"Set-Cookie: SVPNCOOKIE=null; path=/remote/login"},
				},
			},
			wantRole:    model.ServiceRoleVPNSSL,
			wantProduct: "FortiGate SSL-VPN",
		},
		{
			name:   "vpn_ssl_globalprotect_hint",
			target: model.Target{IP: "192.0.2.52", Port: 443, Transport: model.TransportTLS, Tags: map[string]string{"discovered_hint": "GlobalProtect"}},
			tx:     &model.ProtocolTranscript{TLS: &model.TLSTranscript{}},
			wantRole:    model.ServiceRoleVPNSSL,
			wantProduct: "Palo Alto GlobalProtect",
		},
		{
			name:   "vpn_ssl_ivanti_attribution",
			target: model.Target{IP: "192.0.2.53", Port: 443, Transport: model.TransportTLS},
			tx:     &model.ProtocolTranscript{TLS: &model.TLSTranscript{}},
			fp: &model.FingerprintResult{
				Attribution: &model.LibraryAttribution{Product: "Ivanti Connect Secure", Confidence: 0.9},
			},
			wantRole:    model.ServiceRoleVPNSSL,
			wantProduct: "Ivanti / Pulse Connect Secure",
		},
		{
			name:   "vpn_ssl_dtls_443",
			target: model.Target{IP: "192.0.2.54", Port: 443, Transport: model.TransportDTLS},
			tx: &model.ProtocolTranscript{
				DTLS: &model.DTLSTranscript{NegotiatedVersion: "DTLS 1.2", CookieExchange: true},
			},
			wantRole: model.ServiceRoleVPNSSL,
		},
		{
			name:   "internal_tls_private_pki",
			target: model.Target{IP: "192.0.2.60", Port: 443, Transport: model.TransportTLS},
			tx: &model.ProtocolTranscript{
				TLS: &model.TLSTranscript{
					ALPN:         "h2",
					Certificates: []model.CertInfo{{PKIScope: string(pki.ScopePrivatePKI)}},
				},
			},
			wantRole: model.ServiceRoleInternalTLS,
		},
		{
			name:   "internal_tls_spiffe_svid",
			target: model.Target{IP: "192.0.2.61", Port: 8443, Transport: model.TransportTLS},
			tx: &model.ProtocolTranscript{
				TLS: &model.TLSTranscript{
					Certificates: []model.CertInfo{{PKIScope: pki.PKIScopeSPIFFESVID}},
				},
			},
			wantRole:    model.ServiceRoleInternalTLS,
			wantProduct: "SPIFFE SVID",
		},
		{
			name:   "internal_tls_self_signed",
			target: model.Target{IP: "192.0.2.62", Port: 9443, Transport: model.TransportTLS},
			tx: &model.ProtocolTranscript{
				TLS: &model.TLSTranscript{
					Certificates: []model.CertInfo{{IsSelfSigned: true}},
				},
			},
			wantRole: model.ServiceRoleInternalTLS,
		},
		{
			name:   "web_public_tls_alpn_webpki",
			target: model.Target{FQDN: "example.com", IP: "192.0.2.70", Port: 443, Transport: model.TransportTLS},
			tx: &model.ProtocolTranscript{
				TLS: &model.TLSTranscript{
					ALPN:         "h2",
					Certificates: []model.CertInfo{{PKIScope: string(pki.ScopeWebPKI)}},
				},
			},
			fp: &model.FingerprintResult{
				Attribution: &model.LibraryAttribution{Product: "nginx / OpenSSL 3.5", Confidence: 0.9},
			},
			wantRole:    model.ServiceRoleWebPublic,
			wantProduct: "nginx / OpenSSL 3.5",
		},
		{
			name:   "web_public_quic_h3",
			target: model.Target{FQDN: "quic.example.com", IP: "192.0.2.71", Port: 443, Transport: model.TransportQUIC},
			tx: &model.ProtocolTranscript{
				QUIC: &model.QUICTranscript{
					ALPN:         "h3",
					Certificates: []model.CertInfo{{PKIScope: string(pki.ScopeWebPKI)}},
				},
			},
			wantRole: model.ServiceRoleWebPublic,
		},
		{
			name:     "unknown_fallback",
			target:   model.Target{IP: "192.0.2.99", Port: 12345, Transport: model.TransportTLS},
			tx:       nil,
			fp:       nil,
			wantRole: model.ServiceRoleUnknown,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyService(tc.target, tc.tx, tc.fp)
			if got == nil {
				t.Fatalf("ClassifyService returned nil")
			}
			if got.Role != tc.wantRole {
				t.Errorf("Role = %q, want %q (signals=%v)", got.Role, tc.wantRole, got.Signals)
			}
			if tc.wantProduct != "" && got.Product != tc.wantProduct {
				t.Errorf("Product = %q, want %q", got.Product, tc.wantProduct)
			}
			if got.Confidence <= 0 || got.Confidence > 1 {
				t.Errorf("Confidence = %v, want in (0, 1]", got.Confidence)
			}
			if len(got.Signals) == 0 {
				t.Errorf("Signals is empty, want at least one observed evidence signal")
			}
		})
	}
}
