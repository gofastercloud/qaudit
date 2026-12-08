package appframing

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"time"
)

const (
	openVPNHardResetClientV2 uint8 = 0x07
	openVPNHardResetServerV2 uint8 = 0x08
)

// OpenVPNProbeResult captures OpenVPN control-channel exposure and tls-auth/tls-crypt status.
type OpenVPNProbeResult struct {
	Responded               bool
	ControlChannelProtected bool // true if silent drop (tls-auth/tls-crypt active)
	FindingCode             string
	ServerSessionID         [8]byte
}

// BuildOpenVPNHardResetClientV2 builds a non-authenticating P_CONTROL_HARD_RESET_CLIENT_V2
// packet with opcode 0x07 (key_id=0) and packet_id=0 for OpenVPN 2.7.6+ compatibility.
func BuildOpenVPNHardResetClientV2(sessionID [8]byte) []byte {
	// 1B opcode+key_id (0x07 << 3 = 0x38) + 8B session_id + 1B ack_len(0) + 4B packet_id(0)
	pkt := make([]byte, 14)
	pkt[0] = openVPNHardResetClientV2 << 3
	copy(pkt[1:9], sessionID[:])
	pkt[9] = 0x00
	binary.BigEndian.PutUint32(pkt[10:14], 0)
	return pkt
}

// ParseOpenVPNControlPacket parses an OpenVPN control-channel response packet.
// Exported for FuzzOpenVPNControlChannel.
func ParseOpenVPNControlPacket(pkt []byte) (opcode uint8, sessionID [8]byte, err error) {
	if len(pkt) < 14 {
		return 0, sessionID, errors.New("openvpn: truncated control packet")
	}
	opcode = pkt[0] >> 3
	copy(sessionID[:], pkt[1:9])
	return opcode, sessionID, nil
}

// ProbeOpenVPNUDP transmits a single P_CONTROL_HARD_RESET_CLIENT_V2 probe on UDP 1194.
func ProbeOpenVPNUDP(pc net.PacketConn, raddr net.Addr, timeout time.Duration) (*OpenVPNProbeResult, error) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	var sid [8]byte
	_, _ = rand.Read(sid[:])
	req := BuildOpenVPNHardResetClientV2(sid)

	_ = pc.SetDeadline(time.Now().Add(timeout))
	if _, err := pc.WriteTo(req, raddr); err != nil {
		return nil, err
	}

	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		// Silent drop indicates tls-auth / tls-crypt / tls-crypt-v2 HMAC/AEAD protection is active.
		return &OpenVPNProbeResult{
			Responded:               false,
			ControlChannelProtected: true,
		}, nil
	}

	op, rsid, perr := ParseOpenVPNControlPacket(buf[:n])
	if perr != nil {
		return &OpenVPNProbeResult{Responded: false, ControlChannelProtected: true}, nil
	}
	if op == openVPNHardResetServerV2 {
		return &OpenVPNProbeResult{
			Responded:               true,
			ControlChannelProtected: false,
			FindingCode:             "OPENVPN_CONTROL_CHANNEL_UNPROTECTED",
			ServerSessionID:         rsid,
		}, nil
	}
	return &OpenVPNProbeResult{Responded: true, ServerSessionID: rsid}, nil
}
