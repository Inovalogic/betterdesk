// WS-only punch address fallback for the BetterDesk signal server.
//
// Author: Simon Zaicek
// Created: 2026-08-28

package signal

import (
	"log"
	"net"
	"strconv"
	"strings"

	"github.com/unitronix/betterdesk-server/crypto"
	"github.com/unitronix/betterdesk-server/peer"
)

// wsFallbackPunchPort keeps a synthesized socket_addr well-formed when a
// WS/TCP-registered peer has no usable port in its last known address. The
// value is never dialled successfully in WebSocket Mode — the initiator is
// steered to the relay by NatType SYMMETRIC — it only has to be non-zero.
const wsFallbackPunchPort = 21116

// targetPunchAddr returns the socket_addr advertised to an initiator inside
// PunchHoleResponse.
//
// RustDesk clients treat an EMPTY socket_addr as a hard failure: client.rs
// checks `ph.socket_addr.is_empty()` BEFORE anything else and then reads
// `ph.failure`, whose protobuf zero value is ID_NOT_EXIST. A response with no
// socket_addr therefore aborts the connection with "ID does not exist" — the
// client never reaches the relay fallback and never sends RequestRelay.
//
// Peers registered over WebSocket (and over plain TCP) have no UDPAddr, so the
// former `if target.UDPAddr != nil` guard emitted an empty socket_addr for every
// WS-only target. That made native WS-only operation impossible: signal, API and
// punch all succeeded, then the initiator bailed out with "ID does not exist".
//
// Fall back to the peer's last known IP:port. In force-relay / SYMMETRIC mode
// the client only needs the field to be present; the address itself is not used
// for a successful direct connection.
func targetPunchAddr(target *peer.Entry) []byte {
	if target == nil {
		return nil
	}
	if target.UDPAddr != nil {
		return crypto.EncodeAddr(target.UDPAddr)
	}
	if addr := parsePeerAddr(target.IP); addr != nil {
		return crypto.EncodeAddr(addr)
	}

	log.Printf("[signal] punch addr: peer %s (connType=%s) has no usable address %q — sending placeholder",
		target.ID, target.ConnType, target.IP)
	return crypto.EncodeAddr(&net.UDPAddr{IP: net.IPv4zero, Port: wsFallbackPunchPort})
}

// parsePeerAddr converts a stored peer address ("ip:port", "[v6]:port" or a bare
// "ip") into a UDPAddr. It returns nil when the value carries no parsable IP.
func parsePeerAddr(addr string) *net.UDPAddr {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		host, portStr = addr, ""
	}
	host = strings.Trim(host, "[]")

	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		port = wsFallbackPunchPort
	}
	return &net.UDPAddr{IP: ip, Port: port}
}
