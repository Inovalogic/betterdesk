// Server-side connection audit for the BetterDesk signal server.
//
// Author: Simon Zaicek
// Created: 2026-10-08

package signal

import (
	"log"
	"net"

	"github.com/unitronix/betterdesk-server/audit"
	"github.com/unitronix/betterdesk-server/db"
	pb "github.com/unitronix/betterdesk-server/proto"
)

const (
	connAuditPunchHole    = "punch_hole"
	connAuditRelayRequest = "relay_request"
)

// recordConnection stores an authorized PunchHole/RequestRelay in
// audit_connections (the table behind GET /api/audit/conn) and in the audit
// event log. Stock RustDesk clients never POST /api/audit/conn, so the signal
// server is the only place that sees every connection attempt.
//
// host_id is the controlled peer, peer_id the initiator. A single connection
// usually produces a punch_hole row followed by a relay_request row; the
// relay_request row carries the relay session UUID.
func (s *Server) recordConnection(action, initiatorID string, raddr *net.UDPAddr, targetID, sessionID string, connType pb.ConnType) {
	if targetID == "" {
		return
	}
	ip := ""
	if raddr != nil && raddr.IP != nil {
		ip = raddr.IP.String()
	}

	if s.db != nil {
		rec := &db.AuditConnection{
			HostID:    targetID,
			PeerID:    initiatorID,
			Action:    action,
			ConnType:  int(connType),
			SessionID: sessionID,
			IP:        ip,
		}
		if err := s.db.InsertAuditConnection(rec); err != nil {
			log.Printf("[signal] connection audit insert failed (%s %s->%s): %v", action, initiatorID, targetID, err)
		}
	}

	if s.auditLog != nil {
		details := map[string]string{
			"action":       action,
			"initiator_id": initiatorID,
			"conn_type":    connType.String(),
		}
		if sessionID != "" {
			details["session_id"] = sessionID
		}
		s.auditLog.Log(audit.ActionConnectionRequested, ip, targetID, details)
	}
}
