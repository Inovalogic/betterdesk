// Checks for events and telemetry that devices send without an account.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package api

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"strings"

	"github.com/unitronix/betterdesk-server/db"
)

// reportedByDevice reports whether the UUID sent with a report is the one the
// device registered with. The peers table stores it as hex, RustDesk clients
// send it as base64.
func reportedByDevice(p *db.Peer, uuid string) bool {
	if p == nil || p.UUID == "" || uuid == "" {
		return false
	}
	if strings.EqualFold(p.UUID, uuid) {
		return true
	}
	raw, err := base64.StdEncoding.DecodeString(uuid)
	return err == nil && strings.EqualFold(p.UUID, hex.EncodeToString(raw))
}

// acceptAuditReport answers the request itself when the report is refused.
func (s *Server) acceptAuditReport(w http.ResponseWriter, r *http.Request, body map[string]any) bool {
	if !s.auditLimiter.Allow(s.remoteIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many requests"})
		return false
	}
	hostID := coerceStr(body["host_id"])
	if hostID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_id is required"})
		return false
	}
	p, err := s.db.GetPeer(hostID)
	if err != nil {
		writeInternalError(w, err, "GetPeer (audit)")
		return false
	}
	if p == nil || p.Banned || p.SoftDeleted || !reportedByDevice(p, coerceStr(body["host_uuid"])) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "unknown device"})
		return false
	}
	return true
}

// reportedIP is the address the device names in a report, or its own.
func (s *Server) reportedIP(r *http.Request, body map[string]any) string {
	if ip := net.ParseIP(coerceStr(body["ip"])); ip != nil {
		return ip.String()
	}
	return s.remoteIP(r)
}
