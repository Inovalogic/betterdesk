// Unit tests for the server-side connection audit.
//
// Author: Simon Zaicek
// Created: 2026-10-08

package signal

import (
	"net"
	"testing"
	"time"

	"github.com/unitronix/betterdesk-server/audit"
	"github.com/unitronix/betterdesk-server/db"
	"github.com/unitronix/betterdesk-server/peer"
	pb "github.com/unitronix/betterdesk-server/proto"
)

func registerUDPPeer(s *Server, id, ip string, port int) {
	s.peers.Put(&peer.Entry{
		ID:       id,
		ConnType: peer.ConnUDP,
		UDPAddr:  udpAddr(ip, port),
		IP:       ip,
		LastReg:  time.Now(),
	})
}

func attachLoopbackUDP(t *testing.T, s *Server) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	s.udpConn = conn
}

func TestRecordConnectionWritesAuditRowAndEvent(t *testing.T) {
	s, database := newTestSignalServer(t, "")
	logger := audit.NewLogger("")
	t.Cleanup(func() { logger.Close() })
	s.SetAuditLogger(logger)

	s.recordConnection(connAuditRelayRequest, "111111111", udpAddr("203.0.113.5", 4000), "222222222", "sess-1", pb.ConnType_FILE_TRANSFER)

	rows, err := database.ListAuditConnections(db.AuditFilter{HostID: "222222222", Limit: 10})
	if err != nil {
		t.Fatalf("ListAuditConnections: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 audit row, got %d", len(rows))
	}
	r := rows[0]
	if r.HostID != "222222222" || r.PeerID != "111111111" || r.Action != connAuditRelayRequest ||
		r.SessionID != "sess-1" || r.IP != "203.0.113.5" || r.ConnType != int(pb.ConnType_FILE_TRANSFER) {
		t.Errorf("unexpected row: %+v", r)
	}

	events := logger.RecentByAction(audit.ActionConnectionRequested, 10)
	if len(events) != 1 || events[0].Target != "222222222" || events[0].Details["initiator_id"] != "111111111" {
		t.Errorf("unexpected audit events: %+v", events)
	}
}

func TestRelayRequestFromRegisteredInitiatorIsRecorded(t *testing.T) {
	s, database := newTestSignalServer(t, "")
	attachLoopbackUDP(t, s)
	registerUDPPeer(s, "111111111", "203.0.113.5", 4000)
	registerUDPPeer(s, "222222222", "203.0.113.9", 5000)

	s.handleRequestRelayTCP(&pb.RequestRelay{Id: "222222222", Uuid: "relay-uuid-1"}, udpAddr("203.0.113.5", 4000), peer.ConnTCP)

	rows, err := database.ListAuditConnections(db.AuditFilter{PeerID: "111111111", Limit: 10})
	if err != nil {
		t.Fatalf("ListAuditConnections: %v", err)
	}
	if len(rows) != 1 || rows[0].HostID != "222222222" || rows[0].SessionID != "relay-uuid-1" {
		t.Fatalf("expected one relay_request row for the initiator, got %+v", rows)
	}
}

func TestRelayRequestFromUnknownInitiatorIsNotRecorded(t *testing.T) {
	s, database := newTestSignalServer(t, "")
	registerUDPPeer(s, "222222222", "203.0.113.9", 5000)

	s.handleRequestRelayTCP(&pb.RequestRelay{Id: "222222222", Uuid: "relay-uuid-2"}, udpAddr("198.51.100.77", 4000), peer.ConnTCP)

	total, err := database.CountAuditConnections(db.AuditFilter{})
	if err != nil {
		t.Fatalf("CountAuditConnections: %v", err)
	}
	if total != 0 {
		t.Errorf("unauthorized request must not be recorded as a connection, got %d rows", total)
	}
}
