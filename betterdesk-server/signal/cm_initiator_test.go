// CM mode initiator, no_register_device and connection audit tests.
//
// Author: Simon Zaicek
// Created: 2026-11-10

package signal

// CMBetterDesk: the initiator (technician) is not restricted in CM mode, only
// the target is; no_register_device never makes a target routable; the
// connection audit records only requests that passed the CM target gate.

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/unitronix/betterdesk-server/audit"
	"github.com/unitronix/betterdesk-server/cmauthz"
	"github.com/unitronix/betterdesk-server/codec"
	"github.com/unitronix/betterdesk-server/config"
	"github.com/unitronix/betterdesk-server/db"
	"github.com/unitronix/betterdesk-server/peer"
	pb "github.com/unitronix/betterdesk-server/proto"
)

// newCMTechServer is newCMSignalServer without the loopback panel-proxy
// allowance, so a local UDP socket is an unregistered stock technician.
func newCMTechServer(t *testing.T, mode string) (*Server, db.Database) {
	t.Helper()
	srv, database := newCMSignalServer(t, mode)
	srv.cfg.PanelSignalProxyCIDRs = nil
	return srv, database
}

// registerCMHost publishes the .auth of c and lets the host prove it.
func registerCMHost(t *testing.T, srv *Server, dir string, c cmIdentity, endpoint string) {
	t.Helper()
	publishCMAuth(t, dir, c, 10*time.Minute)
	if got := registerPkResult(srv.processRegisterPk(c.registerPk(), endpoint)); got != pb.RegisterPkResponse_OK {
		t.Fatalf("CM host %s RegisterPk = %v", c.id, got)
	}
}

func relayAccepted(rr *pb.RelayResponse, uuid string) bool {
	return rr != nil && rr.RefuseReason == "" && rr.Uuid == uuid && len(rr.GetPk()) > 0
}

func TestCMInitiatorGateOpenOnlyInCMMode(t *testing.T) {
	for _, mode := range []string{config.EnrollmentModeOpen, config.EnrollmentModeManaged} {
		t.Run(mode, func(t *testing.T) {
			srv, _ := newCMTechServer(t, config.EnrollmentModeOpen)
			host := newCMIdentity("GATEHOST", "Q-302", 32)
			if got := registerPkResult(srv.processRegisterPk(host.registerPk(), cmHostEndpoint)); got != pb.RegisterPkResponse_OK {
				t.Fatalf("seed RegisterPk = %v", got)
			}
			srv.cfg.EnrollmentMode = mode
			tech := newUDPPeer(t)
			techTCP := udpAddr("198.51.100.40", 51000)

			// CM off: upstream #302 refuses an unregistered initiator.
			cmauthz.SetDefault(nil)
			if rr := tcpRelay(srv, host.id, "gate-off-uuid-1", techTCP); rr == nil || rr.RefuseReason != refuseInitiatorNotAuthorized || rr.Uuid != "" {
				t.Fatalf("CM off: unregistered initiator not refused: %+v", rr)
			}
			if !tcpPunchRefused(srv, host.id, techTCP) {
				t.Fatal("CM off: unregistered TCP punch not refused")
			}
			srv.handleRequestRelay(&pb.RequestRelay{Id: host.id, Uuid: "gate-off-uuid-2"}, tech.addr)
			if m := tech.recv(time.Second); m.GetRelayResponse() == nil || m.GetRelayResponse().RefuseReason != refuseInitiatorNotAuthorized {
				t.Fatalf("CM off: unregistered UDP relay not refused: %+v", m)
			}
			srv.handlePunchHoleRequest(&pb.PunchHoleRequest{Id: host.id, ForceRelay: true}, tech.addr)
			if m := tech.recv(time.Second); m.GetPunchHoleResponse() == nil || m.GetPunchHoleResponse().Failure != pb.PunchHoleResponse_ID_NOT_EXIST {
				t.Fatalf("CM off: unregistered UDP punch not refused: %+v", m)
			}

			// CM on: the same unregistered initiator reaches the CM target.
			_, dir := enableCM(t, 90*time.Second)
			registerCMHost(t, srv, dir, host, cmHostEndpoint)
			if rr := tcpRelay(srv, host.id, "gate-on-uuid-1", techTCP); !relayAccepted(rr, "gate-on-uuid-1") {
				t.Fatalf("CM on: unregistered initiator refused: %+v", rr)
			}
			if tcpPunchRefused(srv, host.id, techTCP) {
				t.Fatal("CM on: unregistered TCP punch refused")
			}
			srv.handleRequestRelay(&pb.RequestRelay{Id: host.id, Uuid: "gate-on-uuid-2"}, tech.addr)
			if m := tech.recv(time.Second); !relayAccepted(m.GetRelayResponse(), "gate-on-uuid-2") {
				t.Fatalf("CM on: unregistered UDP relay refused: %+v", m)
			}
			srv.handlePunchHoleRequest(&pb.PunchHoleRequest{Id: host.id, ForceRelay: true}, tech.addr)
			if m := tech.recv(time.Second); m.GetRelayResponse() == nil || m.GetRelayResponse().Uuid == "" {
				t.Fatalf("CM on: unregistered UDP forced punch refused: %+v", m)
			}
		})
	}
}

// The open initiator gate does not open targets: a stock peer without a CM
// authorization stays unreachable for everybody.
func TestCMOpenInitiatorGateKeepsStockTargetsClosed(t *testing.T) {
	srv, _ := newCMTechServer(t, config.EnrollmentModeOpen)
	_, _ = enableCM(t, 90*time.Second)
	stock := newCMIdentity("STOCKB09", "", 32)
	if got := registerPkResult(srv.processRegisterPk(stock.registerPk(), "203.0.113.21:5000")); got != pb.RegisterPkResponse_OK {
		t.Fatalf("stock RegisterPk = %v", got)
	}
	techTCP := udpAddr("198.51.100.41", 51000)
	if rr := tcpRelay(srv, stock.id, "stock-uuid-9", techTCP); rr == nil || rr.Uuid != "" {
		t.Fatalf("stock target reachable in CM mode: %+v", rr)
	}
	if !tcpPunchRefused(srv, stock.id, techTCP) {
		t.Fatal("stock target punch not refused in CM mode")
	}
	if srv.getPendingUUID(stock.id) != "" {
		t.Fatal("a relay request was forwarded to a stock target")
	}
}

// Several technicians behind one public IP connect at the same time to
// different CM targets; none of them is registered on the server.
func TestCMTechniciansBehindOneIPReachDifferentTargets(t *testing.T) {
	srv, _ := newCMTechServer(t, config.EnrollmentModeOpen)
	reg, dir := enableCM(t, 90*time.Second)
	const n = 6
	hosts := make([]cmIdentity, n)
	for i := range hosts {
		hosts[i] = newCMIdentity(fmt.Sprintf("NATHOST%d", i), fmt.Sprintf("Q-%d", i), 32)
		registerCMHost(t, srv, dir, hosts[i], fmt.Sprintf("203.0.113.%d:40001", 30+i))
	}
	for round := 0; round < 2; round++ {
		var wg sync.WaitGroup
		errs := make(chan string, 2*n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				target := hosts[(i+round)%n].id
				from := udpAddr("198.51.100.50", 52000+i)
				uuid := fmt.Sprintf("nat-r%d-t%d-relay-uuid", round, i)
				if rr := tcpRelay(srv, target, uuid, from); !relayAccepted(rr, uuid) {
					errs <- fmt.Sprintf("technician %d -> %s refused: %+v", i, target, rr)
				}
				if tcpPunchRefused(srv, target, from) {
					errs <- fmt.Sprintf("technician %d -> %s punch refused", i, target)
				}
			}(i)
		}
		wg.Wait()
		close(errs)
		for e := range errs {
			t.Error(e)
		}
	}
	for _, h := range hosts {
		if st, pairs, bound := reg.SessionState(h.id); st != "AUTHORIZED" || pairs != 0 || !bound {
			t.Fatalf("%s: state=%s pairs=%d bound=%v (relay tickets must not consume)", h.id, st, pairs, bound)
		}
		if !cmAuthExists(dir, h.id) {
			t.Fatalf("%s: authorization consumed without a relay pair", h.id)
		}
	}
}

// no_register_device is answered OK by upstream without any DB or enrollment
// step; it must never make a CM target routable.
func TestCMNoRegisterDeviceNeverRoutable(t *testing.T) {
	srv, _ := newCMTechServer(t, config.EnrollmentModeOpen)
	reg, dir := enableCM(t, 90*time.Second)
	techTCP := udpAddr("198.51.100.42", 51000)

	// Without .auth: a heartbeat puts the peer in the map, RegisterPk with
	// no_register_device gets OK, the target is still refused.
	noAuth := newCMIdentity("NOREG001", "", 32)
	hb := newUDPPeer(t)
	srv.handleRegisterPeer(&pb.RegisterPeer{Id: noAuth.id}, hb.addr)
	msg := noAuth.registerPk()
	msg.NoRegisterDevice = true
	if got := registerPkResult(srv.processRegisterPk(msg, hb.addr.String())); got != pb.RegisterPkResponse_OK {
		t.Fatalf("no_register_device RegisterPk = %v, want upstream OK", got)
	}
	if rr := tcpRelay(srv, noAuth.id, "noreg-uuid-1", techTCP); rr == nil || rr.Uuid != "" {
		t.Fatalf("no_register_device target without .auth reachable: %+v", rr)
	}
	if !tcpPunchRefused(srv, noAuth.id, techTCP) {
		t.Fatal("no_register_device target without .auth: punch not refused")
	}

	// With a valid .auth and the exact identity no_register_device is refused:
	// it would skip Confirm, so the identity would never be bound to an endpoint.
	withAuth := newCMIdentity("NOREG002", "Q-NR", 32)
	publishCMAuth(t, dir, withAuth, 10*time.Minute)
	msg = withAuth.registerPk()
	msg.NoRegisterDevice = true
	if got := registerPkResult(srv.processRegisterPk(msg, cmHostEndpoint)); got != pb.RegisterPkResponse_NOT_SUPPORT {
		t.Fatalf("no_register_device RegisterPk of a CM target = %v, want NOT_SUPPORT", got)
	}
	if st, _, bound := reg.SessionState(withAuth.id); st != "AUTHORIZED" || bound {
		t.Fatalf("state=%s bound=%v after no_register_device", st, bound)
	}
	if rr := tcpRelay(srv, withAuth.id, "noreg-uuid-2", techTCP); rr == nil || rr.Uuid != "" {
		t.Fatalf("no_register_device made the CM target reachable: %+v", rr)
	}
	// Positive control: the normal RegisterPk binds the identity.
	if got := registerPkResult(srv.processRegisterPk(withAuth.registerPk(), cmHostEndpoint)); got != pb.RegisterPkResponse_OK {
		t.Fatalf("RegisterPk = %v", got)
	}
	if rr := tcpRelay(srv, withAuth.id, "noreg-uuid-3", techTCP); !relayAccepted(rr, "noreg-uuid-3") {
		t.Fatalf("registered CM target refused: %+v", rr)
	}
}

// The WS signal loop binds the delivery connection on every OK RegisterPk.
// A second connection that knows the identity must not take over the bound
// CM target with no_register_device (it never proves its endpoint).
func TestCMNoRegisterDeviceCannotRebindWSConn(t *testing.T) {
	srv, _ := newCMTechServer(t, config.EnrollmentModeOpen)
	_, dir := enableCM(t, 90*time.Second)
	host := newCMIdentity("WSNOREG1", "Q-WN", 32)
	registerCMHost(t, srv, dir, host, cmHostEndpoint)
	legit := &codec.WSConn{Addr: cmHostEndpoint}
	bindPeerWSConn(srv, host.id, legit)

	const otherAddr = "192.0.2.77:6000"
	other := &codec.WSConn{Addr: otherAddr}
	msg := host.registerPk()
	msg.NoRegisterDevice = true
	resp := srv.processRegisterPk(msg, otherAddr)
	if got := registerPkResult(resp); got == pb.RegisterPkResponse_OK {
		bindPeerWSConn(srv, host.id, other) // what wsSignalLoop does on OK
		t.Fatalf("no_register_device RegisterPk of a bound CM target = OK")
	}
	e := srv.peers.Get(host.id)
	if e.WSConn != legit || e.IP != cmHostEndpoint {
		t.Fatalf("CM target delivery changed: ip=%s wsconn_is_legit=%v", e.IP, e.WSConn == legit)
	}
	if !cmauthz.TargetRoutable(host.id, e.IP, e.UDPAddr, e.PK) {
		t.Fatal("bound CM target no longer routable")
	}
}

func auditRows(t *testing.T, database db.Database, hostID string) []*db.AuditConnection {
	t.Helper()
	rows, err := database.ListAuditConnections(db.AuditFilter{HostID: hostID, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func attachAuditLogger(t *testing.T, srv *Server) *audit.Logger {
	t.Helper()
	logger := audit.NewLogger("")
	t.Cleanup(func() { logger.Close() })
	srv.SetAuditLogger(logger)
	return logger
}

// In CM mode a request refused by the CM target gate is not audited as a
// connection; a request to an authorized target is, once per entry point.
func TestCMAuditOnlyAfterTargetGate(t *testing.T) {
	srv, database := newCMTechServer(t, config.EnrollmentModeOpen)
	logger := attachAuditLogger(t, srv)
	_, dir := enableCM(t, 90*time.Second)
	stock := newCMIdentity("AUDSTOCK", "", 32)
	if got := registerPkResult(srv.processRegisterPk(stock.registerPk(), "203.0.113.22:5000")); got != pb.RegisterPkResponse_OK {
		t.Fatalf("stock RegisterPk = %v", got)
	}
	host := newCMIdentity("AUDHOST1", "Q-AUD", 32)
	registerCMHost(t, srv, dir, host, cmHostEndpoint)
	tech := newUDPPeer(t)
	techTCP := udpAddr("198.51.100.43", 51000)

	drive := func(target string) {
		tcpRelay(srv, target, "audit-tcp-uuid-"+target, techTCP)
		srv.handlePunchHoleRequestTCP(&pb.PunchHoleRequest{Id: target}, techTCP)
		srv.handleRequestRelay(&pb.RequestRelay{Id: target, Uuid: "audit-udp-uuid-" + target}, tech.addr)
		tech.recv(time.Second)
		srv.handlePunchHoleRequest(&pb.PunchHoleRequest{Id: target, ForceRelay: true}, tech.addr)
		tech.recv(time.Second)
	}

	drive(stock.id)
	if rows := auditRows(t, database, stock.id); len(rows) != 0 {
		t.Fatalf("CM-refused requests audited as connections: %+v", rows)
	}
	if ev := logger.RecentByAction(audit.ActionConnectionRequested, 100); len(ev) != 0 {
		t.Fatalf("CM-refused requests in the audit event log: %+v", ev)
	}

	drive(host.id)
	rows := auditRows(t, database, host.id)
	count := map[string]int{}
	for _, r := range rows {
		count[r.Action]++
	}
	if len(rows) != 4 || count[connAuditRelayRequest] != 2 || count[connAuditPunchHole] != 2 {
		t.Fatalf("authorized CM target: want 2 relay_request + 2 punch_hole rows, got %+v", rows)
	}
	for _, r := range rows {
		if r.Action == connAuditRelayRequest && r.IP == techTCP.IP.String() && r.SessionID != "audit-tcp-uuid-"+host.id {
			t.Fatalf("relay_request row without the relay UUID: %+v", r)
		}
	}

	// A request refused by the relay ticket quota is not audited either.
	flood := udpAddr("198.51.100.45", 51000)
	accepted := 0
	for i := 0; i < 20; i++ {
		uuid := fmt.Sprintf("audit-flood-uuid-%02d", i)
		if rr := tcpRelay(srv, host.id, uuid, flood); relayAccepted(rr, uuid) {
			accepted++
		}
	}
	if accepted == 0 || accepted == 20 {
		t.Fatalf("ticket quota: %d of 20 accepted", accepted)
	}
	n := 0
	for _, r := range auditRows(t, database, host.id) {
		if r.IP == flood.IP.String() {
			n++
		}
	}
	if n != accepted {
		t.Fatalf("audit rows for the flooding IP = %d, accepted requests = %d", n, accepted)
	}
}

// CM off: every entry point still audits right after the initiator check,
// including requests to an offline target (unchanged behaviour).
func TestAuditWithCMOffUnchanged(t *testing.T) {
	cmauthz.SetDefault(nil)
	srv, database := newTestSignalServer(t, "")
	attachLoopbackUDP(t, srv)
	attachAuditLogger(t, srv)
	init := newUDPPeer(t)
	registerUDPPeer(srv, "AUDINIT1", init.addr.IP.String(), init.addr.Port)
	registerUDPPeer(srv, "AUDTARG1", "203.0.113.9", 5000)

	srv.handleRequestRelayTCP(&pb.RequestRelay{Id: "AUDTARG1", Uuid: "off-relay-uuid-1"}, init.addr, peer.ConnTCP)
	srv.handlePunchHoleRequestTCP(&pb.PunchHoleRequest{Id: "AUDTARG1"}, init.addr)
	srv.handleRequestRelay(&pb.RequestRelay{Id: "AUDTARG1", Uuid: "off-relay-uuid-2"}, init.addr)
	srv.handlePunchHoleRequest(&pb.PunchHoleRequest{Id: "AUDTARG1", ForceRelay: true}, init.addr)
	if rows := auditRows(t, database, "AUDTARG1"); len(rows) != 4 {
		t.Fatalf("CM off: want 4 audit rows, got %+v", rows)
	}

	srv.handleRequestRelayTCP(&pb.RequestRelay{Id: "OFFLINE1", Uuid: "off-relay-uuid-3"}, init.addr, peer.ConnTCP)
	srv.handlePunchHoleRequest(&pb.PunchHoleRequest{Id: "OFFLINE1"}, init.addr)
	if rows := auditRows(t, database, "OFFLINE1"); len(rows) != 2 {
		t.Fatalf("CM off: requests to an offline target are audited as before, got %+v", rows)
	}
}
