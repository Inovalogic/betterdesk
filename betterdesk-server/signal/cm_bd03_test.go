package signal

// CMBetterDesk: BD-03 regression. A foreign WS connection that sent an
// (unauthenticated) RegisterPeer for the CM ID before the host proved its
// identity must never receive routed traffic: neither in the window between
// Confirm (inside processRegisterPk) and bindPeerWSConn of the host's own WS
// loop, nor when the host's accepted RegisterPk arrives over native TCP.

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/unitronix/betterdesk-server/config"
	"github.com/unitronix/betterdesk-server/crypto"
	"github.com/unitronix/betterdesk-server/db"
	"github.com/unitronix/betterdesk-server/peer"
	pb "github.com/unitronix/betterdesk-server/proto"
	"google.golang.org/protobuf/proto"
)

// startWSSignal runs the real signal server (UDP/TCP/WS listeners) so the
// attacker uses the genuine wsSignalLoop -> handleRegisterPeerWS -> bindPeerWSConn.
func startWSSignal(t *testing.T, port int) *Server {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.SignalPort = port
	cfg.RelayPort = port + 1
	dir := t.TempDir()
	database, err := db.OpenSQLite(dir + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	database.Migrate()
	t.Cleanup(func() { database.Close() })
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, kp, database)
	if err := srv.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	time.Sleep(200 * time.Millisecond)
	return srv
}

// attackerWS registers the CM ID over WS before the host and returns the conn.
func attackerWS(t *testing.T, port int, id string) *websocket.Conn {
	t.Helper()
	ws, _, err := websocket.Dial(t.Context(), "ws://127.0.0.1:"+itoa(port+2)+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.CloseNow() })
	data, _ := proto.Marshal(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPeer{RegisterPeer: &pb.RegisterPeer{Id: id, Serial: 1}}})
	if err := ws.Write(t.Context(), websocket.MessageBinary, data); err != nil {
		t.Fatal(err)
	}
	if m := readWSProtoSkippingKeepAlive(t, t.Context(), ws); m.GetRegisterPeerResponse() == nil {
		t.Fatalf("attacker pre-registration not answered: %+v", m)
	}
	return ws
}

func itoa(n int) string { return strconv.Itoa(n) }

// attackerReceivesNothing reads for d; any non-keepalive frame is a failure.
func attackerReceivesNothing(t *testing.T, ws *websocket.Conn, d time.Duration, what string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), d)
	defer cancel()
	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			return // timeout or close: nothing routed
		}
		if len(data) == 0 {
			continue // keepalive
		}
		m := &pb.RendezvousMessage{}
		_ = proto.Unmarshal(data, m)
		t.Fatalf("%s: foreign WS connection received %+v", what, m)
	}
}

func TestCMBD03ForeignWSConnNeverGetsRoutedTraffic(t *testing.T) {
	for i, sc := range []struct {
		name     string
		hostAddr string // address of the host's accepted RegisterPk
		viaWS    bool
	}{
		{"WS host, window Confirm->bindPeerWSConn", "203.0.113.10:41001", true},
		{"host RegisterPk over native TCP (no WS bind)", "203.0.113.10:41002", false},
	} {
		t.Run(sc.name, func(t *testing.T) {
			port := 29600 + 10*i
			srv := startWSSignal(t, port)
			_, dir := enableCM(t, 90*time.Second)
			host := newCMIdentity("CMBD03H"+itoa(i), "Q1", 32)
			publishCMAuth(t, dir, host, 10*time.Minute)
			ws := attackerWS(t, port, host.id)
			if e := srv.peers.Get(host.id); e == nil || e.ConnType != peer.ConnWS || e.WSConn == nil {
				t.Fatalf("setup: attacker WS not bound: %+v", e)
			}

			// Host's RegisterPk is processed (Confirm happens inside); the
			// host WS loop has NOT yet called bindPeerWSConn (or never will
			// for a native TCP registration).
			if got := registerPkResult(srv.processRegisterPk(host.registerPk(), sc.hostAddr)); got != pb.RegisterPkResponse_OK {
				t.Fatalf("host RegisterPk = %v", got)
			}
			// Invariant: no delivery handle that this RegisterPk did not prove.
			if e := srv.peers.Get(host.id); e.WSConn != nil || e.ConnType == peer.ConnWS {
				t.Fatalf("foreign WS delivery handle kept after CM RegisterPk (ConnType=%s WSConn=%v)", e.ConnType, e.WSConn != nil)
			}
			tech := udpAddr("198.51.100.33", 51000)
			registerInitiator(srv, "TECHBD03", tech, peer.ConnTCP)
			srv.handleRequestRelayTCP(&pb.RequestRelay{Id: host.id, Uuid: "bd03-relay-uuid-1"}, tech, peer.ConnTCP)
			srv.handlePunchHoleRequestTCP(&pb.PunchHoleRequest{Id: host.id}, tech)
			attackerReceivesNothing(t, ws, 700*time.Millisecond, sc.name)
		})
	}
}

// Positive control through the genuine WS loop: after the attacker's
// pre-registration, the real host's WS RegisterPk rebinds the entry to the
// host's own connection, which then receives the routed RequestRelay.
func TestCMBD03HostWSConnReceivesAfterForeignPreRegistration(t *testing.T) {
	const port = 29650
	srv := startWSSignal(t, port)
	_, dir := enableCM(t, 90*time.Second)
	host := newCMIdentity("CMBD03WS", "Q1", 32)
	publishCMAuth(t, dir, host, 10*time.Minute)
	attacker := attackerWS(t, port, host.id)

	hostWS, _, err := websocket.Dial(t.Context(), "ws://127.0.0.1:"+itoa(port+2)+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hostWS.CloseNow() })
	data, _ := proto.Marshal(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPk{RegisterPk: host.registerPk()}})
	if err := hostWS.Write(t.Context(), websocket.MessageBinary, data); err != nil {
		t.Fatal(err)
	}
	if m := readWSProtoSkippingKeepAlive(t, t.Context(), hostWS); m.GetRegisterPkResponse().GetResult() != pb.RegisterPkResponse_OK {
		t.Fatalf("host WS RegisterPk: %+v", m)
	}
	tech := udpAddr("198.51.100.34", 51000)
	registerInitiator(srv, "TECHBD3W", tech, peer.ConnWS)
	deadline := time.Now().Add(2 * time.Second)
	for {
		e := srv.peers.Get(host.id)
		if e != nil && e.ConnType == peer.ConnWS && e.WSConn != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("host WS connection not bound")
		}
		time.Sleep(10 * time.Millisecond)
	}
	rr := srv.handleRequestRelayTCP(&pb.RequestRelay{Id: host.id, Uuid: "bd03-host-uuid-1"}, tech, peer.ConnWS).GetRelayResponse()
	if rr == nil || rr.Uuid != "bd03-host-uuid-1" {
		t.Fatalf("RequestRelay refused: %+v", rr)
	}
	if m := readWSProtoSkippingKeepAlive(t, t.Context(), hostWS); m.GetRequestRelay().GetUuid() != "bd03-host-uuid-1" {
		t.Fatalf("host did not receive the RequestRelay: %+v", m)
	}
	attackerReceivesNothing(t, attacker, 500*time.Millisecond, "after host WS bind")
}
