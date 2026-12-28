package signal

// CMBetterDesk: signal-level tests of the CM hooks, driven through the real
// upstream handlers (RegisterPk, PunchHoleRequest, RequestRelay over UDP and
// TCP/WS, P2P/LAN helpers) and, end to end in-process, through the real relay.

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/unitronix/betterdesk-server/cmauthz"
	"github.com/unitronix/betterdesk-server/codec"
	"github.com/unitronix/betterdesk-server/config"
	"github.com/unitronix/betterdesk-server/crypto"
	"github.com/unitronix/betterdesk-server/db"
	"github.com/unitronix/betterdesk-server/peer"
	pb "github.com/unitronix/betterdesk-server/proto"
	"github.com/unitronix/betterdesk-server/relay"
	"google.golang.org/protobuf/proto"
)

type cmIdentity struct {
	id   string
	req  string
	uuid []byte
	pk   []byte
}

func newCMIdentity(id, req string, pkLen int) cmIdentity {
	return cmIdentity{id: id, req: req, uuid: []byte("machine-guid-" + id), pk: bytes.Repeat([]byte{byte(len(req) + pkLen)}, pkLen)}
}

func (c cmIdentity) registerPk() *pb.RegisterPk {
	return &pb.RegisterPk{Id: c.id, Uuid: c.uuid, Pk: c.pk}
}

// enableCM installs a CM registry for the test and returns it with its dir.
func enableCM(t *testing.T, grace time.Duration) (*cmauthz.Registry, string) {
	t.Helper()
	dir := t.TempDir()
	reg := cmauthz.NewRegistry(dir, grace)
	cmauthz.SetDefault(reg)
	t.Cleanup(func() { cmauthz.SetDefault(nil) })
	return reg, dir
}

// publishCMAuth writes <dir>/<id>.auth like the CM Server (temp + rename).
func publishCMAuth(t *testing.T, dir string, c cmIdentity, ttl time.Duration) {
	t.Helper()
	content := fmt.Sprintf(`{"v":1,"request_id":%q,"rustdesk_id":%q,"uuid":%q,"pk":%q,"expires_at":%d}`,
		c.req, c.id, base64.StdEncoding.EncodeToString(c.uuid), base64.StdEncoding.EncodeToString(c.pk),
		time.Now().Add(ttl).Unix())
	tmp := filepath.Join(dir, c.id+".tmp")
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, c.id+".auth")); err != nil {
		t.Fatal(err)
	}
}

func cmAuthExists(dir, id string) bool {
	_, err := os.Lstat(filepath.Join(dir, id+".auth"))
	return err == nil
}

// newCMSignalServer is newTestSignalServer with a signing key (CM targets have
// a PK, which the handlers sign) and a local UDP socket for the UDP handlers.
func newCMSignalServer(t *testing.T, mode string) (*Server, db.Database) {
	t.Helper()
	srv, database := newTestSignalServer(t, mode)
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	srv.kp = kp
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { uc.Close() })
	srv.udpConn = uc
	return srv, database
}

// udpPeer is a local UDP endpoint that observes what the signal server sends.
type udpPeer struct {
	conn *net.UDPConn
	addr *net.UDPAddr
}

func newUDPPeer(t *testing.T) *udpPeer {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &udpPeer{conn: c, addr: c.LocalAddr().(*net.UDPAddr)}
}

// recv returns the next message or nil after timeout.
func (u *udpPeer) recv(timeout time.Duration) *pb.RendezvousMessage {
	buf := make([]byte, 65535)
	u.conn.SetReadDeadline(time.Now().Add(timeout))
	n, _, err := u.conn.ReadFromUDP(buf)
	if err != nil {
		return nil
	}
	msg := &pb.RendezvousMessage{}
	if err := proto.Unmarshal(buf[:n], msg); err != nil {
		return nil
	}
	return msg
}

const cmHostEndpoint = "203.0.113.10:40001"

// registerInitiator puts an online stock technician peer at addr.
func registerInitiator(srv *Server, id string, addr *net.UDPAddr, ct peer.ConnType) {
	srv.peers.Put(&peer.Entry{ID: id, UDPAddr: addr, IP: addr.String(), ConnType: ct, LastReg: time.Now(), StatusTier: peer.StatusOnline})
}

func tcpRelay(srv *Server, target, uuid string, from *net.UDPAddr) *pb.RelayResponse {
	return srv.handleRequestRelayTCP(&pb.RequestRelay{Id: target, Uuid: uuid}, from, peer.ConnTCP).GetRelayResponse()
}

// tcpPunchRefused reports whether a TCP/WS PunchHoleRequest was refused as
// unauthorized (nil = deferred P2P-first answer, i.e. not refused).
func tcpPunchRefused(srv *Server, target string, from *net.UDPAddr) bool {
	phr := srv.handlePunchHoleRequestTCP(&pb.PunchHoleRequest{Id: target}, from).GetPunchHoleResponse()
	return phr != nil && phr.Failure == pb.PunchHoleResponse_ID_NOT_EXIST
}

// --- CM off --------------------------------------------------------------------

func TestCMOffKeepsStockBehaviour(t *testing.T) {
	cmauthz.SetDefault(nil)
	srv, _ := newCMSignalServer(t, config.EnrollmentModeOpen)
	host := newCMIdentity("STOCKB01", "", 32)
	if got := registerPkResult(srv.processRegisterPk(host.registerPk(), cmHostEndpoint)); got != pb.RegisterPkResponse_OK {
		t.Fatalf("RegisterPk = %v", got)
	}
	// Upstream UUID hijack protection unchanged.
	if got := registerPkResult(srv.processRegisterPk(&pb.RegisterPk{Id: host.id, Uuid: []byte("other"), Pk: host.pk}, cmHostEndpoint)); got != pb.RegisterPkResponse_UUID_MISMATCH {
		t.Fatalf("UUID change = %v, want upstream UUID_MISMATCH", got)
	}
	tech := udpAddr("198.51.100.20", 51000)
	registerInitiator(srv, "STOCKA01", tech, peer.ConnTCP)
	rr := tcpRelay(srv, host.id, "stock-uuid-1", tech)
	if rr == nil || rr.RefuseReason != "" || rr.Uuid != "stock-uuid-1" {
		t.Fatalf("stock A -> stock B refused with CM off: %+v", rr)
	}
	if tcpPunchRefused(srv, host.id, tech) {
		t.Fatal("stock punch refused with CM off")
	}

	// LAN helper still forwards with CM off.
	target := newUDPPeer(t)
	srv.handleFetchLocalAddr(&pb.FetchLocalAddr{SocketAddr: crypto.EncodeAddr(target.addr)}, tech)
	if m := target.recv(time.Second); m == nil || m.GetFetchLocalAddr() == nil {
		t.Fatal("FetchLocalAddr not forwarded with CM off")
	}
}

// --- RegisterPk ----------------------------------------------------------------

func TestCMRegisterPkIsAuthoritativeOverHistory(t *testing.T) {
	srv, database := newCMSignalServer(t, config.EnrollmentModeOpen)
	const id = "CMHOST01"
	historic := newCMIdentity(id, "old", 32)
	if got := registerPkResult(srv.processRegisterPk(historic.registerPk(), cmHostEndpoint)); got != pb.RegisterPkResponse_OK {
		t.Fatalf("seed = %v", got)
	}
	_, dir := enableCM(t, 90*time.Second)

	current := cmIdentity{id: id, req: "Q-100", uuid: []byte("new-machine-uuid"), pk: bytes.Repeat([]byte{9}, 65)} // opaque 65-byte PK
	// No CM authorization yet: upstream behaviour (UUID_MISMATCH).
	if got := registerPkResult(srv.processRegisterPk(current.registerPk(), cmHostEndpoint)); got != pb.RegisterPkResponse_UUID_MISMATCH {
		t.Fatalf("without authorization = %v, want upstream UUID_MISMATCH", got)
	}

	publishCMAuth(t, dir, current, 10*time.Minute)
	for name, msg := range map[string]*pb.RegisterPk{
		"historic identity": historic.registerPk(),
		"wrong pk":          {Id: id, Uuid: current.uuid, Pk: historic.pk},
		"wrong uuid":        {Id: id, Uuid: historic.uuid, Pk: current.pk},
	} {
		if got := registerPkResult(srv.processRegisterPk(msg, cmHostEndpoint)); got != pb.RegisterPkResponse_NOT_SUPPORT {
			t.Fatalf("%s = %v, want NOT_SUPPORT (never UUID_MISMATCH)", name, got)
		}
	}
	if e := srv.peers.Get(id); !bytes.Equal(e.PK, historic.pk) {
		t.Fatal("a refused RegisterPk modified the peer entry")
	}

	if got := registerPkResult(srv.processRegisterPk(current.registerPk(), cmHostEndpoint)); got != pb.RegisterPkResponse_OK {
		t.Fatalf("authorized identity = %v, want OK", got)
	}
	if e := srv.peers.Get(id); e == nil || !bytes.Equal(e.PK, current.pk) || e.IP != cmHostEndpoint {
		t.Fatal("peer map does not hold the CM-authorized identity")
	}
	stored, err := database.GetPeer(id)
	if err != nil || stored == nil || !bytes.Equal(stored.PK, current.pk) {
		t.Fatalf("database not updated to the current identity: %v", err)
	}
}

func TestCMRegisterPkKeepsUpstreamBanAndSoftDelete(t *testing.T) {
	srv, database := newCMSignalServer(t, config.EnrollmentModeOpen)
	banned := newCMIdentity("CMBANNED", "Q1", 32)
	deleted := newCMIdentity("CMDELETE", "Q1", 32)
	for _, c := range []cmIdentity{banned, deleted} {
		if got := registerPkResult(srv.processRegisterPk(c.registerPk(), cmHostEndpoint)); got != pb.RegisterPkResponse_OK {
			t.Fatalf("seed %s = %v", c.id, got)
		}
	}
	if err := database.BanPeer(banned.id, "test"); err != nil {
		t.Fatal(err)
	}
	if err := database.DeletePeer(deleted.id); err != nil {
		t.Fatal(err)
	}
	_, dir := enableCM(t, 90*time.Second)
	publishCMAuth(t, dir, banned, time.Minute)
	publishCMAuth(t, dir, deleted, time.Minute)
	if got := registerPkResult(srv.processRegisterPk(banned.registerPk(), cmHostEndpoint)); got == pb.RegisterPkResponse_OK {
		t.Fatal("CM authorization overrode an administrator ban")
	}
	if got := registerPkResult(srv.processRegisterPk(deleted.registerPk(), cmHostEndpoint)); got == pb.RegisterPkResponse_OK {
		t.Fatal("CM authorization overrode a soft delete")
	}
}

func TestCMRegisterPkKeepsUpstreamEnrollmentPolicy(t *testing.T) {
	// Deliberate: CM does not bypass managed/locked enrollment (upstream
	// security check). A CM deployment either runs in open mode or approves
	// each CMRustDesk ID once.
	srv, _ := newCMSignalServer(t, config.EnrollmentModeManaged)
	_, dir := enableCM(t, 90*time.Second)
	c := newCMIdentity("CMNEWDEV", "Q1", 32)
	publishCMAuth(t, dir, c, time.Minute)
	if got := registerPkResult(srv.processRegisterPk(c.registerPk(), cmHostEndpoint)); got != pb.RegisterPkResponse_NOT_SUPPORT {
		t.Fatalf("managed mode, unknown CM device = %v, want upstream NOT_SUPPORT", got)
	}
}

// --- routing gate ------------------------------------------------------------------

func TestCMStrictTargetGateOnAllRoutingEntries(t *testing.T) {
	srv, _ := newCMSignalServer(t, config.EnrollmentModeOpen)
	reg, dir := enableCM(t, 90*time.Second)
	tech := newUDPPeer(t)
	registerInitiator(srv, "TECH0001", tech.addr, peer.ConnUDP)

	stock := newCMIdentity("STOCKB02", "", 32)
	if got := registerPkResult(srv.processRegisterPk(stock.registerPk(), "203.0.113.20:5000")); got != pb.RegisterPkResponse_OK {
		t.Fatalf("stock RegisterPk = %v", got)
	}
	host := newCMIdentity("CMHOST02", "Q1", 32)
	// An older peer with the same ID is still in the map (old PK, online).
	old := newCMIdentity(host.id, "old", 32)
	if got := registerPkResult(srv.processRegisterPk(old.registerPk(), "203.0.113.99:5000")); got != pb.RegisterPkResponse_OK {
		t.Fatalf("old RegisterPk = %v", got)
	}
	publishCMAuth(t, dir, host, 10*time.Minute)

	refusedEverywhere := func(target string) {
		t.Helper()
		if rr := tcpRelay(srv, target, "uuid-"+target, tech.addr); rr == nil || rr.RefuseReason != refuseInitiatorNotAuthorized || rr.Uuid != "" {
			t.Fatalf("TCP/WS RequestRelay to %s not refused: %+v", target, rr)
		}
		if !tcpPunchRefused(srv, target, tech.addr) {
			t.Fatalf("TCP/WS PunchHole to %s not refused", target)
		}
		srv.handleRequestRelay(&pb.RequestRelay{Id: target, Uuid: "udp-uuid-" + target}, tech.addr)
		if m := tech.recv(time.Second); m.GetRelayResponse() == nil || m.GetRelayResponse().RefuseReason != refuseInitiatorNotAuthorized {
			t.Fatalf("UDP RequestRelay to %s not refused: %+v", target, m)
		}
		srv.handlePunchHoleRequest(&pb.PunchHoleRequest{Id: target, ForceRelay: true}, tech.addr)
		if m := tech.recv(time.Second); m.GetPunchHoleResponse() == nil || m.GetPunchHoleResponse().Failure != pb.PunchHoleResponse_ID_NOT_EXIST {
			t.Fatalf("UDP PunchHole to %s not refused: %+v", target, m)
		}
		if srv.getPendingUUID(target) != "" {
			t.Fatalf("a relay request was forwarded to %s", target)
		}
	}

	// stock A -> stock B: denied.
	refusedEverywhere(stock.id)
	// CM target with a valid .auth but the online peer is the OLD identity:
	// the file alone must not make it routable.
	refusedEverywhere(host.id)
	if st, _, bound := reg.SessionState(host.id); st != "AUTHORIZED" || bound {
		t.Fatalf("state = %s bound=%v", st, bound)
	}

	// The real host proves the identity with RegisterPk.
	if got := registerPkResult(srv.processRegisterPk(host.registerPk(), cmHostEndpoint)); got != pb.RegisterPkResponse_OK {
		t.Fatalf("CM RegisterPk = %v", got)
	}
	rr := tcpRelay(srv, host.id, "cm-tcp-uuid", tech.addr)
	if rr == nil || rr.RefuseReason != "" || rr.Uuid != "cm-tcp-uuid" || len(rr.GetPk()) == 0 {
		t.Fatalf("stock technician -> CM target refused: %+v", rr)
	}
	if tcpPunchRefused(srv, host.id, tech.addr) {
		t.Fatal("TCP punch to CM target refused")
	}
	srv.handleRequestRelay(&pb.RequestRelay{Id: host.id, Uuid: "cm-udp-uuid"}, tech.addr)
	if m := tech.recv(time.Second); m.GetRelayResponse() == nil || m.GetRelayResponse().Uuid != "cm-udp-uuid" {
		t.Fatalf("UDP RequestRelay to CM target refused: %+v", m)
	}
	srv.handlePunchHoleRequest(&pb.PunchHoleRequest{Id: host.id, ForceRelay: true}, tech.addr)
	m := tech.recv(time.Second)
	if m.GetRelayResponse() == nil || m.GetRelayResponse().Uuid == "" {
		t.Fatalf("UDP forced punch to CM target refused: %+v", m)
	}
	// Every issued relay UUID was bound to this CM session by the handler:
	// binding it to another registered CM target must fail.
	other := newCMIdentity("CMOTHER1", "Q9", 32)
	publishCMAuth(t, dir, other, 10*time.Minute)
	if got := registerPkResult(srv.processRegisterPk(other.registerPk(), "203.0.113.77:1")); got != pb.RegisterPkResponse_OK {
		t.Fatalf("other RegisterPk = %v", got)
	}
	if !reg.BindRelayTicket("fresh-uuid", other.id, "198.51.100.1") {
		t.Fatal("control: fresh UUID not bindable")
	}
	for _, u := range []string{"cm-tcp-uuid", "cm-udp-uuid", m.GetRelayResponse().Uuid} {
		if reg.BindRelayTicket(u, other.id, "198.51.100.1") {
			t.Fatalf("uuid %s was not bound to %s by the signal handler", u, host.id)
		}
	}
	if !cmAuthExists(dir, host.id) {
		t.Fatal("authorization consumed by signaling")
	}

	// A CM target authorization gives no rights towards other targets.
	refusedEverywhere(stock.id)
}

// Defense in depth: whatever upstream path might rewrite the peer entry of a
// CM target later (address, UDP delivery address, public key), the gate on
// every routing entry compares the CURRENT entry with the proven identity.
func TestCMGateChecksCurrentPeerEntry(t *testing.T) {
	srv, _ := newCMSignalServer(t, config.EnrollmentModeOpen)
	_, dir := enableCM(t, 90*time.Second)
	srv.cfg.P2PFirst = false
	tech := newUDPPeer(t)
	registerInitiator(srv, "TECHGATE", tech.addr, peer.ConnUDP)
	host := newCMIdentity("CMHOST07", "Q1", 32)
	hostSock := newUDPPeer(t)
	publishCMAuth(t, dir, host, 10*time.Minute)
	srv.handleRegisterPeer(&pb.RegisterPeer{Id: host.id}, hostSock.addr)
	hostSock.recv(300 * time.Millisecond)
	if got := registerPkResult(srv.processRegisterPk(host.registerPk(), hostSock.addr.String())); got != pb.RegisterPkResponse_OK {
		t.Fatalf("host RegisterPk = %v", got)
	}
	foreign := udpAddr("198.51.100.66", 7000)
	mutations := map[string]func(e *peer.Entry){
		"address":     func(e *peer.Entry) { e.IP = foreign.String() },
		"udp address": func(e *peer.Entry) { e.UDPAddr = foreign },
		"public key":  func(e *peer.Entry) { e.PK = []byte("other-key") },
	}
	for name, mutate := range mutations {
		e := srv.peers.Get(host.id)
		saved := *e
		mutate(e)
		u := "gate-uuid-" + name
		if rr := srv.handleRequestRelayTCP(&pb.RequestRelay{Id: host.id, Uuid: u + "-tcp"}, tech.addr, peer.ConnUDP).GetRelayResponse(); rr == nil || rr.Uuid != "" {
			t.Fatalf("%s: TCP RequestRelay not refused: %+v", name, rr)
		}
		if tcpPunchRefused(srv, host.id, tech.addr) == false {
			t.Fatalf("%s: TCP PunchHole not refused", name)
		}
		srv.handleRequestRelay(&pb.RequestRelay{Id: host.id, Uuid: u + "-udp"}, tech.addr)
		if m := tech.recv(time.Second); m.GetRelayResponse() == nil || m.GetRelayResponse().Uuid != "" {
			t.Fatalf("%s: UDP RequestRelay not refused: %+v", name, m)
		}
		srv.handlePunchHoleRequest(&pb.PunchHoleRequest{Id: host.id}, tech.addr)
		if m := tech.recv(time.Second); m.GetPunchHoleResponse() == nil || m.GetPunchHoleResponse().Failure != pb.PunchHoleResponse_ID_NOT_EXIST {
			t.Fatalf("%s: UDP PunchHole not refused: %+v", name, m)
		}
		if m := hostSock.recv(200 * time.Millisecond); m != nil {
			t.Fatalf("%s: something was delivered: %+v", name, m)
		}
		*e = saved
	}
	if rr := srv.handleRequestRelayTCP(&pb.RequestRelay{Id: host.id, Uuid: "gate-uuid-restored"}, tech.addr, peer.ConnUDP).GetRelayResponse(); rr == nil || rr.Uuid == "" {
		t.Fatalf("control: restored entry not routable: %+v", rr)
	}
}

func TestCMRelayUUIDBoundsAndQuota(t *testing.T) {
	srv, _ := newCMSignalServer(t, config.EnrollmentModeOpen)
	_, dir := enableCM(t, 90*time.Second)
	host := newCMIdentity("CMHOST08", "Q1", 32)
	hostSock := newUDPPeer(t)
	publishCMAuth(t, dir, host, 10*time.Minute)
	srv.handleRegisterPeer(&pb.RegisterPeer{Id: host.id}, hostSock.addr)
	hostSock.recv(300 * time.Millisecond)
	if got := registerPkResult(srv.processRegisterPk(host.registerPk(), hostSock.addr.String())); got != pb.RegisterPkResponse_OK {
		t.Fatalf("host RegisterPk = %v", got)
	}
	attacker := newUDPPeer(t)
	registerInitiator(srv, "ATTACK02", attacker.addr, peer.ConnUDP)
	// Upstream logs relayUUID[:8] after issuing a relay UUID (no recover() in
	// the signal goroutines): in CM mode a short UUID is refused before that.
	for _, short := range []string{"a", "abcdefg"} {
		if rr := srv.handleRequestRelayTCP(&pb.RequestRelay{Id: host.id, Uuid: short}, attacker.addr, peer.ConnUDP).GetRelayResponse(); rr == nil || rr.Uuid != "" {
			t.Fatalf("short relay UUID %q accepted: %+v", short, rr)
		}
		srv.handleRequestRelay(&pb.RequestRelay{Id: host.id, Uuid: short}, attacker.addr)
		if m := attacker.recv(time.Second); m.GetRelayResponse() == nil || m.GetRelayResponse().Uuid != "" {
			t.Fatalf("UDP: short relay UUID %q accepted: %+v", short, m)
		}
	}
	// One initiator exhausting its ticket quota does not lock out others.
	for i := 0; ; i++ {
		rr := srv.handleRequestRelayTCP(&pb.RequestRelay{Id: host.id, Uuid: fmt.Sprintf("junk-relay-uuid-%03d", i)}, attacker.addr, peer.ConnUDP).GetRelayResponse()
		if rr.Uuid == "" {
			break
		}
		if i > 100 {
			t.Fatal("no per-initiator quota")
		}
	}
	tech := udpAddr("198.51.100.90", 51000)
	registerInitiator(srv, "TECH0009", tech, peer.ConnUDP)
	if rr := srv.handleRequestRelayTCP(&pb.RequestRelay{Id: host.id, Uuid: "legit-tech-uuid-1"}, tech, peer.ConnUDP).GetRelayResponse(); rr == nil || rr.Uuid != "legit-tech-uuid-1" {
		t.Fatalf("technician locked out by another initiator's tickets: %+v", rr)
	}
}

func TestCMIDChangeRefusedForManagedIDs(t *testing.T) {
	srv, _ := newCMSignalServer(t, config.EnrollmentModeOpen)
	_, dir := enableCM(t, 90*time.Second)
	tech := udpAddr("198.51.100.30", 51000)
	registerInitiator(srv, "TECH0002", tech, peer.ConnTCP)
	host := newCMIdentity("CMHOST03", "Q1", 32)
	publishCMAuth(t, dir, host, 10*time.Minute)
	attacker := newCMIdentity("ATTACK01", "", 32)
	if got := registerPkResult(srv.processRegisterPk(attacker.registerPk(), "198.51.100.66:7000")); got != pb.RegisterPkResponse_OK {
		t.Fatalf("attacker seed = %v", got)
	}
	// Rename INTO an authorized ID (upstream accepts it without key proof).
	if got := registerPkResult(srv.processRegisterPk(&pb.RegisterPk{Id: host.id, OldId: attacker.id}, "198.51.100.66:7000")); got != pb.RegisterPkResponse_NOT_SUPPORT {
		t.Fatalf("rename into a CM ID = %v, want NOT_SUPPORT", got)
	}
	if got := registerPkResult(srv.processRegisterPk(host.registerPk(), cmHostEndpoint)); got != pb.RegisterPkResponse_OK {
		t.Fatalf("host RegisterPk = %v", got)
	}
	// Rename a live CM target OUT of its ID by a third party.
	if got := registerPkResult(srv.processRegisterPk(&pb.RegisterPk{Id: "STOLEN01", OldId: host.id}, "198.51.100.66:7000")); got != pb.RegisterPkResponse_NOT_SUPPORT {
		t.Fatalf("rename out of a CM ID = %v, want NOT_SUPPORT", got)
	}
	if rr := tcpRelay(srv, host.id, "uuid-after-idc", tech); rr == nil || rr.Uuid != "uuid-after-idc" {
		t.Fatalf("CM target lost after a refused ID change: %+v", rr)
	}
	// IDs without a CM session keep the upstream ID-change behaviour.
	if got := registerPkResult(srv.processRegisterPk(&pb.RegisterPk{Id: "RENAMED1", OldId: attacker.id}, "198.51.100.66:7000")); got != pb.RegisterPkResponse_OK {
		t.Fatalf("stock ID change = %v, want upstream OK", got)
	}
}

func TestCMHeartbeatCannotRedirectOrDisableCMTarget(t *testing.T) {
	srv, _ := newCMSignalServer(t, config.EnrollmentModeOpen)
	_, dir := enableCM(t, 90*time.Second)
	tech := udpAddr("198.51.100.31", 51000)
	registerInitiator(srv, "TECH0003", tech, peer.ConnWS)
	host := newCMIdentity("CMHOST04", "Q1", 32)
	asWS := func() { srv.peers.Get(host.id).ConnType = peer.ConnWS } // as bindPeerWSConn
	publishCMAuth(t, dir, host, 10*time.Minute)
	if got := registerPkResult(srv.processRegisterPk(host.registerPk(), cmHostEndpoint)); got != pb.RegisterPkResponse_OK {
		t.Fatalf("host RegisterPk = %v", got)
	}
	asWS()
	if rr := tcpRelay(srv, host.id, "uuid-ok-0001", tech); rr == nil || rr.Uuid != "uuid-ok-0001" {
		t.Fatalf("registered CM host not routable: %+v", rr)
	}
	// Unauthenticated heartbeats from other endpoints (WS and UDP).
	if resp := srv.handleRegisterPeerWS(&pb.RegisterPeer{Id: host.id}, "198.51.100.66:7001"); resp != nil {
		t.Fatalf("foreign WS heartbeat for a bound CM target answered: %+v", resp)
	}
	attackerUDP := newUDPPeer(t)
	srv.handleRegisterPeer(&pb.RegisterPeer{Id: host.id}, attackerUDP.addr)
	if m := attackerUDP.recv(300 * time.Millisecond); m != nil {
		t.Fatalf("foreign UDP heartbeat for a bound CM target answered: %+v", m)
	}
	if e := srv.peers.Get(host.id); e.IP != cmHostEndpoint || e.UDPAddr != nil {
		t.Fatalf("foreign heartbeat changed the CM entry: ip=%s udp=%v", e.IP, e.UDPAddr)
	}
	if rr := tcpRelay(srv, host.id, "uuid-still-ok", tech); rr == nil || rr.Uuid != "uuid-still-ok" {
		t.Fatalf("heartbeat from another endpoint disabled the CM target: %+v", rr)
	}
	// The attacker cannot re-prove the identity with a wrong key.
	attacker := newCMIdentity(host.id, "x", 32)
	if got := registerPkResult(srv.processRegisterPk(attacker.registerPk(), "198.51.100.66:7001")); got != pb.RegisterPkResponse_NOT_SUPPORT {
		t.Fatalf("attacker RegisterPk = %v", got)
	}
	// The host's next connection (new endpoint) re-registers and moves the
	// binding; the old endpoint loses it.
	if got := registerPkResult(srv.processRegisterPk(host.registerPk(), "203.0.113.10:40002")); got != pb.RegisterPkResponse_OK {
		t.Fatalf("host re-register = %v", got)
	}
	asWS()
	if rr := tcpRelay(srv, host.id, "uuid-back-0001", tech); rr == nil || rr.Uuid != "uuid-back-0001" {
		t.Fatalf("re-registered CM host not routable: %+v", rr)
	}
	if resp := srv.handleRegisterPeerWS(&pb.RegisterPeer{Id: host.id}, cmHostEndpoint); resp != nil {
		t.Fatal("heartbeat from the previous endpoint accepted after re-registration")
	}
}

// A heartbeat that arrived BEFORE the host proved its identity leaves a foreign
// UDP address in the entry; the CM RegisterPk must remove it, so neither a
// UDP-delivered PunchHole nor a relay request can reach that address.
func TestCMPreRegistrationHeartbeatCannotMisroute(t *testing.T) {
	srv, _ := newCMSignalServer(t, config.EnrollmentModeOpen)
	_, dir := enableCM(t, 90*time.Second)
	srv.cfg.P2PFirst = false
	tech := newUDPPeer(t)
	registerInitiator(srv, "TECHUDP2", tech.addr, peer.ConnUDP)
	host := newCMIdentity("CMHOST05", "Q1", 32)
	publishCMAuth(t, dir, host, 10*time.Minute)

	attacker := newUDPPeer(t)
	srv.handleRegisterPeer(&pb.RegisterPeer{Id: host.id}, attacker.addr) // not bound yet: upstream path
	attacker.recv(300 * time.Millisecond)
	if got := registerPkResult(srv.processRegisterPk(host.registerPk(), cmHostEndpoint)); got != pb.RegisterPkResponse_OK {
		t.Fatalf("host RegisterPk = %v", got)
	}
	if e := srv.peers.Get(host.id); e.UDPAddr != nil {
		t.Fatalf("foreign UDP address kept after CM RegisterPk: %v", e.UDPAddr)
	}
	srv.handlePunchHoleRequest(&pb.PunchHoleRequest{Id: host.id}, tech.addr)
	srv.handlePunchHoleRequest(&pb.PunchHoleRequest{Id: host.id, ForceRelay: true}, tech.addr)
	srv.handleRequestRelay(&pb.RequestRelay{Id: host.id, Uuid: "misroute-uuid-1"}, tech.addr)
	if m := attacker.recv(500 * time.Millisecond); m != nil {
		t.Fatalf("pre-registration heartbeat endpoint received %+v", m)
	}
}

// UDP signaling: a non-forced PunchHole must not reach a stock target (P2P
// assist); a registered UDP CM host is reachable and a foreign heartbeat can
// neither take over nor disable it.
func TestCMUDPGateStockPunchAndHijack(t *testing.T) {
	srv, _ := newCMSignalServer(t, config.EnrollmentModeOpen)
	_, dir := enableCM(t, 90*time.Second)
	tech := newUDPPeer(t)
	registerInitiator(srv, "TECHUDP1", tech.addr, peer.ConnUDP)

	stockB := newUDPPeer(t)
	srv.peers.Put(&peer.Entry{ID: "STOCKUDP", UDPAddr: stockB.addr, IP: stockB.addr.String(), PK: []byte("stock-pk"),
		ConnType: peer.ConnUDP, LastReg: time.Now(), StatusTier: peer.StatusOnline})
	srv.cfg.P2PFirst = false
	srv.handlePunchHoleRequest(&pb.PunchHoleRequest{Id: "STOCKUDP"}, tech.addr)
	if m := stockB.recv(500 * time.Millisecond); m != nil {
		t.Fatalf("UDP PunchHole forwarded to a stock target in CM mode: %+v", m)
	}
	if m := tech.recv(time.Second); m.GetPunchHoleResponse() == nil || m.GetPunchHoleResponse().Failure != pb.PunchHoleResponse_ID_NOT_EXIST {
		t.Fatalf("UDP PunchHole to stock target not refused: %+v", m)
	}

	host := newCMIdentity("CMHOSTUD", "Q1", 32)
	hostSock := newUDPPeer(t)
	publishCMAuth(t, dir, host, 10*time.Minute)
	srv.handleRegisterPeer(&pb.RegisterPeer{Id: host.id}, hostSock.addr)
	hostSock.recv(500 * time.Millisecond) // RegisterPeerResponse
	if got := registerPkResult(srv.processRegisterPk(host.registerPk(), hostSock.addr.String())); got != pb.RegisterPkResponse_OK {
		t.Fatalf("host RegisterPk = %v", got)
	}
	attacker := newUDPPeer(t)
	srv.handleRegisterPeer(&pb.RegisterPeer{Id: host.id}, attacker.addr)
	srv.handleRequestRelay(&pb.RequestRelay{Id: host.id, Uuid: "udp-ok-uuid-01"}, tech.addr)
	if m := tech.recv(time.Second); m.GetRelayResponse() == nil || m.GetRelayResponse().Uuid != "udp-ok-uuid-01" {
		t.Fatalf("UDP RequestRelay to registered CM host refused: %+v", m)
	}
	if m := hostSock.recv(time.Second); m.GetRequestRelay() == nil {
		t.Fatalf("CM host did not receive the RequestRelay: %+v", m)
	}
	srv.handlePunchHoleRequest(&pb.PunchHoleRequest{Id: host.id}, tech.addr)
	if m := attacker.recv(500 * time.Millisecond); m != nil {
		t.Fatalf("foreign heartbeat endpoint received %+v", m)
	}
}

func TestCMInitiatorCannotChooseRelayOfCMTarget(t *testing.T) {
	srv, _ := newCMSignalServer(t, config.EnrollmentModeOpen)
	srv.cfg.RelayServers = "relay.cm.example:21117"
	_, dir := enableCM(t, 90*time.Second)
	tech := newUDPPeer(t)
	registerInitiator(srv, "TECHRLY1", tech.addr, peer.ConnUDP)
	host := newCMIdentity("CMHOST06", "Q1", 32)
	hostSock := newUDPPeer(t)
	publishCMAuth(t, dir, host, 10*time.Minute)
	srv.handleRegisterPeer(&pb.RegisterPeer{Id: host.id}, hostSock.addr)
	hostSock.recv(300 * time.Millisecond)
	if got := registerPkResult(srv.processRegisterPk(host.registerPk(), hostSock.addr.String())); got != pb.RegisterPkResponse_OK {
		t.Fatalf("host RegisterPk = %v", got)
	}
	evil := "evil.example.net:21117"
	if rr := srv.handleRequestRelayTCP(&pb.RequestRelay{Id: host.id, Uuid: "relay-choice-1", RelayServer: evil}, tech.addr, peer.ConnUDP).GetRelayResponse(); rr == nil || rr.RelayServer == evil || rr.Uuid == "" {
		t.Fatalf("TCP: initiator chose the relay of a CM target: %+v", rr)
	}
	if m := hostSock.recv(time.Second); m.GetRequestRelay() == nil || m.GetRequestRelay().RelayServer == evil {
		t.Fatalf("TCP: CM target told to use %+v", m)
	}
	srv.handleRequestRelay(&pb.RequestRelay{Id: host.id, Uuid: "relay-choice-2", RelayServer: evil}, tech.addr)
	if m := tech.recv(time.Second); m.GetRelayResponse() == nil || m.GetRelayResponse().RelayServer == evil {
		t.Fatalf("UDP: initiator chose the relay of a CM target: %+v", m)
	}
	if m := hostSock.recv(time.Second); m.GetRequestRelay() == nil || m.GetRequestRelay().RelayServer == evil {
		t.Fatalf("UDP: CM target told to use %+v", m)
	}
}

func TestCMRelayResponseForwardDisabled(t *testing.T) {
	srv, _ := newCMSignalServer(t, config.EnrollmentModeOpen)
	initiator := newUDPPeer(t)
	registerInitiator(srv, "INITRR01", initiator.addr, peer.ConnUDP)
	send := func() {
		srv.handleRelayResponseForward(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RelayResponse{RelayResponse: &pb.RelayResponse{
			SocketAddr: crypto.EncodeAddr(initiator.addr), Uuid: "spoofed-uuid-1", RelayServer: "evil.example.net:21117"}}}, udpAddr("198.51.100.66", 7000))
	}
	cmauthz.SetDefault(nil)
	send()
	if m := initiator.recv(time.Second); m.GetRelayResponse() == nil {
		t.Fatal("control: RelayResponse not forwarded with CM off")
	}
	enableCM(t, 90*time.Second)
	send()
	if m := initiator.recv(500 * time.Millisecond); m != nil {
		t.Fatalf("RelayResponse forwarded by socket_addr in CM mode: %+v", m)
	}
}

func TestCMDisablesUngatedP2PHandlers(t *testing.T) {
	srv, _ := newCMSignalServer(t, config.EnrollmentModeOpen)
	enableCM(t, 90*time.Second)
	victim := newUDPPeer(t)
	from := udpAddr("198.51.100.40", 51000)
	srv.handleFetchLocalAddr(&pb.FetchLocalAddr{SocketAddr: crypto.EncodeAddr(victim.addr)}, from)
	srv.handleLocalAddr(&pb.LocalAddr{SocketAddr: crypto.EncodeAddr(victim.addr)}, from)
	srv.handlePunchHoleSent(&pb.PunchHoleSent{SocketAddr: crypto.EncodeAddr(victim.addr), Id: "ANYID01"}, from, true)
	if m := victim.recv(500 * time.Millisecond); m != nil {
		t.Fatalf("ungated P2P/LAN signaling forwarded in CM mode: %+v", m)
	}
}

// --- in-process signal -> relay flow -----------------------------------------------

func startCMRelay(t *testing.T) (*relay.Server, int) {
	t.Helper()
	for i := 0; i < 20; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		ws, err := net.Listen("tcp", fmt.Sprintf(":%d", port+2))
		if err != nil {
			continue
		}
		ws.Close()
		cfg := config.DefaultConfig()
		cfg.RelayPort = port
		srv := relay.New(cfg)
		if err := srv.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.Stop)
		time.Sleep(100 * time.Millisecond)
		return srv, port
	}
	t.Fatal("no free relay ports")
	return nil, 0
}

// Relay halves dial from distinct loopback IPs (Linux routes 127.0.0.0/8):
// the CM host from cmHostIP, technicians from techIP.
const (
	cmHostIP = "127.0.0.2"
	techIP   = "127.0.0.1"
)

func localDialer(ip string) *net.Dialer {
	return &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
}

func wsRelayDial(t *testing.T, port int, uuid, fromIP string) *websocket.Conn {
	t.Helper()
	d := localDialer(fromIP)
	opts := &websocket.DialOptions{HTTPClient: &http.Client{Transport: &http.Transport{DialContext: d.DialContext}}}
	c, _, err := websocket.Dial(t.Context(), fmt.Sprintf("ws://127.0.0.1:%d/", port+2), opts)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := proto.Marshal(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RequestRelay{RequestRelay: &pb.RequestRelay{Uuid: uuid}}})
	if err := c.Write(t.Context(), websocket.MessageBinary, data); err != nil {
		t.Fatal(err)
	}
	return c
}

func tcpRelayDial(t *testing.T, port int, uuid, fromIP string) net.Conn {
	t.Helper()
	c, err := localDialer(fromIP).Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	if err := codec.WriteRawProto(c, &pb.RendezvousMessage{Union: &pb.RendezvousMessage_RequestRelay{RequestRelay: &pb.RequestRelay{Uuid: uuid}}}); err != nil {
		t.Fatal(err)
	}
	return c
}

func waitCM(t *testing.T, reg *cmauthz.Registry, id, want string, pairs int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s, n, _ := reg.SessionState(id); s == want && n == pairs {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	s, n, _ := reg.SessionState(id)
	t.Fatalf("CM state %s = %s/%d, want %s/%d", id, s, n, want, pairs)
}

func TestCMSignalRelayLifecycleInProcess(t *testing.T) {
	relaySrv, port := startCMRelay(t)
	srv, _ := newCMSignalServer(t, config.EnrollmentModeOpen)
	srv.cfg.RelayServers = fmt.Sprintf("127.0.0.1:%d", port)
	srv.localIP.Store("127.0.0.1")
	reg, dir := enableCM(t, 1*time.Second)

	tech := udpAddr("198.51.100.50", 51000)
	registerInitiator(srv, "TECHWS01", tech, peer.ConnWS)
	host := newCMIdentity("CMHOSTWS", "Q-77", 32)
	publishCMAuth(t, dir, host, 10*time.Minute)
	if got := registerPkResult(srv.processRegisterPk(host.registerPk(), cmHostIP+":40001")); got != pb.RegisterPkResponse_OK {
		t.Fatalf("RegisterPk = %v", got)
	}
	srv.peers.Get(host.id).ConnType = peer.ConnWS // as bindPeerWSConn does

	// Stock pair through the relay with a self-chosen UUID: refused.
	a := wsRelayDial(t, port, "stock-free-ride", techIP)
	b := wsRelayDial(t, port, "stock-free-ride", cmHostIP)
	time.Sleep(300 * time.Millisecond)
	if relaySrv.TotalRelayed.Load() != 0 {
		t.Fatal("unbound UUID relayed in CM mode")
	}
	a.CloseNow()
	b.CloseNow()

	// An initiator obtains a valid ticket for the CM target but pairs two of
	// its own connections: refused, the authorization stays.
	if rr := srv.handleRequestRelayTCP(&pb.RequestRelay{Id: host.id, Uuid: "self-pair-uuid-01"}, tech, peer.ConnWS).GetRelayResponse(); rr == nil || rr.Uuid == "" {
		t.Fatalf("RequestRelay refused: %+v", rr)
	}
	s1 := wsRelayDial(t, port, "self-pair-uuid-01", techIP)
	s2 := wsRelayDial(t, port, "self-pair-uuid-01", techIP)
	time.Sleep(300 * time.Millisecond)
	if relaySrv.TotalRelayed.Load() != 0 || !cmAuthExists(dir, host.id) {
		t.Fatal("self-pair on a CM ticket was relayed or consumed the authorization")
	}
	s1.CloseNow()
	s2.CloseNow()

	// Technician (WS) -> signal -> relay ticket -> real pair.
	rr := srv.handleRequestRelayTCP(&pb.RequestRelay{Id: host.id, Uuid: "relay-pair-uuid-1"}, tech, peer.ConnWS).GetRelayResponse()
	if rr == nil || rr.Uuid != "relay-pair-uuid-1" {
		t.Fatalf("RequestRelay refused: %+v", rr)
	}
	if !cmAuthExists(dir, host.id) {
		t.Fatal("authorization consumed before the relay pair")
	}
	h1 := wsRelayDial(t, port, "relay-pair-uuid-1", cmHostIP)
	time.Sleep(150 * time.Millisecond)
	if !cmAuthExists(dir, host.id) {
		t.Fatal("authorization consumed by half a pair")
	}
	t1 := wsRelayDial(t, port, "relay-pair-uuid-1", techIP)
	waitCM(t, reg, host.id, "ACTIVE", 1)
	if cmAuthExists(dir, host.id) {
		t.Fatal("authorization not consumed by the first real pair")
	}
	if err := t1.Write(t.Context(), websocket.MessageBinary, []byte("frame")); err != nil {
		t.Fatal(err)
	}
	if _, got, err := h1.Read(t.Context()); err != nil || string(got) != "frame" {
		t.Fatalf("relay data: %q %v", got, err)
	}

	// Second capability pair (e.g. file transfer) over native TCP relay.
	srv.peers.Get(host.id).ConnType = peer.ConnTCP
	registerInitiator(srv, "TECHTCP1", udpAddr("198.51.100.51", 51000), peer.ConnTCP)
	rr = tcpRelay(srv, host.id, "relay-pair-uuid-2", udpAddr("198.51.100.51", 51000))
	if rr == nil || rr.Uuid != "relay-pair-uuid-2" {
		t.Fatalf("second RequestRelay refused: %+v", rr)
	}
	h2 := tcpRelayDial(t, port, "relay-pair-uuid-2", cmHostIP)
	t2 := tcpRelayDial(t, port, "relay-pair-uuid-2", techIP)
	waitCM(t, reg, host.id, "ACTIVE", 2)

	// Replaying a used relay UUID does not create a pair.
	r1 := tcpRelayDial(t, port, "relay-pair-uuid-2", cmHostIP)
	r2 := tcpRelayDial(t, port, "relay-pair-uuid-2", techIP)
	time.Sleep(300 * time.Millisecond)
	waitCM(t, reg, host.id, "ACTIVE", 2)
	r1.Close()
	r2.Close()

	h1.CloseNow()
	t1.CloseNow()
	waitCM(t, reg, host.id, "ACTIVE", 1)
	h2.Close()
	t2.Close()
	waitCM(t, reg, host.id, "RECONNECT_GRACE", 0)

	// Reconnect inside grace from RAM (no file any more).
	rr = tcpRelay(srv, host.id, "relay-pair-uuid-3", udpAddr("198.51.100.51", 51000))
	if rr == nil || rr.Uuid != "relay-pair-uuid-3" {
		t.Fatalf("reconnect RequestRelay refused: %+v", rr)
	}
	h3 := tcpRelayDial(t, port, "relay-pair-uuid-3", cmHostIP)
	t3 := tcpRelayDial(t, port, "relay-pair-uuid-3", techIP)
	waitCM(t, reg, host.id, "ACTIVE", 1)
	h3.Close()
	t3.Close()
	waitCM(t, reg, host.id, "RECONNECT_GRACE", 0)

	// Grace timeout: the target is closed; a new request is needed.
	time.Sleep(1200 * time.Millisecond)
	waitCM(t, reg, host.id, "NONE", 0)
	if rr := tcpRelay(srv, host.id, "relay-pair-uuid-4", udpAddr("198.51.100.51", 51000)); rr == nil || rr.Uuid != "" {
		t.Fatalf("routable after grace timeout: %+v", rr)
	}
}
