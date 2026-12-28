//go:build e2e

// CM mode (CM_AUTHZ_DIR): only a host for which the CM Server wrote
// <ID>.auth may be a target. The tests play the CM Server and write the files
// into the shared spool the way it must (temp file, 0640, group 10001, rename).
//
// Author: Simon Zaicek
// Created: 2026-11-25

package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	pb "github.com/unitronix/betterdesk-server/proto"
)

const betterdeskGID = 10001

func authPath(id string) string { return filepath.Join(env.cmSpool, id+".auth") }

func writeAuth(t *testing.T, id identity, expires time.Time) {
	t.Helper()
	doc, err := json.Marshal(map[string]any{
		"v":           1,
		"request_id":  "E2E-" + uuid.NewString(),
		"rustdesk_id": id.ID,
		"uuid":        base64.StdEncoding.EncodeToString(id.UUID),
		"pk":          base64.StdEncoding.EncodeToString(id.PK),
		"expires_at":  expires.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	tmp, err := os.CreateTemp(env.cmSpool, ".tmp-"+id.ID+"-")
	if err != nil {
		t.Fatalf("create temp file in %s: %v", env.cmSpool, err)
	}
	_, werr := tmp.Write(append(doc, '\n'))
	serr := tmp.Sync()
	cerr := tmp.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		t.Fatalf("write %s: %v", tmp.Name(), err)
	}
	if err := os.Chmod(tmp.Name(), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(tmp.Name(), 0, betterdeskGID); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp.Name(), authPath(id.ID)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(authPath(id.ID)) })
}

func authExists(t *testing.T, id string) bool {
	t.Helper()
	_, err := os.Stat(authPath(id))
	if err == nil {
		return true
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return false
}

// assertNotRoutable checks that the technician cannot reach the host and that
// the host is never asked to join a relay.
func assertNotRoutable(t *testing.T, h *host, tc *technician) {
	t.Helper()
	ph := tc.punchHole(h.ID)
	if len(ph.GetSocketAddr()) != 0 || ph.GetFailure() != pb.PunchHoleResponse_ID_NOT_EXIST {
		t.Fatalf("PunchHole to %s: failure %v socket_addr %x, want ID_NOT_EXIST and empty", h.ID, ph.GetFailure(), ph.GetSocketAddr())
	}
	rr := tc.requestRelay(h.ID, uuid.New().String(), "wss://"+h.domain+"/ws/relay")
	if rr.GetRefuseReason() != "Not authorized" {
		t.Fatalf("RequestRelay to %s: refuse_reason %q, want \"Not authorized\"", h.ID, rr.GetRefuseReason())
	}
	h.sig.expectNone("RequestRelay", 2*time.Second, func(m *pb.RendezvousMessage) bool { return m.GetRequestRelay() != nil })
}

func TestCMAuthorizedSession(t *testing.T) {
	serverKey := serverPubKey(t, env.cmDomain)
	id := newIdentity(t)
	writeAuth(t, id, time.Now().Add(10*time.Minute))
	h := mustConnectHost(t, env.cmDomain, id)
	tc := newTechnician(t, env.cmDomain)

	relayUUID := relaySession(t, serverKey, h, tc)

	if authExists(t, id.ID) {
		t.Fatalf("%s.auth was not consumed by the first relay pair", id.ID)
	}
	found := false
	waitFor(t, "relay_request audit row", 10*time.Second, func() bool {
		for _, row := range auditConnections(t, env.cmDomain, env.cmAPIKey, id.ID) {
			if row.Action == "relay_request" && row.SessionID == relayUUID && row.IP == env.tech.srcIP {
				found = true
			}
		}
		return found
	})
}

func TestCMHostWithoutAuthorization(t *testing.T) {
	id := newIdentity(t)
	h := mustConnectHost(t, env.cmDomain, id)
	assertNotRoutable(t, h, newTechnician(t, env.cmDomain))

	time.Sleep(time.Second)
	if rows := auditConnections(t, env.cmDomain, env.cmAPIKey, id.ID); len(rows) != 0 {
		t.Fatalf("CM mode audited %d refused requests for %s, want none: %+v", len(rows), id.ID, rows)
	}
}

func TestCMExpiredAuthorization(t *testing.T) {
	id := newIdentity(t)
	writeAuth(t, id, time.Now().Add(-time.Minute))
	h := mustConnectHost(t, env.cmDomain, id)
	assertNotRoutable(t, h, newTechnician(t, env.cmDomain))
}

func TestCMIdentityMismatch(t *testing.T) {
	id := newIdentity(t)
	writeAuth(t, id, time.Now().Add(10*time.Minute))

	otherKey := newIdentity(t)
	otherKey.ID, otherKey.UUID = id.ID, id.UUID
	otherUUID := newIdentity(t)
	otherUUID.ID, otherUUID.PK = id.ID, id.PK

	for name, wrong := range map[string]identity{"another key": otherKey, "another UUID": otherUUID} {
		if _, res := connectHost(t, env.cmDomain, wrong); res != pb.RegisterPkResponse_NOT_SUPPORT {
			t.Fatalf("RegisterPk of a CM target with %s: %v, want NOT_SUPPORT", name, res)
		}
	}
	if !authExists(t, id.ID) {
		t.Fatalf("%s.auth disappeared after refused registrations", id.ID)
	}
	mustConnectHost(t, env.cmDomain, id)
}

// The relay protocol carries no identity: the technician must not be able to
// pair two of its own connections on a ticket issued for a CM host. This also
// proves that the relay sees the real client IPs behind nginx (revision C).
func TestCMTechnicianCannotPairAlone(t *testing.T) {
	serverKey := serverPubKey(t, env.cmDomain)
	id := newIdentity(t)
	writeAuth(t, id, time.Now().Add(10*time.Minute))
	h := mustConnectHost(t, env.cmDomain, id)
	tc := newTechnician(t, env.cmDomain)

	ph := tc.punchHole(id.ID)
	if len(ph.GetSocketAddr()) == 0 {
		t.Fatalf("PunchHole to authorized CM host %s failed: %v", id.ID, ph.GetFailure())
	}
	relayUUID := uuid.New().String()
	rr := tc.requestRelay(id.ID, relayUUID, ph.GetRelayServer())
	if rr.GetRefuseReason() != "" {
		t.Fatalf("RequestRelay refused: %q", rr.GetRefuseReason())
	}
	h.sig.expect("RequestRelay for the host", func(m *pb.RendezvousMessage) bool {
		return m.GetRequestRelay().GetUuid() == relayUUID
	})

	a := dialRelay(t, env.tech, rr.GetRelayServer(), relayUUID, "technician relay 1")
	b := dialRelay(t, env.tech, rr.GetRelayServer(), relayUUID, "technician relay 2")
	assertNoPair(t, a, b)
	if !authExists(t, id.ID) {
		t.Fatalf("a refused pair consumed %s.auth", id.ID)
	}

	relaySession(t, serverKey, h, tc)
	if authExists(t, id.ID) {
		t.Fatalf("%s.auth was not consumed by the legitimate pair", id.ID)
	}
}

// Under /bd on the CDESK domain only the signal and relay sockets and the
// sysinfo report of a host are public.
func TestCMPublicPath(t *testing.T) {
	base := env.cmDomain + "/bd"
	for _, p := range []string{"/api/health", "/api/heartbeat", "/api/sysinfo_ver", "/api/peers", "/api/login", "/api/server/pubkey", "/login", "/"} {
		if r := env.tech.do(t, http.MethodGet, "https://"+base+p, env.cmAPIKey, nil); r.status != http.StatusNotFound {
			t.Fatalf("GET /bd%s: status %d, want 404", p, r.status)
		}
	}

	id := newIdentity(t)
	writeAuth(t, id, time.Now().Add(10*time.Minute))
	h := mustConnectHost(t, base, id)
	for want, who := range map[string]identity{"SYSINFO_UPDATED": id, "ID_NOT_FOUND": {ID: id.ID, UUID: newIdentity(t).UUID}} {
		r := env.hosts.do(t, http.MethodPost, "https://"+base+"/api/sysinfo", "", map[string]any{"id": who.ID, "uuid": who.UUID, "hostname": "e2e"})
		if r.status != http.StatusOK || string(r.body) != want {
			t.Fatalf("POST /bd/api/sysinfo: status %d body %q, want %s", r.status, r.body, want)
		}
	}
	ph := newTechnician(t, base).punchHole(h.ID)
	if len(ph.GetSocketAddr()) == 0 {
		t.Fatalf("PunchHole through /bd failed: %v", ph.GetFailure())
	}
	url := "wss://" + base + "/ws/relay"
	ctx, cancel := context.WithTimeout(context.Background(), ioTimeout)
	defer cancel()
	ws, _, err := dialWS(ctx, env.tech, url, "")
	if err != nil {
		t.Fatalf("dial %s: %v", url, err)
	}
	ws.CloseNow()
}

// Open registration alone opens nothing: a stranger that registers its own
// client still reaches only authorized targets.
func TestCMRegisteredStranger(t *testing.T) {
	h := mustConnectHost(t, env.cmDomain, newIdentity(t))
	tc := newTechnician(t, env.cmDomain)
	stranger := newIdentity(t)
	tc.sig.send(registerPeerMsg(stranger.ID))
	if res := registerPk(tc.sig, stranger); res != pb.RegisterPkResponse_OK {
		t.Fatalf("RegisterPk of the stranger: %v, want OK", res)
	}
	assertNotRoutable(t, h, tc)
}
