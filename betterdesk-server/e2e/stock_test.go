//go:build e2e

// Stock mode: the server without CM_AUTHZ_DIR.
//
// Author: Simon Zaicek
// Created: 2026-11-25

package e2e

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	pb "github.com/unitronix/betterdesk-server/proto"
)

type healthResp struct {
	Status              string `json:"status"`
	PeersWS             int    `json:"peers_ws"`
	RelayActiveSessions int64  `json:"relay_active_sessions"`
	Connection          struct {
		AlwaysUseRelay bool   `json:"always_use_relay"`
		RelayServers   string `json:"relay_servers"`
	} `json:"connection"`
}

func health(t *testing.T, domain string) healthResp {
	t.Helper()
	var h healthResp
	env.hosts.getJSON(t, "https://"+domain+"/bdapi/health", "", &h)
	return h
}

func TestStockEdge(t *testing.T) {
	d := env.domain

	r := env.hosts.do(t, http.MethodGet, "http://"+d+"/devices", "", nil)
	if r.status != http.StatusMovedPermanently || r.header.Get("Location") != "https://"+d+"/devices" {
		t.Fatalf("http://%s/devices: status %d Location %q, want 301 to https", d, r.status, r.header.Get("Location"))
	}

	h := health(t, d)
	if h.Status != "ok" {
		t.Fatalf("/bdapi/health status = %q", h.Status)
	}
	if !h.Connection.AlwaysUseRelay {
		t.Fatal("/bdapi/health: always_use_relay is false, compose sets ALWAYS_USE_RELAY=Y")
	}
	if want := "wss://" + d + "/ws/relay"; h.Connection.RelayServers != want {
		t.Fatalf("/bdapi/health relay_servers = %q, want %q", h.Connection.RelayServers, want)
	}

	if r := env.hosts.do(t, http.MethodGet, "https://"+d+"/health", "", nil); r.status != http.StatusOK {
		t.Fatalf("console /health: status %d, body %.200s", r.status, r.body)
	}

	serverPubKey(t, d)

	if r := env.hosts.do(t, http.MethodGet, "https://"+d+"/bdapi/peers", "", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("/bdapi/peers without credentials: status %d, want 401", r.status)
	}
	if r := env.hosts.do(t, http.MethodGet, "https://"+d+"/bdapi/peers", "wrong-"+env.apiKey, nil); r.status != http.StatusUnauthorized {
		t.Fatalf("/bdapi/peers with a wrong API key: status %d, want 401", r.status)
	}
	if r := env.hosts.do(t, http.MethodGet, "https://"+d+"/bdapi/peers", env.apiKey, nil); r.status != http.StatusOK {
		t.Fatalf("/bdapi/peers with the server API key: status %d, body %.200s", r.status, r.body)
	}
}

func TestStockWebSocketOrigin(t *testing.T) {
	for _, path := range []string{"/ws/id", "/ws/relay"} {
		url := "wss://" + env.domain + path
		for _, tc := range []struct {
			origin string
			ok     bool
		}{
			{"", true},
			{"https://" + env.domain, true},
			{"https://evil.example.com", false},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), ioTimeout)
			ws, resp, err := dialWS(ctx, env.tech, url, tc.origin)
			cancel()
			if tc.ok {
				if err != nil {
					t.Fatalf("%s with Origin %q: %v", path, tc.origin, err)
				}
				ws.CloseNow()
				continue
			}
			if err == nil {
				ws.CloseNow()
				t.Fatalf("%s accepted foreign Origin %q", path, tc.origin)
			}
			if resp == nil || resp.StatusCode != http.StatusForbidden {
				status := 0
				if resp != nil {
					status = resp.StatusCode
				}
				t.Fatalf("%s with Origin %q: status %d (%v), want 403", path, tc.origin, status, err)
			}
		}
	}
}

func TestStockHostRegistration(t *testing.T) {
	id := newIdentity(t)
	mustConnectHost(t, env.domain, id)

	p := getPeer(t, env.domain, env.apiKey, id.ID)
	if !p.LiveOnline {
		t.Fatalf("host %s registered but the API reports it offline", id.ID)
	}
	if !bytes.Equal(p.PK, id.PK) {
		t.Fatalf("stored pk of %s = %x, want %x", id.ID, p.PK, id.PK)
	}
	if h := health(t, env.domain); h.PeersWS < 1 {
		t.Fatalf("/bdapi/health peers_ws = %d, want >= 1", h.PeersWS)
	}
}

func TestStockIdentityTakeoverRejected(t *testing.T) {
	id := newIdentity(t)
	mustConnectHost(t, env.domain, id)

	attacker := newIdentity(t)
	attacker.ID = id.ID
	sig := dialSignal(t, env.tech, env.domain, "attacker")
	if res := registerPk(sig, attacker); res != pb.RegisterPkResponse_UUID_MISMATCH {
		t.Fatalf("RegisterPk of an online ID with another UUID/key: %v, want UUID_MISMATCH", res)
	}
	if p := getPeer(t, env.domain, env.apiKey, id.ID); !bytes.Equal(p.PK, id.PK) {
		t.Fatalf("pk of %s changed to %x after the rejected takeover", id.ID, p.PK)
	}
}

func TestStockOfflineTarget(t *testing.T) {
	tc := newTechnician(t, env.domain)
	missing := newIdentity(t).ID

	ph := tc.punchHole(missing)
	if len(ph.GetSocketAddr()) != 0 || ph.GetFailure() != pb.PunchHoleResponse_OFFLINE {
		t.Fatalf("PunchHole to unknown ID: failure %v socket_addr %x, want OFFLINE and empty", ph.GetFailure(), ph.GetSocketAddr())
	}
	rr := tc.requestRelay(missing, uuid.New().String(), "")
	if rr.GetRefuseReason() == "" {
		t.Fatalf("RequestRelay to unknown ID was not refused: %v", rr)
	}
}

func TestStockRelaySession(t *testing.T) {
	serverKey := serverPubKey(t, env.domain)
	id := newIdentity(t)
	h := mustConnectHost(t, env.domain, id)
	tc := newTechnician(t, env.domain)

	relayUUID := relaySession(t, serverKey, h, tc)

	if hl := health(t, env.domain); hl.RelayActiveSessions < 1 {
		t.Fatalf("/bdapi/health relay_active_sessions = %d during an open session", hl.RelayActiveSessions)
	}

	var punch, relay bool
	waitFor(t, "connection audit rows", 10*time.Second, func() bool {
		punch, relay = false, false
		for _, row := range auditConnections(t, env.domain, env.apiKey, id.ID) {
			if row.IP != env.tech.srcIP {
				continue
			}
			switch {
			case row.Action == "punch_hole":
				punch = true
			case row.Action == "relay_request" && row.SessionID == relayUUID:
				relay = true
			}
		}
		return punch && relay
	})

	saveState(t, sharedState{
		ServerKey: base64.StdEncoding.EncodeToString(serverKey),
		Host:      id,
		HostIDs:   []string{id.ID},
	})
	t.Logf("relay session %s for host %s passed, state saved", relayUUID, id.ID)
}
