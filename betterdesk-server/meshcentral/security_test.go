// Regression tests for the access control of the MeshCentral endpoints.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package meshcentral

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/unitronix/betterdesk-server/auth"
	"github.com/unitronix/betterdesk-server/config"
	"github.com/unitronix/betterdesk-server/db"
	"github.com/unitronix/betterdesk-server/ratelimit"
)

func wsURL(srv *httptest.Server, path string) string {
	return "ws" + strings.TrimPrefix(srv.URL, "http") + path
}

func dialWS(t *testing.T, url string) *websocket.Conn {
	t.Helper()
	conn, _, err := websocket.Dial(t.Context(), url, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseNow() })
	return conn
}

// connectAgent registers an authenticated agent and returns the agent's side of its socket.
func connectAgent(t *testing.T, gw *Gateway, peerID string) *websocket.Conn {
	t.Helper()
	accepted := make(chan *websocket.Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err == nil {
			accepted <- c
			<-r.Context().Done()
		}
	}))
	t.Cleanup(srv.Close)
	agent := dialWS(t, wsURL(srv, "/"))
	gw.agents.Store(peerID, &AgentConn{gw: gw, conn: <-accepted, peerID: peerID, meshNodeID: "node-" + peerID, authenticated: true})
	return agent
}

// received returns the first message within a short time, or "".
func received(conn *websocket.Conn) string {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, data, err := conn.Read(ctx)
	if err != nil {
		return ""
	}
	return string(data)
}

func TestControlActionsNeedPermissionAndScope(t *testing.T) {
	for name, tc := range map[string]struct {
		perms   []string
		command string
		want    []string
	}{
		"viewer cannot run commands":    {[]string{auth.PermDeviceView}, "runcommands", nil},
		"viewer cannot power off":       {[]string{auth.PermDeviceView}, "devicepower", nil},
		"terminal does not power off":   {[]string{auth.PermDeviceView, auth.PermMeshTerminal}, "devicepower", nil},
		"terminal reaches own device":   {[]string{auth.PermDeviceView, auth.PermMeshTerminal}, "runcommands", []string{"MINE01"}},
		"power reaches only own device": {[]string{auth.PermDeviceView, auth.PermMeshPower}, "devicepower", []string{"MINE01"}},
	} {
		t.Run(name, func(t *testing.T) {
			gw, srv := newTestGateway(t)
			gw.SetControlAccess(func(*http.Request) ControlAccess {
				return ControlAccess{
					UserID:  "tester",
					Allowed: func(p string) bool { return slices.Contains(tc.perms, p) },
					InScope: func(id string) bool { return id == "MINE01" },
				}
			})
			agents := map[string]*websocket.Conn{"MINE01": connectAgent(t, gw, "MINE01"), "OTHER1": connectAgent(t, gw, "OTHER1")}
			control := dialWS(t, wsURL(srv, "/control.ashx"))
			_, nodes, err := control.Read(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(nodes), "MINE01") || strings.Contains(string(nodes), "OTHER1") {
				t.Fatalf("node list ignores the caller's scope: %s", nodes)
			}
			for id := range agents {
				msg, _ := json.Marshal(map[string]any{"action": tc.command, "nodeid": "node//node-" + id, "cmds": "id", "actiontype": 3})
				if err := control.Write(t.Context(), websocket.MessageText, msg); err != nil {
					t.Fatal(err)
				}
			}
			for id, agent := range agents {
				got := received(agent)
				if want := slices.Contains(tc.want, id); (got != "") != want {
					t.Errorf("agent %s received %q, expected delivery: %v", id, got, want)
				}
			}
		})
	}
}

func TestControlIsClosedWithoutAccessResolver(t *testing.T) {
	_, srv := newTestGateway(t)
	_, resp, err := websocket.Dial(t.Context(), wsURL(srv, "/control.ashx"), nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("control channel accepted an unauthenticated caller: %v", err)
	}
}

// openTunnel starts a tunnel and returns the URLs of the operator and of the agent.
func openTunnel(t *testing.T, gw *Gateway, srv *httptest.Server, agent *websocket.Conn, viewOnly bool) (relayID, browserURL, agentURL string) {
	t.Helper()
	relayID, path, err := gw.CreateDesktopTunnel(t.Context(), "MINE01", "tester", "/", false, viewOnly)
	if err != nil {
		t.Fatal(err)
	}
	var msg struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal([]byte(received(agent)), &msg); err != nil {
		t.Fatal(err)
	}
	return relayID, wsURL(srv, path), wsURL(srv, strings.TrimPrefix(msg.Value, "*"))
}

func TestRelayNeedsItsOwnCookie(t *testing.T) {
	gw, srv := newTestGateway(t)
	agent := connectAgent(t, gw, "MINE01")
	relayID, browserURL, _ := openTunnel(t, gw, srv, agent, false)
	otherID, _, _ := openTunnel(t, gw, srv, agent, false)
	unbound, _ := gw.cookies.Encode(&RelayCookieData{RUserID: "tester"}, 240)

	for name, tc := range map[string]struct {
		url    string
		status int
	}{
		"no cookie":             {wsURL(srv, "/meshrelay.ashx?p=2&browser=1&id="+relayID), 401},
		"free relay":            {wsURL(srv, "/meshrelay.ashx?p=1&id=whatever"), 401},
		"cookie without relay":  {wsURL(srv, "/meshrelay.ashx?p=2&id="+relayID+"&auth="+unbound), 403},
		"cookie of other relay": {strings.Replace(browserURL, relayID, otherID, 1), 403},
		"own cookie":            {browserURL, 101},
	} {
		conn, resp, err := websocket.Dial(t.Context(), tc.url, nil)
		if conn != nil {
			conn.CloseNow()
		}
		if resp == nil || resp.StatusCode != tc.status {
			t.Errorf("%s: %v, want status %d (%v)", name, resp, tc.status, err)
		}
	}
}

func TestViewOnlyInputDoesNotReachAgent(t *testing.T) {
	for _, viewOnly := range []bool{true, false} {
		gw, srv := newTestGateway(t)
		_, browserURL, agentURL := openTunnel(t, gw, srv, connectAgent(t, gw, "MINE01"), viewOnly)
		// The browser parameter does not decide who is the agent.
		viewer := dialWS(t, strings.Replace(browserURL, "browser=1", "browser=0", 1))
		agent := dialWS(t, agentURL)
		if got := received(agent); got != RelayConnectSignal(false) {
			t.Fatalf("agent was not paired: %q", got)
		}

		mouse, refresh := []byte{0, 2, 0, 4}, []byte{0, 6, 0, 4}
		hidden := append(append([]byte{}, refresh...), mouse...)
		for _, input := range [][]byte{mouse, hidden, {0, 1, 0, 6, 0, 65}} {
			if err := viewer.Write(t.Context(), websocket.MessageBinary, input); err != nil {
				t.Fatal(err)
			}
		}
		if err := viewer.Write(t.Context(), websocket.MessageBinary, refresh); err != nil {
			t.Fatal(err)
		}
		want := string(mouse)
		if viewOnly {
			want = string(refresh)
		}
		if got := received(agent); got != want {
			t.Errorf("view only %v: agent received %x first, want %x", viewOnly, got, want)
		}
	}
}

func TestMeshAgentNeedsMeshIDAndApproval(t *testing.T) {
	gw, _ := newTestGateway(t)
	valid := gw.DefaultMeshIDHex()
	register := func(node, meshID string) error {
		_, err := gw.registerAgent(&AgentConn{gw: gw, meshNodeID: node, meshIDHex: meshID, hostname: "PC-1", clientIP: "203.0.113.5"})
		return err
	}
	if register("node-aaaaaaaaaaaaaaaa", strings.Repeat("A", 96)) == nil {
		t.Error("an agent with an unknown mesh ID registered")
	}
	if err := register("node-aaaaaaaaaaaaaaaa", valid); err != nil {
		t.Fatalf("open enrollment: %v", err)
	}
	peerID := meshPeerID("node-aaaaaaaaaaaaaaaa")

	gw.cfg.EnrollmentMode = config.EnrollmentModeLocked
	if err := register("node-aaaaaaaaaaaaaaaa", valid); err != nil {
		t.Errorf("a known agent was refused: %v", err)
	}
	if register("node-bbbbbbbbbbbbbbbb", valid) == nil {
		t.Error("a new agent registered in locked mode")
	}
	if register("node-aaaaaaaaaa-other-key", valid) == nil {
		t.Error("another key took over the device")
	}

	gw.cfg.EnrollmentMode = config.EnrollmentModeManaged
	if register("node-cccccccccccccccc", valid) == nil {
		t.Error("a new agent registered without approval")
	}
	if pending, _ := gw.db.GetConfig("pending_device_" + meshPeerID("node-cccccccccccccccc")); !strings.Contains(pending, "PC-1") {
		t.Errorf("the new agent does not wait for approval: %q", pending)
	}

	if err := gw.db.BanPeer(peerID, "test"); err != nil {
		t.Fatal(err)
	}
	if register("node-aaaaaaaaaaaaaaaa", valid) == nil {
		t.Error("a banned agent registered")
	}
}

func TestHybridLinkNeedsTheSameAddress(t *testing.T) {
	for ip, linked := range map[string]string{"203.0.113.5": "DESKTOP1", "198.51.100.66": ""} {
		gw, _ := newTestGateway(t)
		if err := gw.db.UpsertPeer(&db.Peer{ID: "DESKTOP1", Hostname: "PC-1", IP: "203.0.113.5:50000"}); err != nil {
			t.Fatal(err)
		}
		id, err := gw.registerAgent(&AgentConn{gw: gw, meshNodeID: "node-aaaaaaaaaaaaaaaa", meshIDHex: gw.DefaultMeshIDHex(), hostname: "PC-1", clientIP: ip})
		if err != nil {
			t.Fatal(err)
		}
		if p, _ := gw.db.GetPeer(id); p.LinkedPeerID != linked {
			t.Errorf("agent from %s linked to %q, want %q", ip, p.LinkedPeerID, linked)
		}
	}
}

func TestForwardedAddressNeedsTrustedProxy(t *testing.T) {
	gw, srv := newTestGateway(t)
	gw.limiter = ratelimit.NewIPLimiter(1, time.Minute, time.Minute)
	for i, want := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
		req, _ := http.NewRequest("GET", srv.URL+"/meshrelay.ashx?id=x", nil)
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("request %d: %d, want %d", i, resp.StatusCode, want)
		}
	}
}
