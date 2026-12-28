// Regression tests for the authentication of CDAP devices.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package cdap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/unitronix/betterdesk-server/auth"
	"github.com/unitronix/betterdesk-server/config"
	"github.com/unitronix/betterdesk-server/db"
	"github.com/unitronix/betterdesk-server/peer"
)

const testPassword = "Correct-Horse-1"

type testGateway struct {
	*Gateway
	t   *testing.T
	url string
}

func newTestGateway(t *testing.T) *testGateway {
	t.Helper()
	database, err := db.OpenSQLite(filepath.Join(t.TempDir(), "cdap.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(); err != nil {
		t.Fatal(err)
	}
	g := New(config.DefaultConfig(), database, peer.NewMap(), nil)
	g.SetJWTManager(auth.NewJWTManager("cdap-test-secret", time.Hour))
	g.ctx, g.cancel = t.Context(), func() {}
	srv := httptest.NewServer(http.HandlerFunc(g.handleWebSocket))
	t.Cleanup(func() { srv.Close(); database.Close() })
	hash, _ := auth.HashPassword(testPassword)
	for _, u := range []struct{ name, role string }{{"op1", auth.RoleOperator}, {"op2", auth.RoleOperator}, {"view", auth.RoleViewer}, {"root", auth.RoleSuperAdmin}} {
		if err := database.CreateUser(&db.User{Username: u.name, PasswordHash: hash, Role: u.role, AuthProvider: db.AuthProviderLocal}); err != nil {
			t.Fatal(err)
		}
	}
	return &testGateway{g, t, "ws" + strings.TrimPrefix(srv.URL, "http")}
}

func (g *testGateway) token(name, peerID string) string {
	g.t.Helper()
	plain := name + "-0123456789"
	sum := sha256.Sum256([]byte(plain))
	if err := g.db.CreateDeviceToken(&db.DeviceToken{Token: plain, TokenHash: hex.EncodeToString(sum[:]), Name: name, PeerID: peerID, Status: db.TokenStatusPending}); err != nil {
		g.t.Fatal(err)
	}
	return plain
}

// connect authenticates and registers; it returns the issued token, or "" when refused.
func (g *testGateway) connect(p AuthPayload) string {
	g.t.Helper()
	conn, _, err := websocket.Dial(g.t.Context(), g.url, nil)
	if err != nil {
		g.t.Fatal(err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "")
	send := func(typ string, payload any) *Message {
		raw, _ := json.Marshal(payload)
		msg, _ := json.Marshal(Message{Type: typ, Payload: raw})
		if err := conn.Write(g.t.Context(), websocket.MessageText, msg); err != nil {
			g.t.Fatal(err)
		}
		reply, err := readMessage(g.t.Context(), conn)
		if err != nil {
			g.t.Fatal(err)
		}
		return reply
	}
	reply := send("auth", p)
	if reply.Type != "auth_result" {
		return ""
	}
	var result AuthResult
	if err := json.Unmarshal(reply.Payload, &result); err != nil {
		g.t.Fatal(err)
	}
	if reply = send("register", map[string]any{"manifest": map[string]any{"device": map[string]string{"name": "dev"}}}); reply.Type != "registered" {
		g.t.Fatalf("register: %s %s", reply.Type, reply.Payload)
	}
	return result.Token
}

func password(user, device string) AuthPayload {
	return AuthPayload{Method: "user_password", Username: user, Password: testPassword, DeviceID: device}
}

func TestDeviceTokenIsNotAnAPICredential(t *testing.T) {
	g := newTestGateway(t)
	issued := g.connect(AuthPayload{Method: "device_token", Token: g.token("new", ""), DeviceID: "SENSOR01"})
	if issued == "" {
		t.Fatal("a new device could not enroll with an unbound token")
	}
	if claims, err := g.jwt.Validate(issued); err == nil {
		t.Fatalf("the REST API would accept the device token as role %q", claims.Role)
	}
	if _, err := g.jwt.ValidateDevice(issued); err != nil {
		t.Fatalf("device token cannot be refreshed: %v", err)
	}
	if issued = g.connect(password("root", "SENSOR02")); issued == "" {
		t.Fatal("super admin was refused")
	} else if _, err := g.jwt.Validate(issued); err == nil {
		t.Fatal("the token issued for an account login works in the REST API")
	}
}

func TestDeviceTokenIsBoundToItsDevice(t *testing.T) {
	g := newTestGateway(t)
	g.db.UpsertPeer(&db.Peer{ID: "VICTIM01"})
	bound := g.token("bound", "SENSOR01")
	for name, p := range map[string]AuthPayload{
		"bound to another device":      {Method: "device_token", Token: bound, DeviceID: "VICTIM01"},
		"unbound over existing device": {Method: "device_token", Token: g.token("free", ""), DeviceID: "VICTIM01"},
		"missing device id":            {Method: "device_token", Token: bound},
	} {
		if g.connect(p) != "" {
			t.Errorf("%s: accepted", name)
		}
	}
	for range 2 {
		if g.connect(AuthPayload{Method: "device_token", Token: bound, DeviceID: "SENSOR01"}) == "" {
			t.Fatal("the device was refused with its own token")
		}
	}
}

func TestAccountCannotTakeOverDevice(t *testing.T) {
	g := newTestGateway(t)
	if g.connect(password("view", "SENSOR01")) != "" {
		t.Fatal("viewer registered a device")
	}
	for range 2 {
		if g.connect(password("op1", "SENSOR01")) == "" {
			t.Fatal("operator could not connect its own device")
		}
	}
	if g.connect(password("op2", "SENSOR01")) != "" {
		t.Fatal("operator took over a device of another account")
	}
	if g.connect(password("root", "SENSOR01")) == "" {
		t.Fatal("super admin was refused")
	}
}

func TestOpenSessionEndsWithItsCredentials(t *testing.T) {
	g := newTestGateway(t)
	user := func(name string) *db.User { u, _ := g.db.GetUser(name); return u }

	account := g.credentialCheck(password("op1", "NEWDEV01"), "op1")
	demoted := g.credentialCheck(password("op2", "NEWDEV02"), "op2")
	g.token("tok", "SENSOR01")
	token := g.credentialCheck(AuthPayload{Method: "device_token", Token: "tok-0123456789", DeviceID: "SENSOR01"}, "token:tok")
	for name, valid := range map[string]func() bool{"account": account, "demoted": demoted, "token": token} {
		if !valid() {
			t.Fatalf("%s: refused before any change", name)
		}
	}

	op1 := user("op1")
	op1.PasswordHash, _ = auth.HashPassword("Another-Horse-2")
	op2 := user("op2")
	op2.Role = auth.RoleViewer
	dt, _ := g.db.GetDeviceTokenByPeerID("SENSOR01")
	for _, err := range []error{g.db.UpdateUser(op1), g.db.UpdateUser(op2), g.db.RevokeDeviceToken(dt.ID)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for name, valid := range map[string]func() bool{"account": account, "demoted": demoted, "token": token} {
		if valid() {
			t.Errorf("%s: still accepted", name)
		}
	}
}
