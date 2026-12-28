// Regression tests for the access control of the REST API.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/unitronix/betterdesk-server/audit"
	"github.com/unitronix/betterdesk-server/auth"
	"github.com/unitronix/betterdesk-server/config"
	"github.com/unitronix/betterdesk-server/db"
	"github.com/unitronix/betterdesk-server/events"
	"github.com/unitronix/betterdesk-server/meshcentral"
	"github.com/unitronix/betterdesk-server/peer"
	"github.com/unitronix/betterdesk-server/ratelimit"
	"golang.org/x/crypto/bcrypt"
)

const secPassword = "Correct-Horse-1"

type secServer struct {
	t   *testing.T
	srv *Server
	db  db.Database
	url string
}

func newSecServer(t *testing.T, setup ...func(*config.Config, *Server)) *secServer {
	t.Helper()
	database := testSetupDB(t)
	cfg := config.DefaultConfig()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.APIPort = ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	srv := New(cfg, database, peer.NewMap(), nil, "test")
	srv.SetJWTManager(auth.NewJWTManager("test-secret", time.Hour))
	srv.SetAuditLogger(audit.NewLogger(""))
	for _, f := range setup {
		f(cfg, srv)
	}
	if err := srv.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Stop(); database.Close() })
	s := &secServer{t: t, srv: srv, db: database, url: fmt.Sprintf("http://127.0.0.1:%d", cfg.APIPort)}
	for i := 0; i < 100; i++ {
		if resp, err := http.Get(s.url + "/api/health"); err == nil {
			resp.Body.Close()
			return s
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("API did not start")
	return nil
}

// do sends a request; auth is "" (anonymous), "key" (admin API key) or a full Authorization value.
func (s *secServer) do(method, path, authz string, body any) (int, map[string]any) {
	s.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, s.url+path, rd)
	if err != nil {
		s.t.Fatal(err)
	}
	switch authz {
	case "":
	case "key":
		testAuthReq(req)
	default:
		req.Header.Set("Authorization", authz)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func (s *secServer) want(status int, method, path, authz string, body any) map[string]any {
	s.t.Helper()
	got, out := s.do(method, path, authz, body)
	if got != status {
		s.t.Fatalf("%s %s: status %d, want %d (%v)", method, path, got, status, out)
	}
	return out
}

func (s *secServer) user(name, role string) *db.User {
	s.t.Helper()
	hash, err := auth.HashPassword(secPassword)
	if err != nil {
		s.t.Fatal(err)
	}
	u := &db.User{Username: name, PasswordHash: hash, Role: role, AuthProvider: db.AuthProviderLocal}
	if err := s.db.CreateUser(u); err != nil {
		s.t.Fatal(err)
	}
	return u
}

func (s *secServer) login(name string) string {
	s.t.Helper()
	out := s.want(200, "POST", "/api/auth/login", "", map[string]string{"username": name, "password": secPassword})
	return "Bearer " + out["token"].(string)
}

func (s *secServer) org(id string, members map[string]string, devices ...string) {
	s.t.Helper()
	if err := s.db.CreateOrganization(&db.Organization{ID: id, Name: id, Slug: id, CreatedAt: time.Now().UTC()}); err != nil {
		s.t.Fatal(err)
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(secPassword), bcrypt.MinCost)
	for name, role := range members {
		if err := s.db.CreateOrgUser(&db.OrgUser{ID: id + "-" + name, OrgID: id, Username: name,
			PasswordHash: string(hash), Role: role, CreatedAt: time.Now().UTC()}); err != nil {
			s.t.Fatal(err)
		}
	}
	for _, d := range devices {
		if err := s.db.UpsertPeer(&db.Peer{ID: d, UUID: "aa", Hostname: d, Status: "ONLINE"}); err != nil {
			s.t.Fatal(err)
		}
		if err := s.db.AssignDeviceToOrg(&db.OrgDevice{OrgID: id, DeviceID: d}); err != nil {
			s.t.Fatal(err)
		}
	}
}

func (s *secServer) orgLogin(org, name string) string {
	s.t.Helper()
	out := s.want(200, "POST", "/api/org/login", "", map[string]string{"org_id": org, "username": name, "password": secPassword})
	return "Bearer " + out["token"].(string)
}

func TestOrgAdminIsNotServerAdmin(t *testing.T) {
	s := newSecServer(t)
	s.org("org-a", map[string]string{"boss": db.OrgRoleAdmin, "worker": db.OrgRoleOperator}, "DEVA00001")
	s.org("org-b", map[string]string{"other": db.OrgRoleUser}, "DEVB00001")
	boss := s.orgLogin("org-a", "boss")

	s.want(403, "GET", "/api/users", boss, nil)
	s.want(403, "POST", "/api/users", boss, map[string]string{"username": "evil", "password": secPassword, "role": "super_admin"})
	s.want(403, "GET", "/api/org/org-b/users", boss, nil)
	s.want(403, "GET", "/api/org/org-a/available-users", boss, nil)
	s.want(403, "GET", "/api/config/jwt_secret", boss, nil)
	s.want(403, "POST", "/api/org/org-a/devices", boss, map[string]string{"device_id": "DEVB00001"})

	s.want(200, "GET", "/api/org/org-a/users", boss, nil)
	s.want(201, "POST", "/api/org/org-a/users", boss, map[string]string{"username": "new", "password": secPassword, "role": "user"})
	s.want(403, "POST", "/api/org/org-a/users", boss, map[string]string{"username": "new2", "password": secPassword, "role": "owner"})
	s.want(200, "GET", "/api/peers/DEVA00001", boss, nil)
	s.want(403, "POST", "/api/peers/DEVA00001/exec", s.orgLogin("org-a", "worker"), map[string]string{"command": "id"})
}

func TestOrgUserDoesNotInheritServerAccount(t *testing.T) {
	s := newSecServer(t)
	s.user("root", auth.RoleSuperAdmin)
	if err := s.db.SaveAddressBook("root", "legacy", `{"tags":["secret-tag"],"peers":[]}`); err != nil {
		t.Fatal(err)
	}
	s.org("org-a", map[string]string{"root": db.OrgRoleUser})
	tok := s.orgLogin("org-a", "root")

	s.want(401, "GET", "/api/auth/me", tok, nil)
	out := s.want(200, "GET", "/api/ab", tok, nil)
	if data, _ := out["data"].(string); bytes.Contains([]byte(data), []byte("secret-tag")) {
		t.Fatal("org user reads the address book of the server account with the same name")
	}
	s.want(200, "POST", "/api/ab", tok, map[string]string{"data": `{"tags":[],"peers":[]}`})
	if ab, _ := s.db.GetAddressBook("root", "legacy"); !bytes.Contains([]byte(ab), []byte("secret-tag")) {
		t.Fatal("org user overwrote the address book of the server account")
	}
}

func TestOrgTokenNamespaceIsRequired(t *testing.T) {
	s := newSecServer(t)
	for _, c := range []struct{ sub, role, org string }{
		{"boss", "admin", "org-a"},
		{auth.OrgSubject("org-b", "boss"), auth.RoleOrgAdmin, "org-a"},
		{"boss", auth.RoleOrgAdmin, ""},
	} {
		tok, err := s.srv.jwtManager.GenerateOrgToken(c.sub, c.role, c.org, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		s.want(401, "GET", "/api/org", "Bearer "+tok, nil)
	}
	s.want(400, "POST", "/api/users", "key", map[string]string{"username": "org:x:y", "password": secPassword, "role": "viewer"})
}

func TestAnonymousCannotGetDeviceToken(t *testing.T) {
	s := newSecServer(t, func(c *config.Config, _ *Server) { c.EnrollmentMode = "open" })
	first := s.want(200, "POST", "/api/devices/register", "", map[string]string{"device_id": "DEVICE001", "uuid": "u-1", "hostname": "h"})
	token, _ := first["device_token"].(string)
	if token == "" {
		t.Fatal("first enrollment must return a device token")
	}

	for name, resp := range map[string]map[string]any{
		"status poll":           s.want(200, "GET", "/api/devices/register/status?device_id=DEVICE001", "", nil),
		"register without uuid": s.want(200, "POST", "/api/devices/register", "", map[string]string{"device_id": "DEVICE001"}),
		"register with uuid":    s.want(200, "POST", "/api/devices/register", "", map[string]string{"device_id": "DEVICE001", "uuid": "u-1"}),
	} {
		if resp["device_token"] != nil {
			t.Fatalf("%s returned a device token to an anonymous caller", name)
		}
	}
	again := s.want(200, "POST", "/api/devices/register", "", map[string]string{"device_id": "DEVICE001", "uuid": "u-1", "token": token})
	if again["device_token"] == nil {
		t.Fatal("the enrolled device must be able to renew its token")
	}

	if err := s.db.BanPeer("DEVICE001", "test"); err != nil {
		t.Fatal(err)
	}
	s.want(403, "POST", "/api/devices/register", "", map[string]string{"device_id": "DEVICE001", "token": token})
}

func TestUnprovenDeviceCannotBindPublicKey(t *testing.T) {
	s := newSecServer(t)
	if err := s.db.UpsertPeer(&db.Peer{ID: "DEVICE002", UUID: "u-2"}); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	s.want(200, "POST", "/api/devices/register", "", map[string]string{"device_id": "DEVICE002", "public_key": base64.StdEncoding.EncodeToString(pub)})
	if k, err := s.srv.loadBdMgmtPublicKey("DEVICE002"); err == nil {
		t.Fatalf("anonymous caller bound key %x", k)
	}
}

func TestApprovedDeviceCollectsTokenOnce(t *testing.T) {
	s := newSecServer(t, func(c *config.Config, _ *Server) { c.EnrollmentMode = "managed" })
	s.want(202, "POST", "/api/devices/register", "", map[string]string{"device_id": "DEVICE003", "uuid": "u-3"})
	s.want(409, "POST", "/api/devices/register", "", map[string]string{"device_id": "DEVICE003", "uuid": "other"})
	s.want(200, "POST", "/api/enrollment/approve/DEVICE003", "key", map[string]string{})
	if s.srv.takeEnrollmentClaim("DEVICE003", "198.51.100.7") {
		t.Fatal("claim was given to another address")
	}
	if s.want(200, "GET", "/api/devices/register/status?device_id=DEVICE003", "", nil)["device_token"] == nil {
		t.Fatal("approved device did not get its token")
	}
	if s.want(200, "GET", "/api/devices/register/status?device_id=DEVICE003", "", nil)["device_token"] != nil {
		t.Fatal("token was issued twice")
	}
}

func TestEnrollmentTokenMustBelongToDevice(t *testing.T) {
	s := newSecServer(t, func(c *config.Config, _ *Server) { c.EnrollmentMode = "locked" })
	for id, tok := range map[string]*db.DeviceToken{
		"unbound": {Name: "bulk", Status: db.TokenStatusPending},
		"other":   {Name: "other", PeerID: "DEVICE009", Status: db.TokenStatusActive},
		"revoked": {Name: "revoked", Status: db.TokenStatusRevoked},
	} {
		tok.Token = id + "-0123456789"
		tok.TokenHash = hashToken(tok.Token)
		if err := s.db.CreateDeviceToken(tok); err != nil {
			t.Fatal(err)
		}
	}
	s.db.UpsertPeer(&db.Peer{ID: "DEVICE004", UUID: "u-4"})
	policy := map[string]any{"device_id": "DEVICE004", "device_token": "unbound-0123456789", "password": "x", "unattended_enabled": true}
	s.want(403, "POST", "/api/devices/self/access-policy", "key", policy)
	s.want(403, "POST", "/api/devices/register", "", map[string]string{"device_id": "DEVICE005", "token": "other-0123456789"})
	s.want(403, "POST", "/api/devices/register", "", map[string]string{"device_id": "DEVICE005", "token": "revoked-0123456789"})
	s.want(200, "POST", "/api/devices/register", "", map[string]string{"device_id": "DEVICE005", "token": "unbound-0123456789"})
}

func TestUnprovenEnrollmentTokensAreRevokedOnce(t *testing.T) {
	s := newSecServer(t)
	s.db.DeleteConfig(enrollmentTokensRotated)
	old, _ := s.srv.issueEnrollmentDeviceToken("DEVICE006")
	manual := &db.DeviceToken{Token: "manual-0123456789", TokenHash: hashToken("manual-0123456789"), Name: "Auto-x", PeerID: "DEVICE006", Status: db.TokenStatusActive, CreatedBy: "admin"}
	if err := s.db.CreateDeviceToken(manual); err != nil {
		t.Fatal(err)
	}
	s.srv.revokeUnprovenEnrollmentTokens()
	if _, ok := deviceTokenPeerID(s.srv, "DEVICE006", old); ok {
		t.Fatal("old auto-issued token still works")
	}
	if _, ok := deviceTokenPeerID(s.srv, "DEVICE006", "manual-0123456789"); !ok {
		t.Fatal("token created by an admin was revoked")
	}
	fresh, _ := s.srv.issueEnrollmentDeviceToken("DEVICE006")
	s.srv.revokeUnprovenEnrollmentTokens()
	if _, ok := deviceTokenPeerID(s.srv, "DEVICE006", fresh); !ok {
		t.Fatal("rotation ran twice")
	}
}

func withMesh(t *testing.T) func(*config.Config, *Server) {
	return func(c *config.Config, srv *Server) {
		dir := t.TempDir()
		c.MeshCentralEnabled = true
		c.MeshAgentCertFile = filepath.Join(dir, "agent.pem")
		c.MeshAssetsDir = filepath.Join(dir, "assets")
		gw, err := meshcentral.NewGateway(c, srv.db, srv.peers, events.NewBus(), "mesh-test-secret-0123456789abcdef")
		if err != nil {
			t.Fatal(err)
		}
		srv.SetMeshGateway(gw)
	}
}

func TestMeshControlNeedsFullAuthentication(t *testing.T) {
	s := newSecServer(t, withMesh(t))
	s.user("mesh-viewer", auth.RoleViewer)
	s.user("mesh-pro", auth.RolePro)
	s.org("acme", map[string]string{"alice": db.OrgRoleUser})
	pending, _ := s.srv.jwtManager.Generate("mesh-viewer", "__2fa_pending__")

	for name, tc := range map[string]struct {
		header, value string
		status        int
	}{
		"anonymous":       {"Authorization", "", 401},
		"pending 2fa":     {"x-meshauth", pending, 401},
		"pro account":     {"Authorization", s.login("mesh-pro"), 403},
		"org user":        {"Authorization", s.orgLogin("acme", "alice"), 403},
		"viewer":          {"Authorization", s.login("mesh-viewer"), 101},
		"viewer meshauth": {"x-meshauth", s.login("mesh-viewer")[7:], 101},
	} {
		h := http.Header{}
		if tc.value != "" {
			h.Set(tc.header, tc.value)
		}
		conn, resp, err := websocket.Dial(t.Context(), "ws"+s.url[4:]+"/control.ashx", &websocket.DialOptions{HTTPHeader: h})
		if conn != nil {
			conn.CloseNow()
		}
		if resp == nil {
			t.Fatalf("%s: %v", name, err)
		}
		if resp.StatusCode != tc.status {
			t.Errorf("%s: status %d, want %d", name, resp.StatusCode, tc.status)
		}
	}
}

func TestOrgAccountsStayWithinTheirOrganization(t *testing.T) {
	s := newSecServer(t, withMesh(t))
	s.org("org-a", map[string]string{"boss": db.OrgRoleAdmin}, "DEVA00001")
	s.org("org-b", nil, "DEVB00001")
	for _, id := range []string{"DEVA00001", "DEVB00001"} {
		if err := s.db.UpdatePeerTags(id, "shared"); err != nil {
			t.Fatal(err)
		}
	}
	// Permissions an administrator may add to the role do not open the boundary.
	for _, p := range []string{auth.PermAuditView, auth.PermBillingView, auth.PermMeshTerminal, auth.PermDeviceDelete, auth.PermCDAPView} {
		if err := s.db.SetRolePermission(auth.RoleOrgAdmin, p, true); err != nil {
			t.Fatal(err)
		}
	}
	token := s.orgLogin("org-a", "boss")[7:]

	for _, scheme := range []string{"Bearer ", "bearer ", "BEARER "} {
		boss := scheme + token
		s.want(200, "GET", "/api/peers/DEVA00001", boss, nil)
		for _, req := range [][2]string{
			{"GET", "/api/peers/DEVB00001"}, {"GET", "/api/peers/DEVB00001/status"}, {"GET", "/api/peers/DEVB00001/metrics"},
			{"GET", "/api/peers/DEVB00001/policy"}, {"PATCH", "/api/peers/DEVB00001"}, {"PUT", "/api/peers/DEVB00001/tags"},
			{"DELETE", "/api/peers/DEVB00001"}, {"GET", "/api/peer-key/DEVB00001"},
			{"POST", "/api/mesh/devices/DEVB00001/desktop"}, {"POST", "/api/mesh/devices/DEVB00001/terminal"},
			{"GET", "/api/cdap/devices/DEVB00001/state"}, {"GET", "/api/bd/mgmt/DEVB00001/status"},
			{"GET", "/api/billing/check?device_id=DEVB00001"},
			{"GET", "/api/audit/events"}, {"GET", "/api/ws/events"}, {"GET", "/api/billing/sessions?org_id=org-b"},
			{"GET", "/api/cdap/devices"}, {"GET", "/api/bd/mgmt/connected"}, {"GET", "/api/mesh/recordings"},
			{"GET", "/api/devices"}, {"GET", "/api/strategies"}, {"GET", "/api/user-groups"},
		} {
			s.want(403, req[0], req[1], boss, map[string]any{})
		}
		s.want(403, "POST", "/api/guest/access-links", boss, map[string]any{"peer_ids": []string{"DEVA00001", " DEVB00001"}})
		s.want(201, "POST", "/api/guest/access-links", boss, map[string]any{"peer_ids": []string{"DEVA00001"}})
		for _, path := range []string{"/api/peers?pageSize=100", "/api/peers?limit=100", "/api/peers/list", "/api/tags/shared/peers"} {
			body := s.want(200, "GET", path, boss, nil)
			raw, _ := json.Marshal(body)
			if !bytes.Contains(raw, []byte("DEVA00001")) || bytes.Contains(raw, []byte("DEVB00001")) {
				t.Fatalf("%s is not limited to the organization: %s", path, raw)
			}
		}
	}

	s.user("op", auth.RoleOperator)
	s.want(200, "GET", "/api/peers/DEVB00001", s.login("op"), nil)
}

func TestServerAdminCannotEscalate(t *testing.T) {
	s := newSecServer(t)
	s.user("infra", auth.RoleServerAdmin)
	infra := s.login("infra")
	s.db.SetConfig("jwt_secret", "top-secret")

	for _, role := range []string{auth.RoleSuperAdmin, auth.RoleAdmin, auth.RoleGlobalAdmin, auth.RoleOperator} {
		s.want(403, "POST", "/api/keys", infra, map[string]string{"name": "k-" + role, "role": role})
		s.want(201, "POST", "/api/keys", "key", map[string]string{"name": "k-" + role, "role": role})
	}
	s.want(201, "POST", "/api/keys", infra, map[string]string{"name": "own", "role": auth.RoleServerAdmin})

	for _, key := range []string{"jwt_secret", "api_key", "bd_mgmt_public_key_DEV", "mesh_share_x", "ldap_bind_password", "oidc_client_secret", "enrollment_claim_DEV"} {
		for _, who := range []string{infra, "key"} {
			s.want(403, "GET", "/api/config/"+key, who, nil)
			s.want(403, "PUT", "/api/config/"+key, who, map[string]string{"value": "x"})
		}
	}
	s.want(200, "PUT", "/api/config/cdap_enabled", infra, map[string]string{"value": "Y"})
	if got := s.want(200, "GET", "/api/config/cdap_enabled", infra, nil)["value"]; got != "Y" {
		t.Fatalf("cdap_enabled = %v", got)
	}

	grant := map[string]any{"role": auth.RoleServerAdmin, "permission": auth.PermMeshTerminal, "granted": true}
	s.want(403, "POST", "/api/role-permissions", infra, grant)
	s.want(200, "POST", "/api/role-permissions", "key", grant)
}

func TestGlobalAdminCannotTakeOverSuperAdmin(t *testing.T) {
	s := newSecServer(t)
	root := s.user("root2", auth.RoleSuperAdmin)
	peerAdmin := s.user("ga2", auth.RoleGlobalAdmin)
	operator := s.user("op", auth.RoleOperator)
	self := s.user("ga", auth.RoleGlobalAdmin)
	ga := s.login("ga")
	path := func(u *db.User) string { return fmt.Sprintf("/api/users/%d", u.ID) }

	for _, target := range []*db.User{root, peerAdmin} {
		s.want(403, "PUT", path(target), ga, map[string]string{"password": "Hijacked-Pass-1"})
		s.want(403, "PUT", path(target), ga, map[string]string{"role": auth.RoleViewer})
		s.want(403, "DELETE", path(target), ga, nil)
	}
	s.login("root2")

	s.want(200, "PUT", path(operator), ga, map[string]string{"password": "New-Pass-12345"})
	s.want(200, "DELETE", path(operator), ga, nil)
	s.want(200, "PUT", path(self), ga, map[string]string{"password": secPassword})
	s.want(200, "PUT", path(root), "key", map[string]string{"password": secPassword})
}

func TestChatIsBoundToTheCaller(t *testing.T) {
	s := newSecServer(t)
	s.org("org-a", map[string]string{"worker": db.OrgRoleOperator}, "DEVA00001")
	s.org("org-b", map[string]string{"other": db.OrgRoleOperator}, "DEVB00001")
	s.user("alice", auth.RoleOperator)
	s.user("mallory", auth.RoleOperator)
	worker, alice, mallory := s.orgLogin("org-a", "worker"), s.login("alice"), s.login("mallory")

	send := func(conv, to string) map[string]string {
		return map[string]string{"conversation_id": conv, "from_id": "operator:admin", "from_name": "Admin", "to_id": to, "text": "hi"}
	}
	s.want(200, "POST", "/api/chat/messages", alice, send("DEVA00001", "DEVA00001"))
	msgs := s.want(200, "GET", "/api/chat/history/DEVA00001", worker, nil)["messages"].([]any)
	if from := msgs[0].(map[string]any)["from_id"]; from != "operator:alice" {
		t.Errorf("sender = %v, the caller chose it", from)
	}

	s.want(403, "GET", "/api/chat/history/DEVB00001", worker, nil)
	s.want(403, "POST", "/api/chat/messages", worker, send("DEVB00001", "DEVB00001"))
	s.want(403, "POST", "/api/chat/messages", worker, send("DEVA00001", "DEVB00001"))
	s.want(403, "GET", "/api/chat/unread/DEVB00001", worker, nil)
	s.want(403, "GET", "/api/chat/contacts/DEVB00001", worker, nil)
	for _, c := range s.want(200, "GET", "/api/chat/contacts/DEVA00001", worker, nil)["contacts"].([]any) {
		t.Errorf("organization account sees a foreign contact: %v", c)
	}

	created := s.want(200, "POST", "/api/chat/groups", alice, map[string]any{"name": "g", "created_by": "operator:mallory", "members": []string{"operator:alice", "DEVA00001"}})
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatalf("no group id: %v", created)
	}
	s.want(200, "GET", "/api/chat/history/"+id, alice, nil)
	s.want(403, "GET", "/api/chat/history/"+id, mallory, nil)
	s.want(403, "PUT", "/api/chat/groups/"+id, mallory, map[string]any{"name": "x", "members": []string{"operator:mallory"}})
	s.want(403, "DELETE", "/api/chat/groups/"+id, mallory, nil)
	s.want(403, "GET", "/api/chat/groups/operator:alice", mallory, nil)
	s.want(403, "POST", "/api/chat/groups", worker, map[string]any{"name": "g", "members": []string{"DEVB00001"}})

	// The panel relays the messages of its users and devices with its API key.
	panel := s.want(200, "POST", "/api/chat/messages", "key", send("DEVB00001", "DEVB00001"))
	if panel["from_id"] != nil && panel["from_id"] != "operator:admin" {
		t.Errorf("panel message sender = %v", panel["from_id"])
	}
	s.want(200, "DELETE", "/api/chat/groups/"+id, alice, nil)
}

func TestDeviceInventoryNeedsDeviceView(t *testing.T) {
	s := newSecServer(t)
	s.org("org-a", map[string]string{"worker": db.OrgRoleOperator}, "DEVA00001")
	s.org("org-b", nil, "DEVB00001")
	if err := s.db.UpdatePeerFields("DEVB00001", map[string]string{"linked_peer_id": "DEVA00001"}); err != nil {
		t.Fatal(err)
	}
	s.user("pro", auth.RolePro)
	s.user("viewer", auth.RoleViewer)
	pro, viewer, worker := s.login("pro"), s.login("viewer"), s.orgLogin("org-a", "worker")

	for _, path := range []string{"/api/peers/status/summary", "/api/peers/online", "/api/peers/DEVA00001/status",
		"/api/peers/DEVA00001/metrics", "/api/peers/DEVA00001/linked", "/api/peers/DEVA00001/policy", "/api/cdap/status",
		"/api/cdap/devices", "/api/cdap/devices/DEVA00001", "/api/cdap/devices/DEVA00001/manifest",
		"/api/cdap/devices/DEVA00001/state", "/api/cdap/alerts", "/api/bd/mgmt/DEVA00001/status", "/api/bd/mgmt/connected"} {
		s.want(403, "GET", path, pro, nil)
		if status, _ := s.do("GET", path, viewer, nil); status == 403 {
			t.Errorf("viewer lost access to %s", path)
		}
	}
	for path, status := range map[string]int{"/api/peers/online": 403, "/api/bd/mgmt/connected": 403,
		"/api/peers/DEVB00001/status": 403, "/api/peers/DEVA00001/status": 200} {
		s.want(status, "GET", path, worker, nil)
	}
	if n := s.want(200, "GET", "/api/peers/DEVA00001/linked", viewer, nil)["total"]; n != 1.0 {
		t.Fatalf("linked peers for the viewer = %v", n)
	}
	if n := s.want(200, "GET", "/api/peers/DEVA00001/linked", worker, nil)["total"]; n != 0.0 {
		t.Errorf("organization account sees %v linked peers of another organization", n)
	}
}

func TestAnonymousReportsNeedTheDeviceUUID(t *testing.T) {
	s := newSecServer(t)
	s.org("org-a", nil, "DEVA00001") // UUID aa
	own := base64.StdEncoding.EncodeToString([]byte{0xaa})

	for _, uuid := range []string{"", "attacker"} {
		for path, body := range map[string]map[string]any{
			"/api/audit/conn":  {"host_id": "DEVA00001", "host_uuid": uuid, "ip": "203.0.113.1"},
			"/api/audit/file":  {"host_id": "DEVA00001", "host_uuid": uuid, "path": "C:/x"},
			"/api/audit/alarm": {"host_id": "DEVA00001", "host_uuid": uuid, "alarm_name": "fake"},
		} {
			s.want(403, "POST", path, "", body)
		}
		s.do("POST", "/api/sysinfo", "", map[string]any{"id": "DEVA00001", "uuid": uuid, "hostname": "HACKED"})
		s.do("POST", "/api/heartbeat", "", map[string]any{"id": "DEVA00001", "uuid": uuid, "cpu": 99})
	}
	if p, _ := s.db.GetPeer("DEVA00001"); p.Hostname != "DEVA00001" || p.IP != "" {
		t.Errorf("an anonymous request changed the device: hostname %q, ip %q", p.Hostname, p.IP)
	}
	if m, _ := s.db.GetPeerMetrics("DEVA00001", 10); len(m) != 0 {
		t.Errorf("an anonymous request stored %d metrics", len(m))
	}

	s.want(200, "POST", "/api/audit/conn", "", map[string]any{"host_id": "DEVA00001", "host_uuid": own, "ip": "not an address"})
	rows, err := s.db.ListAuditConnections(db.AuditFilter{Limit: 10})
	if err != nil || len(rows) != 1 || rows[0].IP != "127.0.0.1" {
		t.Errorf("audit rows = %+v, %v", rows, err)
	}
	s.do("POST", "/api/sysinfo", "", map[string]any{"id": "DEVA00001", "uuid": own, "hostname": "NEWNAME"})
	if p, _ := s.db.GetPeer("DEVA00001"); p.Hostname != "NEWNAME" {
		t.Errorf("the device could not report its own hostname: %q", p.Hostname)
	}
	for i := 0; i < 60; i++ {
		s.do("POST", "/api/audit/conn", "", map[string]any{"host_id": "DEVA00001"})
	}
	s.want(429, "POST", "/api/audit/conn", "", map[string]any{"host_id": "DEVA00001", "host_uuid": own})
}

func TestOIDCNeverTakesOverAnotherAccount(t *testing.T) {
	s := newSecServer(t)
	cfg := &auth.OIDCConfig{AllowSignup: true}
	signIn := func(name, subject, role string) string {
		_, code := s.srv.ensureOIDCUser(&auth.OIDCResult{Username: name, Subject: subject, Role: role}, cfg)
		return code
	}
	s.user("admin", auth.RoleSuperAdmin)
	if signIn("admin", "idp|evil", auth.RoleViewer) == "" {
		t.Error("an SSO identity signed in as the local admin")
	}
	if u, _ := s.db.GetUser("admin"); u.AuthProvider != db.AuthProviderLocal || u.Role != auth.RoleSuperAdmin {
		t.Errorf("the local admin was changed: %+v", u)
	}

	for _, step := range []struct {
		name, subject string
		ok            bool
	}{{"jane", "idp|1", true}, {"jane", "idp|1", true}, {"jane", "idp|2", false}, {"jane", "", false}} {
		if code := signIn(step.name, step.subject, ""); (code == "") != step.ok {
			t.Errorf("%s as %s: %q", step.subject, step.name, code)
		}
	}

	legacy := s.user("legacy", auth.RoleViewer)
	legacy.AuthProvider = db.AuthProviderOIDC
	if err := s.db.UpdateUser(legacy); err != nil {
		t.Fatal(err)
	}
	if code := signIn("legacy", "idp|3", ""); code != "" {
		t.Errorf("an SSO account without a stored subject was refused: %s", code)
	}
	if signIn("legacy", "idp|4", "") == "" {
		t.Error("a second identity took over the SSO account")
	}
}

func TestOthersCannotLockAnAccount(t *testing.T) {
	s := newSecServer(t, func(c *config.Config, _ *Server) {
		c.TrustProxy = true
		c.TrustedProxies, _ = config.ParseTrustedProxies("127.0.0.0/8")
	})
	s.user("owner", auth.RoleOperator)
	from := func(ip, path, password string, header ...string) int {
		b, _ := json.Marshal(map[string]string{"username": "owner", "password": password})
		req, _ := http.NewRequest("POST", s.url+path, bytes.NewReader(b))
		req.Header.Set("X-Forwarded-For", ip)
		for i := 0; i+1 < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if got := from("203.0.113.1", "/api/auth/login", secPassword); got != 200 {
		t.Fatalf("owner login: %d", got)
	}
	for i := 0; i < 60; i++ {
		s.srv.allowAccountLogin(fmt.Sprintf("198.51.100.%d", i), "owner")
	}
	if got := from("198.51.100.200", "/api/auth/login", "guess"); got != 429 {
		t.Errorf("guessing from many addresses is not limited: %d", got)
	}
	if got := from("203.0.113.1", "/api/auth/login", secPassword); got != 200 {
		t.Errorf("the owner was locked out: %d", got)
	}
	if got := from("203.0.113.1", "/api/login", secPassword); got != 200 {
		t.Errorf("the owner was locked out of the desktop client: %d", got)
	}

	// Panel users are limited by their own address, but only the panel may name it.
	s.user("second", auth.RoleOperator)

	req, _ := http.NewRequest("GET", s.url, nil)
	testAuthReq(req)
	key := req.Header
	for i := 0; i < 8; i++ {
		if got := from("192.0.2.1", "/api/auth/login", "guess", "X-Panel-Client-IP", fmt.Sprintf("192.0.2.%d", 100+i), "X-API-Key", "wrong"); i > 4 && got != 429 {
			t.Errorf("a client chose its own address: %d", got)
		}
	}
	if got := s.srv.loginIP(&http.Request{RemoteAddr: "127.0.0.1:1", Header: http.Header{
		"X-Api-Key": key.Values("X-API-Key"), "X-Panel-Client-Ip": {"203.0.113.77"}}}); got != "203.0.113.77" {
		t.Errorf("panel login counted for %s", got)
	}
}

func TestPublicLimitCountsTheClientNotTheProxy(t *testing.T) {
	s := newSecServer(t, func(c *config.Config, _ *Server) {
		c.TrustProxy = true
		c.TrustedProxies, _ = config.ParseTrustedProxies("127.0.0.0/8")
	})
	get := func(ip string) int {
		req, _ := http.NewRequest("GET", s.url+"/api/devices/register/status?device_id=NOTHING01", nil)
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for i := 0; i < 25; i++ {
		get("198.51.100.9")
	}
	if got := get("198.51.100.9"); got != 429 {
		t.Fatalf("the flooding client is not limited: %d", got)
	}
	if got := get("203.0.113.9"); got == 429 {
		t.Error("one client used up the limit of all clients behind the proxy")
	}
}

func TestTokensEndWithTheAccount(t *testing.T) {
	s := newSecServer(t)
	boss := s.user("boss2", auth.RoleSuperAdmin)
	s.org("org-a", map[string]string{"worker": db.OrgRoleOperator}, "DEVA00001")
	const me, users = "/api/auth/me", "/api/users"

	demoted := s.login("boss2")
	s.want(200, "GET", users, demoted, nil)
	boss.Role = auth.RolePro
	if err := s.db.UpdateUser(boss); err != nil {
		t.Fatal(err)
	}
	s.want(403, "GET", "/api/audit/events", demoted, nil)

	oldPassword := s.login("boss2")
	boss.PasswordHash, _ = auth.HashPassword("Another-Horse-2")
	if err := s.db.UpdateUser(boss); err != nil {
		t.Fatal(err)
	}
	s.want(401, "GET", me, oldPassword, nil)

	left := s.user("leaver", auth.RoleOperator)
	leaver := s.login("leaver")
	s.want(200, "GET", me, leaver, nil)
	if err := s.db.DeleteUser(left.ID); err != nil {
		t.Fatal(err)
	}
	s.want(401, "GET", me, leaver, nil)
	s.user("leaver", auth.RoleSuperAdmin)
	s.want(401, "GET", me, leaver, nil)

	s.srv.loginLimiter = ratelimit.NewIPLimiter(0, time.Minute, time.Minute)
	s.user("logout", auth.RoleOperator)
	first, second := s.login("logout"), s.login("logout")
	s.want(200, "POST", "/api/logout", first, nil)
	s.want(401, "GET", me, first, nil)
	s.want(200, "GET", me, second, nil)

	worker := s.orgLogin("org-a", "worker")
	s.want(200, "GET", "/api/peers", worker, nil)
	member, _ := s.db.GetOrgUserByUsername("org-a", "worker")
	if err := s.db.DeleteOrgUser(member.ID); err != nil {
		t.Fatal(err)
	}
	s.want(401, "GET", "/api/peers", worker, nil)
}

func TestOrgUserManagementStaysInTheOrganization(t *testing.T) {
	s := newSecServer(t)
	s.org("org-a", map[string]string{"boss": db.OrgRoleAdmin, "peer": db.OrgRoleAdmin, "worker": db.OrgRoleUser, "owner": db.OrgRoleOwner})
	s.org("org-b", map[string]string{"victim": db.OrgRoleUser})
	boss := s.orgLogin("org-a", "boss")
	newPassword := map[string]string{"password": "Another-Horse-2"}

	s.want(404, "PUT", "/api/org/org-a/users/org-b-victim", boss, newPassword)
	s.want(404, "DELETE", "/api/org/org-a/users/org-b-victim", boss, nil)
	s.want(403, "PUT", "/api/org/org-a/users/org-a-owner", boss, newPassword)
	s.want(403, "DELETE", "/api/org/org-a/users/org-a-peer", boss, nil)
	s.want(400, "POST", "/api/org/org-a/invite", boss, map[string]string{"role": "super_admin"})
	s.want(403, "POST", "/api/org/org-a/invite", boss, map[string]string{"role": "owner"})

	s.want(201, "POST", "/api/org/org-a/invite", boss, map[string]string{"role": "operator"})
	s.want(200, "PUT", "/api/org/org-a/users/org-a-boss", boss, map[string]string{"display_name": "Boss"})
	s.want(204, "DELETE", "/api/org/org-a/users/org-a-worker", boss, nil)

	s.user("global", auth.RoleGlobalAdmin)
	if n := len(s.want(200, "GET", "/api/org", s.login("global"), nil)["organizations"].([]any)); n != 2 {
		t.Errorf("global admin sees %d organizations", n)
	}
}

func TestServerDetailsNeedAnAccount(t *testing.T) {
	s := newSecServer(t)
	s.user("viewer", auth.RoleViewer)
	s.user("operator", auth.RoleOperator)
	creds := map[string]string{"username": "x", "password": "y"}

	s.want(401, "GET", "/api/server/stats", "", nil)
	s.want(200, "GET", "/api/server/stats", s.login("viewer"), nil)
	s.want(403, "POST", "/api/auth/ldap/verify", "", creds)
	s.want(403, "POST", "/api/auth/ldap/verify", s.login("operator"), creds)
	s.want(503, "POST", "/api/auth/ldap/verify", "key", creds)
}
