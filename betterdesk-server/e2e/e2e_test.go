//go:build e2e

// Production-like end-to-end tests. A RustDesk protocol client talks to the
// built BetterDesk image behind nginx (TLS, stream 443 -> 444 proxy_protocol,
// vhost from deploy/nginx) exactly as on the servers. Started by e2e/run.sh,
// never by `go test ./...`.
//
// Hosts (targets) connect from client network A, the technician from client
// network B, so the server sees two different real client IPs through the
// proxy chain.
//
// Author: Simon Zaicek
// Created: 2026-11-25

package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/unitronix/betterdesk-server/crypto"
	pb "github.com/unitronix/betterdesk-server/proto"
	"google.golang.org/protobuf/proto"
)

const (
	ioTimeout       = 15 * time.Second
	heartbeatPeriod = 5 * time.Second
	clientVersion   = "1.4.9"
)

// side is one client network with its own nginx address and source IP.
type side struct {
	name    string
	nginxIP string
	srcIP   string
	client  *http.Client
}

type e2eEnv struct {
	domain   string
	cmDomain string
	hosts    *side
	tech     *side
	apiKey   string
	cmAPIKey string
	stateDir string
	cmSpool  string
}

var env *e2eEnv

func TestMain(m *testing.M) {
	e, err := loadEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: %v (start the tests with e2e/run.sh)\n", err)
		os.Exit(2)
	}
	env = e
	os.Exit(m.Run())
}

func loadEnv() (*e2eEnv, error) {
	get := func(name string) (string, error) {
		v := strings.TrimSpace(os.Getenv(name))
		if v == "" {
			return "", fmt.Errorf("%s is not set", name)
		}
		return v, nil
	}
	vals := map[string]string{}
	for _, n := range []string{"E2E_DOMAIN", "E2E_CM_DOMAIN", "E2E_CA_FILE", "E2E_NGINX_A", "E2E_NGINX_B",
		"E2E_CLIENT_A", "E2E_CLIENT_B", "E2E_STATE_DIR", "E2E_CM_SPOOL"} {
		v, err := get(n)
		if err != nil {
			return nil, err
		}
		vals[n] = v
	}
	caPEM, err := os.ReadFile(vals["E2E_CA_FILE"])
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("E2E_CA_FILE contains no certificate")
	}
	readKey := func(name string) (string, error) {
		b, err := os.ReadFile(filepath.Join(vals["E2E_STATE_DIR"], name))
		if err != nil {
			return "", err
		}
		k := strings.TrimSpace(string(b))
		if k == "" {
			return "", fmt.Errorf("%s is empty", name)
		}
		return k, nil
	}
	apiKey, err := readKey("api_key")
	if err != nil {
		return nil, err
	}
	cmAPIKey, err := readKey("cm_api_key")
	if err != nil {
		return nil, err
	}
	return &e2eEnv{
		domain:   vals["E2E_DOMAIN"],
		cmDomain: vals["E2E_CM_DOMAIN"],
		hosts:    newSide("hosts", vals["E2E_NGINX_A"], vals["E2E_CLIENT_A"], roots),
		tech:     newSide("technician", vals["E2E_NGINX_B"], vals["E2E_CLIENT_B"], roots),
		apiKey:   apiKey,
		cmAPIKey: cmAPIKey,
		stateDir: vals["E2E_STATE_DIR"],
		cmSpool:  vals["E2E_CM_SPOOL"],
	}, nil
}

// newSide returns a client that reaches every domain through the nginx address
// of its network, from its own source IP, and verifies the e2e CA.
func newSide(name, nginxIP, srcIP string, roots *x509.CertPool) *side {
	dialer := &net.Dialer{Timeout: ioTimeout, LocalAddr: &net.TCPAddr{IP: net.ParseIP(srcIP)}}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(nginxIP, port))
		},
		TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: ioTimeout,
	}
	return &side{
		name:    name,
		nginxIP: nginxIP,
		srcIP:   srcIP,
		client: &http.Client{
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// ---------------------------------------------------------------------------
// HTTP

type httpResult struct {
	status int
	header http.Header
	body   []byte
}

func (s *side) do(t *testing.T, method, url, apiKey string, body any) httpResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), ioTimeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal %s %s: %v", method, url, err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		t.Fatalf("request %s %s: %v", method, url, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s from %s: %v", method, url, s.name, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		t.Fatalf("read %s %s: %v", method, url, err)
	}
	return httpResult{status: resp.StatusCode, header: resp.Header, body: data}
}

func (s *side) getJSON(t *testing.T, url, apiKey string, out any) {
	t.Helper()
	r := s.do(t, http.MethodGet, url, apiKey, nil)
	if r.status != http.StatusOK {
		t.Fatalf("GET %s: status %d, body %.300s", url, r.status, r.body)
	}
	if err := json.Unmarshal(r.body, out); err != nil {
		t.Fatalf("GET %s: invalid JSON: %v (%.300s)", url, err, r.body)
	}
}

func serverPubKey(t *testing.T, domain string) ed25519.PublicKey {
	t.Helper()
	var resp struct {
		Key string `json:"key"`
	}
	env.hosts.getJSON(t, "https://"+domain+"/bdapi/server/pubkey", "", &resp)
	key, err := base64.StdEncoding.DecodeString(resp.Key)
	if err != nil || len(key) != ed25519.PublicKeySize {
		t.Fatalf("server public key %q is not a base64 Ed25519 key", resp.Key)
	}
	return ed25519.PublicKey(key)
}

type apiPeer struct {
	ID         string `json:"id"`
	PK         []byte `json:"pk"`
	LiveOnline bool   `json:"live_online"`
}

// getPeer reads one device through the Go REST API (/bdapi/peers/{id}).
func getPeer(t *testing.T, domain, apiKey, id string) apiPeer {
	t.Helper()
	r := env.hosts.do(t, http.MethodGet, "https://"+domain+"/bdapi/peers/"+id, apiKey, nil)
	if r.status != http.StatusOK {
		t.Fatalf("GET /bdapi/peers/%s: status %d, body %.300s", id, r.status, r.body)
	}
	var p apiPeer
	if err := json.Unmarshal(r.body, &p); err != nil {
		t.Fatalf("GET /bdapi/peers/%s: invalid JSON: %v (%.300s)", id, err, r.body)
	}
	if p.ID != id {
		t.Fatalf("GET /bdapi/peers/%s returned %q (%.300s)", id, p.ID, r.body)
	}
	return p
}

type auditRow struct {
	HostID    string `json:"host_id"`
	PeerID    string `json:"peer_id"`
	Action    string `json:"action"`
	SessionID string `json:"session_id"`
	IP        string `json:"ip"`
}

func auditConnections(t *testing.T, domain, apiKey, hostID string) []auditRow {
	t.Helper()
	var resp struct {
		Data []auditRow `json:"data"`
	}
	env.hosts.getJSON(t, "https://"+domain+"/bdapi/audit/conn?host_id="+hostID+"&limit=100", apiKey, &resp)
	return resp.Data
}

// ---------------------------------------------------------------------------
// Signal (/ws/id)

type signalConn struct {
	t      *testing.T
	name   string
	ws     *websocket.Conn
	in     chan *pb.RendezvousMessage
	ctx    context.Context
	cancel context.CancelFunc
}

func dialWS(ctx context.Context, s *side, url, origin string) (*websocket.Conn, *http.Response, error) {
	opts := &websocket.DialOptions{HTTPClient: s.client}
	if origin != "" {
		opts.HTTPHeader = http.Header{"Origin": []string{origin}}
	}
	return websocket.Dial(ctx, url, opts)
}

func dialSignal(t *testing.T, s *side, domain, name string) *signalConn {
	t.Helper()
	dctx, dcancel := context.WithTimeout(context.Background(), ioTimeout)
	defer dcancel()
	ws, _, err := dialWS(dctx, s, "wss://"+domain+"/ws/id", "")
	if err != nil {
		t.Fatalf("%s: dial wss://%s/ws/id: %v", name, domain, err)
	}
	ws.SetReadLimit(1 << 20)
	ctx, cancel := context.WithCancel(context.Background())
	c := &signalConn{t: t, name: name, ws: ws, in: make(chan *pb.RendezvousMessage, 64), ctx: ctx, cancel: cancel}
	go c.readLoop()
	t.Cleanup(c.close)
	return c
}

func (c *signalConn) readLoop() {
	defer close(c.in)
	for {
		_, data, err := c.ws.Read(c.ctx)
		if err != nil {
			return
		}
		if len(data) == 0 {
			continue // keepalive
		}
		m := &pb.RendezvousMessage{}
		if proto.Unmarshal(data, m) != nil {
			continue
		}
		select {
		case c.in <- m:
		case <-c.ctx.Done():
			return
		}
	}
}

func (c *signalConn) close() {
	c.cancel()
	c.ws.CloseNow()
}

func (c *signalConn) write(m *pb.RendezvousMessage) error {
	data, err := proto.Marshal(m)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.ctx, ioTimeout)
	defer cancel()
	return c.ws.Write(ctx, websocket.MessageBinary, data)
}

func (c *signalConn) send(m *pb.RendezvousMessage) {
	c.t.Helper()
	if err := c.write(m); err != nil {
		c.t.Fatalf("%s: send %T: %v", c.name, m.GetUnion(), err)
	}
}

// expect returns the first message accepted by match, skipping the others
// (heartbeat responses, keepalives).
func (c *signalConn) expect(what string, match func(*pb.RendezvousMessage) bool) *pb.RendezvousMessage {
	c.t.Helper()
	timer := time.NewTimer(ioTimeout)
	defer timer.Stop()
	for {
		select {
		case m, ok := <-c.in:
			if !ok {
				c.t.Fatalf("%s: signal connection closed while waiting for %s", c.name, what)
			}
			if match(m) {
				return m
			}
		case <-timer.C:
			c.t.Fatalf("%s: no %s within %s", c.name, what, ioTimeout)
		}
	}
}

// expectNone fails if a message accepted by match arrives within d.
func (c *signalConn) expectNone(what string, d time.Duration, match func(*pb.RendezvousMessage) bool) {
	c.t.Helper()
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case m, ok := <-c.in:
			if !ok {
				return
			}
			if match(m) {
				c.t.Fatalf("%s: unexpected %s: %v", c.name, what, m)
			}
		case <-timer.C:
			return
		}
	}
}

// ---------------------------------------------------------------------------
// Hosts and technician

// identity is what a RustDesk host reports: ID, machine UUID and its Ed25519
// public key.
type identity struct {
	ID   string `json:"id"`
	UUID []byte `json:"uuid"`
	PK   []byte `json:"pk"`
}

func newIdentity(t *testing.T) identity {
	t.Helper()
	n, err := rand.Int(rand.Reader, big.NewInt(900_000_000))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return identity{ID: fmt.Sprint(100_000_000 + n.Int64()), UUID: []byte(hex.EncodeToString(raw)), PK: pub}
}

type host struct {
	identity
	domain string
	sig    *signalConn
}

func registerPeerMsg(id string) *pb.RendezvousMessage {
	return &pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPeer{RegisterPeer: &pb.RegisterPeer{Id: id, Serial: 1}}}
}

func registerPk(c *signalConn, id identity) pb.RegisterPkResponse_Result {
	c.t.Helper()
	c.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPk{RegisterPk: &pb.RegisterPk{
		Id: id.ID, Uuid: id.UUID, Pk: id.PK,
	}}})
	m := c.expect("RegisterPkResponse", func(m *pb.RendezvousMessage) bool { return m.GetRegisterPkResponse() != nil })
	return m.GetRegisterPkResponse().GetResult()
}

// connectHost registers a host like RustDesk with WebSocket on: RegisterPeer,
// RegisterPk when the server asks for the key, then a RegisterPeer heartbeat.
// It returns the RegisterPk result; the host is online only on OK.
func connectHost(t *testing.T, domain string, id identity) (*host, pb.RegisterPkResponse_Result) {
	t.Helper()
	sig := dialSignal(t, env.hosts, domain, "host "+id.ID)
	sig.send(registerPeerMsg(id.ID))
	sig.expect("RegisterPeerResponse", func(m *pb.RendezvousMessage) bool { return m.GetRegisterPeerResponse() != nil })
	res := registerPk(sig, id)
	h := &host{identity: id, domain: domain, sig: sig}
	if res == pb.RegisterPkResponse_OK {
		go h.heartbeat()
	}
	return h, res
}

func mustConnectHost(t *testing.T, domain string, id identity) *host {
	t.Helper()
	h, res := connectHost(t, domain, id)
	if res != pb.RegisterPkResponse_OK {
		t.Fatalf("host %s: RegisterPk result %v, want OK", id.ID, res)
	}
	return h
}

func (h *host) heartbeat() {
	tick := time.NewTicker(heartbeatPeriod)
	defer tick.Stop()
	for {
		select {
		case <-h.sig.ctx.Done():
			return
		case <-tick.C:
			if h.sig.write(registerPeerMsg(h.ID)) != nil {
				return
			}
		}
	}
}

type technician struct {
	domain string
	sig    *signalConn
}

// newTechnician opens the signal connection of a stock RustDesk technician
// that is not registered on this server.
func newTechnician(t *testing.T, domain string) *technician {
	t.Helper()
	return &technician{domain: domain, sig: dialSignal(t, env.tech, domain, "technician")}
}

func (tc *technician) punchHole(targetID string) *pb.PunchHoleResponse {
	tc.sig.t.Helper()
	tc.sig.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_PunchHoleRequest{PunchHoleRequest: &pb.PunchHoleRequest{
		Id:       targetID,
		NatType:  pb.NatType_SYMMETRIC,
		ConnType: pb.ConnType_DEFAULT_CONN,
		Version:  clientVersion,
	}}})
	m := tc.sig.expect("PunchHoleResponse", func(m *pb.RendezvousMessage) bool { return m.GetPunchHoleResponse() != nil })
	return m.GetPunchHoleResponse()
}

func (tc *technician) requestRelay(targetID, relayUUID, relayServer string) *pb.RelayResponse {
	tc.sig.t.Helper()
	tc.sig.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RequestRelay{RequestRelay: &pb.RequestRelay{
		Id:          targetID,
		Uuid:        relayUUID,
		RelayServer: relayServer,
		Secure:      true,
		ConnType:    pb.ConnType_DEFAULT_CONN,
	}}})
	m := tc.sig.expect("RelayResponse", func(m *pb.RendezvousMessage) bool { return m.GetRelayResponse() != nil })
	return m.GetRelayResponse()
}

// verifySignedPk checks the server signature of a PunchHoleResponse/RelayResponse
// pk the way RustDesk does (sign::verify with the configured server key) and
// that it carries the target's ID and key.
func verifySignedPk(t *testing.T, serverKey ed25519.PublicKey, signed []byte, target identity) {
	t.Helper()
	if len(signed) <= ed25519.SignatureSize {
		t.Fatalf("signed pk of %s is %d bytes, want signature + IdPk", target.ID, len(signed))
	}
	sig, payload := signed[:ed25519.SignatureSize], signed[ed25519.SignatureSize:]
	if !ed25519.Verify(serverKey, payload, sig) {
		t.Fatalf("signed pk of %s does not verify with the server key", target.ID)
	}
	idpk := &pb.IdPk{}
	if err := proto.Unmarshal(payload, idpk); err != nil {
		t.Fatalf("signed pk of %s: invalid IdPk: %v", target.ID, err)
	}
	if idpk.GetId() != target.ID || !bytes.Equal(idpk.GetPk(), target.PK) {
		t.Fatalf("signed IdPk = %q/%x, want %q/%x", idpk.GetId(), idpk.GetPk(), target.ID, target.PK)
	}
}

// decodedIP decodes a RustDesk socket_addr (AddrMangle) and returns its IP.
func decodedIP(t *testing.T, what string, b []byte) string {
	t.Helper()
	addr, err := crypto.DecodeAddr(b)
	if err != nil {
		t.Fatalf("%s: cannot decode socket_addr %x: %v", what, b, err)
	}
	return addr.IP.String()
}

// ---------------------------------------------------------------------------
// Relay (/ws/relay)

type relayConn struct {
	name string
	ws   *websocket.Conn
}

func dialRelay(t *testing.T, s *side, relayURL, relayUUID, name string) *relayConn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), ioTimeout)
	defer cancel()
	ws, _, err := dialWS(ctx, s, relayURL, "")
	if err != nil {
		t.Fatalf("%s: dial %s: %v", name, relayURL, err)
	}
	ws.SetReadLimit(32 << 20)
	t.Cleanup(func() { ws.CloseNow() })
	rc := &relayConn{name: name, ws: ws}
	first, err := proto.Marshal(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RequestRelay{RequestRelay: &pb.RequestRelay{
		Uuid: relayUUID, ConnType: pb.ConnType_DEFAULT_CONN,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Write(ctx, websocket.MessageBinary, first); err != nil {
		t.Fatalf("%s: send RequestRelay: %v", name, err)
	}
	return rc
}

func (r *relayConn) write(data []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), ioTimeout)
	defer cancel()
	return r.ws.Write(ctx, websocket.MessageBinary, data)
}

func (r *relayConn) read(d time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	_, data, err := r.ws.Read(ctx)
	return data, err
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// exchange checks that the relay forwards whole messages in both directions:
// small messages, a burst whose boundaries and order must survive, and one
// message larger than the old 8 MiB WebSocket limit (H.265 key frames).
func exchange(t *testing.T, a, b *relayConn) {
	t.Helper()
	roundTrip := func(from, to *relayConn, msg []byte, what string) {
		t.Helper()
		if err := from.write(msg); err != nil {
			t.Fatalf("%s -> %s %s: write: %v", from.name, to.name, what, err)
		}
		got, err := to.read(30 * time.Second)
		if err != nil {
			t.Fatalf("%s -> %s %s: read: %v", from.name, to.name, what, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("%s -> %s %s: received %d bytes, sent %d (content differs)", from.name, to.name, what, len(got), len(msg))
		}
	}
	roundTrip(a, b, []byte("e2e hello from "+a.name), "small message")
	roundTrip(b, a, []byte("e2e hello from "+b.name), "small message")

	burst := make([][]byte, 40)
	for i := range burst {
		burst[i] = randomBytes(t, 1+i*997)
		if err := a.write(burst[i]); err != nil {
			t.Fatalf("%s burst write %d: %v", a.name, i, err)
		}
	}
	for i := range burst {
		got, err := b.read(ioTimeout)
		if err != nil {
			t.Fatalf("%s burst read %d: %v", b.name, i, err)
		}
		if !bytes.Equal(got, burst[i]) {
			t.Fatalf("%s burst message %d: %d bytes, want %d (boundaries or order lost)", b.name, i, len(got), len(burst[i]))
		}
	}
	roundTrip(b, a, randomBytes(t, 12<<20), "12 MiB message")
}

// assertNoPair fails if the relay pairs the two halves: nothing may pass and
// the relay must close them.
func assertNoPair(t *testing.T, a, b *relayConn) {
	t.Helper()
	_ = a.write([]byte("must not pass"))
	got, err := b.read(5 * time.Second)
	if err == nil {
		t.Fatalf("relay paired %s and %s and forwarded %q", a.name, b.name, got)
	}
}

// relaySession runs the whole stock RustDesk WS-only flow and returns the relay
// UUID: PunchHole (forced relay), RequestRelay forwarded to the host, both
// halves on the relay URL announced by the server, data in both directions.
func relaySession(t *testing.T, serverKey ed25519.PublicKey, h *host, tc *technician) string {
	t.Helper()
	wantRelay := "wss://" + h.domain + "/ws/relay"

	ph := tc.punchHole(h.ID)
	if len(ph.GetSocketAddr()) == 0 {
		t.Fatalf("PunchHoleResponse for %s has empty socket_addr, RustDesk aborts with %v", h.ID, ph.GetFailure())
	}
	if ph.GetNatType() != pb.NatType_SYMMETRIC {
		t.Fatalf("PunchHoleResponse nat_type = %v, want SYMMETRIC (forced relay)", ph.GetNatType())
	}
	if ph.GetRelayServer() != wantRelay {
		t.Fatalf("PunchHoleResponse relay_server = %q, want %q", ph.GetRelayServer(), wantRelay)
	}
	verifySignedPk(t, serverKey, ph.GetPk(), h.identity)
	if ip := decodedIP(t, "PunchHoleResponse", ph.GetSocketAddr()); ip != env.hosts.srcIP {
		t.Fatalf("PunchHoleResponse socket_addr IP = %s, want the host's real IP %s", ip, env.hosts.srcIP)
	}

	relayUUID := uuid.New().String()
	rr := tc.requestRelay(h.ID, relayUUID, ph.GetRelayServer())
	if rr.GetRefuseReason() != "" {
		t.Fatalf("RelayResponse refused: %q", rr.GetRefuseReason())
	}
	if rr.GetUuid() != relayUUID || rr.GetRelayServer() != wantRelay {
		t.Fatalf("RelayResponse uuid/relay = %q/%q, want %q/%q", rr.GetUuid(), rr.GetRelayServer(), relayUUID, wantRelay)
	}
	verifySignedPk(t, serverKey, rr.GetPk(), h.identity)

	fwd := h.sig.expect("RequestRelay for the host", func(m *pb.RendezvousMessage) bool {
		return m.GetRequestRelay() != nil && m.GetRequestRelay().GetUuid() == relayUUID
	}).GetRequestRelay()
	if fwd.GetRelayServer() != wantRelay {
		t.Fatalf("host got relay_server %q, want %q", fwd.GetRelayServer(), wantRelay)
	}
	if ip := decodedIP(t, "RequestRelay to host", fwd.GetSocketAddr()); ip != env.tech.srcIP {
		t.Fatalf("host sees the technician at %s, want the technician's real IP %s", ip, env.tech.srcIP)
	}

	hostHalf := dialRelay(t, env.hosts, fwd.GetRelayServer(), relayUUID, "host relay")
	techHalf := dialRelay(t, env.tech, rr.GetRelayServer(), relayUUID, "technician relay")
	exchange(t, techHalf, hostHalf)
	return relayUUID
}

// ---------------------------------------------------------------------------
// State shared between phases (before/after container recreate) and with the
// Playwright console tests.

type sharedState struct {
	ServerKey string   `json:"server_key"`
	Host      identity `json:"host"`
	HostIDs   []string `json:"host_ids"`
}

func statePath() string { return filepath.Join(env.stateDir, "stock.json") }

func saveState(t *testing.T, st sharedState) {
	t.Helper()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath(), b, 0o644); err != nil {
		t.Fatalf("write %s: %v", statePath(), err)
	}
}

func loadState(t *testing.T) sharedState {
	t.Helper()
	b, err := os.ReadFile(statePath())
	if err != nil {
		t.Fatalf("read %s (run the stock phase first): %v", statePath(), err)
	}
	var st sharedState
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatalf("parse %s: %v", statePath(), err)
	}
	return st
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", d, what)
		}
		time.Sleep(250 * time.Millisecond)
	}
}
