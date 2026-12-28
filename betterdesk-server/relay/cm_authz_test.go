package relay

// CMBetterDesk: relay-level tests of the CM pair admission hook. A pair that
// the relay itself does not admit (unbound UUID, half pair, mixed transport,
// session limit) must neither consume the one-shot authorization nor make the
// session ACTIVE.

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
	pb "github.com/unitronix/betterdesk-server/proto"
	"github.com/unitronix/betterdesk-server/ratelimit"
	"google.golang.org/protobuf/proto"
)

const (
	cmTarget = "CMRELAY1"
	// Relay halves dial from distinct loopback IPs (Linux routes 127/8): the
	// CM host from cmHostIP (its registered signal IP), others from techIP.
	cmHostIP = "127.0.0.2"
	techIP   = "127.0.0.1"
)

func localDialer(ip string) *net.Dialer {
	return &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
}

// setupCMTarget enables CM mode with one AUTHORIZED + registered target and
// returns the registry and the path of its authorization file.
func setupCMTarget(t *testing.T) (*cmauthz.Registry, string) {
	t.Helper()
	return setupCMTargetAt(t, cmHostIP+":1000")
}

// setupCMTargetAt is setupCMTarget with an explicit proven signal endpoint.
func setupCMTargetAt(t *testing.T, endpoint string) (*cmauthz.Registry, string) {
	t.Helper()
	dir := t.TempDir()
	reg := cmauthz.NewRegistry(dir, 90*time.Second)
	cmauthz.SetDefault(reg)
	t.Cleanup(func() { cmauthz.SetDefault(nil) })
	uuid, pk := []byte("machine-uuid"), bytes.Repeat([]byte{7}, 32)
	content := fmt.Sprintf(`{"v":1,"request_id":"Q-relay","rustdesk_id":%q,"uuid":%q,"pk":%q,"expires_at":%d}`,
		cmTarget, base64.StdEncoding.EncodeToString(uuid), base64.StdEncoding.EncodeToString(pk), time.Now().Add(10*time.Minute).Unix())
	path := filepath.Join(dir, cmTarget+".auth")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	res, r := reg.CheckRegisterPk(cmTarget, uuid, pk)
	if res != cmauthz.RegisterAccept {
		t.Fatal("setup: identity not accepted")
	}
	r.Confirm(endpoint)
	return reg, path
}

func startTestRelay(t *testing.T, mutate func(*Server)) (*Server, int) {
	t.Helper()
	for i := 0; i < 20; i++ {
		ln, err := net.Listen("tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		if ws, err := net.Listen("tcp", fmt.Sprintf(":%d", port+2)); err != nil {
			continue
		} else {
			ws.Close()
		}
		cfg := config.DefaultConfig()
		cfg.RelayPort = port
		srv := New(cfg)
		if mutate != nil {
			mutate(srv)
		}
		if err := srv.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.Stop)
		time.Sleep(100 * time.Millisecond)
		return srv, port
	}
	t.Fatal("no free ports")
	return nil, 0
}

func dialTCPRelay(t *testing.T, port int, uuid, fromIP string) net.Conn {
	t.Helper()
	c, err := localDialer(fromIP).Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	if err := codec.WriteRawProto(c, &pb.RendezvousMessage{Union: &pb.RendezvousMessage_RequestRelay{RequestRelay: &pb.RequestRelay{Uuid: uuid}}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func dialWSRelay(t *testing.T, port int, uuid, fromIP string) *websocket.Conn {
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
	t.Cleanup(func() { c.CloseNow() })
	return c
}

func expectNotConsumed(t *testing.T, srv *Server, reg *cmauthz.Registry, path string) {
	t.Helper()
	time.Sleep(400 * time.Millisecond)
	if srv.TotalRelayed.Load() != 0 {
		t.Fatalf("relay forwarded a pair (total=%d)", srv.TotalRelayed.Load())
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("authorization consumed by a pair the relay did not admit: %v", err)
	}
	if s, n, _ := reg.SessionState(cmTarget); s != "AUTHORIZED" || n != 0 {
		t.Fatalf("state = %s/%d, want AUTHORIZED/0", s, n)
	}
}

func TestCMRelayRefusesUnboundUUID(t *testing.T) {
	reg, path := setupCMTarget(t)
	srv, port := startTestRelay(t, nil)
	dialTCPRelay(t, port, "self-chosen-uuid-1", cmHostIP)
	dialTCPRelay(t, port, "self-chosen-uuid-1", techIP)
	dialWSRelay(t, port, "self-chosen-uuid-2", cmHostIP)
	dialWSRelay(t, port, "self-chosen-uuid-2", techIP)
	expectNotConsumed(t, srv, reg, path)
}

func TestCMRelayHalfPairDoesNotConsume(t *testing.T) {
	reg, path := setupCMTarget(t)
	srv, port := startTestRelay(t, nil)
	if !reg.BindRelayTicket("half-pair-uuid", cmTarget, "198.51.100.1") {
		t.Fatal("bind")
	}
	dialWSRelay(t, port, "half-pair-uuid", cmHostIP)
	expectNotConsumed(t, srv, reg, path)
}

func TestCMRelayMixedTransportDoesNotConsume(t *testing.T) {
	reg, path := setupCMTarget(t)
	srv, port := startTestRelay(t, nil)
	if !reg.BindRelayTicket("mixed-pair-uuid", cmTarget, "198.51.100.1") {
		t.Fatal("bind")
	}
	dialWSRelay(t, port, "mixed-pair-uuid", cmHostIP)
	time.Sleep(50 * time.Millisecond)
	dialTCPRelay(t, port, "mixed-pair-uuid", techIP)
	expectNotConsumed(t, srv, reg, path)
	// The ticket was not used up by the refused pair: a correct pair with
	// the same UUID is still admitted afterwards.
	a := dialTCPRelay(t, port, "mixed-pair-uuid", cmHostIP)
	b := dialTCPRelay(t, port, "mixed-pair-uuid", techIP)
	waitRelayPairing(t, srv)
	if s, n, _ := reg.SessionState(cmTarget); s != "ACTIVE" || n != 1 {
		t.Fatalf("state = %s/%d, want ACTIVE/1", s, n)
	}
	a.Close()
	b.Close()
}

func TestCMRelaySessionLimitDoesNotConsume(t *testing.T) {
	reg, path := setupCMTarget(t)
	limiter := ratelimit.NewConnLimiter(1)
	limiter.Acquire("127.0.0.1") // the only slot is taken
	srv, port := startTestRelay(t, func(s *Server) { s.SetSessionLimiter(limiter) })
	for _, u := range []string{"limited-tcp-uuid", "limited-ws-uuid"} {
		if !reg.BindRelayTicket(u, cmTarget, "198.51.100.1") {
			t.Fatal("bind")
		}
	}
	dialTCPRelay(t, port, "limited-tcp-uuid", cmHostIP)
	dialTCPRelay(t, port, "limited-tcp-uuid", techIP)
	dialWSRelay(t, port, "limited-ws-uuid", cmHostIP)
	dialWSRelay(t, port, "limited-ws-uuid", techIP)
	expectNotConsumed(t, srv, reg, path)
}

func TestCMRelayAdmittedPairConsumesAndCounts(t *testing.T) {
	reg, path := setupCMTarget(t)
	srv, port := startTestRelay(t, nil)
	for _, u := range []string{"tcp-pair-uuid-1", "ws-pair-uuid-01"} {
		if !reg.BindRelayTicket(u, cmTarget, "198.51.100.1") {
			t.Fatal("bind")
		}
	}
	a := dialTCPRelay(t, port, "tcp-pair-uuid-1", cmHostIP)
	b := dialTCPRelay(t, port, "tcp-pair-uuid-1", techIP)
	waitRelayPairing(t, srv)
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("authorization not consumed by the first admitted pair")
	}
	a.SetWriteDeadline(time.Now().Add(3 * time.Second))
	a.Write([]byte("ping"))
	buf := make([]byte, 4)
	b.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := b.Read(buf); err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("relay data: %q %v", buf[:n], err)
	}
	w1 := dialWSRelay(t, port, "ws-pair-uuid-01", cmHostIP)
	w2 := dialWSRelay(t, port, "ws-pair-uuid-01", techIP)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && srv.ActiveSessions.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if s, n, _ := reg.SessionState(cmTarget); s != "ACTIVE" || n != 2 {
		t.Fatalf("state = %s/%d, want ACTIVE/2", s, n)
	}
	a.Close()
	b.Close()
	w1.CloseNow()
	w2.CloseNow()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s, n, _ := reg.SessionState(cmTarget); s == "RECONNECT_GRACE" && n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	s, n, _ := reg.SessionState(cmTarget)
	t.Fatalf("state = %s/%d, want RECONNECT_GRACE/0", s, n)
}

func TestCMRelayRefusesPairWithoutTargetHalf(t *testing.T) {
	reg, path := setupCMTarget(t)
	srv, port := startTestRelay(t, nil)
	for _, u := range []string{"self-pair-tcp-1", "self-pair-ws-01"} {
		if !reg.BindRelayTicket(u, cmTarget, "198.51.100.1") {
			t.Fatal("bind")
		}
	}
	dialTCPRelay(t, port, "self-pair-tcp-1", techIP)
	dialTCPRelay(t, port, "self-pair-tcp-1", techIP)
	dialWSRelay(t, port, "self-pair-ws-01", techIP)
	dialWSRelay(t, port, "self-pair-ws-01", techIP)
	expectNotConsumed(t, srv, reg, path)
}

// Web Remote bridge (CDESK, WEB_REMOTE_RELAY_BRIDGE=Y): the mixed TCP/WS pair
// is a third relay start path; it must pass the same CM admission.
func TestCMRelayMixedBridgeNeedsCMAdmission(t *testing.T) {
	reg, path := setupCMTarget(t)
	srv, port := startTestRelay(t, func(s *Server) { s.cfg.WebRemoteRelayBridge = true })
	// Unbound UUID: bridge must not relay it in CM mode.
	dialWSRelay(t, port, "bridge-unbound-01", cmHostIP)
	time.Sleep(50 * time.Millisecond)
	dialTCPRelay(t, port, "bridge-unbound-01", techIP)
	expectNotConsumed(t, srv, reg, path)
	// Bound UUID, host half over WS, browser/panel half over TCP: admitted.
	if !reg.BindRelayTicket("bridge-bound-001", cmTarget, techIP) {
		t.Fatal("bind")
	}
	h := dialWSRelay(t, port, "bridge-bound-001", cmHostIP)
	time.Sleep(50 * time.Millisecond)
	b := dialTCPRelay(t, port, "bridge-bound-001", techIP)
	waitRelayPairing(t, srv)
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("authorization not consumed by the admitted bridged pair")
	}
	if s, n, _ := reg.SessionState(cmTarget); s != "ACTIVE" || n != 1 {
		t.Fatalf("state = %s/%d, want ACTIVE/1", s, n)
	}
	h.CloseNow()
	b.Close()
}

// Revision C: WS relay behind nginx (TRUST_PROXY + TRUSTED_PROXIES). Every
// relay connection comes from the proxy; the client IP is in X-Real-IP.
func dialWSRelayVia(t *testing.T, port int, uuid, realIP string) *websocket.Conn {
	t.Helper()
	h := http.Header{}
	if realIP != "" {
		h.Set("X-Real-IP", realIP)
		h.Set("X-Forwarded-For", realIP)
	}
	c, _, err := websocket.Dial(t.Context(), fmt.Sprintf("ws://127.0.0.1:%d/", port+2), &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := proto.Marshal(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RequestRelay{RequestRelay: &pb.RequestRelay{Uuid: uuid}}})
	if err := c.Write(t.Context(), websocket.MessageBinary, data); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	return c
}

func TestCMRelayBehindTrustedProxy(t *testing.T) {
	const hostReal = "203.0.113.10" // = signal endpoint of the CM host (setupCMTargetAt)
	cases := []struct {
		name     string
		trusted  string // TRUSTED_PROXIES; "" = trust disabled
		hostHdr  string
		techHdr  string
		admitted bool
	}{
		{"trusted proxy, real IPs forwarded", "127.0.0.0/8", hostReal, "198.51.100.5", true},
		{"trusted proxy, both halves claim another IP", "127.0.0.0/8", "198.51.100.5", "198.51.100.6", false},
		{"proxy not trusted: headers ignored", "10.0.0.0/8", hostReal, "198.51.100.5", false},
		{"trust disabled: headers ignored", "", hostReal, "198.51.100.5", false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg, path := setupCMTargetAt(t, hostReal+":40000")
			srv, port := startTestRelay(t, func(s *Server) {
				if tc.trusted != "" {
					s.cfg.TrustProxy = true
					nets, err := config.ParseTrustedProxies(tc.trusted)
					if err != nil {
						t.Fatal(err)
					}
					s.cfg.TrustedProxies = nets
				}
			})
			u := fmt.Sprintf("proxy-pair-uuid-%d", i)
			if !reg.BindRelayTicket(u, cmTarget, "198.51.100.5") {
				t.Fatal("bind")
			}
			dialWSRelayVia(t, port, u, tc.hostHdr)
			time.Sleep(50 * time.Millisecond)
			dialWSRelayVia(t, port, u, tc.techHdr)
			if tc.admitted {
				waitRelayPairing(t, srv)
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("authorization not consumed")
				}
				return
			}
			expectNotConsumed(t, srv, reg, path)
		})
	}
}

func TestCMRelayClientAddrRules(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.TrustProxy = true
	cfg.TrustedProxies, _ = config.ParseTrustedProxies("127.0.0.1/32")
	req := func(remote, realIP, xff string) *http.Request {
		r, _ := http.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if realIP != "" {
			r.Header.Set("X-Real-IP", realIP)
		}
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return r
	}
	for _, c := range []struct{ remote, realIP, xff, want string }{
		{"127.0.0.1:5555", "203.0.113.7", "", "203.0.113.7:5555"},
		{"127.0.0.1:5555", "", "203.0.113.8, 10.0.0.1", "203.0.113.8:5555"},
		{"127.0.0.1:5555", "203.0.113.7", "198.51.100.1", "203.0.113.7:5555"}, // X-Real-IP wins
		{"127.0.0.1:5555", "[2001:db8::1]", "", "[2001:db8::1]:5555"},
		{"127.0.0.1:5555", "not-an-ip", "", "127.0.0.1:5555"},
		{"127.0.0.1:5555", "", "", "127.0.0.1:5555"},
		{"192.0.2.9:5555", "203.0.113.7", "", "192.0.2.9:5555"}, // untrusted peer
	} {
		if got := cmRelayClientAddr(req(c.remote, c.realIP, c.xff), cfg); got != c.want {
			t.Errorf("remote=%s realIP=%q xff=%q: got %s, want %s", c.remote, c.realIP, c.xff, got, c.want)
		}
	}
	if got := cmRelayClientAddr(req("127.0.0.1:5555", "203.0.113.7", ""), config.DefaultConfig()); got != "127.0.0.1:5555" {
		t.Errorf("trust disabled: got %s", got)
	}
}
