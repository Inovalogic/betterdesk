package cmauthz

// CMBetterDesk: unit tests of the CM authorization module.

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testEndpoint = "203.0.113.10:40000"
	// Relay halves: the target connects from the IP of its signal endpoint.
	hostHalf = "203.0.113.10:50001"
	techHalf = "198.51.100.1:50002"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestRegistry(t *testing.T) (*Registry, *fakeClock, string) {
	t.Helper()
	dir := t.TempDir()
	clk := &fakeClock{t: time.Unix(1_900_000_000, 0)}
	r := NewRegistry(dir, 90*time.Second)
	r.SetClock(clk.now)
	return r, clk, dir
}

type authDoc struct {
	requestID string
	id        string
	uuid      []byte
	pk        []byte
	expires   int64
}

func (d authDoc) json() string {
	return fmt.Sprintf(`{"v":1,"request_id":%q,"rustdesk_id":%q,"uuid":%q,"pk":%q,"expires_at":%d}`,
		d.requestID, d.id, base64.StdEncoding.EncodeToString(d.uuid), base64.StdEncoding.EncodeToString(d.pk), d.expires)
}

// publish writes the file the way the CM Server must: temp + rename.
func publish(t *testing.T, dir string, d authDoc) {
	t.Helper()
	publishRaw(t, dir, d.id, d.json())
}

func publishRaw(t *testing.T, dir, id, content string) {
	t.Helper()
	tmp, err := os.CreateTemp(dir, "tmp-*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, id+".auth")); err != nil {
		t.Fatal(err)
	}
}

// tk turns a short test label into a valid relay UUID (8..128 chars).
func tk(label string) string {
	if len(label) >= minRelayUUIDLen {
		return label
	}
	return "ticket-" + label
}

// techIP is the initiator IP used for ticket accounting in these tests.
const techIP = "198.51.100.1"

// publishNoFatal is publish for non-test goroutines.
func publishNoFatal(dir string, d authDoc) error {
	tmp, err := os.CreateTemp(dir, "tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.WriteString(d.json()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, d.id+".auth"))
}

func doc(id, req string, pkLen int, clk *fakeClock) authDoc {
	return authDoc{
		requestID: req,
		id:        id,
		uuid:      []byte("machine-uuid-" + id),
		pk:        bytes.Repeat([]byte{byte(len(req))}, pkLen),
		expires:   clk.now().Add(600 * time.Second).Unix(),
	}
}

func mustState(t *testing.T, r *Registry, id, want string, pairs int) {
	t.Helper()
	got, n, _ := r.SessionState(id)
	if got != want || n != pairs {
		t.Fatalf("state(%s) = %s/%d, want %s/%d", id, got, n, want, pairs)
	}
}

// register performs the RegisterPk accept + confirm as the signal hook does.
func register(t *testing.T, r *Registry, d authDoc, endpoint string) {
	t.Helper()
	res, reg := r.CheckRegisterPk(d.id, d.uuid, d.pk)
	if res != RegisterAccept {
		t.Fatalf("CheckRegisterPk = %v, want accept", res)
	}
	reg.Confirm(endpoint)
}

func authExists(dir, id string) bool {
	_, err := os.Lstat(filepath.Join(dir, id+".auth"))
	return err == nil
}

// --- parsing ---------------------------------------------------------------

func TestParseAuthAcceptsOpaquePKOfAnyLength(t *testing.T) {
	for _, n := range []int{1, 31, 32, 33, 64, 1000} {
		d := authDoc{requestID: "Q1", id: "123456789", uuid: []byte{0, 1, 2, 0xff}, pk: bytes.Repeat([]byte{7}, n), expires: 2_000_000_000}
		a, err := parseAuth([]byte(d.json()), "123456789")
		if err != nil {
			t.Fatalf("pk len %d rejected: %v", n, err)
		}
		if !bytes.Equal(a.pk, d.pk) || !bytes.Equal(a.uuid, d.uuid) {
			t.Fatalf("pk len %d: decoded value differs", n)
		}
	}
}

func TestParseAuthContractExample(t *testing.T) {
	// The example from the CM Server contract (uuid "AAEC/w==").
	src := `{"v":1,"request_id":"Q123","rustdesk_id":"123456789","uuid":"AAEC/w==","pk":"BASE64VALUEFROMCMSERVER","expires_at":2000000000}`
	// "BASE64VALUEFROMCMSERVER" is 23 chars, not valid padded base64: the
	// contract placeholder must be replaced by a real value.
	if _, err := parseAuth([]byte(src), "123456789"); err == nil {
		t.Fatal("placeholder pk accepted")
	}
	src = strings.Replace(src, "BASE64VALUEFROMCMSERVER", base64.StdEncoding.EncodeToString([]byte("any opaque key bytes")), 1)
	a, err := parseAuth([]byte(src), "123456789")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.uuid, []byte{0, 1, 2, 0xff}) || a.requestID != "Q123" || a.expiresAt.Unix() != 2000000000 {
		t.Fatalf("unexpected parse result %+v", a)
	}
}

func TestParseAuthRequestIDIsOpaque(t *testing.T) {
	for _, req := range []string{"Q123", "a b c", "Q/../x", "požiadavka-ž", strings.Repeat("x", 300), "{}"} {
		d := authDoc{requestID: req, id: "ABCDEF", uuid: []byte{1}, pk: []byte{2}, expires: 2_000_000_000}
		a, err := parseAuth([]byte(d.json()), "ABCDEF")
		if err != nil || a.requestID != req {
			t.Fatalf("request_id %q rejected: %v", req, err)
		}
	}
}

func TestParseAuthRejectsInvalidDocuments(t *testing.T) {
	good := authDoc{requestID: "Q1", id: "ABCDEF", uuid: []byte{1, 2}, pk: []byte{3, 4}, expires: 2_000_000_000}.json()
	cases := map[string]string{
		"empty":            ``,
		"not json":         `hello`,
		"array":            `[1]`,
		"trailing":         good + `{}`,
		"unknown field":    strings.Replace(good, `"v":1`, `"v":1,"x":1`, 1),
		"missing v":        strings.Replace(good, `"v":1,`, ``, 1),
		"missing pk":       strings.Replace(good, `,"pk":"AwQ="`, ``, 1),
		"version 2":        strings.Replace(good, `"v":1`, `"v":2`, 1),
		"empty request":    strings.Replace(good, `"Q1"`, `""`, 1),
		"request number":   strings.Replace(good, `"Q1"`, `123`, 1),
		"id mismatch":      strings.Replace(good, `"ABCDEF"`, `"ABCDEG"`, 1),
		"uuid not base64":  strings.Replace(good, `"AQI="`, `"%%%"`, 1),
		"pk no padding":    strings.Replace(good, `"AwQ="`, `"AwQ"`, 1),
		"pk url alphabet":  strings.Replace(good, `"AwQ="`, `"-_-_"`, 1),
		"pk empty":         strings.Replace(good, `"AwQ="`, `""`, 1),
		"uuid empty":       strings.Replace(good, `"AQI="`, `""`, 1),
		"expires zero":     strings.Replace(good, `2000000000`, `0`, 1),
		"expires negative": strings.Replace(good, `2000000000`, `-5`, 1),
		"expires float":    strings.Replace(good, `2000000000`, `2000000000.5`, 1),
		"expires string":   strings.Replace(good, `2000000000`, `"2000000000"`, 1),
	}
	if _, err := parseAuth([]byte(good), "ABCDEF"); err != nil {
		t.Fatalf("baseline document rejected: %v", err)
	}
	for name, src := range cases {
		if _, err := parseAuth([]byte(src), "ABCDEF"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadAuthFileRejectsOversized(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ABCDEF.auth")
	big := authDoc{requestID: strings.Repeat("x", maxAuthFileLen), id: "ABCDEF", uuid: []byte{1}, pk: []byte{2}, expires: 2_000_000_000}.json()
	if err := os.WriteFile(path, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readAuthFile(path, "ABCDEF"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized file: err = %v", err)
	}
}

// --- file name safety --------------------------------------------------------

func TestUnsafeIDsNeverTouchTheFileSystem(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	// Plant VALID authorizations (matching rustdesk_id) exactly where a path
	// traversal through the ID would land, so only the ID grammar stops them.
	sub := filepath.Join(dir, "sub")
	os.Mkdir(sub, 0o700)
	planted := map[string]string{
		"../escape1": filepath.Join(filepath.Dir(dir), "escape1.auth"),
		"sub/inner1": filepath.Join(sub, "inner1.auth"),
	}
	for id, path := range planted {
		d := doc(id, "Q1", 32, clk)
		if err := os.WriteFile(path, []byte(d.json()), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(path) })
		if a, err := readAuthFile(filepath.Join(dir, id+".auth"), id); err != nil || a == nil {
			t.Fatalf("test setup: traversal file for %q not reachable: %v", id, err)
		}
	}
	ids := []string{"", "x", "../escape1", "sub/inner1", "..", `a\b\c\d`, "abc.def", "C:abcdef", "abcdefghijklmnopq", "abc def", "abcdef\x00", "ABCDÉF"}
	for _, id := range ids {
		if s, _, _ := r.SessionState(id); s != "NONE" {
			t.Errorf("unsafe id %q produced state %s", id, s)
		}
		if TargetRoutableWith(r, id) {
			t.Errorf("unsafe id %q routable", id)
		}
		d := doc(id, "Q1", 32, clk)
		if res, _ := r.CheckRegisterPk(id, d.uuid, d.pk); res != RegisterNotManaged {
			t.Errorf("unsafe id %q managed", id)
		}
	}
}

func TargetRoutableWith(r *Registry, id string) bool {
	return r.TargetRoutable(id, testEndpoint, nil, nil)
}

// --- lifecycle ---------------------------------------------------------------

func TestFullLifecycle(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("123456789", "Q1", 32, clk)

	mustState(t, r, d.id, "NONE", 0)
	if r.TargetRoutable(d.id, testEndpoint, nil, d.pk) {
		t.Fatal("routable without authorization")
	}
	publish(t, dir, d)
	mustState(t, r, d.id, "AUTHORIZED", 0)

	// The file alone never makes the target routable (audit P1).
	if r.TargetRoutable(d.id, testEndpoint, nil, d.pk) {
		t.Fatal("routable before a verified RegisterPk")
	}
	if r.BindRelayTicket(tk("u0"), d.id, techIP) {
		t.Fatal("ticket issued before a verified RegisterPk")
	}
	register(t, r, d, testEndpoint)
	if !r.TargetRoutable(d.id, testEndpoint, nil, d.pk) {
		t.Fatal("registered CM target not routable")
	}
	if r.TargetRoutable(d.id, "198.51.100.1:1", nil, d.pk) {
		t.Fatal("routable on a different signal endpoint")
	}
	if r.TargetRoutable(d.id, testEndpoint, nil, []byte("other pk")) {
		t.Fatal("routable with a different peer-map PK")
	}

	// Ticket issuance does not consume.
	if !r.BindRelayTicket(tk("u1"), d.id, techIP) || !r.BindRelayTicket(tk("u1"), d.id, techIP) {
		t.Fatal("ticket bind / idempotent retry failed")
	}
	if !authExists(dir, d.id) {
		t.Fatal("authorization consumed by ticket issuance")
	}
	p1, ok := r.ActivatePair(tk("u1"), hostHalf, techHalf)
	if !ok {
		t.Fatal("first pair refused")
	}
	if authExists(dir, d.id) {
		t.Fatal("authorization not consumed by the first pair")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("leftover files after consume: %v", entries)
	}
	mustState(t, r, d.id, "ACTIVE", 1)

	// One-shot ticket.
	if _, ok := r.ActivatePair(tk("u1"), hostHalf, techHalf); ok {
		t.Fatal("relay UUID reused")
	}
	// The file deadline does not limit ACTIVE.
	clk.add(2 * time.Hour)
	mustState(t, r, d.id, "ACTIVE", 1)

	if !r.BindRelayTicket(tk("u2"), d.id, techIP) {
		t.Fatal("second ticket refused while ACTIVE")
	}
	p2, ok := r.ActivatePair(tk("u2"), hostHalf, techHalf)
	if !ok {
		t.Fatal("second pair refused")
	}
	mustState(t, r, d.id, "ACTIVE", 2)
	p1.End()
	p1.End() // idempotent
	mustState(t, r, d.id, "ACTIVE", 1)
	p2.End()
	mustState(t, r, d.id, "RECONNECT_GRACE", 0)

	// Reconnect inside grace from RAM, no file.
	clk.add(60 * time.Second)
	if !r.TargetRoutable(d.id, testEndpoint, nil, d.pk) || !r.BindRelayTicket(tk("u3"), d.id, techIP) {
		t.Fatal("reconnect in grace refused")
	}
	p3, ok := r.ActivatePair(tk("u3"), hostHalf, techHalf)
	if !ok {
		t.Fatal("reconnect pair refused")
	}
	mustState(t, r, d.id, "ACTIVE", 1)
	p3.End()
	mustState(t, r, d.id, "RECONNECT_GRACE", 0)

	clk.add(89 * time.Second)
	mustState(t, r, d.id, "RECONNECT_GRACE", 0)
	clk.add(time.Second)
	mustState(t, r, d.id, "NONE", 0)
	if r.TargetRoutable(d.id, testEndpoint, nil, d.pk) {
		t.Fatal("routable after grace timeout")
	}
	if res, _ := r.CheckRegisterPk(d.id, d.uuid, d.pk); res != RegisterNotManaged {
		t.Fatal("closed session still manages RegisterPk")
	}
}

func TestRegisterPkIdentityMustMatchExactly(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("CMHOST1", "Q1", 33, clk) // non-32-byte opaque PK
	publish(t, dir, d)
	if res, _ := r.CheckRegisterPk(d.id, d.uuid, append([]byte{}, d.pk[:32]...)); res != RegisterReject {
		t.Fatal("different PK accepted")
	}
	if res, _ := r.CheckRegisterPk(d.id, []byte("other-uuid"), d.pk); res != RegisterReject {
		t.Fatal("different UUID accepted")
	}
	if res, _ := r.CheckRegisterPk(d.id, nil, d.pk); res != RegisterReject {
		t.Fatal("missing UUID accepted")
	}
	if res, _ := r.CheckRegisterPk(d.id, d.uuid, d.pk); res != RegisterAccept {
		t.Fatal("exact identity refused")
	}
	if res, _ := r.CheckRegisterPk("OTHER1", d.uuid, d.pk); res != RegisterNotManaged {
		t.Fatal("unrelated ID managed")
	}
}

func TestAuthorizedExpiresAtDeadline(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("EXPIRE1", "Q1", 32, clk)
	publish(t, dir, d)
	register(t, r, d, testEndpoint)
	if !r.BindRelayTicket(tk("u1"), d.id, techIP) {
		t.Fatal("bind")
	}
	clk.add(599 * time.Second)
	mustState(t, r, d.id, "AUTHORIZED", 0)
	clk.add(time.Second)
	mustState(t, r, d.id, "NONE", 0)
	if _, ok := r.ActivatePair(tk("u1"), hostHalf, techHalf); ok {
		t.Fatal("pair admitted after the connect deadline")
	}
	if !authExists(dir, d.id) {
		t.Fatal("expired authorization must not be consumed (it is simply ignored)")
	}
}

func TestExpiredFileIsIgnored(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("EXPIRE2", "Q1", 32, clk)
	d.expires = clk.now().Unix() - 1
	publish(t, dir, d)
	mustState(t, r, d.id, "NONE", 0)
}

func TestWithdrawnFileRevokesAuthorized(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("WITHDR1", "Q1", 32, clk)
	publish(t, dir, d)
	register(t, r, d, testEndpoint)
	if err := os.Remove(filepath.Join(dir, d.id+".auth")); err != nil {
		t.Fatal(err)
	}
	mustState(t, r, d.id, "NONE", 0)
	if r.TargetRoutable(d.id, testEndpoint, nil, d.pk) {
		t.Fatal("withdrawn authorization still routable")
	}
}

func TestCorruptedReplacementDoesNotChangeState(t *testing.T) {
	// An unreadable/invalid file is not a revocation (revocation = delete):
	// it neither creates nor removes a session (fail closed for new ones).
	r, clk, dir := newTestRegistry(t)
	d := doc("CORRUPT1", "Q1", 32, clk)
	publish(t, dir, d)
	register(t, r, d, testEndpoint)
	publishRaw(t, dir, d.id, `{"v":1,`)
	mustState(t, r, d.id, "AUTHORIZED", 0)
	if !r.TargetRoutable(d.id, testEndpoint, nil, d.pk) {
		t.Fatal("bound session lost because of an unreadable file")
	}
	// Such a file can never be consumed for this session.
	r.BindRelayTicket(tk("corrupt-uuid"), d.id, techIP)
	if _, ok := r.ActivatePair(tk("corrupt-uuid"), hostHalf, techHalf); ok {
		t.Fatal("pair admitted although the file on disk is not this request")
	}
	if _, err := os.Lstat(filepath.Join(dir, d.id+".auth")); err != nil {
		t.Fatal("unreadable file was removed instead of restored")
	}
	// No session is created from an invalid file.
	publishRaw(t, dir, "CORRUPT2", `{"v":1,`)
	mustState(t, r, "CORRUPT2", "NONE", 0)
}

func TestSupersedeAuthorizedAndGraceButNeverActive(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	old := doc("SUPER01", "Q1", 32, clk)
	publish(t, dir, old)
	register(t, r, old, testEndpoint)
	if !r.BindRelayTicket(tk("old-ticket"), old.id, techIP) {
		t.Fatal("bind")
	}

	// AUTHORIZED is replaced by a newer request; the old ticket and the old
	// registration lose their power.
	newer := doc("SUPER01", "Q2-new", 40, clk)
	publish(t, dir, newer)
	mustState(t, r, old.id, "AUTHORIZED", 0)
	if r.TargetRoutable(old.id, testEndpoint, nil, old.pk) || r.TargetRoutable(old.id, testEndpoint, nil, newer.pk) {
		t.Fatal("superseded registration still routable")
	}
	if res, _ := r.CheckRegisterPk(old.id, old.uuid, old.pk); res != RegisterReject {
		t.Fatal("old identity accepted after supersede")
	}
	if _, ok := r.ActivatePair(tk("old-ticket"), hostHalf, techHalf); ok {
		t.Fatal("pair admitted with a ticket of the superseded request")
	}
	if !authExists(dir, old.id) {
		t.Fatal("newer authorization consumed by a stale ticket")
	}

	register(t, r, newer, testEndpoint)
	if !r.BindRelayTicket(tk("t2"), newer.id, techIP) {
		t.Fatal("bind newer")
	}
	p, ok := r.ActivatePair(tk("t2"), hostHalf, techHalf)
	if !ok {
		t.Fatal("pair for newer refused")
	}

	// ACTIVE: a third request must not mutate the live session.
	third := doc("SUPER01", "Q3-third", 32, clk)
	publish(t, dir, third)
	mustState(t, r, old.id, "ACTIVE", 1)
	if res, _ := r.CheckRegisterPk(third.id, third.uuid, third.pk); res != RegisterReject {
		t.Fatal("new identity accepted while ACTIVE")
	}
	if !r.TargetRoutable(newer.id, testEndpoint, nil, newer.pk) {
		t.Fatal("live session lost routing because of a new file")
	}
	if !authExists(dir, third.id) {
		t.Fatal("pending authorization disappeared while ACTIVE")
	}

	// Once the pair is gone the newest request supersedes the grace session.
	p.End()
	mustState(t, r, old.id, "AUTHORIZED", 0)
	if res, _ := r.CheckRegisterPk(third.id, third.uuid, third.pk); res != RegisterAccept {
		t.Fatal("new request not effective after the old pair ended")
	}
}

func TestConsumedRequestCannotBeReplayed(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("REPLAY1", "Q1", 32, clk)
	publish(t, dir, d)
	register(t, r, d, testEndpoint)
	r.BindRelayTicket(tk("u1"), d.id, techIP)
	p, ok := r.ActivatePair(tk("u1"), hostHalf, techHalf)
	if !ok {
		t.Fatal("pair")
	}
	p.End()
	// The CM Server (wrongly) republishes the same, still valid request.
	publish(t, dir, d)
	mustState(t, r, d.id, "RECONNECT_GRACE", 0)
	clk.add(91 * time.Second)
	mustState(t, r, d.id, "NONE", 0)
	if res, _ := r.CheckRegisterPk(d.id, d.uuid, d.pk); res != RegisterNotManaged {
		t.Fatal("consumed request became active again")
	}
	// A genuinely new request works.
	n := doc("REPLAY1", "Q2", 32, clk)
	publish(t, dir, n)
	mustState(t, r, d.id, "AUTHORIZED", 0)
}

func TestRestartDoesNotRestoreConsumedSession(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("RESTART1", "Q1", 32, clk)
	publish(t, dir, d)

	// Restart before activation: the unconsumed file is honoured again.
	r2 := NewRegistry(dir, 90*time.Second)
	r2.SetClock(clk.now)
	mustState(t, r2, d.id, "AUTHORIZED", 0)
	register(t, r2, d, testEndpoint)
	r2.BindRelayTicket(tk("u1"), d.id, techIP)
	if _, ok := r2.ActivatePair(tk("u1"), hostHalf, techHalf); !ok {
		t.Fatal("pair")
	}
	mustState(t, r2, d.id, "ACTIVE", 1)

	// Restart while ACTIVE: RAM is gone, the consumed file is gone, nothing
	// is restored; RegisterPk falls back to upstream (not managed).
	r3 := NewRegistry(dir, 90*time.Second)
	r3.SetClock(clk.now)
	mustState(t, r3, d.id, "NONE", 0)
	if r3.TargetRoutable(d.id, testEndpoint, nil, d.pk) {
		t.Fatal("consumed session restored after restart")
	}
	_ = r
}

func TestRelayAdmissionRequiresBoundTicket(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	if _, ok := r.ActivatePair(tk("never-issued"), hostHalf, techHalf); ok {
		t.Fatal("unbound UUID admitted")
	}
	if r.BindRelayTicket(tk(""), "ABCDEF", techIP) {
		t.Fatal("empty UUID bound")
	}
	a := doc("TARGETA", "Q1", 32, clk)
	b := doc("TARGETB", "Q1", 32, clk)
	publish(t, dir, a)
	publish(t, dir, b)
	register(t, r, a, testEndpoint)
	register(t, r, b, "203.0.113.11:1")
	if !r.BindRelayTicket(tk("shared"), a.id, techIP) {
		t.Fatal("bind a")
	}
	if r.BindRelayTicket(tk("shared"), b.id, techIP) {
		t.Fatal("a UUID was moved to another target")
	}
	if r.BindRelayTicket(tk("stock"), "STOCKB1", techIP) {
		t.Fatal("ticket for a stock target")
	}
	// Ticket TTL.
	clk.add(ticketTTL)
	if _, ok := r.ActivatePair(tk("shared"), hostHalf, techHalf); ok {
		t.Fatal("expired ticket admitted")
	}
	if !authExists(dir, a.id) {
		t.Fatal("expired ticket consumed the authorization")
	}
}

func TestConsumeNeverTakesANewerFile(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("RACE001", "Q1", 32, clk)
	publish(t, dir, d)
	r.mu.Lock()
	s := r.resolveLocked(d.id)
	r.mu.Unlock()
	// The CM Server replaces the file between resolve and consume.
	n := doc("RACE001", "Q2", 32, clk)
	publish(t, dir, n)
	r.mu.Lock()
	err := r.consumeLocked(s, clk.now())
	r.mu.Unlock()
	if err == nil {
		t.Fatal("consumed a file of another request")
	}
	a, rerr := readAuthFile(filepath.Join(dir, d.id+".auth"), d.id)
	if rerr != nil || a.requestID != "Q2" {
		t.Fatalf("newer file not restored: %v %+v", rerr, a)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("leftover files: %v", entries)
	}
}

func TestConsumeFailureRefusesPair(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("FAIL001", "Q1", 32, clk)
	publish(t, dir, d)
	r.mu.Lock()
	s := r.resolveLocked(d.id)
	r.mu.Unlock()
	os.Remove(filepath.Join(dir, d.id+".auth"))
	r.mu.Lock()
	err := r.consumeLocked(s, clk.now())
	r.mu.Unlock()
	if err == nil {
		t.Fatal("consume of a missing file succeeded")
	}
}

func TestConcurrentPairsConsumeOnce(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("CONC001", "Q1", 32, clk)
	publish(t, dir, d)
	register(t, r, d, testEndpoint)
	const n = 16
	for i := 0; i < n; i++ {
		if !r.BindRelayTicket(tk(fmt.Sprintf("u%d", i)), d.id, fmt.Sprintf("198.51.100.%d", 10+i)) {
			t.Fatal("bind")
		}
	}
	var wg sync.WaitGroup
	var admitted atomic.Int32
	pairs := make(chan *Pair, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if p, ok := r.ActivatePair(tk(fmt.Sprintf("u%d", i)), hostHalf, techHalf); ok {
				admitted.Add(1)
				pairs <- p
			}
		}(i)
	}
	wg.Wait()
	close(pairs)
	if admitted.Load() != n {
		t.Fatalf("admitted %d of %d pairs", admitted.Load(), n)
	}
	mustState(t, r, d.id, "ACTIVE", n)
	for p := range pairs {
		p.End()
	}
	mustState(t, r, d.id, "RECONNECT_GRACE", 0)
}

// Simultaneous publish (CM Server) and consume (relay). One consumer runs
// sequentially against a concurrently publishing CM Server, so a request that
// reaches ACTIVE twice would be a double consumption of a one-shot file.
func TestConcurrentPublishAndConsume(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	const id = "PUBCON1"
	stop := make(chan struct{})
	var published atomic.Int32
	pubDone := make(chan struct{})
	go func() {
		defer close(pubDone)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if publishNoFatal(dir, doc(id, fmt.Sprintf("Q%d", i), 32, clk)) == nil {
				published.Add(1)
			}
		}
	}()
	for published.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	activations := map[string]int{}
	deadline := time.Now().Add(300 * time.Millisecond)
	for i := 0; time.Now().Before(deadline); i++ {
		r.mu.Lock()
		s := r.resolveLocked(id)
		var a authorization
		if s != nil {
			a = s.auth
		}
		r.mu.Unlock()
		if s == nil {
			continue
		}
		res, reg := r.CheckRegisterPk(id, a.uuid, a.pk)
		if res != RegisterAccept {
			continue
		}
		reg.Confirm(testEndpoint)
		u := fmt.Sprintf("u-%d", i)
		if !r.BindRelayTicket(tk(u), id, techIP) {
			continue
		}
		p, ok := r.ActivatePair(tk(u), hostHalf, techHalf)
		if !ok {
			continue
		}
		r.mu.Lock()
		req := r.sessions[id].auth.requestID
		r.mu.Unlock()
		activations[req]++
		p.End()
		clk.add(91 * time.Second) // grace over: only a NEW file may start again
	}
	close(stop)
	<-pubDone
	if published.Load() == 0 || len(activations) == 0 {
		t.Fatalf("test did not exercise the race (published=%d activations=%d)", published.Load(), len(activations))
	}
	for req, n := range activations {
		if n != 1 {
			t.Fatalf("request %s activated %d times from its one-shot file", req, n)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".consumed-") {
			t.Fatalf("leftover tomb %s", e.Name())
		}
	}
}

func TestRelayPairMustIncludeTheRegisteredTarget(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("SELFPR1", "Q1", 32, clk)
	publish(t, dir, d)
	register(t, r, d, testEndpoint)
	// An initiator pairing two of its own connections on a CM ticket.
	r.BindRelayTicket(tk("self-pair-uuid"), d.id, techIP)
	if _, ok := r.ActivatePair(tk("self-pair-uuid"), techHalf, "198.51.100.2:3"); ok {
		t.Fatal("pair without the target half admitted")
	}
	if !authExists(dir, d.id) {
		t.Fatal("a refused self-pair consumed the authorization")
	}
	if _, ok := r.ActivatePair(tk("self-pair-uuid"), hostHalf, techHalf); ok {
		t.Fatal("refused ticket reusable")
	}
	for _, halves := range [][2]string{{hostHalf, techHalf}, {techHalf, hostHalf}, {"[::ffff:203.0.113.10]:9", techHalf}} {
		u := "ok-" + halves[0]
		r.BindRelayTicket(tk(u), d.id, techIP)
		p, ok := r.ActivatePair(tk(u), halves[0], halves[1])
		if !ok {
			t.Fatalf("legit pair %v refused", halves)
		}
		p.End()
	}
	for _, bad := range []string{"", "garbage", "203.0.113.10"} {
		u := "bad-" + bad
		r.BindRelayTicket(tk(u), d.id, techIP)
		if _, ok := r.ActivatePair(tk(u), bad, techHalf); ok {
			t.Fatalf("malformed half address %q accepted", bad)
		}
	}
}

func TestRoutableRequiresUDPDeliveryAddressOfTheEndpoint(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("UDPDEL1", "Q1", 32, clk)
	publish(t, dir, d)
	register(t, r, d, testEndpoint)
	own := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 40000}
	foreign := &net.UDPAddr{IP: net.ParseIP("198.51.100.66"), Port: 1}
	if !r.TargetRoutable(d.id, testEndpoint, own, d.pk) {
		t.Fatal("own UDP address refused")
	}
	if r.TargetRoutable(d.id, testEndpoint, foreign, d.pk) {
		t.Fatal("routable while UDP delivery goes to another endpoint")
	}
}

func TestHeartbeatFromAnotherEndpointIsIgnored(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("HBEAT01", "Q1", 32, clk)
	if !r.AcceptHeartbeat(d.id, "198.51.100.66:1") {
		t.Fatal("heartbeat of a non-CM ID refused")
	}
	publish(t, dir, d)
	if !r.AcceptHeartbeat(d.id, "198.51.100.66:1") {
		t.Fatal("heartbeat refused before the identity was bound")
	}
	register(t, r, d, testEndpoint)
	if !r.AcceptHeartbeat(d.id, testEndpoint) {
		t.Fatal("heartbeat from the bound endpoint refused")
	}
	if r.AcceptHeartbeat(d.id, "198.51.100.66:1") {
		t.Fatal("heartbeat from another endpoint accepted")
	}
	if !r.Managed(d.id) || r.Managed("OTHER01") {
		t.Fatal("Managed")
	}
}

func TestHeartbeatAfterSessionExpiryIsAccepted(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("HBEXP01", "Q1", 32, clk)
	publish(t, dir, d)
	register(t, r, d, testEndpoint)
	if r.AcceptHeartbeat(d.id, "198.51.100.66:1") {
		t.Fatal("foreign heartbeat accepted while bound")
	}
	clk.add(600 * time.Second) // AUTHORIZED deadline passed, nothing pruned yet
	if !r.AcceptHeartbeat(d.id, "198.51.100.66:1") {
		t.Fatal("expired CM session still blocks heartbeats")
	}
}

func TestRelayTicketResourceBounds(t *testing.T) {
	r, clk, dir := newTestRegistry(t)
	d := doc("CAPS001", "Q1", 32, clk)
	publish(t, dir, d)
	register(t, r, d, testEndpoint)
	for _, bad := range []string{"", "1234567", strings.Repeat("u", maxRelayUUIDLen+1)} {
		if r.BindRelayTicket(bad, d.id, techIP) {
			t.Fatalf("relay UUID of length %d bound", len(bad))
		}
	}
	if !r.BindRelayTicket("12345678", d.id, techIP) || !r.BindRelayTicket(strings.Repeat("u", maxRelayUUIDLen), d.id, techIP) {
		t.Fatal("boundary-length relay UUID refused")
	}
	// One initiator fills its quota ...
	for i := 2; i < maxTicketsPerInitiator; i++ {
		if !r.BindRelayTicket(fmt.Sprintf("junk-uuid-%d", i), d.id, techIP) {
			t.Fatalf("ticket %d refused below the quota", i)
		}
	}
	if r.BindRelayTicket("junk-uuid-over", d.id, techIP) {
		t.Fatal("per-initiator quota not enforced")
	}
	// ... but cannot lock out another initiator (e.g. the real technician).
	if !r.BindRelayTicket("legit-tech-uuid", d.id, "198.51.100.200") {
		t.Fatal("another initiator locked out by the first one's tickets")
	}
	clk.add(ticketTTL)
	if !r.BindRelayTicket("after-expiry-uuid", d.id, techIP) {
		t.Fatal("expired tickets still count against the quota")
	}
	// Global bound.
	for i := 0; len(r.tickets) < maxTicketsTotal; i++ {
		r.tickets[fmt.Sprintf("filler-%06d", i)] = ticket{targetID: "OTHER01", initiatorIP: fmt.Sprint(i), expires: clk.now().Add(time.Minute)}
	}
	if r.BindRelayTicket("global-full-uuid", d.id, "198.51.100.201") {
		t.Fatal("global ticket bound not enforced")
	}
}

func TestParseAuthAcceptsUTF8BOM(t *testing.T) {
	d := authDoc{requestID: "Q1", id: "ABCDEF", uuid: []byte{1}, pk: []byte{2}, expires: 2_000_000_000}
	if _, err := parseAuth(append([]byte("\xEF\xBB\xBF"), d.json()...), "ABCDEF"); err != nil {
		t.Fatalf("BOM rejected: %v", err)
	}
	if _, err := parseAuth(append([]byte("\xEF\xBB\xBF\xEF\xBB\xBF"), d.json()...), "ABCDEF"); err == nil {
		t.Fatal("double BOM accepted")
	}
}

// --- configuration -------------------------------------------------------------

func TestInitFromEnv(t *testing.T) {
	t.Cleanup(func() { SetDefault(nil) })

	t.Setenv(EnvDir, "")
	os.Unsetenv(EnvDir)
	if ok, err := InitFromEnv(); ok || err != nil || Enabled() {
		t.Fatalf("unset: ok=%v err=%v", ok, err)
	}

	bad := map[string]string{
		"empty":    "",
		"relative": "relative/dir",
		"missing":  filepath.Join(t.TempDir(), "missing"),
	}
	f := filepath.Join(t.TempDir(), "file")
	os.WriteFile(f, nil, 0o600)
	bad["file"] = f
	if runtime.GOOS != "windows" {
		ww := t.TempDir()
		os.Chmod(ww, 0o777)
		bad["world-writable"] = ww
	}
	for name, v := range bad {
		t.Setenv(EnvDir, v)
		if ok, err := InitFromEnv(); ok || err == nil {
			t.Errorf("%s: ok=%v err=%v (must fail closed)", name, ok, err)
		}
		if Enabled() {
			t.Fatalf("%s: CM mode enabled by a bad configuration", name)
		}
	}

	good := t.TempDir()
	t.Setenv(EnvDir, good)
	for _, g := range []string{"0", "-1", "abc", "3601"} {
		t.Setenv(EnvGrace, g)
		if ok, err := InitFromEnv(); ok || err == nil {
			t.Errorf("grace %q accepted", g)
		}
	}
	t.Setenv(EnvGrace, "30")
	if ok, err := InitFromEnv(); !ok || err != nil || !Enabled() {
		t.Fatalf("valid config: ok=%v err=%v", ok, err)
	}
	if current().grace != 30*time.Second {
		t.Fatal("grace not applied")
	}
	entries, _ := os.ReadDir(good)
	if len(entries) != 0 {
		t.Fatalf("probe file left behind: %v", entries)
	}
}

func TestDisabledModeIsPermissive(t *testing.T) {
	SetDefault(nil)
	if Enabled() {
		t.Fatal("enabled")
	}
	if !TargetRoutable("ANYID1", "", nil, nil) || !BindRelayTicket(tk("u"), "ANYID1", techIP) || !AcceptHeartbeat("ANYID1", "x") || Managed("ANYID1") {
		t.Fatal("CM-off gate not permissive")
	}
	if res, reg := CheckRegisterPk("ANYID1", nil, nil); res != RegisterNotManaged || reg != nil {
		t.Fatal("CM-off RegisterPk managed")
	}
	p, ok := ActivatePair(tk("u"), "", "")
	if !ok || p != nil {
		t.Fatal("CM-off pair refused")
	}
	p.End()
	var reg *Registration
	reg.Confirm("x") // nil-safe
}
