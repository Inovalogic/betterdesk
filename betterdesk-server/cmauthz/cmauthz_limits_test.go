package cmauthz

// CMBetterDesk: documented limitation (BD-01, owner decision 2026-10-13:
// ACCEPTED LIMITATION for controlled integration testing only, not production
// approved) and the BD-04 heartbeat benchmark.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// BD-01 (reproducer from the owner/ChatGPT audit): the relay protocol carries
// no identity, so the target half is recognised only by IP. Two connections
// of an initiator behind the SAME public IP as the CM host satisfy the check,
// consume the .auth and make the session ACTIVE without the host. This test
// pins the known behaviour; if it ever fails, the limitation changed and the
// report/security model must be updated. ACTIVE is NOT proof that the target
// took part in the pair.
func TestKnownLimitationSharedPublicIPSelfPair(t *testing.T) {
	dir := t.TempDir()
	id := "CM123456"
	uuid := []byte{1, 2, 3, 4}
	pk := []byte{5, 6, 7, 8}
	raw, _ := json.Marshal(map[string]any{"v": 1, "request_id": "Q-CMAUDIT", "rustdesk_id": id,
		"uuid": base64.StdEncoding.EncodeToString(uuid), "pk": base64.StdEncoding.EncodeToString(pk),
		"expires_at": time.Now().Add(10 * time.Minute).Unix()})
	path := filepath.Join(dir, id+".auth")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r := NewRegistry(dir, 90*time.Second)
	res, reg := r.CheckRegisterPk(id, uuid, pk)
	if res != RegisterAccept {
		t.Fatalf("cannot register: %v", res)
	}
	reg.Confirm("198.51.100.77:44444")
	if !r.BindRelayTicket("relay-request-uuid-001", id, "198.51.100.77") {
		t.Fatal("no ticket")
	}
	pair, ok := r.ActivatePair("relay-request-uuid-001", "198.51.100.77:55001", "198.51.100.77:55002")
	if !ok {
		t.Fatal("shared-IP self-pair refused: BD-01 limitation changed, update the report")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("auth not consumed: %v", err)
	}
	if s, n, _ := r.SessionState(id); s != "ACTIVE" || n != 1 {
		t.Fatalf("got %s/%d", s, n)
	}
	pair.End()
	// Control (not a limitation): from any OTHER IP the self-pair is refused.
	publish(t, dir, authDoc{requestID: "Q-2", id: id, uuid: uuid, pk: pk, expires: time.Now().Add(10 * time.Minute).Unix()})
	r2 := NewRegistry(dir, 90*time.Second)
	_, reg2 := r2.CheckRegisterPk(id, uuid, pk)
	reg2.Confirm("198.51.100.77:44444")
	r2.BindRelayTicket("relay-request-uuid-002", id, "203.0.113.5")
	if _, ok := r2.ActivatePair("relay-request-uuid-002", "203.0.113.5:1", "203.0.113.5:2"); ok {
		t.Fatal("self-pair from a different IP admitted")
	}
}

// BD-04: cost of the heartbeat hook (called for EVERY RegisterPeer of every
// peer while CM mode is on) with a growing number of open tickets/sessions.
func BenchmarkAcceptHeartbeat(b *testing.B) {
	for _, tickets := range []int{0, 100, 1000, maxTicketsTotal} {
		b.Run(fmt.Sprintf("sessions=100,tickets=%d", tickets), func(b *testing.B) {
			r := NewRegistry(b.TempDir(), 90*time.Second)
			now := time.Now()
			for i := 0; i < 100; i++ {
				id := fmt.Sprintf("SESS%04d", i)
				r.sessions[id] = &session{auth: authorization{id: id, expiresAt: now.Add(time.Hour), pk: bytes.Repeat([]byte{1}, 32)},
					state: stateAuthorized, gen: uint64(i + 1), endpoint: "203.0.113.1:1"}
			}
			for i := 0; i < tickets; i++ {
				r.tickets[fmt.Sprintf("ticket-%06d", i)] = ticket{targetID: "SESS0001", initiatorIP: fmt.Sprint(i), gen: 2, expires: now.Add(time.Hour)}
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r.AcceptHeartbeat("STOCK123", "198.51.100.1:5000") // typical: stock peer
			}
		})
	}
}
