// Package cmauthz implements CMBetterDesk: target authorization for C-Monitor
// managed (CM) RustDesk hosts.
//
// CMBetterDesk PURPOSE
// In a CM deployment BetterDesk routes and relays only to targets that the
// trusted CM Server has authorized for one concrete support request. The CM
// Server publishes that authorization as a small file <CM_AUTHZ_DIR>/<ID>.auth;
// this package reads it, keeps the per-target session state in RAM and tells
// the signal and relay code what is allowed.
//
// AUTHORIZATION MODEL (FROZEN contract with the CM Server)
//   - <ID>.auth is a one-shot startup ticket: it allows the start of ONE CM
//     transport session for the exact RustDesk ID/UUID/public key of one request
//     until expires_at (Unix UTC seconds, deadline for the first relay pair).
//   - A target becomes routable only after its real RegisterPk carried exactly
//     that ID/UUID/PK, and only on the signal endpoint that sent this RegisterPk.
//     The mere presence of the file never makes a target routable.
//   - The first relay pair that passed every relay admission check consumes
//     (removes) the file and moves the session to ACTIVE. From then on only the
//     RAM session authorizes routing, relay tickets and reconnects.
//   - When the last relay pair ends the session enters RECONNECT_GRACE and is
//     dropped when the grace period expires without a new pair.
//   - ACTIVE means "at least one CM-authorized relay pair exists". It is NOT a
//     RustDesk password / local-accept authentication; that stays in RustDesk.
//   - A newer request may replace AUTHORIZED or RECONNECT_GRACE. It never
//     changes a session that has live pairs (ACTIVE).
//   - Nothing is persisted. After a restart a consumed request cannot become
//     active again (fail closed); an unconsumed, unexpired file is honoured.
//   - The public key and the UUID are opaque values: they are only compared
//     byte-exactly with the RegisterPk values. base64 decoding is a pure change
//     of representation (JSON text -> wire bytes); no length or crypto checks.
//
// RELAY TICKETS (why this package has its own)
// Stable BetterDesk v3.5.4 has no one-shot relay ticket: its relay pairs any two
// connections that present the same UUID. In CM mode every relay UUID issued by
// the signal server for a CM target is therefore bound here to that target and
// its session generation, and a relay pair is admitted only for such a bound,
// unused UUID, and only if one half comes from the IP of the signal endpoint
// that proved the CM identity (the relay protocol carries no identity, so the
// target half is recognised by address; otherwise an initiator could pair two
// of its own connections). With CM mode disabled none of this code is reached.
//
// ENDPOINT BINDING
// Upstream RegisterPeer heartbeats and RegisterPk ID changes carry no key
// proof. For an ID with a bound CM session, heartbeats from any other endpoint
// are ignored (AcceptHeartbeat) and ID changes into or out of the ID are
// refused (Managed), so neither can redirect or disable the target. The signal
// server also never lets an initiator choose the relay of a CM target.
//
// DEPLOYMENT REQUIREMENT
// Signal and relay must see the real client IPs (BetterDesk terminates WSS
// itself; no L7 proxy in front of the relay). If only signal resolves the
// client IP (TRUSTED_PROXIES), legitimate pairs are refused (fail closed). If
// neither does, every client has the proxy IP and the target-half check above
// cannot tell clients apart (it degrades to ticket binding only); Confirm logs
// a warning when the proven endpoint is a loopback address.
//
// ACTIVATION
// The package is inert unless InitFromEnv() finds CM_AUTHZ_DIR. Without it all
// exported functions return the "allowed / not managed" answer and BetterDesk
// behaves exactly like upstream.
//
// UPGRADE NOTE
// When rebasing BetterDesk, re-check every "CMBetterDesk:" hook in signal,
// relay and main: every target routing entry point, every relay UUID issuance
// point and both relay pair start functions must still pass through here.
package cmauthz

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	// EnvDir enables CM mode: directory with <RustDeskID>.auth files.
	EnvDir = "CM_AUTHZ_DIR"
	// EnvGrace overrides the reconnect grace period in seconds (1..3600).
	EnvGrace = "CM_RECONNECT_GRACE_SEC"

	// DefaultGrace is the reconnect grace period after the last relay pair.
	DefaultGrace = 90 * time.Second

	authFileSuffix = ".auth"
	// Upper bound of an authorization document; a valid one is a few hundred
	// bytes. Protects against oversized or wrong files in the spool directory.
	maxAuthFileLen = 64 * 1024
	// A relay ticket binding lives as long as both relay halves may still
	// arrive (signal -> both clients -> relay pairing, upstream pair timeout 30 s).
	ticketTTL = 2 * time.Minute
	// Resource bounds for initiator-chosen relay UUIDs (RustDesk sends a
	// 36-character UUID string). They limit what an authorized initiator can
	// make this process hold; they are not identity rules. The minimum also
	// keeps CM mode clear of upstream log statements that slice uuid[:8].
	minRelayUUIDLen = 8
	maxRelayUUIDLen = 128
	// Open (unused, unexpired) tickets per target and initiator IP, and in
	// total. Per initiator, so one initiator cannot lock others out.
	maxTicketsPerInitiator = 8
	maxTicketsTotal        = 4096
)

// Same grammar as the stable signal server's isValidPeerID (signal/handler.go
// peerIDRegexp). Upstream rejects any other ID before CM code is reached; the
// check is repeated here because the ID becomes a file name: the grammar has no
// path separators, no dots and no drive letters.
var peerIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{6,16}$`)

type state int

const (
	stateAuthorized state = iota + 1
	stateActive
	stateGrace
)

func (s state) String() string {
	switch s {
	case stateAuthorized:
		return "AUTHORIZED"
	case stateActive:
		return "ACTIVE"
	case stateGrace:
		return "RECONNECT_GRACE"
	}
	return "NONE"
}

type authorization struct {
	requestID string
	id        string
	uuid      []byte
	pk        []byte
	expiresAt time.Time
}

func (a *authorization) sameRequest(b *authorization) bool {
	return a.requestID == b.requestID && a.id == b.id &&
		bytes.Equal(a.uuid, b.uuid) && bytes.Equal(a.pk, b.pk)
}

type session struct {
	auth          authorization
	state         state
	gen           uint64
	graceDeadline time.Time
	activePairs   int
	// endpoint is the signal address (peer.Entry.IP form) of the connection
	// whose RegisterPk proved this generation's identity; "" = not yet.
	endpoint string
}

type ticket struct {
	targetID    string
	initiatorIP string
	gen         uint64
	expires     time.Time
}

// errTransient marks an authorization file that could not be evaluated now
// (I/O error, concurrent replacement). It never changes the session state.
var errTransient = errors.New("transient")

type consumedRequest struct {
	requestID string
	until     time.Time
}

// Registry holds the CM authorization state of one BetterDesk process.
type Registry struct {
	mu       sync.Mutex
	dir      string
	grace    time.Duration
	now      func() time.Time
	nextGen  uint64
	sessions map[string]*session
	tickets  map[string]ticket
	consumed map[string]consumedRequest
	warned   map[string]string // id -> last logged file problem (log once)
}

// NewRegistry creates a registry reading authorization files from dir.
func NewRegistry(dir string, grace time.Duration) *Registry {
	if grace <= 0 {
		grace = DefaultGrace
	}
	return &Registry{
		dir:      dir,
		grace:    grace,
		now:      time.Now,
		sessions: make(map[string]*session),
		tickets:  make(map[string]ticket),
		consumed: make(map[string]consumedRequest),
		warned:   make(map[string]string),
	}
}

// SetClock replaces the time source (tests only).
func (r *Registry) SetClock(now func() time.Time) {
	r.mu.Lock()
	r.now = now
	r.mu.Unlock()
}

var (
	defaultMu       sync.RWMutex
	defaultRegistry *Registry
)

// InitFromEnv enables CM mode when CM_AUTHZ_DIR is set. Any configuration
// problem is returned as an error so that the server refuses to start instead
// of running without the CM gates (fail closed).
func InitFromEnv() (bool, error) {
	dir, set := os.LookupEnv(EnvDir)
	if !set {
		return false, nil
	}
	if err := checkSpoolDir(dir); err != nil {
		return false, err
	}
	grace := DefaultGrace
	if v, ok := os.LookupEnv(EnvGrace); ok {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n > 3600 {
			return false, fmt.Errorf("%s=%q is invalid (1..3600 seconds)", EnvGrace, v)
		}
		grace = time.Duration(n) * time.Second
	}
	SetDefault(NewRegistry(dir, grace))
	log.Printf("[cmauthz] CM target authorization enabled (dir=%s, reconnect grace=%s)", dir, grace)
	return true, nil
}

// checkSpoolDir validates CM_AUTHZ_DIR: absolute existing directory, not
// writable by everybody (POSIX), and usable by this process for consuming
// authorization files (create + remove in the directory).
func checkSpoolDir(dir string) error {
	if dir == "" || !filepath.IsAbs(dir) {
		return fmt.Errorf("%s=%q must be an absolute directory path", EnvDir, dir)
	}
	st, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("%s=%q: %v", EnvDir, dir, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("%s=%q is not a directory", EnvDir, dir)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("%s=%q is world-writable; only the CM Server may write it", EnvDir, dir)
	}
	probe, err := os.CreateTemp(dir, ".cmbetterdesk-probe-*")
	if err != nil {
		return fmt.Errorf("%s=%q is not writable for BetterDesk (needed to consume authorizations): %v", EnvDir, dir, err)
	}
	name := probe.Name()
	probe.Close()
	if err := os.Remove(name); err != nil {
		return fmt.Errorf("%s=%q: cannot remove probe file: %v", EnvDir, dir, err)
	}
	return nil
}

// SetDefault installs the process-wide registry (nil disables CM mode).
func SetDefault(r *Registry) {
	defaultMu.Lock()
	defaultRegistry = r
	defaultMu.Unlock()
}

func current() *Registry {
	defaultMu.RLock()
	defer defaultMu.RUnlock()
	return defaultRegistry
}

// Enabled reports whether this process runs as a CM deployment.
func Enabled() bool { return current() != nil }

// ---------------------------------------------------------------------------
// Signal-side API

// RegisterResult is the CM decision for a RegisterPk message.
type RegisterResult int

const (
	// RegisterNotManaged: no CM authorization for this ID; upstream rules apply.
	RegisterNotManaged RegisterResult = iota
	// RegisterAccept: exactly the CM-authorized identity; it is authoritative
	// over any historical UUID/PK stored by BetterDesk.
	RegisterAccept
	// RegisterReject: the ID has a current CM authorization but the identity
	// differs; the registration must be refused (never with UUID_MISMATCH).
	RegisterReject
)

// Registration is returned for RegisterAccept. Confirm must be called once the
// upstream registration succeeded, with the address the peer map now holds.
type Registration struct {
	r   *Registry
	id  string
	gen uint64
}

// CheckRegisterPk classifies a RegisterPk message (CM mode off: NotManaged).
func CheckRegisterPk(id string, uuid, pk []byte) (RegisterResult, *Registration) {
	r := current()
	if r == nil {
		return RegisterNotManaged, nil
	}
	return r.CheckRegisterPk(id, uuid, pk)
}

// Confirm binds the session generation to the signal endpoint of the accepted
// RegisterPk. Safe on nil. A superseded generation is ignored.
func (g *Registration) Confirm(endpoint string) {
	if g == nil {
		return
	}
	g.r.confirm(g, endpoint)
}

// TargetRoutable reports whether a PunchHole/RequestRelay may be routed to the
// peer-map entry of targetID: its address (entry.IP), its UDP delivery address
// (entry.UDPAddr, may be nil) and its public key. Every address the signal
// server may deliver to must be the endpoint that proved the CM identity.
// Always true when CM mode is disabled.
func TargetRoutable(targetID, endpoint string, udpAddr *net.UDPAddr, pk []byte) bool {
	r := current()
	if r == nil {
		return true
	}
	return r.TargetRoutable(targetID, endpoint, udpAddr, pk)
}

// AcceptHeartbeat reports whether a RegisterPeer heartbeat for id from
// endpoint may update the peer map. For a CM target whose identity is bound to
// a signal endpoint, an unauthenticated heartbeat from any other endpoint is
// ignored, so it can neither redirect nor disable the target. Always true when
// CM mode is disabled or id has no bound CM session.
func AcceptHeartbeat(id, endpoint string) bool {
	r := current()
	if r == nil {
		return true
	}
	return r.AcceptHeartbeat(id, endpoint)
}

// Managed reports whether id currently has a CM session (any state).
// Always false when CM mode is disabled.
func Managed(id string) bool {
	r := current()
	if r == nil {
		return false
	}
	return r.Managed(id)
}

// BindRelayTicket binds a relay UUID issued by the signal server to the current
// CM session of targetID; initiatorIP is the address of the requesting signal
// connection (resource accounting only). It must succeed before the UUID is
// handed out. Always true when CM mode is disabled.
func BindRelayTicket(relayUUID, targetID, initiatorIP string) bool {
	r := current()
	if r == nil {
		return true
	}
	return r.BindRelayTicket(relayUUID, targetID, initiatorIP)
}

// ---------------------------------------------------------------------------
// Relay-side API

// Pair represents one admitted CM relay pair.
type Pair struct {
	r        *Registry
	targetID string
	gen      uint64
	once     sync.Once
}

// ActivatePair is called by the relay after a pair passed every upstream
// admission check and before any byte is forwarded; addr1/addr2 are the
// remote addresses of both halves as the relay sees them. ok=false means the
// pair must be closed. With CM mode disabled it returns (nil, true).
func ActivatePair(relayUUID, addr1, addr2 string) (*Pair, bool) {
	r := current()
	if r == nil {
		return nil, true
	}
	return r.ActivatePair(relayUUID, addr1, addr2)
}

// End releases the pair. Safe on nil and when called more than once.
func (p *Pair) End() {
	if p == nil {
		return
	}
	p.once.Do(func() { p.r.endPair(p) })
}

// SessionState reports the CM session state of id ("NONE" if none), the number
// of live relay pairs and whether the identity is bound to a signal endpoint.
// Diagnostics and tests.
func (r *Registry) SessionState(id string) (string, int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.resolveLocked(id)
	if s == nil {
		return "NONE", 0, false
	}
	return s.state.String(), s.activePairs, s.endpoint != ""
}

// ---------------------------------------------------------------------------

func (r *Registry) CheckRegisterPk(id string, uuid, pk []byte) (RegisterResult, *Registration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.resolveLocked(id)
	if s == nil {
		return RegisterNotManaged, nil
	}
	uuidOK := bytes.Equal(s.auth.uuid, uuid)
	pkOK := bytes.Equal(s.auth.pk, pk)
	if uuidOK && pkOK {
		return RegisterAccept, &Registration{r: r, id: id, gen: s.gen}
	}
	log.Printf("[cmauthz] RegisterPk refused for CM target %s: identity differs from request %q (state=%s uuid_match=%v pk_match=%v)",
		id, s.auth.requestID, s.state, uuidOK, pkOK)
	return RegisterReject, nil
}

func (r *Registry) confirm(g *Registration, endpoint string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.sessions[g.id]
	if s == nil || s.gen != g.gen || endpoint == "" {
		return
	}
	if s.endpoint != endpoint {
		log.Printf("[cmauthz] CM target %s/%q registered on %s (state=%s)", g.id, s.auth.requestID, endpoint, s.state)
		s.endpoint = endpoint
		if h, _, err := net.SplitHostPort(endpoint); err == nil {
			if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
				log.Printf("[cmauthz] WARNING: CM target %s registered from loopback %s; behind a local proxy the relay cannot recognise the target half", g.id, endpoint)
			}
		}
	}
}

func (r *Registry) TargetRoutable(targetID, endpoint string, udpAddr *net.UDPAddr, pk []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.resolveLocked(targetID)
	if s == nil {
		log.Printf("[cmauthz] Target %q refused: no CM authorization", targetID)
		return false
	}
	udpOK := udpAddr == nil || udpAddr.String() == s.endpoint
	if s.endpoint == "" || s.endpoint != endpoint || !udpOK || !bytes.Equal(s.auth.pk, pk) {
		log.Printf("[cmauthz] Target %s refused: online peer is not the registered CM identity of request %q (state=%s registered=%v)",
			targetID, s.auth.requestID, s.state, s.endpoint != "")
		return false
	}
	return true
}

func (r *Registry) AcceptHeartbeat(id, endpoint string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Hot path (every heartbeat of every peer): one O(1) RAM lookup, no file
	// read and no map-wide prune (BD-04). A file alone can never produce a
	// bound endpoint; an expired session is treated as absent here and is
	// removed by the next resolve/prune.
	s := r.sessions[id]
	if s != nil && sessionExpired(s, r.now()) {
		s = nil
	}
	if s == nil || s.endpoint == "" || s.endpoint == endpoint {
		return true
	}
	r.warnOnce(id, "heartbeat:"+endpoint, "[cmauthz] Ignoring RegisterPeer for CM target %s from %s (identity bound to another endpoint)", id, endpoint)
	return false
}

func (r *Registry) Managed(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.resolveLocked(id) != nil
}

func (r *Registry) BindRelayTicket(relayUUID, targetID, initiatorIP string) bool {
	if len(relayUUID) < minRelayUUIDLen || len(relayUUID) > maxRelayUUIDLen {
		log.Printf("[cmauthz] Relay UUID refused for %q: length %d outside %d..%d", targetID, len(relayUUID), minRelayUUIDLen, maxRelayUUIDLen)
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.resolveLocked(targetID)
	if s == nil || s.endpoint == "" {
		log.Printf("[cmauthz] Relay UUID refused: target %q is not a registered CM target", targetID)
		return false
	}
	now := r.now()
	if t, ok := r.tickets[relayUUID]; ok {
		// A retry with the same UUID for the same session is harmless; a UUID
		// can never be moved to another target or generation.
		return t.targetID == targetID && t.gen == s.gen
	}
	n := 0
	for _, t := range r.tickets {
		if t.targetID == targetID && t.initiatorIP == initiatorIP {
			n++
		}
	}
	if n >= maxTicketsPerInitiator || len(r.tickets) >= maxTicketsTotal {
		log.Printf("[cmauthz] Relay UUID refused: too many open relay tickets (target %s, initiator %s)", targetID, initiatorIP)
		return false
	}
	r.tickets[relayUUID] = ticket{targetID: targetID, initiatorIP: initiatorIP, gen: s.gen, expires: now.Add(ticketTTL)}
	return true
}

// sameHost reports whether two "host:port" addresses have the same IP.
func sameHost(a, b string) bool {
	ha, _, err := net.SplitHostPort(a)
	if err != nil {
		return false
	}
	hb, _, err := net.SplitHostPort(b)
	if err != nil {
		return false
	}
	ia, ib := net.ParseIP(ha), net.ParseIP(hb)
	return ia != nil && ib != nil && ia.Equal(ib)
}

func (r *Registry) ActivatePair(relayUUID, addr1, addr2 string) (*Pair, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.pruneLocked(now)
	t, ok := r.tickets[relayUUID]
	// One-shot: a relay UUID admits at most one pair attempt.
	delete(r.tickets, relayUUID)
	if !ok {
		log.Printf("[cmauthz] Relay pair refused: UUID was not issued for a CM target")
		return nil, false
	}
	s := r.resolveLocked(t.targetID)
	if s == nil || s.gen != t.gen {
		log.Printf("[cmauthz] Relay pair refused: CM session of %s ended or was superseded", t.targetID)
		return nil, false
	}
	// The relay protocol carries no identity, so the target half is
	// recognised by network address: one half must come from the IP of the
	// signal endpoint that proved the CM identity. Without this, any
	// initiator could pair two of its own connections on a CM ticket.
	if !sameHost(addr1, s.endpoint) && !sameHost(addr2, s.endpoint) {
		log.Printf("[cmauthz] Relay pair refused: no half comes from the registered CM target %s (halves %s, %s)", t.targetID, addr1, addr2)
		return nil, false
	}
	switch s.state {
	case stateAuthorized:
		if err := r.consumeLocked(s, now); err != nil {
			// Fail closed: without consuming the one-shot file the session
			// must not become ACTIVE.
			log.Printf("[cmauthz] Relay pair refused: cannot consume authorization of %s/%q: %v", t.targetID, s.auth.requestID, err)
			return nil, false
		}
		s.state = stateActive
		s.activePairs = 1
		log.Printf("[cmauthz] CM session %s/%q ACTIVE (authorization consumed)", t.targetID, s.auth.requestID)
	case stateActive:
		s.activePairs++
	case stateGrace:
		s.state = stateActive
		s.activePairs = 1
		log.Printf("[cmauthz] CM session %s/%q ACTIVE again (reconnect)", t.targetID, s.auth.requestID)
	}
	return &Pair{r: r, targetID: t.targetID, gen: s.gen}, true
}

func (r *Registry) endPair(p *Pair) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.sessions[p.targetID]
	if s == nil || s.gen != p.gen || s.state != stateActive {
		return
	}
	s.activePairs--
	if s.activePairs <= 0 {
		s.activePairs = 0
		s.state = stateGrace
		s.graceDeadline = r.now().Add(r.grace)
		log.Printf("[cmauthz] CM session %s/%q RECONNECT_GRACE (%s)", p.targetID, s.auth.requestID, r.grace)
	}
}

// resolveLocked returns the current session for id after applying deadlines
// and the authorization file. nil means "no CM authorization".
func (r *Registry) resolveLocked(id string) *session {
	if !peerIDRe.MatchString(id) {
		return nil
	}
	now := r.now()
	r.pruneLocked(now)
	s := r.sessions[id]
	if s != nil && s.state == stateActive {
		// Live pairs: the RAM session is the only authority; a new file
		// never changes it.
		return s
	}
	a, err := r.loadLocked(id, now)
	if err == errTransient {
		// Could not evaluate the file now: keep whatever state exists.
		return s
	}
	switch {
	case s == nil:
		if a == nil {
			return nil
		}
		return r.newSessionLocked(a)
	case s.state == stateAuthorized:
		if a == nil {
			// The file was withdrawn (deleted) or expired before the first
			// pair: the not yet used authorization is revoked.
			log.Printf("[cmauthz] CM session %s/%q withdrawn (authorization file removed or expired)", id, s.auth.requestID)
			delete(r.sessions, id)
			return nil
		}
		if s.auth.sameRequest(a) {
			s.auth.expiresAt = a.expiresAt
			return s
		}
		log.Printf("[cmauthz] CM session %s/%q (AUTHORIZED) superseded by request %q", id, s.auth.requestID, a.requestID)
		return r.newSessionLocked(a)
	default: // stateGrace
		if a == nil || s.auth.sameRequest(a) {
			return s
		}
		log.Printf("[cmauthz] CM session %s/%q (RECONNECT_GRACE) superseded by request %q", id, s.auth.requestID, a.requestID)
		return r.newSessionLocked(a)
	}
}

func (r *Registry) newSessionLocked(a *authorization) *session {
	r.nextGen++
	s := &session{auth: *a, state: stateAuthorized, gen: r.nextGen}
	r.sessions[a.id] = s
	log.Printf("[cmauthz] CM session %s/%q AUTHORIZED until %s", a.id, a.requestID, a.expiresAt.UTC().Format(time.RFC3339))
	return s
}

// sessionExpired reports whether s has passed its deadline (AUTHORIZED:
// expires_at; RECONNECT_GRACE: grace deadline; ACTIVE never expires).
func sessionExpired(s *session, now time.Time) bool {
	switch s.state {
	case stateAuthorized:
		return !now.Before(s.auth.expiresAt)
	case stateGrace:
		return !now.Before(s.graceDeadline)
	}
	return false
}

func (r *Registry) pruneLocked(now time.Time) {
	for id, s := range r.sessions {
		if !sessionExpired(s, now) {
			continue
		}
		if s.state == stateAuthorized {
			log.Printf("[cmauthz] CM session %s/%q expired before the first relay pair", id, s.auth.requestID)
		} else {
			log.Printf("[cmauthz] CM session %s/%q closed (reconnect grace expired)", id, s.auth.requestID)
		}
		delete(r.sessions, id)
	}
	for u, t := range r.tickets {
		if !now.Before(t.expires) {
			delete(r.tickets, u)
		}
	}
	for id, c := range r.consumed {
		if !now.Before(c.until) {
			delete(r.consumed, id)
		}
	}
}

func (r *Registry) authPath(id string) string {
	return filepath.Join(r.dir, id+authFileSuffix)
}

// warnOnce logs a file problem once per distinct (id, problem) state.
func (r *Registry) warnOnce(id, key, format string, args ...any) {
	if r.warned[id] == key {
		return
	}
	r.warned[id] = key
	log.Printf(format, args...)
}

// loadLocked returns the valid, unexpired, not yet consumed authorization for
// id. (nil, nil) means "no usable authorization" (missing, expired, consumed);
// (nil, errTransient) means the file exists but could not be evaluated now
// (invalid content, I/O error, concurrent replacement) and must not change an
// existing session. The file is re-read on every call (no content cache).
func (r *Registry) loadLocked(id string, now time.Time) (*authorization, error) {
	path := r.authPath(id)
	a, err := readAuthFile(path, id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			delete(r.warned, id)
			return nil, nil
		}
		r.warnOnce(id, err.Error(), "[cmauthz] Ignoring authorization file of %s: %v", id, err)
		return nil, errTransient
	}
	if !now.Before(a.expiresAt) {
		r.warnOnce(id, "expired:"+a.requestID, "[cmauthz] Ignoring expired authorization file of %s (request %q)", id, a.requestID)
		return nil, nil
	}
	if c, ok := r.consumed[id]; ok && c.requestID == a.requestID {
		r.warnOnce(id, "consumed:"+a.requestID, "[cmauthz] Ignoring authorization file of %s: request %q was already consumed", id, a.requestID)
		return nil, nil
	}
	delete(r.warned, id)
	return a, nil
}

// consumeLocked atomically removes the authorization file that created s.
// The file is renamed aside first and its content verified, so a newer file
// that the CM Server published concurrently is never consumed by mistake.
func (r *Registry) consumeLocked(s *session, now time.Time) error {
	path := r.authPath(s.auth.id)
	tomb := fmt.Sprintf("%s.consumed-%d-%d", path, os.Getpid(), s.gen)
	if err := os.Rename(path, tomb); err != nil {
		return err
	}
	a, err := readAuthFile(tomb, s.auth.id)
	if err == nil && a.sameRequest(&s.auth) {
		r.consumed[s.auth.id] = consumedRequest{requestID: s.auth.requestID, until: s.auth.expiresAt}
		if rerr := os.Remove(tomb); rerr != nil {
			// The final path is already free; the leftover has no ".auth"
			// suffix and is never read as an authorization.
			log.Printf("[cmauthz] Consumed authorization of %s but could not delete %s: %v", s.auth.id, tomb, rerr)
		}
		return nil
	}
	// Not the file of this session: put it back unless an even newer file
	// already exists (os.Link never overwrites).
	if lerr := os.Link(tomb, path); lerr != nil && !errors.Is(lerr, os.ErrExist) {
		log.Printf("[cmauthz] Cannot restore authorization file of %s: %v", s.auth.id, lerr)
	}
	_ = os.Remove(tomb)
	return errors.New("authorization file was replaced before consumption")
}

type authFileJSON struct {
	V          *int    `json:"v"`
	RequestID  *string `json:"request_id"`
	RustDeskID *string `json:"rustdesk_id"`
	UUID       *string `json:"uuid"`
	PK         *string `json:"pk"`
	ExpiresAt  *int64  `json:"expires_at"`
}

// readAuthFile reads and strictly parses one authorization file. Only a
// regular file is accepted (no symlink, FIFO or directory); the opened file
// must be the one that was checked, so a concurrent swap is detected.
func readAuthFile(path, expectedID string) (*authorization, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (%s)", fi.Mode().Type())
	}
	if fi.Size() > maxAuthFileLen {
		return nil, errors.New("file too large")
	}
	// O_NONBLOCK: never block if the path is swapped to a FIFO after Lstat.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(fi, st) {
		return nil, errors.New("file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxAuthFileLen+1))
	if err != nil {
		return nil, err
	}
	return parseAuth(data, expectedID)
}

// parseAuth parses an authorization document. Any deviation from the v1
// format is an error (fail closed).
func parseAuth(data []byte, expectedID string) (*authorization, error) {
	if len(data) > maxAuthFileLen {
		return nil, errors.New("file too large")
	}
	// RFC 8259 allows a parser to ignore a UTF-8 byte order mark; some
	// writers (e.g. Delphi TEncoding.UTF8) emit one.
	data = bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF"))
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var j authFileJSON
	if err := dec.Decode(&j); err != nil {
		return nil, fmt.Errorf("malformed JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON document")
	}
	if j.V == nil || j.RequestID == nil || j.RustDeskID == nil || j.UUID == nil || j.PK == nil || j.ExpiresAt == nil {
		return nil, errors.New("missing field")
	}
	if *j.V != 1 {
		return nil, fmt.Errorf("unsupported version %d", *j.V)
	}
	if *j.RequestID == "" {
		return nil, errors.New("empty request_id")
	}
	if *j.RustDeskID != expectedID {
		return nil, errors.New("rustdesk_id does not match file name")
	}
	uuid, err := base64.StdEncoding.Strict().DecodeString(*j.UUID)
	if err != nil || len(uuid) == 0 {
		return nil, errors.New("uuid is not a non-empty standard base64 value")
	}
	pk, err := base64.StdEncoding.Strict().DecodeString(*j.PK)
	if err != nil || len(pk) == 0 {
		return nil, errors.New("pk is not a non-empty standard base64 value")
	}
	if *j.ExpiresAt <= 0 {
		return nil, errors.New("invalid expires_at")
	}
	return &authorization{
		requestID: *j.RequestID,
		id:        *j.RustDeskID,
		uuid:      uuid,
		pk:        pk,
		expiresAt: time.Unix(*j.ExpiresAt, 0),
	}, nil
}
