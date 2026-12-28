// Command cm-smoke proves on a deployed server that a technician can connect
// to a host authorized by Customer Monitor and to no other host. It speaks the
// RustDesk protocol over the public address, like CMRustDesk and the
// technician's client do. deploy/smoke.sh runs it after every release.
//
//	cm-smoke identity                       prints two host identities, one JSON per line
//	cm-smoke connect -server <host/path> -key <base64> -allowed <JSON> -refused <JSON>
//
// The caller writes <ID>.auth for the allowed identity between the two calls.
//
// Author: Simon Zaicek
// Created: 2026-12-23
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	pb "github.com/unitronix/betterdesk-server/proto"
	"google.golang.org/protobuf/proto"
)

const (
	stepTimeout  = 15 * time.Second
	totalTimeout = 60 * time.Second
	readLimit    = 1 << 20
)

type identity struct {
	ID   string `json:"id"`
	UUID []byte `json:"uuid"`
	PK   []byte `json:"pk"`
}

// newIdentity uses a prefix no RustDesk client generates, so the test never
// touches the record of a real device.
func newIdentity() (identity, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return identity{}, err
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return identity{}, err
	}
	return identity{ID: "smoke-" + hex.EncodeToString(raw[:4]), UUID: []byte(hex.EncodeToString(raw[4:])), PK: pub}, nil
}

type conn struct {
	ws  *websocket.Conn
	ctx context.Context
}

func dial(ctx context.Context, url string) (*conn, error) {
	dctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	ws, _, err := websocket.Dial(dctx, url, nil)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", url, err)
	}
	ws.SetReadLimit(readLimit)
	return &conn{ws: ws, ctx: ctx}, nil
}

func (c *conn) write(b []byte) error {
	ctx, cancel := context.WithTimeout(c.ctx, stepTimeout)
	defer cancel()
	return c.ws.Write(ctx, websocket.MessageBinary, b)
}

func (c *conn) send(m *pb.RendezvousMessage) error {
	b, err := proto.Marshal(m)
	if err != nil {
		return err
	}
	return c.write(b)
}

// expect returns the first message match accepts and skips the others.
func (c *conn) expect(what string, match func(*pb.RendezvousMessage) bool) (*pb.RendezvousMessage, error) {
	ctx, cancel := context.WithTimeout(c.ctx, stepTimeout)
	defer cancel()
	for {
		_, b, err := c.ws.Read(ctx)
		if err != nil {
			return nil, fmt.Errorf("waiting for %s: %w", what, err)
		}
		m := &pb.RendezvousMessage{}
		if len(b) > 0 && proto.Unmarshal(b, m) == nil && match(m) {
			return m, nil
		}
	}
}

func registerPeer(id string) *pb.RendezvousMessage {
	return &pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPeer{RegisterPeer: &pb.RegisterPeer{Id: id, Serial: 1}}}
}

func dialRelay(ctx context.Context, url, relayUUID string) (*conn, error) {
	c, err := dial(ctx, url)
	if err != nil {
		return nil, err
	}
	err = c.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RequestRelay{RequestRelay: &pb.RequestRelay{
		Uuid: relayUUID, ConnType: pb.ConnType_DEFAULT_CONN}}})
	return c, err
}

// startHost registers id and then echoes everything it receives on a relay.
func startHost(ctx context.Context, signalURL string, id identity) error {
	c, err := dial(ctx, signalURL)
	if err != nil {
		return err
	}
	if err := c.send(registerPeer(id.ID)); err != nil {
		return err
	}
	if _, err := c.expect("RegisterPeerResponse", func(m *pb.RendezvousMessage) bool { return m.GetRegisterPeerResponse() != nil }); err != nil {
		return err
	}
	if err := c.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPk{RegisterPk: &pb.RegisterPk{
		Id: id.ID, Uuid: id.UUID, Pk: id.PK}}}); err != nil {
		return err
	}
	m, err := c.expect("RegisterPkResponse", func(m *pb.RendezvousMessage) bool { return m.GetRegisterPkResponse() != nil })
	if err != nil {
		return err
	}
	if r := m.GetRegisterPkResponse().GetResult(); r != pb.RegisterPkResponse_OK {
		return fmt.Errorf("registration of %s: %v", id.ID, r)
	}
	if err := c.send(registerPeer(id.ID)); err != nil {
		return err
	}
	go func() {
		for {
			_, b, err := c.ws.Read(ctx)
			if err != nil {
				return
			}
			m := &pb.RendezvousMessage{}
			if len(b) == 0 || proto.Unmarshal(b, m) != nil || m.GetRequestRelay() == nil {
				continue
			}
			go echo(ctx, m.GetRequestRelay())
		}
	}()
	return nil
}

func echo(ctx context.Context, rr *pb.RequestRelay) {
	c, err := dialRelay(ctx, rr.GetRelayServer(), rr.GetUuid())
	if err != nil {
		fmt.Fprintln(os.Stderr, "host relay:", err)
		return
	}
	for {
		_, b, err := c.ws.Read(ctx)
		if err != nil || c.write(b) != nil {
			return
		}
	}
}

func punchHole(c *conn, id string) (*pb.PunchHoleResponse, error) {
	err := c.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_PunchHoleRequest{PunchHoleRequest: &pb.PunchHoleRequest{
		Id: id, NatType: pb.NatType_SYMMETRIC, ConnType: pb.ConnType_DEFAULT_CONN, Version: "1.4.9"}}})
	if err != nil {
		return nil, err
	}
	m, err := c.expect("PunchHoleResponse", func(m *pb.RendezvousMessage) bool { return m.GetPunchHoleResponse() != nil })
	return m.GetPunchHoleResponse(), err
}

func requestRelay(c *conn, id, relayUUID, relayURL string) (*pb.RelayResponse, error) {
	err := c.send(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RequestRelay{RequestRelay: &pb.RequestRelay{
		Id: id, Uuid: relayUUID, RelayServer: relayURL, Secure: true, ConnType: pb.ConnType_DEFAULT_CONN}}})
	if err != nil {
		return nil, err
	}
	m, err := c.expect("RelayResponse", func(m *pb.RendezvousMessage) bool { return m.GetRelayResponse() != nil })
	return m.GetRelayResponse(), err
}

// checkHostKey verifies the host key signed by the server with the key from
// the technician's link.
func checkHostKey(signed []byte, serverKey ed25519.PublicKey, id identity) error {
	if len(signed) <= ed25519.SignatureSize {
		return errors.New("the server sent no signed host key")
	}
	if !ed25519.Verify(serverKey, signed[ed25519.SignatureSize:], signed[:ed25519.SignatureSize]) {
		return errors.New("the server key in the technician's link is not the key of this server")
	}
	p := &pb.IdPk{}
	if err := proto.Unmarshal(signed[ed25519.SignatureSize:], p); err != nil {
		return err
	}
	if p.GetId() != id.ID || !bytes.Equal(p.GetPk(), id.PK) {
		return errors.New("the server signed another host")
	}
	return nil
}

func checkAllowed(ctx context.Context, signalURL string, serverKey ed25519.PublicKey, id identity) error {
	c, err := dial(ctx, signalURL)
	if err != nil {
		return err
	}
	defer c.ws.CloseNow()
	ph, err := punchHole(c, id.ID)
	if err != nil {
		return err
	}
	if len(ph.GetSocketAddr()) == 0 {
		return fmt.Errorf("the authorized host is not reachable (%v): BetterDesk did not accept the authorization", ph.GetFailure())
	}
	if err := checkHostKey(ph.GetPk(), serverKey, id); err != nil {
		return err
	}
	relayUUID := uuid.New().String()
	rr, err := requestRelay(c, id.ID, relayUUID, ph.GetRelayServer())
	if err != nil {
		return err
	}
	if rr.GetRefuseReason() != "" {
		return fmt.Errorf("relay refused: %s", rr.GetRefuseReason())
	}
	relay, err := dialRelay(ctx, rr.GetRelayServer(), relayUUID)
	if err != nil {
		return err
	}
	defer relay.ws.CloseNow()
	for _, size := range []int{20, 64 << 10, 256 << 10} {
		out := make([]byte, size)
		if _, err := rand.Read(out); err != nil {
			return err
		}
		if err := relay.write(out); err != nil {
			return fmt.Errorf("relay write: %w", err)
		}
		rctx, cancel := context.WithTimeout(ctx, stepTimeout)
		_, in, err := relay.ws.Read(rctx)
		cancel()
		if err != nil {
			return fmt.Errorf("relay read: %w", err)
		}
		if !bytes.Equal(in, out) {
			return fmt.Errorf("the relay changed a message of %d bytes", size)
		}
	}
	return nil
}

func checkRefused(ctx context.Context, signalURL string, id identity) error {
	c, err := dial(ctx, signalURL)
	if err != nil {
		return err
	}
	defer c.ws.CloseNow()
	ph, err := punchHole(c, id.ID)
	if err != nil {
		return err
	}
	rr, err := requestRelay(c, id.ID, uuid.New().String(), "")
	if err != nil {
		return err
	}
	if len(ph.GetSocketAddr()) != 0 || rr.GetRefuseReason() == "" {
		return errors.New("a host without an authorization is reachable")
	}
	return nil
}

func connect(server, key string, allowed, refused identity) error {
	serverKey, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(serverKey) != ed25519.PublicKeySize {
		return errors.New("the server key in the technician's link is not a 32-byte base64 key")
	}
	ctx, cancel := context.WithTimeout(context.Background(), totalTimeout)
	defer cancel()
	signalURL := "wss://" + server + "/ws/id"
	for _, id := range []identity{allowed, refused} {
		if err := startHost(ctx, signalURL, id); err != nil {
			return err
		}
	}
	if err := checkRefused(ctx, signalURL, refused); err != nil {
		return err
	}
	return checkAllowed(ctx, signalURL, serverKey, allowed)
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: cm-smoke identity | connect")
	}
	switch args[0] {
	case "identity":
		for range 2 {
			id, err := newIdentity()
			if err != nil {
				return err
			}
			if err := json.NewEncoder(os.Stdout).Encode(id); err != nil {
				return err
			}
		}
		return nil
	case "connect":
		fs := flag.NewFlagSet("connect", flag.ContinueOnError)
		server := fs.String("server", "", "domain and path of BetterDesk")
		key := fs.String("key", "", "server public key")
		allowedJSON := fs.String("allowed", "", "identity with an authorization")
		refusedJSON := fs.String("refused", "", "identity without an authorization")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var allowed, refused identity
		if err := json.Unmarshal([]byte(*allowedJSON), &allowed); err != nil {
			return fmt.Errorf("-allowed: %w", err)
		}
		if err := json.Unmarshal([]byte(*refusedJSON), &refused); err != nil {
			return fmt.Errorf("-refused: %w", err)
		}
		return connect(*server, *key, allowed, refused)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "FAILED:", err)
		os.Exit(1)
	}
}
