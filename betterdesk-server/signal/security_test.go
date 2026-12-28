// Regression tests for the identity checks of the signal server.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package signal

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/unitronix/betterdesk-server/config"
	"github.com/unitronix/betterdesk-server/db"
	pb "github.com/unitronix/betterdesk-server/proto"
)

func TestRegisterPkCannotReplaceOfflineIdentity(t *testing.T) {
	const id, attacker = "VICTIM08", "198.51.100.66:40000"
	owner := newRegisterPk(id)
	foreignKey := bytes.Repeat([]byte{0x66}, 32)

	for name, msg := range map[string]*pb.RegisterPk{
		"other uuid and key":  {Id: id, Uuid: []byte("attacker-uuid"), Pk: foreignKey},
		"no uuid":             {Id: id, Pk: foreignKey},
		"known uuid, new key": {Id: id, Uuid: owner.Uuid, Pk: foreignKey},
		"key exchange only":   {Id: id, Uuid: []byte("attacker-uuid"), Pk: foreignKey, NoRegisterDevice: true},
	} {
		t.Run(name, func(t *testing.T) {
			srv, database := newTestSignalServer(t, config.EnrollmentModeOpen)
			if got := registerPkResult(srv.processRegisterPk(owner, "203.0.113.10:50000")); got != pb.RegisterPkResponse_OK {
				t.Fatalf("first registration: %v", got)
			}
			before, _ := database.GetPeer(id)
			srv.peers.Remove(id) // offline, or the server was restarted

			if got := registerPkResult(srv.processRegisterPk(msg, attacker)); got != pb.RegisterPkResponse_UUID_MISMATCH {
				t.Errorf("attacker got %v", got)
			}
			if after, _ := database.GetPeer(id); after.UUID != before.UUID || !bytes.Equal(after.PK, before.PK) {
				t.Errorf("stored identity changed: %s %x", after.UUID, after.PK)
			}
			if srv.peers.Get(id) != nil {
				t.Error("the refused request made the device look online")
			}
			if got := registerPkResult(srv.processRegisterPk(owner, "203.0.113.99:50000")); got != pb.RegisterPkResponse_OK {
				t.Errorf("the device itself was refused: %v", got)
			}
		})
	}
}

func TestRegisterPkAcceptsNewKeyAfterHardDelete(t *testing.T) {
	srv, database := newTestSignalServer(t, config.EnrollmentModeOpen)
	msg := newRegisterPk("REINST08")
	srv.processRegisterPk(msg, "203.0.113.10:50000")
	srv.peers.Remove(msg.Id)
	if err := database.HardDeletePeer(msg.Id); err != nil {
		t.Fatal(err)
	}
	msg.Pk = bytes.Repeat([]byte{0x77}, 32)
	if got := registerPkResult(srv.processRegisterPk(msg, "203.0.113.10:50000")); got != pb.RegisterPkResponse_OK {
		t.Fatalf("reinstalled device was refused after its record was deleted: %v", got)
	}
}

func TestUnregisteredInitiatorIsNotReportedAsPanel(t *testing.T) {
	srv, database := newTestSignalServer(t, config.EnrollmentModeOpen)
	const token = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	tech := &db.User{Username: "tech", PasswordHash: "x", Role: "operator"}
	if err := database.CreateUser(tech); err != nil {
		t.Fatal(err)
	}
	session := fmt.Sprintf("session-user-%d", tech.ID)
	if err := database.CreateClientSession(&db.ClientSession{TokenHash: hashOpaqueClientToken(token), UserID: tech.ID,
		ExpiresAt: time.Now().UTC().Add(time.Hour).Format("2006-01-02 15:04:05")}); err != nil {
		t.Fatal(err)
	}
	remote := udpAddr("198.51.100.9", 51000)

	if id, ok := srv.requireAuthorizedInitiator(remote, "TARGET09", ""); ok {
		t.Fatalf("default configuration let %q through", id)
	}
	if id, ok := srv.requireAuthorizedInitiator(remote, "TARGET09", token); !ok || id != session {
		t.Fatalf("logged-in technician = (%q, %v)", id, ok)
	}

	open, err := config.ParseTrustedProxies("0.0.0.0/0,::/0")
	if err != nil {
		t.Fatal(err)
	}
	srv.cfg.PanelSignalProxyCIDRs = open
	if id, ok := srv.requireAuthorizedInitiator(remote, "TARGET09", ""); !ok || id != unregisteredInitiatorID {
		t.Fatalf("unregistered client = (%q, %v)", id, ok)
	}
	if id, ok := srv.requireAuthorizedInitiator(remote, "TARGET09", token); !ok || id != session {
		t.Fatalf("logged-in technician with an open gate = (%q, %v)", id, ok)
	}
}
