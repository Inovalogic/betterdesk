//go:build e2e

// After `docker compose up -d --force-recreate` (a release): the server key and
// the devices survive in the volumes, otherwise every client stops working.
//
// Author: Simon Zaicek
// Created: 2026-11-25

package e2e

import (
	"encoding/base64"
	"testing"
)

func TestRecreateKeepsKeyAndDevices(t *testing.T) {
	st := loadState(t)

	serverKey := serverPubKey(t, env.domain)
	if got := base64.StdEncoding.EncodeToString(serverKey); got != st.ServerKey {
		t.Fatalf("server key changed by the recreate: %s, was %s", got, st.ServerKey)
	}
	for _, id := range st.HostIDs {
		getPeer(t, env.domain, env.apiKey, id)
	}

	h := mustConnectHost(t, env.domain, st.Host)
	relaySession(t, serverKey, h, newTechnician(t, env.domain))
}
