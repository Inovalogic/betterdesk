// Unit tests for the WS-only punch address fallback.
//
// Author: Simon Zaicek
// Created: 2026-08-28

package signal

import (
	"net"
	"testing"

	"github.com/unitronix/betterdesk-server/crypto"
	"github.com/unitronix/betterdesk-server/peer"
)

// A PunchHoleResponse with an empty socket_addr is read by RustDesk clients as
// failure=ID_NOT_EXIST (the protobuf zero value), which aborts the connection
// before the relay fallback. targetPunchAddr must therefore never return an
// empty slice for a known peer, whatever transport it registered on.
func TestTargetPunchAddrNeverEmptyForKnownPeer(t *testing.T) {
	cases := []struct {
		name   string
		entry  *peer.Entry
		wantIP string
		wantPt int
	}{
		{
			name:   "udp peer keeps its punched address",
			entry:  &peer.Entry{ID: "1", ConnType: peer.ConnUDP, UDPAddr: &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 41234}},
			wantIP: "203.0.113.7",
			wantPt: 41234,
		},
		{
			name:   "ws peer falls back to last known ip:port",
			entry:  &peer.Entry{ID: "2", ConnType: peer.ConnWS, IP: "203.0.113.8:52001"},
			wantIP: "203.0.113.8",
			wantPt: 52001,
		},
		{
			name:   "ws peer with bare ip gets the fallback port",
			entry:  &peer.Entry{ID: "3", ConnType: peer.ConnWS, IP: "203.0.113.9"},
			wantIP: "203.0.113.9",
			wantPt: wsFallbackPunchPort,
		},
		{
			name:   "ws peer with unusable ip gets a placeholder",
			entry:  &peer.Entry{ID: "4", ConnType: peer.ConnWS, IP: "not-an-address"},
			wantIP: "0.0.0.0",
			wantPt: wsFallbackPunchPort,
		},
		{
			name:   "ws peer with no ip at all gets a placeholder",
			entry:  &peer.Entry{ID: "5", ConnType: peer.ConnWS},
			wantIP: "0.0.0.0",
			wantPt: wsFallbackPunchPort,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded := targetPunchAddr(tc.entry)
			if len(encoded) == 0 {
				t.Fatal("socket_addr is empty — RustDesk would report \"ID does not exist\"")
			}
			addr, err := crypto.DecodeAddr(encoded)
			if err != nil {
				t.Fatalf("DecodeAddr: %v", err)
			}
			if got := addr.IP.String(); got != tc.wantIP {
				t.Errorf("ip = %s, want %s", got, tc.wantIP)
			}
			if addr.Port != tc.wantPt {
				t.Errorf("port = %d, want %d", addr.Port, tc.wantPt)
			}
		})
	}
}

func TestTargetPunchAddrNilTarget(t *testing.T) {
	if got := targetPunchAddr(nil); got != nil {
		t.Errorf("targetPunchAddr(nil) = %v, want nil", got)
	}
}

func TestParsePeerAddrIPv6(t *testing.T) {
	addr := parsePeerAddr("[2001:db8::1]:5000")
	if addr == nil {
		t.Fatal("parsePeerAddr returned nil for a valid IPv6 address")
	}
	if addr.IP.String() != "2001:db8::1" || addr.Port != 5000 {
		t.Errorf("got %s, want [2001:db8::1]:5000", addr)
	}
}
