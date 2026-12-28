// RustDesk AddrMangle compatibility tests.
//
// Author: Simon Zaicek
// Created: 2026-11-10

package crypto

// CMBetterDesk: AddrMangle must be byte-compatible with RustDesk hbb_common
// (rustdesk 1.4.9, hbb_common 7e1c392c, src/lib.rs). The vectors below were
// computed from a line-by-line transcription of AddrMangle::encode/decode with
// 128-bit arithmetic and a fixed time value (tm = Unix microseconds as u32).

import (
	"encoding/hex"
	"net"
	"testing"
	"time"
)

var rustdeskMangleVectors = []struct {
	ip      string
	port    int
	micros  int64
	encoded string
	wantIP  string
}{
	{"192.168.16.32", 21116, 305419896, "f4a8f0ac682470fe8964", "192.168.16.32"},
	{"85.248.216.112", 443, 3735928559, "aac0de7d5bbd896e0d9f02", "85.248.216.112"},
	{"255.255.255.255", 65535, 4294967295, "fefffffffffffdffffff03", "255.255.255.255"},
	{"0.0.0.0", 0, 1, "01000200000002", "0.0.0.0"},
	{"127.0.0.1", 8080, 0, "901f00000000fe000002", "127.0.0.1"},
	{"198.51.100.20", 51000, 1794312000123456, "78f98064c4a20dcc8ccb01", "198.51.100.20"},
	{"::ffff:127.0.0.1", 8080, 195948557, "9d0f1be05b1718e15b19", "127.0.0.1"},
	{"::127.0.0.1", 8080, 195948557, "9d0f1be05b1718e15b19", "127.0.0.1"},
	{"2001:db8::1", 8080, 5, "20010db8000000000000000000000001901f", "2001:db8::1"},
	{"2001:db8:ff::1111", 80, 5, "20010db800ff000000000000000011115000", "2001:db8:ff::1111"},
	{"::1", 8080, 5, "00000000000000000000000000000001901f", "::1"},
	{"ef::fe", 8080, 5, "00ef00000000000000000000000000fe901f", "ef::fe"},
}

func TestAddrMangleRustDeskVectors(t *testing.T) {
	for _, v := range rustdeskMangleVectors {
		addr := &net.UDPAddr{IP: net.ParseIP(v.ip), Port: v.port}
		got := hex.EncodeToString(encodeAddrAt(addr, time.UnixMicro(v.micros)))
		if got != v.encoded {
			t.Errorf("encode %s:%d at %d = %s, want %s", v.ip, v.port, v.micros, got, v.encoded)
		}
		raw, _ := hex.DecodeString(v.encoded)
		dec, err := DecodeAddr(raw)
		if err != nil {
			t.Fatalf("decode %s: %v", v.encoded, err)
		}
		if !dec.IP.Equal(net.ParseIP(v.wantIP)) || dec.Port != v.port {
			t.Errorf("decode %s = %s, want %s:%d", v.encoded, dec, v.wantIP, v.port)
		}
	}
}

// Ported from hbb_common test_mangle and test_mangle2.
func TestAddrMangleRustDeskRoundTrips(t *testing.T) {
	cases := []struct{ in, want string }{
		{"192.168.16.32:21116", "192.168.16.32:21116"},
		{"[2001:db8::1]:8080", "[2001:db8::1]:8080"},
		{"[2001:db8:ff::1111]:80", "[2001:db8:ff::1111]:80"},
		{"[::ffff:127.0.0.1]:8080", "127.0.0.1:8080"},
		{"[::127.0.0.1]:8080", "127.0.0.1:8080"},
		{"127.0.0.1:8080", "127.0.0.1:8080"},
		{"[ef::fe]:8080", "[ef::fe]:8080"},
		{"[::1]:8080", "[::1]:8080"},
	}
	for _, c := range cases {
		addr, err := net.ResolveUDPAddr("udp", c.in)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeAddrToString(EncodeAddr(addr))
		if err != nil || got != c.want {
			t.Errorf("roundtrip %s = %q (%v), want %q", c.in, got, err, c.want)
		}
	}
}

// Every time value, including the u32 wrap of the microsecond clock.
func TestAddrMangleRoundTripAcrossTime(t *testing.T) {
	addrs := []*net.UDPAddr{
		{IP: net.ParseIP("0.0.0.0"), Port: 0},
		{IP: net.ParseIP("203.0.113.77"), Port: 1},
		{IP: net.ParseIP("255.255.255.255"), Port: 65535},
		{IP: net.ParseIP("2001:db8::77"), Port: 65535},
	}
	times := []int64{1, 0xFFFF, 0x10000, 0xFFFFFFFF, 0x100000000, 1794312000123456}
	for i := int64(0); i < 2000; i++ {
		times = append(times, i*2147483647+12345)
	}
	for _, a := range addrs {
		for _, us := range times {
			b := encodeAddrAt(a, time.UnixMicro(us))
			if len(b) == 0 && a.Port == 0 && a.IP.Equal(net.IPv4zero) && uint32(us) == 0 {
				continue // value 0: RustDesk emits no bytes either
			}
			dec, err := DecodeAddr(b)
			if err != nil {
				t.Fatalf("decode %x: %v", b, err)
			}
			if !dec.IP.Equal(a.IP) || dec.Port != a.Port {
				t.Fatalf("roundtrip %s at %d = %s (%x)", a, us, dec, b)
			}
		}
	}
}

// The former BetterDesk layout (4 bytes IP + 2 bytes port big-endian) is not
// what RustDesk decodes: the host saw a different initiator address.
func TestAddrMangleOldLayoutIsNotRustDesk(t *testing.T) {
	old := []byte{192, 168, 1, 100, 0x52, 0x7C}
	dec, err := DecodeAddr(old)
	if err != nil {
		t.Fatal(err)
	}
	if dec.String() == "192.168.1.100:21116" {
		t.Fatal("old 6-byte layout decoded to its address; decoder is not RustDesk AddrMangle")
	}
}
