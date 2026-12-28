// Package crypto provides cryptographic utilities for the BetterDesk server.
// Includes AddrMangle (address encoding/decoding) and Ed25519 key management.
package crypto

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// AddrMangle encodes and decodes socket addresses in the format used by RustDesk protocol.
//
// CMBetterDesk: byte-compatible with RustDesk hbb_common AddrMangle (lib.rs,
// encode/decode). RustDesk decodes socket_addr with it; the former plain
// IP+port layout made the host log a wrong initiator address.
//
// Format (RustDesk AddrMangle):
//   IPv4: v = ((ip + tm) << 49) | (tm << 17) | (port + (tm & 0xFFFF)) as a
//         128-bit little-endian integer without trailing zero bytes, where ip
//         is the address read little-endian and tm the low 32 bits of the
//         current Unix time in microseconds (at most 11 bytes, none for 0)
//   IPv6: [16 bytes IP] + [2 bytes port little-endian] = 18 bytes
// IPv4-mapped and IPv4-compatible IPv6 addresses (except ::1) are encoded as
// IPv4, like RustDesk try_into_v4.

// EncodeAddr encodes a UDP address into the mangled byte format.
func EncodeAddr(addr *net.UDPAddr) []byte {
	return encodeAddrAt(addr, time.Now())
}

func encodeAddrAt(addr *net.UDPAddr, now time.Time) []byte {
	if ip4 := mangleIPv4(addr.IP); ip4 != nil {
		tm := uint64(uint32(now.UnixMicro()))
		ip := uint64(binary.LittleEndian.Uint32(ip4))
		port := uint64(uint16(addr.Port))
		high := ip + tm
		low := (tm << 17) | (port + (tm & 0xFFFF))
		var v [16]byte
		binary.LittleEndian.PutUint64(v[0:8], low|(high<<49))
		binary.LittleEndian.PutUint64(v[8:16], high>>15)
		n := len(v)
		for n > 0 && v[n-1] == 0 {
			n--
		}
		return append([]byte(nil), v[:n]...)
	}
	// IPv6: 16 bytes IP + 2 bytes port
	ip6 := addr.IP.To16()
	buf := make([]byte, 18)
	copy(buf[0:16], ip6)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(addr.Port))
	return buf
}

// mangleIPv4 returns the IPv4 form RustDesk encodes for ip, or nil for IPv6.
func mangleIPv4(ip net.IP) net.IP {
	if ip4 := ip.To4(); ip4 != nil {
		return ip4
	}
	ip16 := ip.To16()
	if ip16 == nil || ip16.Equal(net.IPv6loopback) {
		return nil
	}
	for _, b := range ip16[:12] {
		if b != 0 {
			return nil
		}
	}
	return ip16[12:16]
}

// DecodeAddr decodes a mangled byte slice back to a UDP address.
// Returns error if the byte slice has an unexpected length.
func DecodeAddr(b []byte) (*net.UDPAddr, error) {
	switch {
	case len(b) == 18:
		// IPv6
		ip := net.IP(make([]byte, 16))
		copy(ip, b[0:16])
		port := binary.LittleEndian.Uint16(b[16:18])
		return &net.UDPAddr{IP: ip, Port: int(port)}, nil
	case len(b) == 0 || len(b) > 16:
		return nil, fmt.Errorf("addr_mangle: unexpected length %d (expected 1..16 or 18)", len(b))
	}
	var v [16]byte
	copy(v[:], b)
	low := binary.LittleEndian.Uint64(v[0:8])
	high := binary.LittleEndian.Uint64(v[8:16])
	tm := (low >> 17) & 0xFFFFFFFF
	ip := net.IP(make([]byte, 4))
	binary.LittleEndian.PutUint32(ip, uint32(((low>>49)|(high<<15))-tm))
	port := uint16((low & 0xFFFFFF) - (tm & 0xFFFF))
	return &net.UDPAddr{IP: ip, Port: int(port)}, nil
}

// EncodeAddrFromString encodes a host:port string into the mangled byte format.
func EncodeAddrFromString(address string) ([]byte, error) {
	addr, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, fmt.Errorf("addr_mangle: failed to resolve %q: %w", address, err)
	}
	return EncodeAddr(addr), nil
}

// DecodeAddrToString decodes mangled bytes and returns a "host:port" string.
func DecodeAddrToString(b []byte) (string, error) {
	addr, err := DecodeAddr(b)
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}
