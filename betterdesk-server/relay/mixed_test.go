// Tests for the mixed-transport relay framing bridge.
//
// Author: Simon Zaicek
// Created: 2026-08-28

package relay

import (
	"bufio"
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/unitronix/betterdesk-server/codec"
)

func TestEncodeVarHeaderBoundaries(t *testing.T) {
	cases := []struct {
		size    int
		wantLen int
	}{
		{1, 1}, {0x3F, 1},
		{0x40, 2}, {0x3FFF, 2},
		{0x4000, 3}, {0x3FFFFF, 3},
		{0x400000, 4},
	}
	for _, tc := range cases {
		if got := len(encodeVarHeader(tc.size)); got != tc.wantLen {
			t.Errorf("encodeVarHeader(%d) header = %d bytes, want %d", tc.size, got, tc.wantLen)
		}
	}
}

func TestVarFrameRoundTrip(t *testing.T) {
	for _, size := range []int{1, 63, 64, 1000, 16383, 16384, 200000} {
		payload := bytes.Repeat([]byte{0xAB}, size)
		var buf bytes.Buffer
		if err := writeVarFrame(&buf, payload); err != nil {
			t.Fatalf("writeVarFrame(%d): %v", size, err)
		}
		got, err := readVarFrame(bufio.NewReader(&buf), MaxWSRelayMessage)
		if err != nil {
			t.Fatalf("readVarFrame(%d): %v", size, err)
		}
		if !bytes.Equal(got, payload) {
			t.Errorf("round trip of %d bytes did not match", size)
		}
	}
}

// The bridge must speak exactly the framing the rest of the server already
// implements, otherwise a bridged peer silently desynchronises.
func TestVarFrameInteropWithCodec(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5A}, 1234)

	t.Run("bridge writes, codec reads", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		go func() { _ = writeVarFrame(client, payload) }()

		got, err := codec.ReadRawBytes(server, 2*time.Second)
		if err != nil {
			t.Fatalf("codec.ReadRawBytes: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Error("codec decoded a different payload than the bridge encoded")
		}
	})

	t.Run("codec writes, bridge reads", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		go func() { _ = codec.WriteRawBytes(client, payload) }()

		got, err := readVarFrame(bufio.NewReader(server), MaxWSRelayMessage)
		if err != nil {
			t.Fatalf("readVarFrame: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Error("bridge decoded a different payload than the codec encoded")
		}
	})
}

func TestReadVarFrameRejectsOversizeAndEmpty(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(encodeVarHeader(5000))
	buf.Write(bytes.Repeat([]byte{1}, 5000))
	if _, err := readVarFrame(bufio.NewReader(&buf), 1000); err == nil {
		t.Error("expected an error for a payload above the cap")
	}

	empty := bytes.NewReader([]byte{0x00})
	if _, err := readVarFrame(bufio.NewReader(empty), MaxWSRelayMessage); err == nil {
		t.Error("expected an error for a zero-length payload")
	}
}
