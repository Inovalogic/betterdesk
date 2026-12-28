// Mixed-transport relay bridge: pairs a native TCP relay peer with a WebSocket
// relay peer so browser Web Remote can reach a desktop running in WebSocket Mode.
//
// Author: Simon Zaicek
// Created: 2026-08-28

package relay

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/unitronix/betterdesk-server/cmauthz"
	"github.com/unitronix/betterdesk-server/config"
)

// ---- RustDesk variable-length stream framing ----
//
// Native TCP relay peers speak hbb_common::bytes_codec::BytesCodec: every
// protobuf payload is prefixed with a 1–4 byte little-endian header whose
// bottom 2 bits hold (headerLen-1) and whose remaining bits hold the payload
// length. WebSocket relay peers instead send one bare payload per binary
// message. The two are the same protocol with different message boundaries, so
// a relay session between them only needs the header added or stripped.
//
// codec.ReadRawBytes/WriteRawBytes implement the same format but cap payloads
// at codec.MaxFrameSize (64 KB), which is correct for signalling and far too
// small for relayed video. These helpers use the relay's own cap instead.

// readVarFrame reads one length-prefixed payload from a buffered stream.
func readVarFrame(r *bufio.Reader, max int) ([]byte, error) {
	first, err := r.ReadByte()
	if err != nil {
		return nil, err
	}

	headerLen := int(first&0x03) + 1
	n := uint32(first)
	if headerLen > 1 {
		rest := make([]byte, headerLen-1)
		if _, err := io.ReadFull(r, rest); err != nil {
			return nil, err
		}
		for i, b := range rest {
			n |= uint32(b) << (8 * (i + 1))
		}
	}

	payloadLen := int(n >> 2)
	if payloadLen <= 0 || payloadLen > max {
		return nil, fmt.Errorf("relay: framed payload length %d out of range (max %d)", payloadLen, max)
	}

	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// encodeVarHeader builds the variable-length header for a payload size.
func encodeVarHeader(n int) []byte {
	switch {
	case n <= 0x3F:
		return []byte{byte(n << 2)}
	case n <= 0x3FFF:
		v := uint32(n<<2) | 0x01
		return []byte{byte(v), byte(v >> 8)}
	case n <= 0x3FFFFF:
		v := uint32(n<<2) | 0x02
		return []byte{byte(v), byte(v >> 8), byte(v >> 16)}
	default:
		v := uint32(n<<2) | 0x03
		return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}
	}
}

// writeVarFrame writes one length-prefixed payload in a single Write so the
// header never lands in a separate TCP segment from its body.
func writeVarFrame(w io.Writer, payload []byte) error {
	if len(payload) > 0x3FFFFFFF {
		return fmt.Errorf("relay: payload too large (%d)", len(payload))
	}
	header := encodeVarHeader(len(payload))
	frame := make([]byte, 0, len(header)+len(payload))
	frame = append(frame, header...)
	frame = append(frame, payload...)
	_, err := w.Write(frame)
	return err
}

// startMixedRelay pipes data between a native TCP peer and a WebSocket peer,
// translating stream framing to and from WebSocket message boundaries. The
// payloads stay opaque — end-to-end encryption is unaffected.
func (s *Server) startMixedRelay(tcpConn net.Conn, ws *websocket.Conn, tcpAddr, wsAddr, uuid string) {
	if s.sessionLimiter != nil {
		ips := make([]string, 0, 2)
		for _, addr := range []string{tcpAddr, wsAddr} {
			ip, _, err := net.SplitHostPort(addr)
			if err != nil {
				ip = addr
			}
			if !s.sessionLimiter.Acquire(ip) {
				log.Printf("[relay] Active session limit exceeded for %s (UUID %s)", ip, uuid)
				_ = ws.Close(websocket.StatusNormalClosure, "")
				_ = tcpConn.Close()
				return
			}
			ips = append(ips, ip)
		}
		defer func() {
			for _, ip := range ips {
				s.sessionLimiter.Release(ip)
			}
		}()
	}

	// CMBetterDesk: CM pair admission (see startRelay in server.go). The
	// bridged pair is a third relay start path and must not bypass it.
	cmPair, cmOK := cmauthz.ActivatePair(uuid, tcpAddr, wsAddr)
	if !cmOK {
		_ = ws.Close(websocket.StatusNormalClosure, "")
		_ = tcpConn.Close()
		return
	}
	defer cmPair.End()

	s.ActiveSessions.Add(1)
	s.TotalRelayed.Add(1)

	log.Printf("[relay] Pair established: %s (tcp) <-> %s (ws) (UUID: %s, transport=mixed)",
		tcpAddr, wsAddr, uuid)

	if s.onRelayStart != nil {
		s.onRelayStart(uuid)
	}

	// Same bandwidth accounting as the TCP and WS paths: two sessions, paced
	// on the write side.
	var pace1, pace2 io.Writer
	if s.bwLimiter != nil {
		_ = s.bwLimiter.WrapReader(bytes.NewReader(nil))
		_ = s.bwLimiter.WrapReader(bytes.NewReader(nil))
		pace1 = s.bwLimiter.WrapWriter(io.Discard)
		pace2 = s.bwLimiter.WrapWriter(io.Discard)
	}

	idle := config.RelayIdleTimeout
	done := make(chan struct{})
	var once sync.Once

	go func() {
		copyTCPFramesToWS(s.ctx, tcpConn, ws, pace1, idle)
		once.Do(func() { close(done) })
	}()
	go func() {
		copyWSToTCPFrames(s.ctx, ws, tcpConn, pace2, idle)
		once.Do(func() { close(done) })
	}()

	<-done

	if s.onRelayEnd != nil {
		s.onRelayEnd(uuid)
	}

	_ = ws.Close(websocket.StatusNormalClosure, "")
	_ = tcpConn.Close()

	if s.bwLimiter != nil {
		s.bwLimiter.SessionDone()
		s.bwLimiter.SessionDone()
	}

	s.ActiveSessions.Add(-1)
	log.Printf("[relay] Session ended: UUID %s (active: %d)", uuid, s.ActiveSessions.Load())
}

// copyTCPFramesToWS strips the stream header off each payload and forwards it
// as one WebSocket binary message.
func copyTCPFramesToWS(ctx context.Context, tcpConn net.Conn, ws *websocket.Conn, pace io.Writer, idle time.Duration) {
	r := bufio.NewReaderSize(tcpConn, 64*1024)
	for {
		if err := tcpConn.SetReadDeadline(time.Now().Add(idle)); err != nil {
			return
		}
		payload, err := readVarFrame(r, MaxWSRelayMessage)
		if err != nil {
			return
		}
		if pace != nil {
			_, _ = pace.Write(payload)
		}
		writeCtx, cancel := context.WithTimeout(ctx, idle)
		err = ws.Write(writeCtx, websocket.MessageBinary, payload)
		cancel()
		if err != nil {
			return
		}
	}
}

// copyWSToTCPFrames prefixes each WebSocket message with a stream header.
// Empty messages are the WS keepalive and must not become zero-length frames,
// which the peer's decoder rejects.
func copyWSToTCPFrames(ctx context.Context, ws *websocket.Conn, tcpConn net.Conn, pace io.Writer, idle time.Duration) {
	for {
		readCtx, cancel := context.WithTimeout(ctx, idle)
		_, data, err := ws.Read(readCtx)
		cancel()
		if err != nil {
			return
		}
		if len(data) == 0 {
			continue
		}
		if pace != nil {
			_, _ = pace.Write(data)
		}
		if err := tcpConn.SetWriteDeadline(time.Now().Add(idle)); err != nil {
			return
		}
		if err := writeVarFrame(tcpConn, data); err != nil {
			return
		}
	}
}

// bridgeMixedPair starts a framing-translating session for a TCP/WebSocket pair.
// It reports false when the bridge is disabled or the pair is unusable, leaving
// the caller to reject the pair as before.
func (s *Server) bridgeMixedPair(a, b *pendingConn, uuid string) bool {
	if s.cfg == nil || !s.cfg.WebRemoteRelayBridge {
		return false
	}

	tcpPC, wsPC := a, b
	if tcpPC.transport != relayTransportTCP {
		tcpPC, wsPC = b, a
	}
	if tcpPC.transport != relayTransportTCP || wsPC.transport != relayTransportWS ||
		tcpPC.conn == nil || wsPC.ws == nil {
		return false
	}

	s.startMixedRelay(tcpPC.conn, wsPC.ws, tcpPC.remoteAddr(), wsPC.remoteAddr(), uuid)
	return true
}
