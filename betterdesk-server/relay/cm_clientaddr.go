package relay

// CMBetterDesk: client address of a WebSocket relay peer behind a trusted
// reverse proxy (nginx), used only in CM mode.
//
// PURPOSE: the CM pair admission recognises the target half of a relay pair by
// the IP of the signal endpoint that proved the CM identity. Behind nginx the
// signal server already resolves the client IP from X-Real-IP/X-Forwarded-For
// (signal/ws.go wsEffectiveRemoteAddr, only for TRUSTED_PROXIES), but the
// stable relay uses r.RemoteAddr, i.e. the proxy's address for every peer, so
// every CM pair would be refused (or, without TRUST_PROXY, every client would
// share one IP). This applies the SAME trust rule to the WS relay.
//
// UPGRADE NOTE: keep in sync with signal/ws.go wsEffectiveRemoteAddr and
// joinForwardedClientAddr (same headers, same precedence, same validation).

import (
	"net"
	"net/http"
	"strings"

	"github.com/unitronix/betterdesk-server/config"
)

// cmRelayClientAddr returns "ip:port" of the relay client: the forwarded client
// IP (with the proxy connection's port) when the direct peer is a trusted
// proxy, otherwise r.RemoteAddr unchanged.
func cmRelayClientAddr(r *http.Request, cfg *config.Config) string {
	if r == nil {
		return ""
	}
	if cfg == nil || !cfg.ShouldHonorForwardedHeaders(r.RemoteAddr) {
		return r.RemoteAddr
	}
	fwd := strings.TrimSpace(r.Header.Get("X-Real-IP"))
	if fwd == "" {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			fwd = strings.TrimSpace(strings.SplitN(xff, ",", 2)[0])
		}
	}
	if fwd == "" {
		return r.RemoteAddr
	}
	if host, port, err := net.SplitHostPort(fwd); err == nil {
		if ip := net.ParseIP(host); ip != nil && port != "" && port != "0" {
			return net.JoinHostPort(ip.String(), port)
		}
		return r.RemoteAddr
	}
	if len(fwd) >= 2 && fwd[0] == '[' && fwd[len(fwd)-1] == ']' {
		fwd = fwd[1 : len(fwd)-1]
	}
	ip := net.ParseIP(fwd)
	_, port, err := net.SplitHostPort(r.RemoteAddr)
	if ip == nil || err != nil || port == "" || port == "0" {
		return r.RemoteAddr
	}
	return net.JoinHostPort(ip.String(), port)
}
