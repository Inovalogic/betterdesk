// Login limits: per client address, and per account for unknown addresses.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package api

import (
	"net"
	"net/http"
	"strings"

	"github.com/unitronix/betterdesk-server/auth"
)

// loginIP is the address a login is limited by. The panel signs its users in
// from its own address and names theirs in X-Panel-Client-IP.
func (s *Server) loginIP(r *http.Request) string {
	if ip := net.ParseIP(r.Header.Get("X-Panel-Client-IP")); ip != nil && s.fromPanel(r) {
		return ip.String()
	}
	return s.remoteIP(r)
}

// fromPanel reports whether the request carries the panel's API key.
func (s *Server) fromPanel(r *http.Request) bool {
	keyOnly := &http.Request{Header: http.Header{"X-Api-Key": r.Header.Values("X-API-Key")}}
	_, role, _, ok := s.authenticateRequest(keyOnly)
	return ok && auth.IsSuperAdminRole(role)
}

// allowAccountLogin limits guessing of one account from many addresses. An
// address the account has already signed in from is exempt, so that others
// cannot lock the owner out.
func (s *Server) allowAccountLogin(ip, username string) bool {
	if _, known := s.knownLogins.Load(loginKey(ip, username)); known {
		return true
	}
	return s.accountLimiter.Allow(strings.ToLower(username))
}

func (s *Server) rememberLogin(ip, username string) {
	s.knownLogins.Store(loginKey(ip, username), struct{}{})
}

func loginKey(ip, username string) string { return ip + "|" + strings.ToLower(username) }
