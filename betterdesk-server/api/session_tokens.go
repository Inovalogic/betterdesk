// Panel and REST API tokens that end with the account they were issued for.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package api

import (
	"log"
	"strconv"
	"time"

	"github.com/unitronix/betterdesk-server/auth"
	"github.com/unitronix/betterdesk-server/db"
)

const revokedTokenPrefix = "revoked_jwt_"

func (s *Server) issueUserToken(u *db.User) (string, error) {
	return s.jwtManager.GenerateFor(auth.Claims{Sub: u.Username, Role: u.Role, Ver: s.userTokenVersion(u)})
}

func (s *Server) issueOrgToken(u *db.OrgUser) (string, error) {
	return s.jwtManager.GenerateFor(auth.Claims{Sub: auth.OrgSubject(u.OrgID, u.Username), Role: auth.OrgRole(u.Role),
		OrgID: u.OrgID, Ver: s.orgTokenVersion(u)})
}

// The version changes with the password and with the account behind the name.
func (s *Server) userTokenVersion(u *db.User) string {
	return s.jwtManager.Version("user", strconv.FormatInt(u.ID, 10), u.PasswordHash)
}

func (s *Server) orgTokenVersion(u *db.OrgUser) string {
	return s.jwtManager.Version("org", u.ID, u.PasswordHash)
}

// currentTokenRole returns the role that the account of a valid token has now.
func (s *Server) currentTokenRole(claims *auth.Claims) (string, bool) {
	if revoked, err := s.db.GetConfig(revokedTokenPrefix + claims.Jti); err != nil || revoked != "" {
		return "", false
	}
	if claims.OrgID != "" {
		_, name, _ := auth.ParseOrgSubject(claims.Sub)
		u, err := s.db.GetOrgUserByUsername(claims.OrgID, name)
		if err != nil || u == nil || claims.Ver != s.orgTokenVersion(u) {
			return "", false
		}
		return auth.OrgRole(u.Role), true
	}
	u, err := s.db.GetUser(claims.Sub)
	if err != nil || u == nil || claims.Ver != s.userTokenVersion(u) {
		return "", false
	}
	return u.Role, true
}

// revokeToken ends a token at logout and forgets revoked tokens that expired.
func (s *Server) revokeToken(token string) {
	if s.jwtManager == nil {
		return
	}
	claims, err := s.jwtManager.Validate(token)
	if err != nil {
		return
	}
	if err := s.db.SetConfig(revokedTokenPrefix+claims.Jti, strconv.FormatInt(claims.Exp, 10)); err != nil {
		log.Printf("[auth] Failed to revoke a token of %s: %v", claims.Sub, err)
	}
	revoked, _ := s.db.ListConfigByPrefix(revokedTokenPrefix)
	for _, c := range revoked {
		if exp, err := strconv.ParseInt(c.Value, 10, 64); err == nil && exp < time.Now().Unix() {
			_ = s.db.DeleteConfig(c.Key)
		}
	}
}
