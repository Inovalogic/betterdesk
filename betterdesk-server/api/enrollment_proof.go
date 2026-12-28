// Proof of device identity for the public enrollment endpoints.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/unitronix/betterdesk-server/db"
)

const (
	enrollmentClaimPrefix     = "enrollment_claim_"
	enrollmentTokensRotated   = "enrollment_tokens_rotated"
	autoEnrollmentTokenPrefix = "Auto-"
)

// enrollmentClaim entitles the device approved by an operator to collect its
// token once: from the address it registered from, or with its own signature.
type enrollmentClaim struct {
	IP string `json:"ip"`
}

// deviceProved reports whether the request comes from the enrolled device:
// it presents the device's current token or a signature by its bound key.
func (s *Server) deviceProved(r *http.Request, deviceID, token string) bool {
	if token == "" {
		token = r.Header.Get("X-Device-Token")
	}
	if _, ok := deviceTokenPeerID(s, deviceID, strings.TrimSpace(token)); ok {
		return true
	}
	return r.Header.Get("X-BD-Signature") != "" && s.verifyBdMgmtRequest(r, deviceID) == nil
}

func (s *Server) openEnrollmentClaim(deviceID, ip string) {
	data, _ := json.Marshal(enrollmentClaim{IP: ip})
	if err := s.db.SetConfig(enrollmentClaimPrefix+deviceID, string(data)); err != nil {
		log.Printf("[API] Failed to store enrollment claim for %s: %v", deviceID, err)
	}
}

// takeEnrollmentClaim consumes the pending claim of deviceID for this caller.
func (s *Server) takeEnrollmentClaim(deviceID, ip string) bool {
	s.claimMu.Lock()
	defer s.claimMu.Unlock()
	raw, _ := s.db.GetConfig(enrollmentClaimPrefix + deviceID)
	if raw == "" {
		return false
	}
	var claim enrollmentClaim
	if json.Unmarshal([]byte(raw), &claim) != nil || claim.IP == "" || claim.IP != ip {
		return false
	}
	return s.db.DeleteConfig(enrollmentClaimPrefix+deviceID) == nil
}

// revokeUnprovenEnrollmentTokens revokes, once per database, every token that
// was auto-issued before issuing required a proof of identity.
func (s *Server) revokeUnprovenEnrollmentTokens() {
	if done, _ := s.db.GetConfig(enrollmentTokensRotated); done != "" {
		return
	}
	tokens, err := s.db.ListDeviceTokens(false)
	if err != nil {
		log.Printf("[API] Enrollment token rotation: %v", err)
		return
	}
	revoked := 0
	for _, t := range tokens {
		if t.CreatedBy != "system" || !strings.HasPrefix(t.Name, autoEnrollmentTokenPrefix) || t.Status == db.TokenStatusRevoked {
			continue
		}
		if err := s.db.RevokeDeviceToken(t.ID); err != nil {
			log.Printf("[API] Enrollment token rotation: revoke %d: %v", t.ID, err)
			return
		}
		revoked++
	}
	if err := s.db.SetConfig(enrollmentTokensRotated, timeNowISO()); err != nil {
		log.Printf("[API] Enrollment token rotation: %v", err)
		return
	}
	if revoked > 0 {
		log.Printf("[API] Revoked %d auto-issued enrollment token(s); devices enroll again or get a token from an admin", revoked)
	}
}
