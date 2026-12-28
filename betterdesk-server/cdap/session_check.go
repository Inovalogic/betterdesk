// Re-check of the credentials behind an open device connection.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package cdap

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/unitronix/betterdesk-server/db"
)

func hashCredential(plain string) string {
	h := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(h[:])
}

func apiKeyExpired(k *db.APIKey) bool {
	exp, err := time.Parse("2006-01-02 15:04:05", k.ExpiresAt)
	return err == nil && exp.Before(time.Now())
}

// credentialCheck returns a check that what the device signed in with is still
// valid: the account with its password and role, the API key, or the token.
func (g *Gateway) credentialCheck(p AuthPayload, username string) func() bool {
	switch p.Method {
	case "user_password":
		before, err := g.db.GetUser(username)
		return func() bool {
			if err != nil || before == nil {
				return false
			}
			now, err := g.db.GetUserByID(before.ID)
			return err == nil && now != nil && now.PasswordHash == before.PasswordHash &&
				g.authorizeAccountDevice(now.Username, now.Role, p.DeviceID) == nil
		}
	case "api_key":
		keyHash := hashCredential(p.Key)
		return func() bool {
			k, err := g.db.GetAPIKeyByHash(keyHash)
			return err == nil && k != nil && !apiKeyExpired(k) && g.authorizeAccountDevice(username, k.Role, p.DeviceID) == nil
		}
	}
	tokenHash := hashCredential(p.Token)
	return func() bool {
		t, err := g.db.GetDeviceTokenByHash(tokenHash)
		return err == nil && t != nil && t.Status != db.TokenStatusRevoked && t.PeerID == p.DeviceID
	}
}
