package cdap

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/coder/websocket"
	"github.com/unitronix/betterdesk-server/audit"
	"github.com/unitronix/betterdesk-server/auth"
)

// handleAuth reads the initial "auth" message from the client, validates
// credentials, and returns a DeviceConn on success.
func (g *Gateway) handleAuth(ctx context.Context, conn *websocket.Conn, clientIP string) (*DeviceConn, error) {
	msg, err := readMessage(ctx, conn)
	if err != nil {
		return nil, fmt.Errorf("read auth message: %w", err)
	}
	if msg.Type != "auth" {
		return nil, fmt.Errorf("expected 'auth' message, got '%s'", msg.Type)
	}

	var payload AuthPayload
	if err := json.Unmarshal(msg.Payload, &payload); err != nil {
		return nil, fmt.Errorf("invalid auth payload: %w", err)
	}

	// Rate limit check for this IP
	if g.limiter != nil && !g.limiter.Allow(clientIP) {
		g.auditAction("cdap_auth_ratelimited", clientIP, map[string]string{
			"method": payload.Method,
		})
		return nil, fmt.Errorf("rate limit exceeded")
	}

	if payload.DeviceID == "" {
		return nil, fmt.Errorf("device_id is required")
	}

	var username, role string
	viaToken := false

	switch payload.Method {
	case "user_password":
		u, r, authErr := g.authUserPassword(payload, clientIP)
		if authErr != nil {
			return nil, authErr
		}
		username, role = u, r

	case "api_key":
		u, r, authErr := g.authAPIKey(payload, clientIP)
		if authErr != nil {
			return nil, authErr
		}
		username, role = u, r

	case "device_token":
		u, r, authErr := g.authDeviceToken(payload, clientIP)
		if authErr != nil {
			return nil, authErr
		}
		username, role = u, r
		viaToken = true

	default:
		return nil, fmt.Errorf("unsupported auth method: %s", payload.Method)
	}

	if !viaToken {
		if err := g.authorizeAccountDevice(username, role, payload.DeviceID); err != nil {
			g.auditAction("cdap_auth_failed", clientIP, map[string]string{
				"username":  username,
				"device_id": payload.DeviceID,
				"reason":    err.Error(),
			})
			return nil, err
		}
	}

	// Generate session token
	sessionID, _ := auth.GenerateRandomString(16)

	// Generate JWT for the device
	token, err := g.jwt.GenerateDeviceToken(username)
	if err != nil {
		return nil, fmt.Errorf("generate token: %w", err)
	}

	dc := &DeviceConn{
		ID:                payload.DeviceID,
		Username:          username,
		Role:              role,
		ClientIP:          clientIP,
		conn:              conn,
		authorized:        g.credentialCheck(payload, username),
		Token:             token,
		TokenExpiry:       time.Now().Add(g.jwt.Expiry()),
		SessionID:         sessionID,
		ConnectedAt:       time.Now(),
		LastHeartbeat:     time.Now(),
		HeartbeatInterval: 15, // default, updated after manifest registration
	}

	// Send auth_result
	result := AuthResult{
		Success:      true,
		Token:        token,
		Role:         role,
		DeviceID:     payload.DeviceID,
		SessionToken: sessionID,
	}
	if err := sendMessage(ctx, conn, "auth_result", result); err != nil {
		return nil, fmt.Errorf("send auth_result: %w", err)
	}

	g.auditAction("cdap_auth_success", clientIP, map[string]string{
		"device_id": payload.DeviceID,
		"username":  username,
		"role":      role,
		"method":    payload.Method,
	})

	log.Printf("[cdap] Authenticated %s (user=%s, role=%s, method=%s, ip=%s)",
		payload.DeviceID, username, role, payload.Method, clientIP)

	return dc, nil
}

// authorizeAccountDevice decides whether an account may connect as deviceID. A
// device that already exists can be taken over only by the account that
// registered it, or by one that manages enrollment.
func (g *Gateway) authorizeAccountDevice(username, role, deviceID string) error {
	if auth.RoleAllows(g.db, role, auth.PermEnrollmentManage) {
		return nil
	}
	if !auth.RoleAllows(g.db, role, auth.PermDeviceEdit) {
		return fmt.Errorf("insufficient permissions")
	}
	existing, err := g.db.GetPeer(deviceID)
	if err != nil {
		return fmt.Errorf("load device: %w", err)
	}
	if existing == nil {
		return nil
	}
	if owner, _ := g.db.GetConfig(ownerConfigPrefix + deviceID); owner == username {
		return nil
	}
	return fmt.Errorf("device belongs to another account")
}

// authUserPassword verifies username/password credentials.
func (g *Gateway) authUserPassword(p AuthPayload, clientIP string) (string, string, error) {
	if p.Username == "" || p.Password == "" {
		return "", "", fmt.Errorf("username and password required")
	}

	user, err := g.db.GetUser(p.Username)
	if err != nil || user == nil {
		// Timing-safe: always call VerifyPassword even for non-existent users
		auth.VerifyPassword("dummy:hash", p.Password)
		g.auditAction("cdap_auth_failed", clientIP, map[string]string{
			"username": p.Username,
			"reason":   "invalid credentials",
		})
		return "", "", fmt.Errorf("invalid credentials")
	}

	if !auth.VerifyPassword(user.PasswordHash, p.Password) {
		g.auditAction("cdap_auth_failed", clientIP, map[string]string{
			"username": p.Username,
			"reason":   "invalid password",
		})
		return "", "", fmt.Errorf("invalid credentials")
	}

	// Check 2FA if enabled
	if user.TOTPEnabled {
		if p.TOTPCode == "" {
			return "", "", fmt.Errorf("2fa_required")
		}
		if !auth.ValidateTOTP(user.TOTPSecret, p.TOTPCode) {
			g.auditAction("cdap_auth_failed", clientIP, map[string]string{
				"username": p.Username,
				"reason":   "invalid 2fa code",
			})
			return "", "", fmt.Errorf("invalid 2FA code")
		}
	}

	return user.Username, user.Role, nil
}

// authAPIKey verifies an API key.
func (g *Gateway) authAPIKey(p AuthPayload, clientIP string) (string, string, error) {
	if p.Key == "" {
		return "", "", fmt.Errorf("api key required")
	}

	apiKey, err := g.db.GetAPIKeyByHash(hashCredential(p.Key))
	if err != nil || apiKey == nil {
		g.auditAction("cdap_auth_failed", clientIP, map[string]string{
			"reason": "invalid api key",
		})
		return "", "", fmt.Errorf("invalid API key")
	}
	if apiKeyExpired(apiKey) {
		return "", "", fmt.Errorf("invalid API key")
	}

	// Touch last_used
	g.db.TouchAPIKey(apiKey.ID)

	return fmt.Sprintf("apikey:%s", apiKey.Name), apiKey.Role, nil
}

// authDeviceToken verifies a device enrollment token.
func (g *Gateway) authDeviceToken(p AuthPayload, clientIP string) (string, string, error) {
	if p.Token == "" {
		return "", "", fmt.Errorf("device token required")
	}

	tokenHash := hashCredential(p.Token)

	dt, err := g.db.ValidateToken(tokenHash)
	if err != nil || dt == nil {
		g.auditAction("cdap_auth_failed", clientIP, map[string]string{
			"reason": "invalid device token",
		})
		return "", "", fmt.Errorf("invalid or expired device token")
	}

	if dt.PeerID == "" {
		// An unbound token enrolls a new device; it is no proof for an existing one.
		existing, err := g.db.GetPeer(p.DeviceID)
		if err != nil {
			return "", "", fmt.Errorf("load device: %w", err)
		}
		if existing != nil {
			g.auditAction("cdap_auth_failed", clientIP, map[string]string{
				"device_id": p.DeviceID,
				"reason":    "unbound token for an existing device",
			})
			return "", "", fmt.Errorf("token is not bound to this device")
		}
		if err := g.db.BindTokenToPeer(tokenHash, p.DeviceID); err != nil {
			return "", "", fmt.Errorf("bind token: %w", err)
		}
	} else if dt.PeerID != p.DeviceID {
		g.auditAction("cdap_auth_failed", clientIP, map[string]string{
			"device_id": p.DeviceID,
			"reason":    "token bound to another device",
		})
		return "", "", fmt.Errorf("token is not bound to this device")
	}

	// Increment usage
	g.db.IncrementTokenUse(tokenHash)

	return fmt.Sprintf("token:%s", dt.Name), auth.AudienceDevice, nil
}

// ownerConfigPrefix keys the account that registered a CDAP device.
const ownerConfigPrefix = "cdap_owner_"

// auditAction logs a CDAP action to the audit log.
func (g *Gateway) auditAction(action, target string, details map[string]string) {
	if g.auditLog == nil {
		return
	}
	if details == nil {
		details = make(map[string]string)
	}
	details["source"] = "cdap"
	g.auditLog.Log(audit.Action(action), "cdap", target, details)
}

// readMessage reads a single CDAP protocol message from a bare websocket connection.
func readMessage(ctx context.Context, conn *websocket.Conn) (*Message, error) {
	typ, data, err := conn.Read(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageText {
		return nil, fmt.Errorf("expected text frame, got %v", typ)
	}
	var msg Message
	if err := json.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	return &msg, nil
}
