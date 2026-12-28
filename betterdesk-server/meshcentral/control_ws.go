package meshcentral

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/coder/websocket"
	"github.com/unitronix/betterdesk-server/auth"
)

// ControlAccess is the authenticated caller of the control channel, as resolved
// by the API server.
type ControlAccess struct {
	UserID  string
	Allowed func(permission string) bool
	InScope func(peerID string) bool
}

func (g *Gateway) handleControlWS(w http.ResponseWriter, r *http.Request) {
	if !g.allowIP(w, r) {
		return
	}

	if g.controlAccess == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	access := g.controlAccess(r)
	userID := access.UserID
	if userID == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !access.Allowed(auth.PermDeviceView) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	ctx := r.Context()
	if g.ctx != nil {
		ctx = g.ctx
	}

	// Push initial nodes list
	g.sendNodesList(ctx, conn, access)

	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		var msg map[string]interface{}
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		action, _ := msg["action"].(string)
		switch action {
		case "ping":
			conn.Write(ctx, websocket.MessageText, []byte(`{"action":"pong"}`))
		case "nodes":
			g.sendNodesList(ctx, conn, access)
		case "runcommands":
			nodeid, _ := msg["nodeid"].(string)
			cmds, _ := msg["cmds"].(string)
			peerID := g.peerIDFromNode(nodeid)
			if peerID != "" && access.Allowed(auth.PermMeshTerminal) && access.InScope(peerID) {
				_ = g.SendRunCommand(peerID, userID, cmds, true)
			}
		case "devicepower":
			nodeid, _ := msg["nodeid"].(string)
			peerID := g.peerIDFromNode(nodeid)
			if peerID == "" || !access.Allowed(auth.PermMeshPower) || !access.InScope(peerID) {
				continue
			}
			forced := false
			if f, ok := msg["forced"].(float64); ok && int(f) == 1 {
				forced = true
			}
			actionType := 0
			switch v := msg["actiontype"].(type) {
			case float64:
				actionType = int(v)
			case int:
				actionType = v
			}
			if actionType == 0 {
				if typ, ok := msg["type"].(string); ok {
					switch strings.ToLower(typ) {
					case "wake", "wakeup", "on":
						actionType = 6
					case "sleep":
						actionType = 2
					case "off", "poweroff":
						actionType = 3
					case "reset":
						actionType = 4
					}
				}
			}
			if actionType > 0 {
				_ = g.SendPowerAction(peerID, userID, actionType, forced)
			}
		default:
			log.Printf("[mesh] control action %s from %s", action, userID)
		}
	}
}

func (g *Gateway) sendNodesList(ctx context.Context, conn *websocket.Conn, access ControlAccess) {
	nodes := []map[string]interface{}{}
	g.agents.Range(func(key, value any) bool {
		pid, _ := key.(string)
		ac, _ := value.(*AgentConn)
		if ac == nil || !ac.authenticated || !access.InScope(pid) {
			return true
		}
		nodes = append(nodes, map[string]interface{}{
			"_id":     "node//" + ac.meshNodeID,
			"name":    ac.hostname,
			"peer_id": pid,
			"conn":    1,
			"agent": map[string]interface{}{
				"ver":  g.assets.Version,
				"id":   ac.meshNodeID,
				"caps": 0,
			},
		})
		return true
	})
	resp := map[string]interface{}{
		"action": "nodes",
		"nodes":  nodes,
	}
	b, _ := json.Marshal(resp)
	conn.Write(ctx, websocket.MessageText, b)
}

func (g *Gateway) peerIDFromNode(nodeKey string) string {
	raw := strings.TrimPrefix(nodeKey, "node//")
	var found string
	g.agents.Range(func(key, value any) bool {
		pid, _ := key.(string)
		ac, _ := value.(*AgentConn)
		if ac != nil && ac.meshNodeID == raw {
			found = pid
			return false
		}
		return true
	})
	if found != "" {
		return found
	}
	peers, _ := g.db.ListPeers(false)
	for _, p := range peers {
		if stored, _ := g.db.GetConfig("mesh_node_id_" + p.ID); stored == raw || stored == nodeKey {
			return p.ID
		}
	}
	return ""
}
