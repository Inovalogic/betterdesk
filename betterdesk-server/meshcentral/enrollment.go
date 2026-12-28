// Which mesh agents may register.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package meshcentral

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/unitronix/betterdesk-server/audit"
	"github.com/unitronix/betterdesk-server/config"
	"github.com/unitronix/betterdesk-server/events"
)

// admitAgent applies the rules for new devices to a mesh agent. The mesh ID
// comes from the .msh file of an installer, so it proves that an administrator
// handed the agent out.
func (g *Gateway) admitAgent(ac *AgentConn, peerID string) error {
	if !slices.ContainsFunc(g.ListGroups(), func(gr MeshGroup) bool { return NormalizeMeshIDHex(gr.MeshID) == ac.meshIDHex }) {
		return fmt.Errorf("unknown mesh ID")
	}
	known, err := g.db.GetPeer(peerID)
	if err != nil {
		return err
	}
	if known != nil {
		if known.Banned || known.Disabled || known.SoftDeleted {
			return fmt.Errorf("device %s is banned, disabled or deleted", peerID)
		}
		if node, err := g.db.GetConfig("mesh_node_id_" + peerID); err != nil || (node != "" && node != ac.meshNodeID) {
			return fmt.Errorf("device %s belongs to another agent key", peerID)
		}
		return nil
	}
	if rejected, err := g.db.GetConfig("rejected_device_" + peerID); err != nil || rejected != "" {
		return fmt.Errorf("device %s was rejected", peerID)
	}
	switch g.cfg.EnrollmentMode {
	case "", config.EnrollmentModeOpen:
		return nil
	case config.EnrollmentModeManaged:
		if err := g.queueForApproval(ac, peerID); err != nil {
			return err
		}
	}
	return fmt.Errorf("device %s is not approved (%s enrollment)", peerID, g.cfg.EnrollmentMode)
}

func (g *Gateway) queueForApproval(ac *AgentConn, peerID string) error {
	key := "pending_device_" + peerID
	if pending, err := g.db.GetConfig(key); err != nil || pending != "" {
		return err
	}
	info, err := json.Marshal(map[string]string{
		"device_id":  peerID,
		"hostname":   ac.hostname,
		"platform":   "mesh",
		"ip":         ac.clientIP,
		"created_at": time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	if err := g.db.SetConfig(key, string(info)); err != nil {
		return err
	}
	if g.auditLog != nil {
		g.auditLog.Log(audit.ActionEnrollmentPending, peerID, ac.clientIP, map[string]string{"reason": "mesh agent"})
	}
	if g.eventBus != nil {
		g.eventBus.Publish(events.Event{Type: events.EventEnrollmentPending,
			Data: map[string]string{"device_id": peerID, "ip": ac.clientIP}})
	}
	return nil
}
