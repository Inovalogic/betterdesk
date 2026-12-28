// Who may read and write which chat conversation.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package api

import (
	"net/http"
	"slices"
	"strings"

	"github.com/unitronix/betterdesk-server/auth"
	"github.com/unitronix/betterdesk-server/db"
)

const chatGroupPrefix = "group:"

// chatCaller is the authenticated side of a chat request. Super admins and the
// panel's API key act for others, everyone else only for themselves.
type chatCaller struct {
	id      string
	name    string
	trusted bool
	devices map[string]*db.Peer
}

func (s *Server) chatCaller(r *http.Request) chatCaller {
	username, role := getUsernameFromCtx(r), getRoleFromCtx(r)
	c := chatCaller{id: "operator:" + username, name: username, trusted: auth.IsSuperAdminRole(role)}
	if !c.trusted {
		c.devices = s.visibleDevices(r, username, role)
	}
	return c
}

// visibleDevices applies the organization and device group scope of the caller.
func (s *Server) visibleDevices(r *http.Request, username, role string) map[string]*db.Peer {
	if !s.roleAllows(role, auth.PermDeviceView) {
		return nil
	}
	devices, _ := s.loadRustDeskPeerByID(r, username, role)
	visible := s.rustDeskVisiblePeerSet(s.rustDeskUserForGroups(r, username, role), role, devices)
	if visible == nil {
		return devices
	}
	for id := range devices {
		if !visible[id] {
			delete(devices, id)
		}
	}
	return devices
}

// actsAs reports whether the caller may use id as its own identity or inbox.
func (c chatCaller) actsAs(id string) bool {
	return c.trusted || id == c.id || c.devices[id] != nil
}

func (c chatCaller) mayAddress(id string) bool {
	return c.actsAs(id) || strings.HasPrefix(id, "operator:")
}

func (c chatCaller) memberOf(g *db.ChatGroup) bool {
	return c.trusted || g.CreatedBy == c.id || slices.Contains(chatMembers(g), c.id)
}

func (c chatCaller) owns(g *db.ChatGroup) bool { return c.trusted || g.CreatedBy == c.id }

func chatMembers(g *db.ChatGroup) []string { return strings.Split(g.Members, ",") }

// mayJoin reports whether the caller may read and write the conversation. A
// conversation is a device, a group, or the caller's own inbox.
func (s *Server) mayJoin(c chatCaller, conversationID string) bool {
	if c.trusted {
		return true
	}
	if strings.HasPrefix(conversationID, chatGroupPrefix) {
		g, err := s.db.GetChatGroup(conversationID)
		return err == nil && g != nil && c.memberOf(g)
	}
	return c.actsAs(conversationID)
}

func chatForbidden(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "not a participant of this conversation"})
}

// ownsChatGroup lets only the creator change a group; it answers the request otherwise.
func (s *Server) ownsChatGroup(w http.ResponseWriter, c chatCaller, groupID string) bool {
	g, err := s.db.GetChatGroup(groupID)
	if err != nil || g == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "group not found"})
		return false
	}
	if !c.owns(g) {
		chatForbidden(w)
		return false
	}
	return true
}
