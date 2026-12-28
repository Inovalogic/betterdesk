// Organization boundary of the REST API.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package api

import (
	"net/http"
	"strings"

	"github.com/unitronix/betterdesk-server/db"
)

// orgOwnRoutes are open to organization accounts because their handlers return
// only data of the caller or of the caller's organization.
var orgOwnRoutes = map[string]bool{
	"/":                                   true,
	"/api/auth/me":                        true,
	"/api/currentUser":                    true,
	"/api/user/group":                     true,
	"/api/users":                          true,
	"/api/ab":                             true,
	"/api/ab/personal":                    true,
	"/api/ab/tags":                        true,
	"/api/group":                          true,
	"/api/group/get":                      true,
	"/api/device-group":                   true,
	"/api/device-group/accessible":        true,
	"/api/peers":                          true,
	"/api/peers/list":                     true,
	"/api/tags/{tag}/peers":               true,
	"/api/org":                            true,
	"/api/help/requests":                  true,
	"/api/help/requests/{id}":             true,
	"/api/help/requests/{id}/acknowledge": true,
	"/api/help/requests/{id}/resolve":     true,
	"/api/devices/self/access-policy":     true,
	"/api/devices/self/help-request":      true,
	"/api/devices/self/totp":              true,
	"/api/guest/access-links":             true,
	"/api/guest/access-links/{id}":        true,
	"/api/billing/check":                  true,
}

// orgDeviceRoutes address one device, named by the given path parameter.
var orgDeviceRoutes = map[string]string{
	"/api/peers/{id}":          "id",
	"/api/peer-key/{id}":       "id",
	"/api/cdap/devices/{id}":   "id",
	"/api/mesh/devices/{id}":   "id",
	"/api/bd/mgmt/{device_id}": "device_id",
}

// scopedMux refuses organization accounts on every route that is not known to
// respect the boundary of their organization.
type scopedMux struct {
	*http.ServeMux
	s *Server
}

func (m scopedMux) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	m.ServeMux.HandleFunc(pattern, m.s.withinOrg(pattern, handler))
}

func (s *Server) withinOrg(pattern string, handler http.HandlerFunc) http.HandlerFunc {
	path := pattern[strings.IndexByte(pattern, '/'):]
	deviceParam := ""
	for prefix, param := range orgDeviceRoutes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			deviceParam = param
		}
	}
	allowed := orgOwnRoutes[path] || strings.HasPrefix(path, "/api/org/") || strings.HasPrefix(path, "/api/chat/")
	return func(w http.ResponseWriter, r *http.Request) {
		if getOrgIDFromCtx(r) != "" && !allowed {
			if deviceParam == "" {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "Not available to organization accounts"})
				return
			}
			if !s.peerOrgScopeCheck(w, r, r.PathValue(deviceParam)) {
				return
			}
		}
		handler(w, r)
	}
}

// orgDeviceIDs returns the devices of the caller's organization, or nil for a
// caller that is not limited to one.
func (s *Server) orgDeviceIDs(r *http.Request) (map[string]bool, error) {
	orgID := getOrgIDFromCtx(r)
	if orgID == "" {
		return nil, nil
	}
	devices, err := s.db.ListOrgDevices(orgID)
	if err != nil {
		return nil, err
	}
	ids := make(map[string]bool, len(devices))
	for _, d := range devices {
		ids[d.DeviceID] = true
	}
	return ids, nil
}

func (s *Server) peersInScope(r *http.Request, peers []*db.Peer) ([]*db.Peer, error) {
	ids, err := s.orgDeviceIDs(r)
	if ids == nil || err != nil {
		return peers, err
	}
	scoped := make([]*db.Peer, 0, len(ids))
	for _, p := range peers {
		if ids[p.ID] {
			scoped = append(scoped, p)
		}
	}
	return scoped, nil
}
