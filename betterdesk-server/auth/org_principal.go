// Namespaced identity of organization accounts, so an org role or org username
// can never be read as a server-level role or account.
//
// Author: Simon Zaicek
// Created: 2026-12-22

package auth

import "strings"

const orgNamespace = "org:"

// Org-scoped roles as they appear in tokens and permission checks.
const (
	RoleOrgOwner    = orgNamespace + "owner"
	RoleOrgAdmin    = orgNamespace + "admin"
	RoleOrgOperator = orgNamespace + "operator"
	RoleOrgUser     = orgNamespace + "user"
)

// OrgRole maps a role stored in org_users to its token role.
func OrgRole(role string) string { return orgNamespace + role }

// IsOrgRole reports whether role belongs to an organization account.
func IsOrgRole(role string) bool { return strings.HasPrefix(role, orgNamespace) }

// OrgSubject builds the token subject of an organization account.
func OrgSubject(orgID, username string) string {
	return orgNamespace + orgID + ":" + username
}

// ParseOrgSubject splits a subject built by OrgSubject.
func ParseOrgSubject(subject string) (orgID, username string, ok bool) {
	rest, found := strings.CutPrefix(subject, orgNamespace)
	if !found {
		return "", "", false
	}
	orgID, username, ok = strings.Cut(rest, ":")
	if !ok || orgID == "" || username == "" {
		return "", "", false
	}
	return orgID, username, true
}

// IsReservedUsername reports names that collide with namespaced principals.
func IsReservedUsername(username string) bool {
	name := strings.ToLower(strings.TrimSpace(username))
	for _, prefix := range []string{orgNamespace, "apikey:", "token:", "device:"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
