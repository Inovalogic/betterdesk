/**
 * Organizations an account belongs to; the same rule as requireOrgMembership in the Go server.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const { apiClient } = require('../services/betterdeskApi');
const userSync = require('../services/userSync');
const { isSuperAdminRole } = require('../middleware/auth');

/** Set of organization IDs, or null for an account that sees all of them. */
async function organizationsOf(user) {
    if (isSuperAdminRole(user.role) || user.role === 'global_admin') return null;
    const goUser = await userSync.findGoUserByUsername(user.username);
    if (!goUser) return new Set();
    const { data } = await apiClient({ method: 'get', url: `/users/${encodeURIComponent(goUser.id)}/organizations` });
    const orgs = Array.isArray(data) ? data : (data && data.organizations) || [];
    return new Set(orgs.map((org) => String(org.id)));
}

module.exports = { organizationsOf };
