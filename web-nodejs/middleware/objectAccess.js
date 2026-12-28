/**
 * Access of the signed-in account to the device or organization in the path.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const { canReachDevice } = require('../lib/deviceAccess');
const { organizationsOf } = require('../lib/orgAccess');

function sessionUser(req) {
    return { id: req.session.userId, ...req.session.user };
}

function check(allowed) {
    return async (req, res, next) => {
        try {
            if (await allowed(req)) return next();
            return res.status(403).json({ success: false, error: 'Access denied' });
        } catch (err) {
            console.error('[ObjectAccess] Check failed:', err.message);
            return res.status(502).json({ success: false, error: 'Access check failed' });
        }
    };
}

function requireDevice(permission, param = 'id') {
    return check((req) => canReachDevice(sessionUser(req), req.params[param], permission));
}

function requireOrganization(param = 'id') {
    return check(async (req) => {
        const orgs = await organizationsOf(sessionUser(req));
        return !orgs || orgs.has(String(req.params[param]));
    });
}

module.exports = { requireDevice, requireOrganization, sessionUser };
