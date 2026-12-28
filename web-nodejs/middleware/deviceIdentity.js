/**
 * Identity of the caller of the device API (/api/bd/*).
 *
 * A device proves who it is with its own device token, bound to its ID. The ID
 * in a header, a query or a body is only a claim and has to match.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const db = require('../services/database');
const { deviceOfToken } = require('../lib/deviceTokenAuth');

function bearerToken(req) {
    const header = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization || '');
    return header ? header[1] : null;
}

function claimedDeviceIds(req) {
    return [req.headers['x-device-id'], req.query.device_id, req.body && req.body.device_id]
        .filter((id) => id !== undefined && id !== null && id !== '');
}

async function readDevice(req) {
    const token = bearerToken(req);
    return token ? deviceOfToken(token) : null;
}

/** Only a device with its own token; sets req.deviceId. */
async function identifyDevice(req, res, next) {
    try {
        const deviceId = await readDevice(req);
        if (!deviceId) return res.status(401).json({ error: 'A device token is required' });
        if (claimedDeviceIds(req).some((id) => id !== deviceId)) {
            return res.status(403).json({ error: 'Device ID mismatch' });
        }
        req.deviceId = deviceId;
        return next();
    } catch (err) {
        console.error('[DeviceIdentity] Token check failed:', err.message);
        return res.status(500).json({ error: 'Authentication failed' });
    }
}

/** A device with its token (req.deviceId) or a signed-in account (req.deviceUser). */
async function identifyDeviceOrUser(req, res, next) {
    try {
        const token = bearerToken(req);
        const row = token ? await db.getAccessToken(token) : null;
        const user = row ? await db.getUserById(row.user_id) : null;
        if (user) {
            req.deviceToken = row;
            req.deviceUser = user;
            await db.touchAccessToken(token);
            return next();
        }
    } catch (err) {
        console.error('[DeviceIdentity] Token check failed:', err.message);
        return res.status(500).json({ error: 'Authentication failed' });
    }
    return identifyDevice(req, res, next);
}

module.exports = { identifyDevice, identifyDeviceOrUser };
