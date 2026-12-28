/**
 * Whether an account may work with one device: permission and device scope.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const db = require('../services/database');
const serverBackend = require('../services/serverBackend');
const deviceGroupService = require('../services/deviceGroupService');
const { roleHasPermission } = require('../middleware/auth');

async function findDevice(deviceId) {
    return await serverBackend.getDeviceById(deviceId) || { id: String(deviceId) };
}

/** @param {string|object} device - device ID, or the result of findDevice() */
async function canReachDevice(user, device, permission) {
    if (!user || !device || !roleHasPermission(user.role, permission)) return false;
    const record = typeof device === 'object' ? device : await findDevice(device);
    return !!(await deviceGroupService.userCanAccessDevice(db, user, record));
}

/** Rows whose device is in the scope of the account. */
async function rowsInScope(user, rows, deviceIdOf) {
    if (!rows || rows.length === 0) return [];
    const scope = await deviceGroupService.getDeviceScopeForUser(db, user, await serverBackend.getAllDevices({}));
    return scope ? rows.filter((row) => scope.has(String(deviceIdOf(row)))) : rows;
}

module.exports = { canReachDevice, findDevice, rowsInScope };
