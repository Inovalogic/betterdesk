/**
 * Reports that RustDesk clients send without an account; the same rules as in the Go server.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const net = require('net');

/** The UUID is the one the device registered with: stored as hex, sent as base64. */
function reportedByDevice(device, uuid) {
    if (!device || device.banned || !device.uuid || typeof uuid !== 'string' || !uuid) return false;
    const stored = String(device.uuid).toLowerCase();
    return stored === uuid.toLowerCase() || stored === Buffer.from(uuid, 'base64').toString('hex');
}

/** Address that the device names in a report, or its own. */
function reportedIp(ip, fallback) {
    return net.isIP(String(ip || '')) ? String(ip) : fallback;
}

module.exports = { reportedByDevice, reportedIp };
