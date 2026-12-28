/**
 * Shared checks for WebSocket upgrades.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const WebSocket = require('ws');

const REASONS = { 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 500: 'Internal Server Error' };

/** A malformed frame closes the connection; without a listener it would end the process. */
class GuardedWebSocket extends WebSocket {
    constructor(...args) {
        super(...args);
        this.on('error', () => this.terminate());
    }
}

function createSocketServer(options = {}) {
    return new WebSocket.Server({ ...options, noServer: true, WebSocket: GuardedWebSocket });
}

function refuseUpgrade(socket, status) {
    try {
        socket.write(`HTTP/1.1 ${status} ${REASONS[status]}\r\n\r\n`);
        socket.destroy();
    } catch (_) { /* closed */ }
}

/** Device ID from a path segment, or null when it is malformed. */
function deviceIdFromPath(segment) {
    try {
        const id = decodeURIComponent(segment);
        return /^[A-Za-z0-9_-]{3,64}$/.test(id) ? id : null;
    } catch (_) {
        return null;
    }
}

/** Token of a device connection: Authorization header, or the token parameter. */
function deviceTokenFromUpgrade(req, url) {
    const header = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization || '');
    return header ? header[1] : (url.searchParams.get('token') || '');
}

/**
 * Opens a socket for a signed-in account that passes the check; answers 401 or 403 otherwise.
 * @param {(user: object) => boolean|Promise<boolean>} allowed
 * @param {(user: object) => void} open
 */
function openForUser(sessionMiddleware, req, socket, allowed, open) {
    sessionMiddleware(req, {}, () => {
        const session = req.session;
        if (!session || !session.userId) return refuseUpgrade(socket, 401);
        const user = { id: session.userId, username: session.username || '', ...session.user };
        return Promise.resolve(user).then(allowed).then((ok) => {
            if (!ok) return refuseUpgrade(socket, 403);
            return open(user);
        }).catch((err) => {
            console.error('[WS] Upgrade check failed:', err.message);
            refuseUpgrade(socket, 500);
        });
    });
}

module.exports = { createSocketServer, openForUser, refuseUpgrade, deviceIdFromPath, deviceTokenFromUpgrade };
