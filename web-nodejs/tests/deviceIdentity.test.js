/**
 * The device API takes the identity only from the token of the device.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const request = require('supertest');

const mockAdapter = {
    getPendingCommands: jest.fn(async () => []),
    getInventory: jest.fn(async (id) => ({ device_id: id })),
    upsertInventory: jest.fn(),
    upsertTelemetry: jest.fn(),
    getAllTickets: jest.fn(async () => []),
    getDlpPolicies: jest.fn(async () => []),
    insertDlpEvent: jest.fn(async () => ({ id: 1 })),
};
const mockUsers = { 'user-viewer': { id: 7, username: 'viewer', role: 'viewer' }, 'user-pro': { id: 8, username: 'pro', role: 'pro' } };

jest.mock('../lib/deviceTokenAuth', () => ({
    deviceOfToken: jest.fn(async (token) => (token.startsWith('device-') ? token.slice(7) : null)),
    verifyDeviceWsAuth: jest.fn(async () => false),
}));
jest.mock('../services/authService', () => ({}));
jest.mock('../services/dbAdapter', () => ({ getAdapter: () => mockAdapter }));
jest.mock('../services/serverBackend', () => ({ getDeviceById: jest.fn(async (id) => ({ id })) }));
jest.mock('../services/database', () => ({
    getAccessToken: jest.fn(async (token) => (mockUsers[token] ? { user_id: mockUsers[token].id, client_id: 'VICTIM01' } : null)),
    getUserById: jest.fn(async (id) => Object.values(mockUsers).find((u) => u.id === id) || null),
    touchAccessToken: jest.fn(),
    getDeviceById: jest.fn(async (id) => ({ id })),
    getPeerById: jest.fn(async () => null),
    upsertPeer: jest.fn(),
    updatePeerOnlineStatus: jest.fn(),
}));

const db = require('../services/database');
const bdRelay = require('../services/bdRelay');
const { createTestApp } = require('./helpers');

const app = createTestApp();
for (const name of ['bd-api', 'inventory', 'activity', 'automation', 'dataguard', 'fileTransfer']) {
    app.use('/api/bd', require(`../routes/${name}.routes`));
}
app.use('/api/tickets', require('../routes/tickets.routes'));

function call(method, path, token, body) {
    const req = request(app)[method](path).set('X-Device-Id', 'VICTIM01');
    if (token) req.set('Authorization', `Bearer ${token}`);
    return body ? req.send(body) : req;
}

const routes = [
    ['post', '/api/bd/register', { device_id: 'VICTIM01', uuid: 'x' }],
    ['post', '/api/bd/heartbeat', { device_id: 'VICTIM01' }],
    ['post', '/api/bd/remote-agent-token', { device_id: 'VICTIM01' }],
    ['post', '/api/bd/help-request', { device_id: 'VICTIM01', message: 'help' }],
    ['post', '/api/bd/chat/send', { device_id: 'VICTIM01', content: 'hi' }],
    ['post', '/api/bd/inventory', { device_id: 'VICTIM01', hardware: {} }],
    ['post', '/api/bd/telemetry', { device_id: 'VICTIM01' }],
    ['post', '/api/bd/activity', { device_id: 'VICTIM01', sessions: [] }],
    ['get', '/api/bd/inventory/VICTIM01'],
    ['get', '/api/bd/peer/VICTIM01'],
    ['get', '/api/bd/commands'],
    ['get', '/api/bd/dlp-policies'],
    ['post', '/api/bd/dlp-events', { event_source: 'usb' }],
    ['post', '/api/bd/file-transfer', { action: 'init', device_id: 'VICTIM01', size: 1 }],
    ['get', '/api/tickets/bd'],
];

describe('device API identity', () => {
    it.each(routes.map(([method, path, body]) => [method, path, body || null]))('%s %s refuses the device ID without a token', async (method, path, body) => {
        expect((await call(method, path, null, body)).status).toBe(401);
        expect([401, 403]).toContain((await call(method, path, 'device-OTHER001', body)).status);
        expect([401, 403]).toContain((await call(method, path, 'user-pro', body)).status);
    });

    it('serves a device with its own token', async () => {
        const token = 'device-VICTIM01';
        expect((await call('get', '/api/bd/inventory/VICTIM01', token)).status).toBe(200);
        expect((await call('get', '/api/bd/inventory/OTHER001', token)).status).toBe(403);
        expect((await call('post', '/api/bd/register', token, { uuid: 'u' })).body.device_id).toBe('VICTIM01');
        expect(db.upsertPeer).toHaveBeenCalledTimes(1);
        expect((await call('post', '/api/bd/heartbeat', token, {})).status).toBe(200);
        expect((await call('post', '/api/bd/remote-agent-token', token, {})).body.device_id).toBe('VICTIM01');
        expect((await call('get', '/api/tickets/bd', token)).status).toBe(200);
        expect(mockAdapter.getAllTickets).toHaveBeenCalledWith({ device_id: 'VICTIM01' });
    });

    it('lets accounts read devices by their role only', async () => {
        expect((await call('get', '/api/bd/inventory/VICTIM01', 'user-viewer')).status).toBe(200);
        expect((await call('get', '/api/bd/inventory/VICTIM01', 'user-pro')).status).toBe(403);
    });

    it('shows a relay session to its participants only', async () => {
        const { sessionId } = bdRelay.createRelaySession('CONSOLE1', 'VICTIM01', 7);
        const path = `/api/bd/session/${sessionId}`;
        expect((await call('get', path, 'user-pro')).status).toBe(404);
        expect((await call('get', path, 'user-viewer')).status).toBe(200);
        expect((await call('delete', path, 'user-pro')).status).toBe(403);
        expect((await call('delete', path, 'device-VICTIM01')).status).toBe(200);
    });
});
