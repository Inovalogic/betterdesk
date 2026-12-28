/**
 * Every device and mesh route stays in the device scope of the account.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const request = require('supertest');
const { createTestApp, withAuth } = require('./helpers');

const mockRecordings = [{ id: 'a', peer_id: 'DEVICE01' }, { id: 'b', peer_id: 'DEVICE02' }, { id: 'c' }];
const mockApi = jest.fn(async () => ({ status: 200, data: { recordings: mockRecordings } }));
jest.mock('../services/betterdeskApi', () => new Proxy({ apiClient: mockApi }, {
    get: (target, name) => target[name] || (typeof name === 'string' && name !== '__esModule' ? jest.fn(async () => ({ success: true, data: {} })) : undefined),
}));
jest.mock('../services/database', () => ({ logAction: jest.fn(async () => {}), getStrategyByGuid: jest.fn(async () => ({ name: 's' })) }));
jest.mock('../services/serverBackend', () => ({ getAllDevices: async () => [], getDeviceById: async (id) => ({ id }) }));
const mockSeen = new Set(['DEVICE01']);
jest.mock('../services/deviceGroupService', () => ({
    getDeviceScopeForUser: async (_db, user) => (user.role === 'super_admin' ? null : mockSeen),
    userCanAccessDevice: async (_db, user, device) => user.role === 'super_admin' || mockSeen.has(device.id),
}));
jest.mock('../middleware/rateLimiter', () => ({ rdClientPageLimiter: (_req, _res, next) => next() }));

const devices = require('../routes/devices.routes');
const mesh = require('../routes/meshcentral.routes');
function appFor(role) {
    const app = createTestApp();
    if (role) withAuth(app, { id: 2, username: role, role });
    app.use(devices, mesh);
    return app;
}

const deviceRoutes = [...devices.stack, ...mesh.stack]
    .filter((layer) => layer.route && layer.route.path.includes('/devices/:id'))
    .map((layer) => [Object.keys(layer.route.methods)[0], layer.route.path]);

beforeEach(() => jest.clearAllMocks());

it('knows the routes of one device', () => expect(deviceRoutes.length).toBeGreaterThan(35));

it.each(deviceRoutes)('%s %s refuses a device out of scope', async (method, path) => {
    const res = await request(appFor('admin_of_nothing'))[method](path.replace(':id', 'DEVICE02')).send({});
    expect(res.status).toBe(403);
    const operator = await request(appFor('operator'))[method](path.replace(':id', 'DEVICE02')).send({});
    expect(operator.status).toBe(403);
    expect((await request(appFor(null))[method](path.replace(':id', 'DEVICE02')).send({})).status).not.toBe(200);
    expect(mockApi).not.toHaveBeenCalled();
});

it('assigns a strategy only to devices in scope', async () => {
    for (const path of ['/api/panel/strategies/s1/assign', '/api/panel/strategies/unassign']) {
        expect((await request(appFor('operator')).post(path).send({ peers: ['DEVICE01', 'DEVICE02'] })).status).toBe(403);
    }
});

it('lists and opens only recordings of devices in scope', async () => {
    for (const path of ['/api/mesh/recordings', '/api/session/recordings']) {
        expect((await request(appFor('operator')).get(path)).body.recordings.map((r) => r.id)).toEqual(['a']);
        expect((await request(appFor('super_admin')).get(path)).body.recordings).toHaveLength(3);
    }
    expect((await request(appFor('operator')).get('/api/mesh/recordings/a')).status).toBe(200);
    expect((await request(appFor('operator')).get('/api/mesh/recordings/b')).status).toBe(404);
    expect((await request(appFor('operator')).get('/api/mesh/recordings/c')).status).toBe(404);
    expect((await request(appFor('super_admin')).get('/api/mesh/recordings/c')).status).toBe(200);
});
