/**
 * Reports of RustDesk clients and who reads them through the client API.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const request = require('supertest');
const { createTestApp } = require('./helpers');

const UUID = Buffer.from('machine-uuid-1');
const mockDevice = { id: 'DEVICE01', uuid: UUID.toString('hex'), pk: 'key-1' };
const mockRows = [{ id: 1, host_id: 'DEVICE01' }, { id: 2, host_id: 'DEVICE02' }];
const mockDb = {
    getDevice: jest.fn(async (id) => (id === 'DEVICE01' ? mockDevice : null)),
    getDeviceById: jest.fn(async (id) => ({ id, pk: `pk of ${id}` })),
    getAllDevices: jest.fn(async () => [{ id: 'DEVICE01', guid: 'a' }, { id: 'DEVICE02', guid: 'b' }]),
    getPeerSysinfo: jest.fn(async () => ({ updated_at: new Date().toISOString() })),
    getAllUserGroups: jest.fn(async () => [{ guid: 'g', name: 'G' }]),
    getAllStrategies: jest.fn(async () => []),
};
for (const name of ['insertAuditConnection', 'insertAuditFile', 'insertAuditAlarm', 'insertPeerMetric', 'updatePeerOnlineStatus', 'upsertPeerSysinfo']) {
    mockDb[name] = jest.fn(async () => {});
}
for (const name of ['Connections', 'Files', 'Alarms']) {
    mockDb[`getAudit${name}`] = jest.fn(async () => mockRows);
    mockDb[`countAudit${name}`] = jest.fn(async () => 2);
}
jest.mock('../services/database', () => mockDb);
jest.mock('../services/serverBackend', () => ({ getAllDevices: async () => [], getDeviceById: async (id) => ({ id }) }));
jest.mock('../services/authService', () => ({
    validateAccessToken: jest.fn(async (role) => ({ id: 2, username: 'user', role })),
}));
jest.mock('../services/betterdeskApi', () => ({}));
jest.mock('../config/config', () => ({ ...jest.requireActual('../config/config'), apiEnabled: true }));
const mockSeen = new Set(['DEVICE01']);
jest.mock('../services/deviceGroupService', () => ({
    getDeviceScopeForUser: async (_db, user) => (user.role === 'super_admin' ? null : mockSeen),
    userCanAccessDevice: async (_db, _user, device) => mockSeen.has(device.id),
}));

const app = createTestApp();
app.use(require('../routes/rustdesk-api.routes'));
const get = (url, role) => request(app).get(url).set('Authorization', `Bearer ${role}`);
beforeEach(() => jest.clearAllMocks());

describe.each([
    ['conn', 'insertAuditConnection'], ['file', 'insertAuditFile'], ['alarm', 'insertAuditAlarm'],
])('POST /api/audit/%s', (kind, insert) => {
    const post = (body) => request(app).post(`/api/audit/${kind}`).send(body);

    it('takes the report of the device itself', async () => {
        const res = await post({ host_id: 'DEVICE01', host_uuid: UUID.toString('base64'), peer_id: 'P', ip: 'not an ip' });
        expect(res.status).toBe(200);
        expect(mockDb[insert]).toHaveBeenCalledWith(expect.objectContaining({ host_id: 'DEVICE01', ip: expect.stringMatching(/127\.0\.0\.1$/) }));
    });

    it('refuses everybody else', async () => {
        expect((await post({})).status).toBe(400);
        expect((await post({ host_id: 'DEVICE01' })).status).toBe(403);
        expect((await post({ host_id: 'DEVICE01', host_uuid: 'guess' })).status).toBe(403);
        expect((await post({ host_id: 'DEVICE09', host_uuid: UUID.toString('base64') })).status).toBe(403);
        expect(mockDb[insert]).not.toHaveBeenCalled();
    });
});

it('takes telemetry only with the UUID of the device', async () => {
    for (const uuid of [undefined, 'guess', UUID.toString('base64')]) {
        await request(app).post('/api/heartbeat').send({ id: 'DEVICE01', uuid, cpu: 5 });
        await request(app).post('/api/sysinfo').send({ id: 'DEVICE01', uuid, hostname: 'pc' });
    }
    expect(mockDb.insertPeerMetric).toHaveBeenCalledTimes(1);
    expect(mockDb.upsertPeerSysinfo).toHaveBeenCalledTimes(1);
});

it.each(['conn', 'file', 'alarm'])('shows /api/audit/%s by role and scope', async (kind) => {
    expect((await get(`/api/audit/${kind}`, 'pro')).status).toBe(403);
    expect((await get(`/api/audit/${kind}`, 'viewer')).body).toEqual({ data: [mockRows[0]], total: 1 });
    expect((await get(`/api/audit/${kind}`, 'super_admin')).body).toEqual({ data: mockRows, total: 2 });
});

it('keeps the other lists to the role and scope', async () => {
    expect((await get('/api/audit', 'pro')).status).toBe(403);
    expect((await get('/api/audit', 'viewer')).body.data).toEqual({ connections: [mockRows[0]], files: [mockRows[0]], alarms: [mockRows[0]] });
    expect((await get('/api/devices', 'pro')).status).toBe(403);
    expect((await get('/api/devices', 'viewer')).body.data).toEqual([{ id: 'DEVICE01', guid: 'a' }]);
    expect((await get('/api/peer-key/DEVICE01', 'viewer')).body.pk).toBe('pk of DEVICE01');
    expect((await get('/api/peer-key/DEVICE02', 'viewer')).body.pk).toBe('');
    expect((await get('/api/user-groups', 'viewer')).body.total).toBe(0);
    expect((await get('/api/user-groups', 'operator')).body.total).toBe(1);
    expect((await get('/api/strategies', 'pro')).status).toBe(403);
});
