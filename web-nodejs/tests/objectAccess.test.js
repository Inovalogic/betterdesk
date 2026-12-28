/**
 * Panel routes show an account only its own organizations, devices and tickets.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const fs = require('fs');
const path = require('path');
const request = require('supertest');
const { createTestApp, withAuth } = require('./helpers');

const mockApi = jest.fn(async ({ url }) => ({
    status: 200,
    data: /^\/users\//.test(url) ? { organizations: [{ id: 'org1' }] } : { organizations: [{ id: 'org1' }, { id: 'org2' }] },
}));
mockApi.get = jest.fn(async () => ({ status: 200, data: { messages: [{ id: 1, conversation_id: 'DEVICE01' }, { id: 2, conversation_id: 'DEVICE02' }, { id: 3 }] } }));
jest.mock('../services/betterdeskApi', () => ({
    apiClient: mockApi,
    getCDAPDevices: jest.fn(async () => ({ success: true, data: { devices: [{ id: 'DEVICE01' }, { id: 'DEVICE02' }] } })),
    getCDAPAlerts: jest.fn(async () => ({ success: true, data: { alerts: [{ device_id: 'DEVICE01' }, { device_id: 'DEVICE02' }], total: 2 } })),
    getCDAPDeviceInfo: jest.fn(async (id) => ({ success: true, data: { id } })),
    getChatHistory: jest.fn(async () => ({ success: true, data: [] })),
    listHelpRequests: jest.fn(async () => ({ success: true, data: [{ id: 7, device_id: 'DEVICE01' }, { id: 8, device_id: 'DEVICE02' }] })),
    resolveHelpRequest: jest.fn(async () => ({ success: true, data: {} })),
}));
jest.mock('../services/userSync', () => ({ findGoUserByUsername: jest.fn(async (username) => (username === 'unknown' ? null : { id: 42 })) }));

const mockTickets = [
    { id: 1, device_id: 'DEVICE01', assigned_to: null, created_by: 'x' },
    { id: 2, device_id: 'DEVICE02', assigned_to: null, created_by: 'x' },
    { id: 3, device_id: null, assigned_to: null, created_by: 'x' },
    { id: 4, device_id: 'DEVICE02', assigned_to: 'viewer', created_by: 'x' },
];
const mockByDevice = [{ id: 1, device_id: 'DEVICE01' }, { id: 2, device_id: 'DEVICE02' }];
const mockAdapter = {
    getAllTickets: jest.fn(async () => mockTickets),
    getTicketById: jest.fn(async (id) => mockTickets.find((t) => t.id === id)),
    getTicketComments: jest.fn(async () => []),
    getTicketAttachments: jest.fn(async () => []),
    getAttachmentById: jest.fn(async () => ({ id: 1, ticket_id: 2, storage_path: 'x' })),
    addTicketComment: jest.fn(async () => ({})),
    deleteTicket: jest.fn(async () => {}),
    getAlertRules: jest.fn(async () => [{ id: 1, scope_device_id: null }, { id: 2, scope_device_id: 'DEVICE01' }, { id: 3, scope_device_id: 'DEVICE02' }]),
    getAlertRuleById: jest.fn(async (id) => ({ id, scope_device_id: `DEVICE0${id}` })),
    getAlertHistory: jest.fn(async () => mockByDevice),
    acknowledgeAlert: jest.fn(async () => {}),
    getRemoteCommands: jest.fn(async () => mockByDevice),
    getRemoteCommandById: jest.fn(async (id) => ({ id })),
    getAllActivitySummaries: jest.fn(async () => mockByDevice),
    getActivitySessions: jest.fn(async () => []),
    getActivitySummaries: jest.fn(async () => []),
    getTopApps: jest.fn(async () => []),
    logAction: jest.fn(async () => {}),
};
jest.mock('../services/dbAdapter', () => ({ getAdapter: () => mockAdapter }));
jest.mock('../services/database', () => ({
    getPeerById: jest.fn(async () => null),
    getDeviceById: jest.fn(async (id) => ({ id })),
    getAllPeers: jest.fn(async () => [{ id: 'DEVICE01' }, { id: 'DEVICE02' }]),
    getAccessToken: jest.fn(async () => ({ user_id: 2 })),
    touchAccessToken: jest.fn(async () => {}),
    getUserById: jest.fn(async () => ({ id: 2, username: 'operator', role: 'operator' })),
    getReadNotificationIds: jest.fn(async () => new Set()),
    logAction: jest.fn(async () => {}),
}));
jest.mock('../services/serverBackend', () => ({ getAllDevices: async () => [], getDeviceById: async (id) => ({ id }) }));
const mockSeen = new Set(['DEVICE01']);
jest.mock('../services/deviceGroupService', () => ({
    getDeviceScopeForUser: async (_db, user) => (user.role === 'super_admin' ? null : mockSeen),
    userCanAccessDevice: async (_db, user, device) => user.role === 'super_admin' || mockSeen.has(device.id),
    listGroups: async () => [],
}));

function appFor(role, username = role) {
    const app = createTestApp();
    withAuth(app, { id: 2, username, role });
    for (const file of ['chat', 'organizations', 'policies', 'cdap']) app.use(require(`../routes/${file}.routes`));
    app.use('/api/tickets', require('../routes/tickets.routes'));
    app.use('/api/automation', require('../routes/automation.routes'));
    app.use('/api/activity', require('../routes/activity.routes'));
    app.use('/api/files', require('../routes/fileTransfer.routes'));
    app.use('/api/bd', require('../routes/bd-api.routes'));
    return app;
}
const status = async (role, url, method = 'get') => (await request(appFor(role))[method](url).send({ body: 'x' })).status;
const ids = (rows, key = 'id') => rows.map((row) => row[key]);

describe('organizations', () => {
    it('lists and opens only the organizations of the account', async () => {
        expect(ids((await request(appFor('viewer')).get('/api/panel/org')).body.organizations)).toEqual(['org1']);
        expect(ids((await request(appFor('super_admin')).get('/api/panel/org')).body.organizations)).toEqual(['org1', 'org2']);
        expect((await request(appFor('viewer', 'unknown')).get('/api/panel/org')).body.organizations).toEqual([]);
        for (const part of ['', '/users', '/devices', '/settings', '/address-book']) {
            expect([part, await status('viewer', `/api/panel/org/org1${part}`)]).toEqual([part, 200]);
            expect([part, await status('viewer', `/api/panel/org/org2${part}`)]).toEqual([part, 403]);
            expect([part, await status('global_admin', `/api/panel/org/org2${part}`)]).toEqual([part, 200]);
        }
    });

    it('keeps policies of other organizations closed', async () => {
        for (const part of ['', '/audit', '/effective/DEVICE01']) {
            expect(await status('viewer', `/api/panel/policies/org2${part}`)).toBe(403);
            expect(await status('viewer', `/api/panel/policies/org1${part}`)).toBe(200);
        }
    });

    it('stays closed when the membership cannot be read', async () => {
        mockApi.mockRejectedValueOnce(new Error('down'));
        expect(await status('viewer', '/api/panel/org/org1')).toBe(502);
    });
});

describe('chat', () => {
    const dir = path.join(__dirname, '..', 'data', 'chat-files');
    const id = 'ab'.repeat(16);
    beforeAll(() => fs.writeFileSync(path.join(dir, `${id}.bin`), 'x'));
    afterAll(() => fs.unlinkSync(path.join(dir, `${id}.bin`)));

    it('gives a file only for its whole ID', async () => {
        expect(await status('operator', `/api/chat/files/${id}`)).toBe(200);
        for (const guess of ['a', 'ab', id.slice(0, 31), `${id}0`, `z${id}`]) {
            expect(await status('operator', `/api/chat/files/${guess}`)).toBe(400);
        }
        expect(await status('operator', `/api/chat/files/${'0'.repeat(32)}`)).toBe(404);
    });

    it('needs chat.access', async () => {
        for (const url of [`/api/chat/files/${id}`, '/api/chat/search?q=test']) expect(await status('pro', url)).toBe(403);
        expect(await status('pro', '/api/chat/upload', 'post')).toBe(403);
    });

    it('searches only conversations of the account', async () => {
        expect(ids((await request(appFor('operator')).get('/api/chat/search?q=test')).body.messages)).toEqual([1]);
    });
});

describe('tickets', () => {
    it('shows an operator the tickets in its scope and a viewer its own', async () => {
        expect(ids((await request(appFor('super_admin')).get('/api/tickets')).body.tickets)).toEqual([1, 2, 3, 4]);
        expect(ids((await request(appFor('operator')).get('/api/tickets')).body.tickets)).toEqual([1, 3]);
        expect(ids((await request(appFor('viewer')).get('/api/tickets')).body.tickets)).toEqual([4]);
    });

    it.each(['', '/comments', '/attachments'])('checks the ticket on GET /:id%s', async (part) => {
        expect(await status('operator', `/api/tickets/1${part}`)).toBe(200);
        expect(await status('operator', `/api/tickets/2${part}`)).toBe(404);
        expect(await status('viewer', `/api/tickets/4${part}`)).toBe(200);
        expect(await status('viewer', `/api/tickets/1${part}`)).toBe(404);
    });

    it('checks the ticket on changes and attachment downloads', async () => {
        expect(await status('viewer', '/api/tickets/1/comments', 'post')).toBe(404);
        expect(await status('operator', '/api/tickets/2/attachments', 'post')).toBe(404);
        expect(await status('operator', '/api/tickets/2', 'patch')).toBe(404);
        expect(await status('operator', '/api/tickets/2', 'delete')).toBe(404);
        expect(await status('operator', '/api/tickets/attachments/1')).toBe(404);
        expect(mockAdapter.deleteTicket).not.toHaveBeenCalled();
    });
});

describe('automation and activity', () => {
    it('keeps commands and their output for administrators', async () => {
        for (const url of ['/api/automation/commands', '/api/automation/commands/1']) {
            expect(await status('operator', url)).toBe(403);
            expect(await status('super_admin', url)).toBe(200);
        }
    });

    it('filters rules, alerts and activity by the scope', async () => {
        const app = appFor('operator');
        expect(ids((await request(app).get('/api/automation/rules')).body.rules)).toEqual([1, 2]);
        expect(ids((await request(app).get('/api/automation/alerts')).body.alerts)).toEqual([1]);
        expect(await status('operator', '/api/automation/rules/1')).toBe(200);
        expect(await status('operator', '/api/automation/rules/2')).toBe(404);
        expect(await status('operator', '/api/automation/alerts/1/ack', 'post')).toBe(200);
        expect(await status('operator', '/api/automation/alerts/2/ack', 'post')).toBe(404);
        expect(await status('viewer', '/api/automation/alerts/1/ack', 'post')).toBe(403);
    });
});

describe('CDAP, attestation and files', () => {
    it('stays in the scope of the account', async () => {
        const app = appFor('operator');
        expect(ids((await request(app).get('/api/cdap/devices')).body.devices)).toEqual(['DEVICE01']);
        expect((await request(app).get('/api/cdap/alerts')).body).toEqual({ alerts: [{ device_id: 'DEVICE01' }], total: 1 });
        expect(await status('operator', '/api/cdap/devices/DEVICE01')).toBe(200);
        expect(await status('operator', '/api/cdap/devices/DEVICE02')).toBe(403);
        expect(await status('operator', '/api/panel/attestation/DEVICE02')).toBe(403);
        const res = await request(app).post('/api/files/transfer').send({ direction: 'upload', device_id: 'DEVICE02', filename: 'a', size: 1 });
        expect(res.status).toBe(403);
    });
});

describe('client API of an operator', () => {
    const api = (method, url) => request(appFor('operator'))[method](`/api/bd${url}`).set('Authorization', 'Bearer t').send({ target_id: 'DEVICE02', initiator_id: 'X' });

    it('stays in the scope of the account', async () => {
        expect((await api('get', '/chat/history?device_id=DEVICE01')).status).toBe(200);
        expect((await api('get', '/chat/history?device_id=DEVICE02')).status).toBe(403);
        expect((await api('post', '/connect')).status).toBe(403);
        expect((await api('get', '/help-requests')).body.requests.map((r) => r.device_id)).toEqual(['DEVICE01']);
        expect((await api('post', '/help-requests/7/resolve')).status).toBe(200);
        expect((await api('post', '/help-requests/8/resolve')).status).toBe(404);
        expect((await api('delete', '/help-requests/8')).status).toBe(404);
    });
});
