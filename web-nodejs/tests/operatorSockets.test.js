/**
 * Operator sockets need the permission and the device in the scope of the account.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const http = require('http');
const WebSocket = require('ws');

const mockScope = { alice: ['DEVICE01'], admin: ['DEVICE01', 'DEVICE02'] };
jest.mock('../services/database', () => ({}));
jest.mock('../services/serverBackend', () => ({ getDeviceById: jest.fn(async (id) => ({ id })) }));
jest.mock('../services/deviceGroupService', () => ({
    userCanAccessDevice: jest.fn(async (_db, user, device) => (mockScope[user.username] || []).includes(device.id)),
}));
jest.mock('../lib/deviceTokenAuth', () => ({ verifyDeviceWsAuth: jest.fn(async () => true) }));
jest.mock('../config/config', () => ({ ...jest.requireActual('../config/config'), betterdeskApiKey: 'panel-key' }));

const config = require('../config/config');
const { initRemoteRelay } = require('../services/remoteRelay');
const { initCdapMediaProxies } = require('../services/cdapMediaProxy');
const { initMeshAshxProxy } = require('../services/meshAshxProxy');
const { initChatRelay } = require('../services/chatRelay');
const { initDeviceStatusPush } = require('../services/deviceStatusPush');

const USERS = {
    alice: { id: 2, username: 'alice', role: 'operator' },
    pro: { id: 3, username: 'pro', role: 'pro' },
    viewer: { id: 4, username: 'viewer', role: 'viewer' },
    admin: { id: 1, username: 'admin', role: 'super_admin' },
};
const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

let panel;
let go;
let goRequests;
let events;
let sockets;

beforeAll(async () => {
    goRequests = [];
    const goServer = http.createServer();
    go = new WebSocket.Server({ server: goServer });
    const connected = new Promise((resolve) => {
        go.on('connection', (ws, req) => {
            goRequests.push(req);
            if (req.url.startsWith('/api/ws/events')) { events = ws; resolve(); }
        });
    });
    await listen(goServer);
    config.betterdeskApiUrl = `http://127.0.0.1:${goServer.address().port}/api`;

    panel = http.createServer();
    const session = (req, _res, next) => {
        const user = USERS[req.headers['x-test-user']];
        req.session = user ? { userId: user.id, user } : {};
        next();
    };
    initRemoteRelay(panel, session);
    initCdapMediaProxies(panel, session);
    initMeshAshxProxy(panel, session);
    initChatRelay(panel, session, {
        get: async (path) => ({ data: path.includes('/chat/groups/') ? { groups: [{ id: 'group:mine' }] } : { messages: [] } }),
        post: async () => ({ data: {} }),
    });
    initDeviceStatusPush(panel, session, config.betterdeskApiUrl, 'panel-key');
    await listen(panel);
    await connected;
});
beforeEach(() => { sockets = []; });
afterEach(() => { sockets.forEach((ws) => ws.terminate()); });
afterAll((done) => {
    // The event bus reconnects when it is closed, so it stays open until the process ends.
    events._socket.unref();
    panel.close(done);
});

/** Resolves with the open socket, or with the HTTP status of the refusal. */
function open(path, user) {
    return new Promise((resolve) => {
        const ws = new WebSocket(`ws://127.0.0.1:${panel.address().port}${path}`, { headers: { 'x-test-user': user } });
        ws.received = [];
        sockets.push(ws);
        ws.on('message', (data) => ws.received.push(JSON.parse(data.toString())));
        ws.on('open', () => resolve(ws));
        ws.on('unexpected-response', (_req, res) => resolve(res.statusCode));
        ws.on('error', () => {});
    });
}
async function until(check) {
    for (let i = 0; i < 100 && !check(); i += 1) await new Promise((r) => setTimeout(r, 10));
    expect(check()).toBeTruthy();
}

it.each([
    ['/ws/remote-viewer/DEVICE01', 'nobody', 401],
    ['/ws/remote-viewer/DEVICE01', 'viewer', 403],
    ['/ws/remote-viewer/DEVICE02', 'alice', 403],
    ['/ws/remote-viewer/%', 'alice', 400],
    ['/api/cdap/devices/DEVICE02/video', 'alice', 403],
    ['/api/cdap/devices/DEVICE02/audio', 'alice', 403],
    ['/api/cdap/devices/DEVICE01/desktop', 'alice', 403],
    ['/ws/chat-operator/DEVICE02', 'alice', 403],
    ['/ws/chat-operator/panel', 'pro', 403],
    ['/ws/chat-operator/%', 'alice', 400],
    ['/ws/device-status', 'nobody', 401],
    ['/ws/device-status', 'pro', 403],
    ['/control.ashx', 'nobody', 401],
    ['/control.ashx', 'alice', 403],
])('refuses %s for %s with %i', async (path, user, status) => {
    expect(await open(path, user)).toBe(status);
});

it.each([
    ['/ws/remote-viewer/DEVICE01', 'alice'],
    ['/api/cdap/devices/DEVICE01/video', 'alice'],
    ['/api/cdap/devices/DEVICE02/desktop', 'admin'],
    ['/ws/chat-operator/DEVICE01', 'alice'],
])('opens %s for %s', async (path, user) => {
    expect(await open(path, user)).toBeInstanceOf(WebSocket);
});

it('opens the mesh control channel of a super admin with the key of the panel', async () => {
    await open('/control.ashx', 'admin');
    await until(() => goRequests.some((req) => req.url === '/control.ashx'));
    expect(goRequests.find((req) => req.url === '/control.ashx').headers['x-api-key']).toBe('panel-key');
});

it('sends device events only to accounts that see the device', async () => {
    const alice = await open('/ws/device-status', 'alice');
    const admin = await open('/ws/device-status', 'admin');
    for (const id of ['DEVICE02', 'DEVICE01']) {
        events.send(JSON.stringify({ type: 'peer_online', data: { id } }));
    }
    await until(() => alice.received.length && admin.received.length === 2);
    expect(alice.received.map((e) => e.device_id)).toEqual(['DEVICE01']);
    expect(admin.received.map((e) => e.device_id)).toEqual(['DEVICE02', 'DEVICE01']);
});

it('keeps an operator in conversations it may read', async () => {
    const alice = await open('/ws/chat-operator/panel', 'alice');
    const admin = await open('/ws/chat-operator/panel', 'admin');
    const message = (conversation, text) => JSON.stringify({ type: 'message', conversation_id: conversation, text });

    admin.send(message('DEVICE02', 'for device 2'));
    admin.send(message('DEVICE01', 'for device 1'));
    await until(() => alice.received.some((m) => m.text === 'for device 1'));
    expect(alice.received.some((m) => m.text === 'for device 2')).toBe(false);

    alice.send(message('DEVICE02', 'intruder'));
    await until(() => alice.received.some((m) => m.type === 'error'));
    alice.send(message('group:other', 'intruder'));
    alice.send(message('group:mine', 'hello group'));
    await until(() => admin.received.some((m) => m.text === 'hello group'));
    expect(admin.received.some((m) => m.text === 'intruder')).toBe(false);
});
