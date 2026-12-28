/**
 * The browser tunnel reaches only the devices of the account or guest link.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const http = require('http');
const net = require('net');
const path = require('path');
const WebSocket = require('ws');
const protobuf = require('protobufjs');

process.env.TRUST_PROXY = '1';
const mockScope = { alice: ['DEVICE01'] };
jest.mock('../services/database', () => ({}));
jest.mock('../services/serverBackend', () => ({ getDeviceById: jest.fn(async (id) => ({ id })) }));
jest.mock('../services/deviceGroupService', () => ({
    userCanAccessDevice: jest.fn(async (_db, user, device) => (mockScope[user.username] || []).includes(device.id)),
}));
jest.mock('../services/betterdeskApi', () => ({
    apiClient: { get: jest.fn(async () => ({ data: { valid: true, peer_ids: ['DEVICE02'], view_only: true } })) },
}));
jest.mock('../config/config', () => ({
    ...jest.requireActual('../config/config'), wsProxy: { hbbsHost: '127.0.0.1', hbbrHost: '127.0.0.1' },
}));

const config = require('../config/config');
const { createRendezvousGuard } = require('../lib/rendezvousGuard');
const { clientIp } = require('../lib/clientIp');

const Message = protobuf.loadSync(path.join(__dirname, '..', 'protos', 'rendezvous.proto')).lookupType('hbb.RendezvousMessage');
const encode = (object) => Buffer.from(Message.encode(Message.fromObject(object)).finish());
const frame = (payload) => {
    const size = payload.length <= 0x3f ? 1 : 2;
    const header = Buffer.alloc(size);
    header.writeUIntLE(payload.length * 4 + size - 1, 0, size);
    return Buffer.concat([header, payload]);
};
const punch = (id, extra = {}) => frame(encode({ punchHoleRequest: { id, version: 'BetterDesk-Web/1.4.8', forceRelay: true, ...extra } }));

describe('createRendezvousGuard', () => {
    const guard = () => createRendezvousGuard((id) => id === 'DEVICE01');

    it('passes requests for the device, also in pieces and with a long header', async () => {
        const long = punch('DEVICE01', { licenceKey: 'k'.repeat(100) });
        const both = Buffer.concat([punch('DEVICE01'), long, frame(encode({ requestRelay: { id: 'DEVICE01', uuid: 'u' } }))]);
        const check = guard();
        const out = [];
        for (const byte of both) out.push(await check(Buffer.from([byte])));
        expect(Buffer.concat(out).equals(both)).toBe(true);
    });

    it.each([
        ['another device', punch('DEVICE02')],
        ['no device', punch('')],
        ['a relay to another device', frame(encode({ requestRelay: { id: 'DEVICE02', uuid: 'u' } }))],
        ['a registration', frame(encode({ registerPeer: { id: 'DEVICE01' } }))],
        ['two targets in one message', frame(Buffer.concat([encode({ punchHoleRequest: { id: 'DEVICE01' } }), encode({ punchHoleRequest: { id: 'DEVICE02' } })]))],
        ['garbage', frame(Buffer.from([0xff, 0xff, 0xff]))],
        ['a huge frame', Buffer.from([0xff, 0xff, 0xff, 0xff])],
    ])('refuses %s', async (_name, data) => {
        await expect(guard()(data)).rejects.toThrow();
    });
});

it('takes the client IP from the trusted hop', () => {
    const socket = { remoteAddress: '172.18.0.2' };
    expect(clientIp({ headers: { 'x-forwarded-for': '1.1.1.1, 10.0.0.7' }, socket })).toBe('10.0.0.7');
    expect(clientIp({ headers: {}, socket })).toBe('172.18.0.2');
});

describe('/ws/rendezvous', () => {
    let hbbs;
    let panel;
    let received;
    const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

    beforeAll(async () => {
        hbbs = net.createServer((socket) => {
            socket.on('data', (data) => { received = Buffer.concat([received, data]); });
            socket.on('error', () => {});
        });
        await listen(hbbs);
        config.wsProxy.hbbsPort = hbbs.address().port;
        config.wsProxy.hbbrPort = hbbs.address().port;
        panel = http.createServer();
        require('../services/wsRelay').initWsProxy(panel, (req, _res, next) => {
            const role = req.headers['x-test-role'];
            req.session = role ? { userId: 2, user: { username: 'alice', role } } : {};
            next();
        });
        await listen(panel);
    });
    beforeEach(() => { received = Buffer.alloc(0); });
    afterAll((done) => { panel.close(() => hbbs.close(done)); });

    /** Sends the data; resolves with the refusal status, or 'closed' / 'passed'. */
    function send(url, role, data) {
        return new Promise((resolve) => {
            const ws = new WebSocket(`ws://127.0.0.1:${panel.address().port}${url}`, { headers: role ? { 'x-test-role': role } : {} });
            ws.on('open', () => {
                ws.send(data);
                const timer = setInterval(() => {
                    if (received.length < data.length) return;
                    clearInterval(timer);
                    ws.terminate();
                    resolve('passed');
                }, 10);
                ws.on('close', () => { clearInterval(timer); resolve('closed'); });
            });
            ws.on('unexpected-response', (_req, res) => resolve(res.statusCode));
            ws.on('error', () => {});
        });
    }

    it('keeps an operator in its device scope', async () => {
        expect(await send('/ws/rendezvous', 'operator', punch('DEVICE01'))).toBe('passed');
        received = Buffer.alloc(0);
        expect(await send('/ws/rendezvous', 'operator', punch('DEVICE02'))).toBe('closed');
        expect(received.length).toBe(0);
    });

    it('needs device.connect', async () => {
        expect(await send('/ws/rendezvous', 'viewer', punch('DEVICE01'))).toBe(403);
        expect(await send('/ws/relay', 'viewer', punch('DEVICE01'))).toBe(403);
    });

    it('keeps a guest on the devices of the link', async () => {
        expect(await send('/ws/rendezvous?guest=token', null, punch('DEVICE02'))).toBe('passed');
        received = Buffer.alloc(0);
        expect(await send('/ws/rendezvous?guest=token', null, punch('DEVICE01'))).toBe('closed');
        expect(received.length).toBe(0);
    });
});
