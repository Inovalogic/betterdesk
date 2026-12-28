/**
 * A malformed upgrade or frame must not end the panel process.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const http = require('http');
const net = require('net');

jest.mock('../services/database', () => ({}));
jest.mock('../lib/deviceTokenAuth', () => ({ verifyDeviceWsAuth: jest.fn(async () => false) }));

const bdRelay = require('../services/bdRelay');
const { initRemoteRelay } = require('../services/remoteRelay');
const { registerUpgradeHandler } = require('../services/wsUpgradeRouter');

let server;

/** Sends an upgrade, then raw bytes; resolves with everything received until the socket closes. */
function upgrade(path, after) {
    return new Promise((resolve) => {
        const socket = net.createConnection(server.address().port, '127.0.0.1', () => {
            socket.write(`GET ${path} HTTP/1.1\r\nHost: panel\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n`
                + 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n');
        });
        let received = '';
        socket.on('data', (chunk) => {
            if (!received && after) socket.write(after);
            received += chunk.toString('latin1');
        });
        socket.on('error', () => {});
        socket.on('close', () => resolve(received));
    });
}

const alive = () => new Promise((resolve) => {
    http.get({ port: server.address().port, path: '/' }, (res) => { res.resume(); resolve(res.statusCode); });
});

beforeAll((done) => {
    server = http.createServer((_req, res) => res.end('ok'));
    initRemoteRelay(server, (_req, _res, next) => next());
    bdRelay.initBdRelay(server);
    registerUpgradeHandler(server, (path) => path === '/ws/broken', () => { throw new Error('broken handler'); });
    server.listen(0, '127.0.0.1', done);
});
afterAll((done) => { server.close(done); });
afterEach(async () => { expect(await alive()).toBe(200); });

it('answers a malformed device ID with 400', async () => {
    expect(await upgrade('/ws/remote-agent/%')).toMatch(/^HTTP\/1.1 400/);
    expect(await upgrade('/ws/remote-agent/a%2Fb')).toMatch(/^HTTP\/1.1 400/);
});

it('answers a failing handler with 500', async () => {
    expect(await upgrade('/ws/broken')).toMatch(/^HTTP\/1.1 500/);
});

it('refuses a relay token of another length', async () => {
    const { sessionId } = bdRelay.createRelaySession('A0000001', 'B0000001');
    const reply = await upgrade(`/ws/bd-relay?session=${sessionId}&token=x&role=target`, Buffer.from([0x88, 0x80, 0, 0, 0, 0]));
    expect(reply).toContain('Invalid token');
});

it.each(['/ws/bd-relay', '/ws/bd-signal?device_id=A0000001&token=wrong-token'])('survives a malformed frame on %s', async (path) => {
    expect(await upgrade(path, Buffer.from([0xff, 0xff, 0xff]))).toMatch(/^HTTP\/1.1 101/);
});
