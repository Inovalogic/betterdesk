/**
 * Network tools of the toolkit are for administrators and public hosts.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const request = require('supertest');
const { createTestApp, withAuth } = require('./helpers');

const mockLookup = jest.fn(async () => [{ address: '93.184.216.34' }]);
jest.mock('dns', () => ({ ...jest.requireActual('dns'), promises: { lookup: (...args) => mockLookup(...args) } }));
const mockConnect = jest.fn(() => {
    const socket = new (require('events'))();
    socket.destroy = () => {};
    setImmediate(() => socket.emit('error', new Error('refused')));
    return socket;
});
jest.mock('tls', () => ({ ...jest.requireActual('tls'), connect: (...args) => mockConnect(...args) }));

function send(role, tool, body) {
    const app = createTestApp();
    withAuth(app, { role });
    app.use(require('../routes/toolkit.routes'));
    return request(app).post(`/api/toolkit/${tool}`).send(body);
}
beforeEach(() => jest.clearAllMocks());

it.each(['viewer', 'operator'])('refuses %s', async (role) => {
    expect((await send(role, 'ssl', { host: 'example.com' })).status).toBe(403);
    expect((await send(role, 'whois', { domain: 'example.com' })).status).toBe(403);
    expect(mockConnect).not.toHaveBeenCalled();
});

it.each(['127.0.0.1', '10.0.0.5', '192.168.1.1', '172.18.0.2', '169.254.169.254', 'localhost'])('does not connect to %s', async (host) => {
    expect((await send('super_admin', 'ssl', { host })).status).toBe(400);
    expect(mockConnect).not.toHaveBeenCalled();
});

it('does not connect to a public name with an internal address', async () => {
    mockLookup.mockResolvedValueOnce([{ address: '93.184.216.34' }, { address: '10.0.0.5' }]);
    expect((await send('super_admin', 'ssl', { host: 'internal.example.com' })).status).toBe(400);
    expect(mockConnect).not.toHaveBeenCalled();
});

it('connects to the address that was checked', async () => {
    await send('super_admin', 'ssl', { host: 'example.com' });
    expect(mockLookup).toHaveBeenCalledTimes(1);
    expect(mockConnect).toHaveBeenCalledWith(443, '93.184.216.34', expect.objectContaining({ servername: 'example.com' }), expect.any(Function));
});
