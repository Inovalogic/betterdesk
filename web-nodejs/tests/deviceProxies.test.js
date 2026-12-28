/**
 * Device routes that call the Go API with the key of the panel.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const request = require('supertest');
const { createTestApp } = require('./helpers');

const mockApi = jest.fn(async () => ({ status: 200, data: { ok: true } }));
mockApi.get = jest.fn(async () => ({ status: 200, data: { ok: true } }));
jest.mock('../services/betterdeskApi', () => ({ apiClient: mockApi }));
jest.mock('../services/database', () => ({}));
jest.mock('../lib/deviceTokenAuth', () => ({ deviceOfToken: jest.fn(async (token) => (token === 'good' ? 'DEVICE01' : null)) }));

const app = createTestApp();
for (const file of ['policies', 'resource-control', 'fleet']) app.use(require(`../routes/${file}.routes`));
beforeEach(() => jest.clearAllMocks());

const calls = () => [...mockApi.mock.calls, ...mockApi.get.mock.calls];

describe.each([
    ['get', '/api/bd/device-policy'],
    ['get', '/api/bd/resource-policy'],
    ['post', '/api/bd/attestation'],
    ['post', '/api/bd/fleet/task-result'],
    ['post', '/api/bd/fleet/software'],
])('%s %s', (method, path) => {
    const send = (token, body) => {
        const req = request(app)[method](path);
        if (token) req.set('Authorization', `Bearer ${token}`);
        return method === 'get' ? req.query(body) : req.send(body);
    };

    it('needs the token of the device', async () => {
        expect((await send(null, { device_id: 'DEVICE01', fingerprint: 'f' })).status).toBe(401);
        expect((await send('bad', { device_id: 'DEVICE01', fingerprint: 'f' })).status).toBe(401);
        expect((await send('good', { device_id: 'DEVICE02', fingerprint: 'f' })).status).toBe(403);
        expect(calls()).toEqual([]);
    });

    it('takes the device from the token', async () => {
        expect((await send('good', { fingerprint: 'f' })).status).toBe(200);
        expect(JSON.stringify(calls())).toContain('DEVICE01');
    });
});
