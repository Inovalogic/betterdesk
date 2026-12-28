/**
 * RustDesk and desktop logins of accounts with TOTP.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const request = require('supertest');

jest.mock('../services/database', () => ({
    logAction: jest.fn(async () => {}),
    updateLastLogin: jest.fn(async () => {}),
    getDevice: jest.fn(async () => null),
}));
jest.mock('../services/serverBackend', () => ({}));
jest.mock('../services/authService', () => ({
    isAuthFailure: () => false,
    checkBruteForce: jest.fn(async () => ({ blocked: false })),
    recordAttempt: jest.fn(async () => {}),
    authenticate: jest.fn(async () => ({ id: 3, username: 'boss', role: 'admin', totpRequired: true })),
    verifyTotpCode: jest.fn(async (_id, code) => code === '123456'),
    verifyTotpViaGo: jest.fn(async (_token, code) => (code === '654321' ? { token: 'jwt' } : { rejected: true })),
    generateAccessToken: jest.fn(async () => 'access-token'),
}));

const authService = require('../services/authService');
const { MAX_ATTEMPTS } = require('../services/secondFactor');
const { createTestApp } = require('./helpers');

const app = createTestApp();
app.use(require('../routes/rustdesk-api.routes'));

const post = (body) => request(app).post('/api/login').send(body);
const start = async () => (await post({ username: 'boss', password: 'x' })).body.secret;

describe('POST /api/login with TOTP', () => {
    beforeEach(() => jest.clearAllMocks());

    it('refuses a wrong code', async () => {
        const secret = await start();
        const wrong = await post({ secret, tfaCode: '000000' });
        expect(wrong.status).toBe(401);
        expect(wrong.body.access_token).toBeUndefined();
        expect(authService.recordAttempt).toHaveBeenCalledWith('boss', expect.anything(), false);

        const right = await post({ secret, verificationCode: '123456' });
        expect(right.body.access_token).toBe('access-token');
        expect((await post({ secret, tfaCode: '123456' })).status).toBe(401);
    });

    it('ends after too many attempts or a locked account', async () => {
        const secret = await start();
        for (let i = 0; i < MAX_ATTEMPTS; i++) await post({ secret, tfaCode: '000000' });
        expect((await post({ secret, tfaCode: '123456' })).status).toBe(401);

        const locked = await start();
        authService.checkBruteForce.mockResolvedValueOnce({ blocked: true, reason: 'locked' });
        expect((await post({ secret: locked, tfaCode: '123456' })).status).toBe(429);
    });

    it('asks the Go server when it holds the TOTP secret', async () => {
        authService.authenticate.mockResolvedValue({ id: 3, username: 'boss', role: 'admin', totpRequired: true, goPartialToken: 'partial' });
        const secret = await start();
        expect((await post({ secret, tfaCode: '123456' })).status).toBe(401);
        expect((await post({ secret, tfaCode: '654321' })).body.access_token).toBe('access-token');
    });
});

describe('POST /api/bd/operator/login', () => {
    const desk = createTestApp();
    desk.use('/api/bd', require('../routes/bd-api.routes'));
    const login = (body) => request(desk).post('/api/bd/operator/login').send(body);

    beforeEach(() => {
        jest.clearAllMocks();
        authService.authenticate.mockResolvedValue({ id: 3, username: 'boss', role: 'admin', totpRequired: true });
    });

    it('gives no token for the password alone', async () => {
        const first = await login({ username: 'boss', password: 'x', device_id: 'DESK0001' });
        expect(first.body).toEqual({ tfa_required: true, secret: expect.any(String) });
        expect(authService.generateAccessToken).not.toHaveBeenCalled();

        const wrong = await login({ secret: first.body.secret, tfaCode: '000000' });
        expect(wrong.status).toBe(401);
        const right = await login({ secret: first.body.secret, tfaCode: '123456' });
        expect(right.body).toEqual({ access_token: 'access-token', user: { name: 'boss', role: 'admin' } });
        expect(authService.generateAccessToken).toHaveBeenCalledWith(3, 'DESK0001', '', expect.any(String));
    });

    it('signs in an account without TOTP and respects the lockout', async () => {
        authService.authenticate.mockResolvedValueOnce({ id: 4, username: 'op', role: 'operator' });
        expect((await login({ username: 'op', password: 'x' })).body.access_token).toBe('access-token');

        authService.checkBruteForce.mockResolvedValueOnce({ blocked: true });
        expect((await login({ username: 'op', password: 'x' })).status).toBe(429);
    });
});
