/**
 * Only a token bound to the device proves the identity of the device.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const mockRows = {};
jest.mock('better-sqlite3', () => jest.fn(() => ({
    prepare: () => ({ get: (hash) => mockRows[hash] }),
    close: () => {},
})));
jest.mock('../config/config', () => ({ ...jest.requireActual('../config/config'), dbType: 'sqlite' }));
jest.mock('../services/database', () => ({ getAccessToken: jest.fn(async () => ({ user_id: 1, client_id: 'DEVICE01' })) }));

const { hashDeviceToken, verifyDeviceWsAuth, deviceOfToken } = require('../lib/deviceTokenAuth');
const add = (token, row) => { mockRows[hashDeviceToken(token)] = { status: 'active', max_uses: 0, use_count: 0, ...row }; };

add('bound-token', { peer_id: 'DEVICE01' });
add('unbound-token', { peer_id: '' });
add('revoked-token', { peer_id: 'DEVICE01', status: 'revoked' });
add('expired-token', { peer_id: 'DEVICE01', expires_at: '2020-01-01' });

it.each([
    ['its own token', 'DEVICE01', 'bound-token', true],
    ['the token of another device', 'DEVICE02', 'bound-token', false],
    ['an enrollment token of no device', 'DEVICE01', 'unbound-token', false],
    ['a revoked token', 'DEVICE01', 'revoked-token', false],
    ['an expired token', 'DEVICE01', 'expired-token', false],
    ['the token of a signed-in account', 'DEVICE01', 'account-token', false],
    ['no token', 'DEVICE01', '', false],
])('%s', async (_name, deviceId, token, expected) => {
    expect(await verifyDeviceWsAuth(deviceId, token)).toBe(expected);
});

it('names the device only for a bound token', async () => {
    expect(await deviceOfToken('bound-token')).toBe('DEVICE01');
    expect(await deviceOfToken('unbound-token')).toBeNull();
});
