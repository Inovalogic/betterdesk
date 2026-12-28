/**
 * Who opens mesh sessions through the panel.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const request = require('supertest');
const { createTestApp } = require('./helpers');

const mockApi = jest.fn(async () => ({ status: 200, data: {} }));
mockApi.get = jest.fn(async (_url, { params }) => ({ data: { valid: params.token === 'link', view_only: true } }));
jest.mock('../services/betterdeskApi', () => ({ apiClient: mockApi }));
beforeEach(() => jest.clearAllMocks());

describe('guest link for viewing', () => {
    const app = createTestApp();
    app.use(require('../routes/meshcentral.routes'));
    const sent = () => new URL(mockApi.mock.calls[0][0].url, 'http://go').searchParams;

    it.each(['guest=link', 't=link', 't=link&view_only=0', 'guest=link&view_only=false', 't=link&view_only=0&view_only=0'])('stays view-only with ?%s', async (query) => {
        expect((await request(app).post(`/api/mesh/devices/DEVICE01/desktop?${query}`)).status).toBe(200);
        expect(sent().get('view_only')).toBe('1');
        expect(sent().get('guest')).toBe('link');
    });

    it('has to be valid', async () => {
        expect((await request(app).post('/api/mesh/devices/DEVICE01/desktop?t=other')).status).toBe(403);
        expect(mockApi).not.toHaveBeenCalled();
    });
});
