/**
 * The Go server API key stays on the server.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const request = require('supertest');
const config = require('../config/config');
const { createTestApp, withAuth } = require('./helpers');

const KEY = 'k3y-0123456789abcdef0123456789abcdef-end';

function appFor(role) {
    const app = createTestApp();
    withAuth(app, { id: 5, username: role, role });
    app.use(require('../routes/keys.routes'));
    return app;
}

describe('API key of the Go server', () => {
    const original = config.apiKeyPath;
    beforeAll(() => {
        config.apiKeyPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'bdkey-')), '.api_key');
        fs.writeFileSync(config.apiKeyPath, KEY);
    });
    afterAll(() => { config.apiKeyPath = original; });

    it.each(['viewer', 'operator', 'global_admin'])('is refused to %s', async (role) => {
        const res = await request(appFor(role)).get('/api/keys/api?show=true');
        expect(res.status).toBe(403);
        expect(res.text).not.toContain(KEY);
    });

    it.each(['server_admin', 'super_admin'])('is only masked for %s', async (role) => {
        const res = await request(appFor(role)).get('/api/keys/api?show=true');
        expect(res.status).toBe(200);
        expect(res.body.data).toEqual({ key: 'k3y-****-end', masked: true });
    });
});
