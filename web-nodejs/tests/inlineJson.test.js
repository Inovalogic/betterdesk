/**
 * Values in inline scripts and who may change translations.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const fs = require('fs');
const path = require('path');
const ejs = require('ejs');
const request = require('supertest');
const { createTestApp, withAuth } = require('./helpers');
const { inlineJson } = require('../lib/inlineJson');

const mockManager = {
    saveLanguage: jest.fn(() => ({ success: true })),
    deleteLanguage: jest.fn(() => ({ success: true })),
    getLanguageMeta: jest.fn(() => ({})),
};
jest.mock('../services/i18nService', () => ({ manager: mockManager, isValidLangCode: () => true }));
jest.mock('../services/database', () => ({ logAction: jest.fn(async () => {}) }));

const VIEWS = path.join(__dirname, '..', 'views');
const files = fs.readdirSync(VIEWS, { recursive: true, encoding: 'utf8' }).filter((f) => f.endsWith('.ejs'));
const evil = '</script><img src=x onerror=alert(1)>\u2028&';

it('keeps the value and closes no script', () => {
    const text = inlineJson({ a: evil });
    expect(text).not.toMatch(/[<>&\u2028]/);
    expect(JSON.parse(text)).toEqual({ a: evil });
    expect(inlineJson(undefined)).toBe('null');
});

it('is used by every template', () => {
    expect(files.length).toBeGreaterThan(40);
    const raw = files.filter((f) => /(<%-\s*|\$\{|` \+ )JSON\.stringify/.test(fs.readFileSync(path.join(VIEWS, f), 'utf8')));
    expect(raw).toEqual([]);
});

it('escapes translations on the login page', async () => {
    const html = await ejs.renderFile(path.join(VIEWS, 'login.ejs'), {
        inlineJson, _: (k) => k, t: (k) => k, title: 'Login', lang: 'en', isRtl: false, appName: 'BetterDesk', appVersion: '1',
        cacheVersion: '1', cspNonce: 'n', csrfToken: '', brandingRevision: 1, error: null, branding: { appName: evil },
        translations: { login: { title: evil } }, availableLanguageList: [], currentLanguage: {},
    });
    expect(html).toContain('\\u003c/script');
    expect(html).not.toContain('</script><img');
});

it.each([['viewer', 403], ['global_admin', 403], ['server_admin', 200]])('lets %s change translations: %i', async (role, status) => {
    jest.clearAllMocks();
    const app = createTestApp();
    withAuth(app, { id: 1, username: 'user', role });
    app.use('/api/i18n', require('../routes/i18n.routes'));
    const upload = await request(app).post('/api/i18n/upload')
        .attach('file', Buffer.from('{"_meta":{"code":"xx"}}'), { filename: 'xx.json', contentType: 'application/json' });
    expect(upload.status).toBe(status);
    expect((await request(app).delete('/api/i18n/xx')).status).toBe(status);
    expect(mockManager.saveLanguage).toHaveBeenCalledTimes(status === 200 ? 1 : 0);
});
