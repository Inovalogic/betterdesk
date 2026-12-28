/**
 * MeshCentral compatibility routes — settings, .msh download, API proxy.
 */

const express = require('express');
const router = express.Router();
const { requireAuth, requirePermission } = require('../middleware/auth');
const { requireDevice, sessionUser } = require('../middleware/objectAccess');
const { canReachDevice, rowsInScope } = require('../lib/deviceAccess');
const { rdClientPageLimiter } = require('../middleware/rateLimiter');
const { proxyToGo } = require('../lib/goApiProxy');
const betterdeskApi = require('../services/betterdeskApi');

router.get('/api/mesh/status', requireAuth, async (req, res) => {
    try {
        const result = await betterdeskApi.getMeshStatus();
        res.json(result.data || result);
    } catch (err) {
        res.status(500).json({ enabled: false, error: err.message });
    }
});

router.get('/api/mesh/server-id', requireAuth, requirePermission('server.config'), async (req, res) => {
    return proxyToGo(betterdeskApi.apiClient, req, res, 'GET', '/mesh/server-id');
});

router.get('/api/mesh/groups', requireAuth, requirePermission('server.config'), async (req, res) => {
    return proxyToGo(betterdeskApi.apiClient, req, res, 'GET', '/mesh/groups');
});

router.post('/api/mesh/groups', requireAuth, requirePermission('server.config'), async (req, res) => {
    return proxyToGo(betterdeskApi.apiClient, req, res, 'POST', '/mesh/groups', req.body);
});

router.get('/api/mesh/download.msh', requireAuth, requirePermission('server.config'), async (req, res) => {
  try {
        const qs = new URLSearchParams(req.query).toString();
        const path = '/mesh/download.msh' + (qs ? `?${qs}` : '');
        const resp = await betterdeskApi.apiClient({
            method: 'GET',
            url: path,
            responseType: 'arraybuffer',
        });
        res.set('Content-Type', 'application/octet-stream');
        res.set('Content-Disposition', 'attachment; filename="meshagents.msh"');
        res.status(resp.status).send(Buffer.from(resp.data));
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

router.post('/api/mesh/devices/:id/desktop', rdClientPageLimiter, async (req, res, next) => {
    const id = req.params.id;
    const meshShare = String(req.query.mesh_share || '').trim();
    const guest = String(req.query.guest || req.query.t || '').trim();

    // Guest / mesh_share: no panel session — validate then proxy with API key
    if (meshShare || guest) {
        try {
            if (meshShare) {
                const result = await betterdeskApi.apiClient.get('/mesh/share/validate', {
                    params: { token: meshShare, peer_id: id },
                });
                if (!result.data?.valid) {
                    return res.status(403).json({ error: 'Invalid or expired share link' });
                }
            } else if (guest) {
                const result = await betterdeskApi.apiClient.get('/guest/access-links/validate', {
                    params: { token: guest, peer_id: id },
                });
                if (!result.data?.valid) {
                    return res.status(403).json({ error: 'Invalid or expired guest link' });
                }
                req.query.guest = guest;
                if (result.data.view_only) req.query.view_only = '1';
            }
        } catch {
            return res.status(403).json({ error: 'Invalid or expired share link' });
        }
        return proxyToGo(betterdeskApi.apiClient, req, res, 'POST', () => {
            const qs = new URLSearchParams(req.query).toString();
            return `/mesh/devices/${encodeURIComponent(id)}/desktop` + (qs ? `?${qs}` : '');
        });
    }

    return requireAuth(req, res, () => requirePermission('device.connect')(req, res, () => requireDevice('device.connect')(req, res, () => {
        return proxyToGo(betterdeskApi.apiClient, req, res, 'POST', () => `/mesh/devices/${encodeURIComponent(id)}/desktop`);
    })));
});

router.post('/api/mesh/devices/:id/terminal', requireAuth, requirePermission('mesh.terminal'), requireDevice('device.view'), async (req, res) => {
    const id = req.params.id;
    return proxyToGo(betterdeskApi.apiClient, req, res, 'POST', () => `/mesh/devices/${encodeURIComponent(id)}/terminal`);
});

router.post('/api/mesh/devices/:id/files', requireAuth, requirePermission('mesh.files'), requireDevice('device.view'), async (req, res) => {
    const id = req.params.id;
    return proxyToGo(betterdeskApi.apiClient, req, res, 'POST', () => `/mesh/devices/${encodeURIComponent(id)}/files`);
});

router.post('/api/mesh/devices/:id/share', requireAuth, requirePermission('device.connect'), requireDevice('device.view'), async (req, res) => {
    const id = req.params.id;
    return proxyToGo(betterdeskApi.apiClient, req, res, 'POST', () => `/mesh/devices/${encodeURIComponent(id)}/share`, req.body);
});

router.get('/api/mesh/share/validate', rdClientPageLimiter, async (req, res) => {
    return proxyToGo(betterdeskApi.apiClient, req, res, 'GET', () => {
        const qs = new URLSearchParams(req.query).toString();
        return '/mesh/share/validate' + (qs ? `?${qs}` : '');
    });
});

router.post('/api/mesh/devices/:id/tcp', requireAuth, requirePermission('device.connect'), requireDevice('device.view'), async (req, res) => {
    const id = req.params.id;
    return proxyToGo(betterdeskApi.apiClient, req, res, 'POST', () => `/mesh/devices/${encodeURIComponent(id)}/tcp`, req.body);
});

router.post('/api/mesh/devices/:id/udp', requireAuth, requirePermission('device.connect'), requireDevice('device.view'), async (req, res) => {
    const id = req.params.id;
    return proxyToGo(betterdeskApi.apiClient, req, res, 'POST', () => `/mesh/devices/${encodeURIComponent(id)}/udp`, req.body);
});

router.post('/api/mesh/devices/:id/power', requireAuth, requirePermission('mesh.power'), requireDevice('device.view'), async (req, res) => {
    const id = req.params.id;
    return proxyToGo(betterdeskApi.apiClient, req, res, 'POST', () => `/mesh/devices/${encodeURIComponent(id)}/power`, req.body);
});

router.post('/api/mesh/devices/:id/group', requireAuth, requirePermission('server.config'), requireDevice('device.view'), async (req, res) => {
    const id = req.params.id;
    return proxyToGo(betterdeskApi.apiClient, req, res, 'POST', () => `/mesh/devices/${encodeURIComponent(id)}/group`, req.body);
});

async function sendRecordings(req, res, url) {
    try {
        const { data } = await betterdeskApi.apiClient({ method: 'get', url });
        res.json({ ...data, recordings: await rowsInScope(sessionUser(req), data.recordings, (r) => r.peer_id) });
    } catch (err) {
        res.status(err.response?.status || 500).json(err.response?.data || { error: 'Go server unreachable' });
    }
}

async function requireRecording(req, res, next) {
    try {
        const { data } = await betterdeskApi.apiClient({ method: 'get', url: '/mesh/recordings' });
        const recording = (data.recordings || []).find((r) => r.id === req.params.id);
        if (recording && await canReachDevice(sessionUser(req), recording.peer_id || '-', 'device.connect')) return next();
        return res.status(404).json({ error: 'recording not found' });
    } catch (err) {
        return res.status(err.response?.status || 500).json({ error: 'Go server unreachable' });
    }
}

router.get('/api/mesh/recordings', requireAuth, requirePermission('device.view'), (req, res) => sendRecordings(req, res, '/mesh/recordings'));

router.get('/api/mesh/recordings/:id', requireAuth, requirePermission('device.connect'), requireRecording, async (req, res) => {
    const id = req.params.id;
    return proxyToGo(betterdeskApi.apiClient, req, res, 'GET', () => `/mesh/recordings/${encodeURIComponent(id)}`);
});

router.get('/api/session/recordings', requireAuth, requirePermission('device.view'), (req, res) => sendRecordings(req, res, '/session/recordings'));

router.post('/api/mesh/devices/:id/exec', requireAuth, requirePermission('device.connect'), requireDevice('device.view'), async (req, res) => {
    const id = req.params.id;
    return proxyToGo(betterdeskApi.apiClient, req, res, 'POST', () => `/mesh/devices/${encodeURIComponent(id)}/exec`, req.body);
});

module.exports = router;
