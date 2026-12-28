/**
 * BetterDesk Console — Chat Routes
 * Dedicated chat page + API endpoints for Chat 2.0
 */

'use strict';

const express = require('express');
const router = express.Router();
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { requireAuth, requirePermission } = require('../middleware/auth');
const { sessionUser } = require('../middleware/objectAccess');
const { operatorConversation } = require('../services/chatRelay');

// File upload config — max 50MB, store in data/chat-files/
const UPLOAD_DIR = path.join(__dirname, '..', 'data', 'chat-files');
const MAX_FILE_SIZE = 50 * 1024 * 1024; // 50MB

if (!fs.existsSync(UPLOAD_DIR)) {
    fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

const upload = multer({
    storage: multer.diskStorage({
        destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
        filename: (_req, file, cb) => {
            const id = crypto.randomBytes(16).toString('hex');
            const ext = path.extname(file.originalname).slice(0, 10);
            cb(null, `${id}${ext}`);
        },
    }),
    limits: { fileSize: MAX_FILE_SIZE },
});

// ========== Page Route ==========

router.get('/chat', requireAuth, requirePermission('chat.access'), (req, res) => {
    res.render('chat', {
        title: req.t('nav.chat'),
        pageStyles: ['chat'],
        pageScripts: ['chat'],
        currentPage: 'chat',
        breadcrumb: [{ label: req.t('nav.chat') }],
    });
});

// ========== API Routes ==========

// Upload encrypted file
router.post('/api/chat/upload', requireAuth, requirePermission('chat.access'), upload.single('file'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ success: false, error: 'No file provided' });
    }
    const fileId = path.basename(req.file.filename, path.extname(req.file.filename));
    res.json({
        success: true,
        file_id: fileId,
        filename: req.file.filename,
        size: req.file.size,
        url: `/api/chat/files/${fileId}`,
    });
});

// Download file. The random ID goes only to the participants of the conversation.
router.get('/api/chat/files/:fileId', requireAuth, requirePermission('chat.access'), (req, res) => {
    const { fileId } = req.params;
    if (!/^[a-f0-9]{32}$/.test(fileId)) return res.status(400).json({ success: false, error: 'Invalid file ID' });

    const file = fs.readdirSync(UPLOAD_DIR).find(f => path.parse(f).name === fileId);
    if (!file) {
        return res.status(404).json({ success: false, error: 'File not found' });
    }
    const filePath = path.join(UPLOAD_DIR, file);
    // Verify path traversal protection
    if (!filePath.startsWith(UPLOAD_DIR)) {
        return res.status(403).json({ success: false, error: 'Forbidden' });
    }
    res.download(filePath);
});

// Search messages via Go server proxy
router.get('/api/chat/search', requireAuth, requirePermission('chat.access'), async (req, res) => {
    try {
        const { apiClient } = require('../services/betterdeskApi');
        const query = String(req.query.q || '').slice(0, 200);
        const conversationId = req.query.conversation_id || '';
        if (!query) return res.json({ success: true, messages: [] });

        const resp = await apiClient.get('/api/chat/search', {
            params: { q: query, conversation_id: conversationId, limit: 50 },
        });
        const messages = [];
        for (const message of resp.data?.messages || []) {
            if (await operatorConversation(sessionUser(req), message.conversation_id)) messages.push(message);
        }
        res.json({ success: true, messages });
    } catch (e) {
        res.json({ success: true, messages: [] });
    }
});

module.exports = router;
