'use strict';

/**
 * Verify device credentials: the device_token from the enrollment (Go device_tokens table).
 */

const crypto = require('crypto');
const config = require('../config/config');

function hashDeviceToken(token) {
    return crypto.createHash('sha256').update(String(token), 'utf8').digest('hex');
}

function validateEnrollmentRow(row, deviceId) {
    if (!row) return false;
    if (row.status === 'revoked' || row.status === 'expired') return false;
    if (row.max_uses > 0 && row.use_count >= row.max_uses) return false;
    if (row.expires_at) {
        const exp = new Date(row.expires_at);
        if (!Number.isNaN(exp.getTime()) && exp < new Date()) return false;
    }
    if (row.peer_id && row.peer_id !== deviceId) return false;
    return true;
}

async function lookupEnrollmentTokenSqlite(tokenHash) {
    const Database = require('better-sqlite3');
    const db = new Database(config.dbPath, { readonly: true, fileMustExist: false });
    try {
        return db.prepare(`
            SELECT peer_id, status, max_uses, use_count, expires_at
            FROM device_tokens WHERE token_hash = ?
        `).get(tokenHash);
    } catch (err) {
        if (String(err.message || '').includes('no such table')) return null;
        throw err;
    } finally {
        db.close();
    }
}

async function lookupEnrollmentTokenPostgres(tokenHash) {
    const { Client } = require('pg');
    const client = new Client({ connectionString: config.databaseUrl });
    await client.connect();
    try {
        const res = await client.query(
            `SELECT peer_id, status, max_uses, use_count, expires_at
             FROM device_tokens WHERE token_hash = $1`,
            [tokenHash]
        );
        return res.rows[0] || null;
    } finally {
        await client.end();
    }
}

async function lookupEnrollmentToken(plainToken) {
    const tokenHash = hashDeviceToken(plainToken);
    return config.dbType === 'postgres'
        ? lookupEnrollmentTokenPostgres(tokenHash)
        : lookupEnrollmentTokenSqlite(tokenHash);
}

/** ID of the device that a valid token is bound to, or null. */
async function deviceOfToken(plainToken) {
    const row = await lookupEnrollmentToken(plainToken);
    return row && row.peer_id && validateEnrollmentRow(row, row.peer_id) ? row.peer_id : null;
}

/** Whether the token is bound to this device. */
async function verifyDeviceWsAuth(deviceId, plainToken) {
    if (!deviceId || !plainToken || String(plainToken).length < 8) {
        return false;
    }
    return await deviceOfToken(plainToken) === deviceId;
}

module.exports = {
    hashDeviceToken,
    deviceOfToken,
    verifyDeviceWsAuth,
};
