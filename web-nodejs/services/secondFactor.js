/**
 * Second login step of API clients that have no browser session.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const crypto = require('crypto');
const authService = require('./authService');

const TTL_MS = 5 * 60 * 1000;
const MAX_ATTEMPTS = 5;

const pending = new Map();

/** Remembers an account that passed the password step; returns the secret for the second one. */
function begin(user, client = {}) {
    const now = Date.now();
    for (const [key, entry] of pending) {
        if (now - entry.createdAt > TTL_MS) pending.delete(key);
    }
    const secret = crypto.randomBytes(16).toString('hex');
    pending.set(secret, { user, client, attempts: 0, createdAt: now });
    return secret;
}

async function codeIsValid(user, code, ip) {
    if (user.goPartialToken) {
        const result = await authService.verifyTotpViaGo(user.goPartialToken, code, ip);
        if (result) return !!result.token;
    }
    return (await authService.verifyTotpCode(user.id, code)) === true;
}

/**
 * Checks the code. Returns { user, client } on success, { error, status, user? } otherwise.
 */
async function complete(secret, code, ip) {
    const entry = pending.get(secret);
    if (!entry || Date.now() - entry.createdAt > TTL_MS) {
        pending.delete(secret);
        return { status: 401, error: 'TFA session expired or invalid' };
    }
    const { user, client } = entry;
    const brute = await authService.checkBruteForce(user.username, ip);
    if (brute.blocked) return { status: 429, error: brute.reason, user };

    entry.attempts++;
    if (entry.attempts >= MAX_ATTEMPTS) pending.delete(secret);
    if (!await codeIsValid(user, String(code), ip)) {
        await authService.recordAttempt(user.username, ip, false);
        return { status: 401, error: 'Invalid verification code', user };
    }
    pending.delete(secret);
    await authService.recordAttempt(user.username, ip, true);
    return { user, client };
}

module.exports = { begin, complete, MAX_ATTEMPTS };
