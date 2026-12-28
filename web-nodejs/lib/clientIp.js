/**
 * Client IP of a raw request, with the trusted proxy setting of the panel (req.ip of Express).
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const express = require('express');
const { parseTrustProxy } = require('./parseTrustProxy');

const app = express();
app.set('trust proxy', parseTrustProxy(process.env.TRUST_PROXY));
const isTrusted = app.get('trust proxy fn');

function clientIp(req) {
    const forwarded = String(req.headers['x-forwarded-for'] || '').split(',').map((ip) => ip.trim()).filter(Boolean);
    const hops = [req.socket?.remoteAddress || 'unknown', ...forwarded.reverse()];
    return hops.find((ip, i) => !isTrusted(ip, i)) || hops[hops.length - 1];
}

module.exports = { clientIp };
