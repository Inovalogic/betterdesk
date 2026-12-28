/**
 * JSON for an inline script of a page: no value can close the script element.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const ESCAPES = { '<': '\\u003c', '>': '\\u003e', '&': '\\u0026', '\u2028': '\\u2028', '\u2029': '\\u2029' };

function inlineJson(value) {
    return JSON.stringify(value ?? null).replace(/[<>&\u2028\u2029]/g, (char) => ESCAPES[char]);
}

module.exports = { inlineJson };
