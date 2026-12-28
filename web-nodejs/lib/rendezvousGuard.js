/**
 * Lets a browser ask the rendezvous server only for devices its account or guest link may reach.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const path = require('path');
const protobuf = require('protobufjs');

const MAX_FRAME_BYTES = 64 * 1024;
const TARGETED = ['punchHoleRequest', 'requestRelay'];

const RendezvousMessage = protobuf
    .loadSync(path.join(__dirname, '..', 'protos', 'rendezvous.proto'))
    .lookupType('hbb.RendezvousMessage');

/** Frame of the RustDesk codec: the low two bits of the header hold its length minus one. */
function encodeFrame(payload) {
    const size = payload.length <= 0x3f ? 1 : payload.length <= 0x3fff ? 2 : 3;
    const header = Buffer.alloc(size);
    header.writeUIntLE(payload.length * 4 + (size - 1), 0, size);
    return Buffer.concat([header, payload]);
}

/**
 * @param {(deviceId: string) => boolean|Promise<boolean>} allowed
 * @returns {(chunk: Buffer) => Promise<Buffer>} data to pass on; throws when a frame is not allowed
 */
function createRendezvousGuard(allowed) {
    let rest = Buffer.alloc(0);

    function nextFrame() {
        if (rest.length === 0) return null;
        const size = (rest[0] & 3) + 1;
        if (rest.length < size) return null;
        const length = Math.floor(rest.readUIntLE(0, size) / 4);
        if (length > MAX_FRAME_BYTES) throw new Error('frame too large');
        if (rest.length < size + length) return null;
        const payload = rest.subarray(size, size + length);
        rest = rest.subarray(size + length);
        return payload;
    }

    return async (chunk) => {
        rest = Buffer.concat([rest, chunk]);
        const passed = [];
        for (let payload = nextFrame(); payload; payload = nextFrame()) {
            const message = RendezvousMessage.decode(payload);
            if (!TARGETED.includes(message.union)) throw new Error('message type not allowed');
            const { id } = message[message.union];
            if (!id || !await allowed(id)) throw new Error('device not allowed');
            passed.push(encodeFrame(Buffer.from(RendezvousMessage.encode(message).finish())));
        }
        return Buffer.concat(passed);
    };
}

module.exports = { createRendezvousGuard };
