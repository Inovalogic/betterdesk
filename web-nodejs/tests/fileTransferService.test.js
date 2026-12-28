/**
 * Limits and ownership of file transfers from devices.
 *
 * Author: Simon Zaicek
 * Created: 2026-12-22
 */
'use strict';

const fs = require('fs');
const path = require('path');

const DIR = path.join(__dirname, '..', 'data', 'transfers');
const GB = 1024 * 1024 * 1024;

let service;
let send;
beforeEach(() => {
    jest.resetModules();
    jest.useFakeTimers();
    service = require('../services/fileTransferService');
    send = (deviceId, message) => service.handleWsMessage(deviceId, message);
});
afterEach(() => {
    service.listTransfers().forEach((t) => service.cancelTransfer(t.id));
    jest.useRealTimers();
});

const init = (deviceId, size) => send(deviceId, { action: 'init', filename: 'log.txt', size });
const chunk = (deviceId, id, text, index = 0) => send(deviceId, {
    action: 'chunk', transfer_id: id, chunk_index: index, data: Buffer.from(text).toString('base64'),
});

it('stores a file of the announced size', () => {
    const { transfer_id: id } = init('DEVICE01', 10);
    expect(chunk('DEVICE01', id, 'hello')).toMatchObject({ status: 'active', percent: 50 });
    expect(chunk('DEVICE01', id, 'world', 1)).toMatchObject({ status: 'completed' });
    expect(fs.readFileSync(service.getCompletedFilePath(id), 'utf8')).toBe('helloworld');
});

it('takes no bytes over the announced size', () => {
    const { transfer_id: id } = init('DEVICE01', 4);
    expect(chunk('DEVICE01', id, 'hello').error).toMatch(/announced size/);
    expect(chunk('DEVICE01', id, 'four').status).toBe('completed');
    expect(chunk('DEVICE01', id, 'more', 1).error).toMatch(/is completed/);
    const { transfer_id: big } = init('DEVICE01', GB);
    expect(chunk('DEVICE01', big, 'x'.repeat(service.MAX_CHUNK_SIZE + 1)).error).toMatch(/Chunk too large/);
});

it.each([-1, 1.5, 5 * GB, Infinity])('refuses the size %p', (size) => {
    expect(init('DEVICE01', size).action).toBe('error');
});

it('limits open transfers and stored bytes', () => {
    for (let i = 0; i < 4; i += 1) expect(init('DEVICE01', 1).status).toBe('ok');
    expect(init('DEVICE01', 1).error).toMatch(/Too many open/);

    expect(init('DEVICE02', 4 * GB).status).toBe('ok');
    expect(init('DEVICE02', 1).error).toMatch(/storage is full/);
    expect(init('DEVICE03', 3 * GB).status).toBe('ok');
    expect(init('DEVICE04', 2 * GB).error).toMatch(/storage is full/);
});

it('keeps a transfer to its device', () => {
    const { transfer_id: id } = init('DEVICE01', 5);
    expect(chunk('DEVICE02', id, 'hello').error).toBe('Transfer not found');
    send('DEVICE02', { action: 'cancel', transfer_id: id });
    expect(chunk('DEVICE01', id, 'hello').status).toBe('completed');
});

it('deletes finished, abandoned and leftover files', () => {
    const { transfer_id: done } = init('DEVICE01', 4);
    chunk('DEVICE01', done, 'done');
    const { transfer_id: open } = init('DEVICE01', 4);
    chunk('DEVICE01', open, 'op');
    const doneFile = service.getTransfer(done).tempPath;
    const openFile = service.getTransfer(open).tempPath;

    jest.advanceTimersByTime(31 * 60 * 1000);
    expect(fs.existsSync(openFile)).toBe(false);
    expect(fs.existsSync(doneFile)).toBe(true);
    jest.advanceTimersByTime(31 * 60 * 1000);
    expect(fs.existsSync(doneFile)).toBe(false);
    expect(service.getTransfer(done)).toBeNull();

    const leftover = path.join(DIR, `${'a'.repeat(32)}_old.txt`);
    const other = path.join(DIR, 'keep.txt');
    fs.writeFileSync(leftover, 'x');
    fs.writeFileSync(other, 'x');
    jest.resetModules();
    require('../services/fileTransferService');
    expect(fs.existsSync(leftover)).toBe(false);
    expect(fs.existsSync(other)).toBe(true);
    fs.unlinkSync(other);
});
