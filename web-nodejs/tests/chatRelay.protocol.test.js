const http = require('http');
const WebSocket = require('ws');

jest.mock('../lib/deviceTokenAuth', () => ({
    verifyDeviceWsAuth: jest.fn(async (deviceId, token) => token === `token-of-${deviceId}`),
}));

jest.mock('../lib/deviceAccess', () => ({ canReachDevice: jest.fn(async () => true) }));

const { initChatRelay } = require('../services/chatRelay');

function openSocket(url, headers) {
    return new Promise((resolve, reject) => {
        const ws = new WebSocket(url, { headers });
        ws.once('open', () => resolve(ws));
        ws.once('error', reject);
    });
}

function waitForMessage(ws, predicate, timeout = 1500) {
    return new Promise((resolve, reject) => {
        const onMessage = (raw) => {
            let parsed;
            try {
                parsed = JSON.parse(raw.toString());
            } catch (_err) {
                return;
            }

            if (!predicate || predicate(parsed)) {
                cleanup();
                resolve(parsed);
            }
        };

        const cleanup = () => {
            clearTimeout(timer);
            ws.off('message', onMessage);
        };

        const timer = setTimeout(() => {
            cleanup();
            reject(new Error('Timed out waiting for WebSocket message'));
        }, timeout);

        ws.on('message', onMessage);
    });
}

function closeSocket(ws) {
    return new Promise((resolve) => {
        if (!ws || ws.readyState === WebSocket.CLOSED) {
            resolve();
            return;
        }

        const timer = setTimeout(() => {
            try {
                ws.terminate();
            } catch (_err) {
                // ignore forced-close errors
            }
        }, 100);

        const finish = () => {
            clearTimeout(timer);
            resolve();
        };
        ws.once('close', finish);

        try {
            if (ws.readyState === WebSocket.OPEN) {
                ws.close();
            } else {
                ws.terminate();
            }
        } catch (_err) {
            clearTimeout(timer);
            resolve();
        }
    });
}

describe('Chat Relay Protocol', () => {
    let server;
    let address;
    let sockets;
    let goApi;
    let deviceCounter;

    beforeEach(async () => {
        sockets = [];
        deviceCounter = 0;
        goApi = {
            get: jest.fn().mockRejectedValue(new Error('offline')),
            post: jest.fn().mockResolvedValue({ data: { success: true } }),
        };

        server = http.createServer();
        initChatRelay(server, (req, _res, next) => {
            req.session = { userId: 1, user: { id: 1, username: 'operator1', role: 'operator' } };
            next();
        }, goApi);

        await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
        address = server.address();
    });

    afterEach(async () => {
        await Promise.all(sockets.map((ws) => closeSocket(ws)));
        await new Promise((resolve) => server.close(resolve));
    });

    function nextDeviceId(prefix = 'DEV') {
        deviceCounter += 1;
        return `${prefix}-${Date.now()}-${deviceCounter}`;
    }

    async function connect(path) {
        const agent = path.match(/^\/ws\/chat\/(.+)$/);
        const headers = agent ? { Authorization: `Bearer token-of-${agent[1]}` } : {};
        const ws = await openSocket(`ws://127.0.0.1:${address.port}${path}`, headers);
        sockets.push(ws);
        return ws;
    }

    it('acknowledges agent hello frames with a welcome message and capabilities', async () => {
        const deviceId = nextDeviceId();
        const agent = await connect(`/ws/chat/${deviceId}`);

        agent.send(JSON.stringify({ type: 'hello', device_id: deviceId }));
        const welcome = await waitForMessage(agent, (msg) => msg.type === 'welcome');

        expect(welcome.device_id).toBe(deviceId);
        expect(welcome.capabilities).toContain('e2e_encryption');
        expect(welcome.capabilities).toContain('file_share');
    });

    it('needs the token of the device', async () => {
        const url = `ws://127.0.0.1:${address.port}/ws/chat/`;
        await expect(openSocket(`${url}VICTIM01`)).rejects.toThrow('401');
        await expect(openSocket(`${url}VICTIM01?token=token-of-OTHER01`)).rejects.toThrow('401');
        await expect(openSocket(`${url}%`)).rejects.toThrow('400');
        sockets.push(await openSocket(`${url}VICTIM01?token=token-of-VICTIM01`));
        expect(goApi.get.mock.calls.every(([path]) => path.includes('VICTIM01'))).toBe(true);
    });

    it('keeps a device in its own conversations', async () => {
        const deviceId = nextDeviceId();
        goApi.get.mockImplementation(async (path) => {
            if (path.startsWith('/chat/groups/')) return { data: { groups: [{ id: 'group:mine' }] } };
            return { data: { messages: [{ text: `history of ${path}` }] } };
        });
        await connect(`/ws/chat/${nextDeviceId('OTHER')}`);
        const agent = await connect(`/ws/chat/${deviceId}`);
        const operator = await connect(`/ws/chat-operator/${deviceId}`);
        goApi.get.mockClear();

        for (const type of ['get_history', 'message', 'mark_read', 'typing']) {
            const refused = waitForMessage(agent, (msg) => msg.type === 'error');
            agent.send(JSON.stringify({ type, text: 'spoofed', conversation_id: 'VICTIM01' }));
            await refused;
        }
        expect(goApi.get.mock.calls.some(([path]) => path.includes('VICTIM01'))).toBe(false);
        expect(goApi.post).not.toHaveBeenCalled();

        agent.send(JSON.stringify({ type: 'message', text: 'to group', from_name: 'Administrator', conversation_id: 'group:mine' }));
        const message = await waitForMessage(operator, (msg) => msg.type === 'message');
        expect(message).toMatchObject({ from: deviceId, from_name: deviceId, conversation_id: 'group:mine', text: 'to group' });

        agent.send(JSON.stringify({ type: 'get_contacts', device_id: 'VICTIM01' }));
        const { contacts } = await waitForMessage(agent, (msg) => msg.type === 'contacts');
        expect(contacts.map((c) => c.id)).toEqual(['operator']);
    });

    it('broadcasts agent messages to operators and persists them through the Go API', async () => {
        const deviceId = nextDeviceId();
        const agent = await connect(`/ws/chat/${deviceId}`);
        const operator = await connect(`/ws/chat-operator/${deviceId}`);

        agent.send(JSON.stringify({ type: 'message', text: 'hello operator', conversation_id: deviceId }));
        const message = await waitForMessage(operator, (msg) => msg.type === 'message' && msg.text === 'hello operator');

        expect(message.from).toBe(deviceId);
        expect(goApi.post).toHaveBeenCalledWith('/chat/messages', expect.objectContaining({
            conversation_id: deviceId,
            from_id: deviceId,
            text: 'hello operator',
        }));
    });

    it('relays operator key exchange frames to the connected agent', async () => {
        const deviceId = nextDeviceId();
        const agent = await connect(`/ws/chat/${deviceId}`);
        const operator = await connect(`/ws/chat-operator/${deviceId}`);

        operator.send(JSON.stringify({
            type: 'key_exchange',
            public_key: 'operator-public-key',
            conversation_id: deviceId,
        }));

        const keyExchange = await waitForMessage(agent, (msg) => msg.type === 'key_exchange' && msg.public_key === 'operator-public-key');

        expect(keyExchange.from).toBe('operator');
        expect(keyExchange.operator).toBe('operator1');
        expect(keyExchange.conversation_id).toBe(deviceId);
    });
});