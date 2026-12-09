// Rowel: the popup's Unlock in background/rowel-actions.js, against fake
// keepass, keepassClient and
// browser globals: what goes to the native host, and when nothing does.
import { test, expect } from '@playwright/test';
import { rowelActions } from '../rowel/background/rowel-actions.js';

declare global {
    /* eslint-disable no-var */
    var grants: { isOn; originOf } | undefined;
    var page: { settings: { passkeys?: boolean } } | undefined;
    var kpActions: { GET_DATABASE_HASH: string } | undefined;
    var kpxcEvent: { onGetStatus } | undefined;
    var keepass: {
        serverPublicKey: string; clientID: string; isConnected: boolean;
        testAssociation; getCryptoKeys; changePublicKeys;
    } | undefined;
    var keepassClient: {
        getNonce; incrementedNonce; encrypt; buildRequest; sendNativeMessage; handleResponse;
    } | undefined;
    var browser: { runtime: { getURL } } | undefined;
    /* eslint-enable no-var */
}

const EXTENSION = 'chrome-extension://rowel/';
const POPUP = { url: `${EXTENSION}popups/popup.html` };
const PAGE = { url: 'https://login.example.com/sign-in?next=%2F' };
const TAB = { id: 7 };

let agentMode: boolean;
let associated: boolean;
let sent: Record<string, string>[];
let reopened: unknown[];
let reply: (request: Record<string, string>) => object;

test.beforeEach(() => {
    agentMode = false;
    associated = true;
    sent = [];
    reopened = [];
    reply = (request) => ({ action: request.action, errorCode: '1', error: 'Database not opened' });

    globalThis.browser = { runtime: { getURL: (path: string) => EXTENSION + path } };
    globalThis.grants = {
        isOn: () => agentMode,
        originOf: (url: string) => {
            try {
                return new URL(url).origin;
            } catch {
                return undefined;
            }
        }
    };
    globalThis.page = { settings: { passkeys: true } };
    globalThis.kpActions = { GET_DATABASE_HASH: 'get-databasehash' };
    globalThis.kpxcEvent = {
        onGetStatus: async (_tab, args) => {
            reopened.push(args);
            return {};
        }
    };
    globalThis.keepass = {
        serverPublicKey: 'server-key',
        clientID: 'client',
        isConnected: true,
        testAssociation: async () => associated,
        getCryptoKeys: () => [ { id: 'Chrome', key: 'id-key' } ],
        changePublicKeys: async () => true
    };
    // The envelope as upstream's keepassClient builds it, with the sealed
    // message left readable.
    globalThis.keepassClient = {
        getNonce: () => 'nonce',
        incrementedNonce: (nonce: string) => `${nonce}+1`,
        encrypt: (data: object) => JSON.stringify(data),
        buildRequest: (action: string, message: string, nonce: string, clientID: string, triggerUnlock = false) => ({
            action, message, nonce, clientID, ...(triggerUnlock ? { triggerUnlock: 'true' } : {})
        }),
        sendNativeMessage: async (request: Record<string, string>) => {
            sent.push(request);
            return reply(request);
        },
        handleResponse: (response: { message: string }) => JSON.parse(response.message)
    };
});

test.describe('Unlock from the popup', () => {
    test('A click in the popup asks Rowel for the biometric unlock', async () => {
        await rowelActions.unlock(TAB, [], POPUP);

        expect(sent).toHaveLength(1);
        expect(sent[0]).toMatchObject({
            action: 'get-databasehash',
            triggerUnlock: 'true',
            biometricUnlock: 'true'
        });
        expect(reopened).toEqual([]);
    });

    test('Anything but the popup, and the popup in agent mode, is upstream\'s reopen', async () => {
        await rowelActions.unlock(TAB, [], PAGE);
        await rowelActions.unlock(TAB, [], {});
        agentMode = true;
        await rowelActions.unlock(TAB, [], POPUP);

        expect(sent).toEqual([]);
        expect(reopened).toEqual([ [ false, true ], [ false, true ], [ false, true ] ]);
    });
});
