'use strict';

/**
 * Rowel: three host actions beyond KeePassXC's, for the popup and the content
 * scripts.
 *
 * - `rowel_unlock`, the popups' Unlock button (popups/app-status.js):
 *   get-databasehash with `triggerUnlock` and `biometricUnlock`, on which
 *   Rowel unlocks with Touch ID and stays behind the browser where it can,
 *   and comes forward otherwise. Only from the extension's own popup pages
 *   and never in agent mode: anything else is upstream's reopen, which
 *   brings Rowel forward.
 * - `passkeys_has`, from content/passkeys-conditional.js: whether the vault
 *   holds a passkey for the rpId the asking frame's page claims
 *   (`has-passkey`), so a conditional request's passkey can be offered in
 *   the field's dropdown. No in agent mode, and no when Rowel is not
 *   connected, locked, or does not answer the action.
 * - `autofill_request`, from content/autofill.js: a card or an address for
 *   the asking frame's form (`request-autofill`), which Rowel releases only
 *   for the item a person picks in its own window. The reply's values go
 *   back to the frame that asked and are kept nowhere here. Nothing is asked
 *   in agent mode, for a page that is not https (this machine's aside), or
 *   without an association.
 */
const rowelActions = {};

const HAS_PASSKEY_ACTION = 'has-passkey';
const AUTOFILL_ACTION = 'request-autofill';
const AUTOFILL_KINDS = [ 'card', 'address' ];

// A message from one of the extension's own popup pages, which no page and
// no content script can send as.
rowelActions.fromPopup = function(sender) {
    return typeof sender?.url === 'string' && sender.url.startsWith(browser.runtime.getURL('popups/'));
};

rowelActions.unlock = async function(tab, args = [], sender) {
    if (!rowelActions.fromPopup(sender) || grants.isOn()) {
        return kpxcEvent.onGetStatus(tab, [ false, true ]);
    }

    if (!keepass.serverPublicKey) {
        await keepass.changePublicKeys(tab);
    }

    const nonce = keepassClient.getNonce();
    const request = keepassClient.buildRequest(
        kpActions.GET_DATABASE_HASH,
        keepassClient.encrypt({ action: kpActions.GET_DATABASE_HASH }, nonce),
        nonce,
        keepass.clientID,
        true,
    );
    request.biometricUnlock = 'true';
    await keepassClient.sendNativeMessage(request);
};

// Asked for every conditional request a page makes, so a refusal is read
// here rather than through keepassClient.sendMessage, which would leave it
// on the tab as an error the popup shows.
rowelActions.hasPasskey = async function(tab, args = [], sender) {
    const [ rpId ] = args;
    const origin = grants.originOf(sender?.url);
    if (grants.isOn() || !page.settings.passkeys || !origin || origin === 'null') {
        return false;
    }

    const associated = await keepass.testAssociation(tab, [ false ]);
    if (!associated || !keepass.isConnected) {
        return false;
    }

    const nonce = keepassClient.getNonce();
    const messageData = {
        action: HAS_PASSKEY_ACTION,
        origin: origin,
        keys: keepass.getCryptoKeys()
    };
    if (typeof rpId === 'string') {
        messageData.rpId = rpId;
    }

    const request = keepassClient.buildRequest(
        HAS_PASSKEY_ACTION,
        keepassClient.encrypt(messageData, nonce),
        nonce,
        keepass.clientID,
    );
    const response = await keepassClient.sendNativeMessage(request);
    if (!response?.message) {
        return false;
    }

    const parsed = keepassClient.handleResponse(response, keepassClient.incrementedNonce(nonce), tab);
    return parsed?.hasPasskey === true;
};

// An origin a card or an address may be sent to, as Rowel holds it: https,
// or plain http on this machine.
rowelActions.fillableOrigin = function(origin) {
    try {
        const url = new URL(origin);
        const host = url.hostname;
        return url.protocol === 'https:'
            || (url.protocol === 'http:'
                && (host === 'localhost' || host === '[::1]' || /^127(\.\d{1,3}){3}$/.test(host)));
    } catch (_err) {
        return false;
    }
};

// Waits for as long as the person takes in Rowel's dialog. A refusal is
// read here, as for has-passkey: { errorCode, retryAfterMs } for the frame
// to tell a busy dialog from a no. Values come back only from a sealed reply.
rowelActions.autofill = async function(tab, args = [], sender) {
    const [ kind, fields ] = args;
    const origin = grants.originOf(sender?.url);
    if (grants.isOn() || !rowelActions.fillableOrigin(origin) || !AUTOFILL_KINDS.includes(kind)
        || !Array.isArray(fields) || fields.length === 0 || !fields.every(f => typeof f === 'string')) {
        return {};
    }

    const associated = await keepass.testAssociation(tab, [ false ]);
    if (!associated || !keepass.isConnected) {
        return {};
    }

    const nonce = keepassClient.getNonce();
    const messageData = {
        action: AUTOFILL_ACTION,
        origin: origin,
        kind: kind,
        fields: fields,
        keys: keepass.getCryptoKeys()
    };
    const request = keepassClient.buildRequest(
        AUTOFILL_ACTION,
        keepassClient.encrypt(messageData, nonce),
        nonce,
        keepass.clientID,
    );
    const response = await keepassClient.sendNativeMessage(request);
    if (!response?.message) {
        return { errorCode: Number(response?.errorCode) || undefined, retryAfterMs: response?.retryAfterMs };
    }

    const parsed = keepassClient.handleResponse(response, keepassClient.incrementedNonce(nonce), tab);
    return parsed?.values ? { values: parsed.values } : {};
};

// In the background (not in the unit test): beside upstream's handlers,
// which event.js builds before this file loads.
if (typeof kpxcEvent === 'object') {
    Object.assign(kpxcEvent.messageHandlers, {
        'autofill_request': rowelActions.autofill,
        'passkeys_has': rowelActions.hasPasskey,
        'rowel_unlock': rowelActions.unlock
    });
}

// Exports for tests
if (typeof module === 'object') {
    module.exports = { rowelActions };
}
