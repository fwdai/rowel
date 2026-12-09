'use strict';

/**
 * Rowel: host actions beyond KeePassXC's, for the popup.
 *
 * - `rowel_unlock`, the popups' Unlock button (popups/app-status.js):
 *   get-databasehash with `triggerUnlock` and `biometricUnlock`, on which
 *   Rowel unlocks with Touch ID and stays behind the browser where it can,
 *   and comes forward otherwise. Only from the extension's own popup pages
 *   and never in agent mode: anything else is upstream's reopen, which
 *   brings Rowel forward.
 */
const rowelActions = {};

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

// In the background (not in the unit test): beside upstream's handlers,
// which event.js builds before this file loads.
if (typeof kpxcEvent === 'object') {
    Object.assign(kpxcEvent.messageHandlers, {
        'rowel_unlock': rowelActions.unlock
    });
}

// Exports for tests
if (typeof module === 'object') {
    module.exports = { rowelActions };
}
