'use strict';

/**
 * Rowel: a page's conditional passkey request (`mediation: 'conditional'`,
 * for a field marked `autocomplete="… webauthn"`) offered in that field's
 * dropdown, the one upstream draws for logins (content/autocomplete.js).
 *
 * The page script (content/passkeys.js) hands the request here as
 * `rowel-passkeys-conditional` ({ id, rpId }) and waits for
 * `rowel-passkeys-conditional-response` ({ id, picked }). When Rowel holds a
 * passkey for the rpId (`passkeys_has`, background/rowel-actions.js),
 * focusing a webauthn field shows a passkey row above the page's logins;
 * picking it answers `picked: true`, and the page goes on to upstream's
 * passkey sign-in, Rowel's dialog included. Otherwise — Rowel locked, not
 * connected, without a passkey for the site, in agent mode — `picked: false`
 * gives the request to the browser, as upstream does. A login picked instead
 * fills as ever and leaves the request waiting. The page's abort
 * ({ id, abort: true }) ends it, and a lock hands it to the browser.
 *
 * Loaded at document_start after passkeys-utils.js, so it hears a request a
 * page makes before the other content scripts are in; it reaches the
 * dropdown (content/credential-autocomplete.js) once they are.
 */
(() => {
    const ROW = 'rowel-passkey';
    const WEBAUTHN = /(^|\s)webauthn(\s|$)/i;

    // The request Rowel took: { id, rpId, held }, `held` once the host has
    // said it holds a passkey for it.
    let request = null;
    let installed = false;

    // Upstream's dropdown turns `autocomplete` off on the fields it takes
    // (Autocomplete.create), and the token goes with it: those are kept.
    const webauthnFields = new WeakSet();
    new MutationObserver((records) => {
        for (const record of records) {
            if (WEBAUTHN.test(record.oldValue ?? '')) {
                webauthnFields.add(record.target);
            }
        }
    }).observe(document, { subtree: true, attributeFilter: [ 'autocomplete' ], attributeOldValue: true });

    const isWebauthn = function(field) {
        return field?.nodeName === 'INPUT'
            && (webauthnFields.has(field) || WEBAUTHN.test(field.getAttribute('autocomplete') ?? ''));
    };

    // As upstream's passkey requests (isAllowedByPolicy): a frame of the
    // top page's own origin.
    const sameOriginWithTop = function() {
        try {
            return window.origin === window.top.origin;
        } catch (_err) {
            return false;
        }
    };

    const dropdown = function() {
        return typeof kpxcUserAutocomplete === 'object' ? kpxcUserAutocomplete : undefined;
    };

    const answer = function(id, picked) {
        const detail = { id, picked };
        document.dispatchEvent(new CustomEvent('rowel-passkeys-conditional-response', {
            detail: typeof cloneInto === 'function' ? cloneInto(detail, document.defaultView) : detail
        }));
    };

    const end = function() {
        request = null;
        const menu = dropdown();
        if (menu?.list?.querySelector(`[uuid="${ROW}"]`)) {
            menu.closeList();
        }
    };

    const pick = function() {
        if (!request?.held) {
            return;
        }

        const { id } = request;
        end();
        answer(id, true);
    };

    // What the row is made of: a login element as kpxc.prepareCredentials
    // makes one, with the site's domain where a login has its username.
    const passkeyRow = function() {
        return {
            title: tr('rowelPasskeyRow'),
            label: tr('rowelPasskeyRow'),
            value: request.rpId || window.location.hostname,
            uuid: ROW
        };
    };

    const offered = function(field) {
        return Boolean(request?.held) && isWebauthn(field)
            && typeof kpxc === 'object' && kpxc.databaseState === DatabaseState.UNLOCKED
            && !(typeof kpxcAgentMode === 'object' && kpxcAgentMode.isOn());
    };

    // Once, on the first offer: the dropdown puts the row first for a
    // webauthn field and leaves it out for any other, and picking it is the
    // passkey, never a fill.
    const install = function(menu) {
        if (installed) {
            return;
        }

        installed = true;
        const upstream = Object.getPrototypeOf(menu);
        menu.updateList = async function() {
            this.elements = this.elements.filter(e => e.uuid !== ROW);
            if (offered(this.input)) {
                this.elements.unshift(passkeyRow());
            }

            await upstream.updateList.call(this);
            const row = this.list.querySelector(`[uuid="${ROW}"]`);
            if (row) {
                this.list.prepend(row);
            }
            if (!this.list.hasChildNodes()) {
                this.closeList();
            }
        };
        menu.fillPassword = async function(value, index, uuid) {
            if (uuid !== ROW) {
                return upstream.fillPassword.call(this, value, index, uuid);
            }
            pick();
        };
    };

    const offer = function(ev) {
        const field = ev.target;
        const menu = dropdown();
        if (!ev.isTrusted || !menu || !offered(field) || menu.input === field) {
            return;
        }

        install(menu);
        menu.create(field, false, menu.autoSubmit, menu.useCompactMode, menu.showGroup, menu.afterFillSort);
        menu.elements = [ passkeyRow(), ...menu.elements.filter(e => e.uuid !== ROW) ];
        menu.showList(field);
    };

    document.addEventListener('focusin', offer, true);
    document.addEventListener('click', offer, true);

    document.addEventListener('rowel-passkeys-conditional', async (ev) => {
        const id = ev.detail?.id;
        if (typeof id !== 'string') {
            return;
        }

        if (ev.detail.abort) {
            if (request?.id === id) {
                end();
            }
            return;
        }

        // A newer request takes the row; the one it replaces is left waiting.
        end();
        const rpId = typeof ev.detail.rpId === 'string' ? ev.detail.rpId : undefined;
        request = { id, rpId, held: false };
        const held = window.isSecureContext && sameOriginWithTop()
            && await chrome.runtime.sendMessage({ action: 'passkeys_has', args: [ rpId ] }).catch(() => false);
        if (request?.id !== id) {
            return;
        }

        if (held !== true) {
            request = null;
            answer(id, false);
            return;
        }

        request.held = true;
    });

    // Rowel locked or gone (keepass.updateDatabaseHashToContent): the browser
    // takes the request.
    chrome.runtime.onMessage.addListener((message) => {
        if (message?.action === 'check_database_hash' && !message.hash?.new && request?.held) {
            const { id } = request;
            end();
            answer(id, false);
        }
    });
})();
