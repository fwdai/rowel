'use strict';

/**
 * Rowel: a page's conditional passkey request (`mediation: 'conditional'`,
 * for a field marked `autocomplete="… webauthn"`) offered in that field's
 * dropdown, the one upstream draws for logins (content/autocomplete.js).
 *
 * The page script (content/passkeys.js) hands the request here as
 * `rowel-passkeys-conditional` ({ id, rpId }) and waits for
 * `rowel-passkeys-conditional-response` ({ id, picked }). When Rowel holds a
 * passkey for the rpId (`passkeys_has`, background/rowel-actions.js), a
 * webauthn field the person clicks or presses a key in shows a passkey row
 * above the page's logins; picking it answers `picked: true`, and the page
 * goes on to upstream's passkey sign-in, Rowel's dialog included. Otherwise — Rowel locked, not
 * connected, without a passkey for the site, in agent mode — `picked: false`
 * gives the request to the browser, as upstream does. A login picked instead
 * fills as ever and leaves the request waiting. The page's abort
 * ({ id, abort: true }) ends it, and a lock hands it to the browser.
 *
 * The row is drawn from the request, the field that has focus and the
 * other content scripts' state, by `sync` alone, which runs whenever one of
 * them changes: the host's answer, the request's end, the person's click
 * or key, the content scripts coming up. So it does not matter which came
 * first, and a dropdown already open gains or loses the row in place.
 *
 * Focus alone opens nothing. A page can put focus in a field itself, with a
 * focusin as trusted as the person's, and an open dropdown is one it can
 * tell from none, and measure: it would learn, unasked, that Rowel holds a
 * passkey for it and how many logins.
 *
 * Loaded at document_start after passkeys-utils.js, so it hears a request a
 * page makes before the other content scripts are in. It reaches the
 * dropdown (content/credential-autocomplete.js) once they are, which
 * upstream's initContentScript says with `rowel-content-ready`, a Rowel
 * line in content/rowel.js.
 */
(() => {
    const ROW = 'rowel-passkey';
    const WEBAUTHN = /(^|\s)webauthn(\s|$)/i;

    // The request Rowel took: { id, rpId, held }, `held` once the host has
    // said it holds a passkey for it.
    let request = null;
    let installed = false;

    // What the person last clicked or pressed a key in, while focus stays
    // there, and what the key now down went down in.
    let attended;
    let pressed;

    // Upstream's dropdown turns `autocomplete` off on the fields it takes
    // (Autocomplete.create), and the token goes with it: those are kept,
    // as the token is seen here or as it is taken away.
    const webauthnFields = new WeakSet();
    new MutationObserver((records) => {
        for (const record of records) {
            if (WEBAUTHN.test(record.oldValue ?? '')) {
                webauthnFields.add(record.target);
            }
        }
    }).observe(document, { subtree: true, attributeFilter: [ 'autocomplete' ], attributeOldValue: true });

    const isWebauthn = function(field) {
        if (field?.nodeName !== 'INPUT') {
            return false;
        }
        if (WEBAUTHN.test(field.getAttribute('autocomplete') ?? '')) {
            webauthnFields.add(field);
        }
        return webauthnFields.has(field);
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

    const offered = function(field) {
        return Boolean(request?.held) && isWebauthn(field)
            && typeof kpxc === 'object' && kpxc.databaseState === DatabaseState.UNLOCKED
            && !(typeof kpxcAgentMode === 'object' && kpxcAgentMode.isOn());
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

    const drawnRow = function(menu) {
        return menu.list?.querySelector(`[uuid="${ROW}"]`);
    };

    // The dropdown's rows for `field`: the passkey first where it is
    // offered, and nowhere else.
    const place = function(menu, field) {
        menu.elements = menu.elements.filter(e => e.uuid !== ROW);
        if (offered(field)) {
            menu.elements.unshift(passkeyRow());
        }
    };

    // Once, on the first passkey held: every draw of the dropdown places the
    // row, and picking it is the passkey, never a fill.
    const install = function(menu) {
        if (installed) {
            return;
        }

        installed = true;
        const upstream = Object.getPrototypeOf(menu);
        menu.updateList = async function() {
            place(this, this.input);
            await upstream.updateList.call(this);
            const row = drawnRow(this);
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

    // The dropdown brought in line with the request. It opens with the row
    // on the webauthn field that has focus once the person is in it, and one
    // already open is drawn again when the row it shows is not the row it
    // should.
    const sync = function() {
        const menu = dropdown();
        if (!menu) {
            return;
        }
        if (request?.held) {
            install(menu);
        }

        const field = document.activeElement;
        if (field === attended && offered(field) && menu.input !== field) {
            menu.create(field, false, menu.autoSubmit, menu.useCompactMode, menu.showGroup, menu.afterFillSort);
            // The press that brought the person here came before `create`
            // was listening for one.
            field.setAttribute('autocomplete', 'off');
            place(menu, field);
            menu.showList(field);
        } else if (menu.input && Boolean(drawnRow(menu)) !== offered(menu.input)) {
            menu.updateList();
        }
    };

    const end = function() {
        request = null;
        sync();
    };

    const pick = function() {
        if (!request?.held) {
            return;
        }

        const { id } = request;
        end();
        answer(id, true);
    };

    // A click opens the dropdown each time, as upstream's does. A key opens
    // it once, as the person's first in the field, so a dropdown they closed
    // stays closed while they type on. On the key's release: upstream's own
    // keydown has by then had the ArrowDown that opens the dropdown itself.
    // A key is in the field when it went down there too: the page can move
    // focus between the two.
    const person = function(ev) {
        if (!ev.isTrusted || (ev.type === 'keyup' && ev.target !== pressed)) {
            return;
        }

        const arrived = attended !== ev.target;
        attended = ev.target;
        if (arrived || ev.type === 'click') {
            sync();
        }
    };

    // On the window, capturing, and from document_start: first on every
    // event's path, ahead of any listener of the page's that could stop it.
    window.addEventListener('click', person, true);
    window.addEventListener('keyup', person, true);
    window.addEventListener('keydown', (ev) => {
        pressed = ev.isTrusted ? ev.target : undefined;
    }, true);

    // Focus that leaves the field takes the person with it, and the key
    // they have down there: the page can bring focus back, not them.
    window.addEventListener('focusout', (ev) => {
        if (ev.target === attended) {
            attended = undefined;
        }
        if (ev.target === pressed) {
            pressed = undefined;
        }
    }, true);

    // The other content scripts are in, with the database state and the
    // page's logins: a passkey the host answered for before then, on a field
    // the person is already in, is drawn now.
    document.addEventListener('rowel-content-ready', () => sync());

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
        sync();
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
