'use strict';

// Rowel: a page's conditional passkey request offered in the field's dropdown
// (content/passkeys-conditional.js, and the Rowel lines in
// content/passkeys.js), on tests/passkeys-conditional.html. The page makes
// the request, the stub answers `passkeys_has`, and the person's part —
// focusing the field, picking a row — is done with real input, since the
// dropdown takes nothing a script dispatches.
import { test, expect, Page } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';

const ORIGIN = 'https://rowel.test';
const ROOT = path.resolve('rowel');
const PASSKEY_ROW = 'rowel-passkey';

const ENTRY = {
    uuid: 'login-1',
    name: 'Example',
    login: 'alice',
    password: 'S3cret!pass-7Q',
    group: '',
    stringFields: []
};

const REPLIES = {
    banner_get_position: 1,
    get_connected_database: { identifier: 'test' },
    page_get_autosubmit_performed: false,
    page_get_manual_fill: 0,
    password_get_filled: false
};

const SETTINGS = {
    agentMode: false,
    autoCompleteUsernames: true,
    autoFillSingleEntry: false,
    autoSubmit: false,
    colorTheme: 'light',
    credentialSorting: 'sortByGroupAndTitle',
    showGroupNameInAutocomplete: false,
    showLoginFormIcon: false,
    showLoginNotifications: false,
    showNotifications: false,
    showOTPIcon: false,
    sitePreferences: [],
    useCompactMode: false,
    usePasswordGeneratorIcons: false
};

// The fixture with Rowel unlocked, `held` the host's answer to has-passkey,
// and, with `logins`, the page's login detected and offered as upstream
// offers it.
async function open(page: Page, held: boolean, logins = false) {
    await page.route(`${ORIGIN}/**`, (route) => {
        const file = path.join(ROOT, decodeURIComponent(new URL(route.request().url()).pathname));
        return fs.existsSync(file) ? route.fulfill({ path: file }) : route.fulfill({ status: 404 });
    });
    await page.goto(`${ORIGIN}/tests/passkeys-conditional.html`);
    await page.waitForFunction(() => typeof kpxcUserAutocomplete === 'object' && typeof kpxc === 'object');
    await page.evaluate(async ({ replies, settings, entry, held, logins }) => {
        browserStub.reset({ ...replies, passkeys_has: held });
        kpxc.settings = settings;
        kpxc.databaseState = DatabaseState.UNLOCKED;
        if (logins) {
            await kpxc.initCredentialFields();
            kpxc.credentials = [ entry ];
            await kpxc.prepareCredentials();
        }
    }, { replies: REPLIES, settings: SETTINGS, entry: ENTRY, held, logins });
}

// The host's answer to has-passkey held back, for the person to act before
// it: window.answerHeld gives it.
async function holdAnswer(page: Page) {
    await page.evaluate(() => {
        browserStub.replies.passkeys_has = () => new Promise((resolve) => Object.assign(window, { answerHeld: resolve }));
    });
}

const answerHeld = (page: Page, held: boolean) => page.evaluate((held) => (window as any).answerHeld(held), held);

// The page's conditional request; its outcome lands in window.outcome.
async function request(page: Page) {
    await page.evaluate(() => {
        Object.assign(window, { outcome: 'pending', controller: new AbortController() });
        navigator.credentials.get({
            mediation: 'conditional',
            signal: (window as any).controller.signal,
            publicKey: { challenge: new Uint8Array(32), rpId: 'rowel.test' }
        }).then(
            (credential) => Object.assign(window, { outcome: `credential ${credential.id}` }),
            (err) => Object.assign(window, { outcome: err.name })
        );
    });
    await expect.poll(() => page.evaluate(() => browserStub.sentFor('passkeys_has').length)).toBe(1);
}

const outcome = (page: Page) => page.evaluate(() => (window as any).outcome);
const rows = (page: Page) => page.evaluate(() => kpxcUserAutocomplete.input
    ? Array.from(kpxcUserAutocomplete.list.children).map(item => item.getAttribute('uuid'))
    : []);

// A real click on the dropdown's row `uuid`, which sits in a closed shadow
// root, once the dropdown has stopped moving into place.
async function pickRow(page: Page, uuid: string) {
    const centre = () => page.evaluate((uuid) => {
        const item = Array.from(kpxcUserAutocomplete.list.children).find(i => i.getAttribute('uuid') === uuid);
        const rect = item.getBoundingClientRect();
        return `${rect.x + rect.width / 2},${rect.y + rect.height / 2}`;
    }, uuid);
    let last = '';
    await expect.poll(async () => {
        const [ before, now ] = [ last, await centre() ];
        last = now;
        return before === now;
    }, { intervals: [ 100 ] }).toBe(true);
    const [ x, y ] = last.split(',').map(Number);
    await page.mouse.click(x, y);
}

test.describe('Passkeys in the field\'s dropdown', () => {
    test('The page is told conditional mediation is available', async ({ page }) => {
        await open(page, false);
        expect(await page.evaluate(() => PublicKeyCredential.isConditionalMediationAvailable())).toBe(true);
    });

    test('Rowel\'s passkey: a row on the webauthn field, and picking it is the sign-in', async ({ page }) => {
        await open(page, true);
        await request(page);
        expect(await page.evaluate(() => browserStub.sentFor('passkeys_has')[0].args)).toEqual([ 'rowel.test' ]);

        await page.click('#other');
        expect(await rows(page)).toEqual([]);

        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW ]);
        await pickRow(page, PASSKEY_ROW);

        await expect.poll(() => outcome(page)).toBe('credential cm93ZWwtY3JlZA');
        expect(await page.evaluate(() => (window as any).signIns)).toEqual([ 'rowel.test' ]);
        expect(await page.evaluate(() => (window as any).browserGets)).toEqual([]);
        expect(await rows(page)).toEqual([]);
    });

    test('Above the page\'s logins; a login picked instead fills and the request waits on', async ({ page }) => {
        await open(page, true, true);
        await request(page);

        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW, 'login-1' ]);
        await pickRow(page, 'login-1');

        await expect.poll(() => page.inputValue('#password')).toBe(ENTRY.password);
        expect(await outcome(page)).toBe('pending');
        expect(await page.evaluate(() => (window as any).signIns)).toEqual([]);

        // Offered again the next time the field is focused.
        await page.click('#password');
        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW, 'login-1' ]);
    });

    test('An answer that comes after the dropdown is open puts the row in it', async ({ page }) => {
        await open(page, true, true);
        await holdAnswer(page);
        await request(page);

        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ 'login-1' ]);

        await answerHeld(page, true);
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW, 'login-1' ]);
        await pickRow(page, PASSKEY_ROW);
        await expect.poll(() => outcome(page)).toBe('credential cm93ZWwtY3JlZA');
    });

    test('An answer that comes after the field is focused opens the dropdown on it', async ({ page }) => {
        await open(page, true);
        await holdAnswer(page);
        await request(page);

        await page.click('#username');
        expect(await rows(page)).toEqual([]);

        await answerHeld(page, true);
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW ]);
    });

    test('An answer that comes before the content scripts are up is drawn once they are', async ({ page }) => {
        await open(page, true);
        await page.evaluate(({ settings, entry }) => {
            // As at document_start: nothing is known of Rowel yet.
            kpxc.databaseState = DatabaseState.DISCONNECTED;
            Object.assign(browserStub.replies, {
                get_status: { keePassXCAvailable: true, databaseClosed: false },
                is_iframe_allowed: true,
                load_settings: { ...settings, autoRetrieveCredentials: true },
                retrieve_credentials: [ entry ]
            });
        }, { settings: SETTINGS, entry: ENTRY });
        await page.click('#username');
        await request(page);
        expect(await rows(page)).toEqual([]);

        await page.evaluate(() => initContentScript());
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW, 'login-1' ]);
    });

    test('A no that comes after the dropdown is open leaves the logins as they are', async ({ page }) => {
        await open(page, true, true);
        await holdAnswer(page);
        await request(page);
        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ 'login-1' ]);

        await answerHeld(page, false);
        await expect.poll(() => page.evaluate(() => (window as any).browserGets)).toEqual([ 'conditional' ]);
        expect(await rows(page)).toEqual([ 'login-1' ]);
    });

    test('No passkey in Rowel: the browser takes the request and no row is drawn', async ({ page }) => {
        await open(page, false);
        await request(page);

        await expect.poll(() => page.evaluate(() => (window as any).browserGets)).toEqual([ 'conditional' ]);
        await page.click('#username');
        expect(await rows(page)).toEqual([]);
        expect(await outcome(page)).toBe('pending');
    });

    test('The page\'s abort ends the request and takes the row away', async ({ page }) => {
        await open(page, true);
        await request(page);
        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW ]);

        await page.evaluate(() => (window as any).controller.abort());
        await expect.poll(() => outcome(page)).toBe('AbortError');
        await expect.poll(() => rows(page)).toEqual([]);

        await page.click('#password');
        await page.click('#username');
        expect(await rows(page)).toEqual([]);
        expect(await page.evaluate(() => (window as any).browserGets)).toEqual([]);
    });

    test('The page\'s abort takes the row out of an open dropdown and leaves its logins', async ({ page }) => {
        await open(page, true, true);
        await request(page);
        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW, 'login-1' ]);

        await page.evaluate(() => (window as any).controller.abort());
        await expect.poll(() => rows(page)).toEqual([ 'login-1' ]);
    });

    test('A lock hands the request to the browser', async ({ page }) => {
        await open(page, true);
        await request(page);

        await page.evaluate(() => browserStub.deliver({
            action: 'check_database_hash',
            hash: { old: 'abc123', new: '' },
            connected: true
        }));

        await expect.poll(() => page.evaluate(() => (window as any).browserGets)).toEqual([ 'conditional' ]);
        await page.click('#username');
        expect(await rows(page)).toEqual([]);
        expect(await outcome(page)).toBe('pending');
    });

    test('Agent mode draws no row', async ({ page }) => {
        await open(page, true);
        await request(page);
        await page.evaluate(() => {
            kpxc.settings = { ...kpxc.settings, agentMode: true };
        });

        await page.click('#username');
        expect(await rows(page)).toEqual([]);
        expect(await outcome(page)).toBe('pending');
    });

    test('A field the page focused itself opens nothing until the person presses a key in it', async ({ page }) => {
        await open(page, true, true);
        await holdAnswer(page);
        await request(page);
        await page.evaluate(() => document.getElementById('username').focus());
        await answerHeld(page, true);
        await page.evaluate(() => new Promise(resolve => setTimeout(resolve, 100)));
        expect(await rows(page)).toEqual([]);

        await page.keyboard.press('Shift');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW, 'login-1' ]);
    });

    test('A field the person has left is not theirs when the page focuses it again', async ({ page }) => {
        await open(page, true, true);
        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ 'login-1' ]);
        await page.keyboard.press('Escape');

        await page.evaluate(() => {
            document.getElementById('other').focus();
            document.getElementById('username').focus();
        });
        await holdAnswer(page);
        await request(page);
        await answerHeld(page, true);
        await page.evaluate(() => new Promise(resolve => setTimeout(resolve, 100)));
        expect(await rows(page)).toEqual([]);

        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW, 'login-1' ]);
    });

    test('The page cannot keep a field the person has left as theirs by stopping its events', async ({ page }) => {
        await open(page, true, true);
        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ 'login-1' ]);
        await page.keyboard.press('Escape');

        await page.evaluate(() => {
            for (const type of [ 'focusout', 'keydown', 'keyup', 'click' ]) {
                window.addEventListener(type, ev => ev.stopImmediatePropagation(), true);
            }
            document.getElementById('other').focus();
            document.getElementById('username').focus();
        });
        await holdAnswer(page);
        await request(page);
        await answerHeld(page, true);
        await page.evaluate(() => new Promise(resolve => setTimeout(resolve, 100)));
        expect(await rows(page)).toEqual([]);

        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW, 'login-1' ]);
    });

    test('A key that went down in another field is not a key in the one the page moved focus to', async ({ page }) => {
        await open(page, true, true);
        await request(page);
        await page.click('#other');
        await page.evaluate(() => {
            document.getElementById('other').addEventListener('keydown', () => document.getElementById('username').focus());
        });

        await page.keyboard.press('Shift');
        expect(await page.evaluate(() => document.activeElement.id)).toBe('username');
        await page.evaluate(() => new Promise(resolve => setTimeout(resolve, 100)));
        expect(await rows(page)).toEqual([]);

        await page.keyboard.press('Shift');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW, 'login-1' ]);
    });

    test('A key whose field the page took focus from and gave it back is not a key in it', async ({ page }) => {
        await open(page, true, true);
        await request(page);
        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW, 'login-1' ]);
        await page.evaluate(() => {
            const field = document.getElementById('username');
            field.addEventListener('keydown', () => {
                document.getElementById('other').focus();
                field.focus();
            });
        });

        await page.keyboard.press('Escape');
        await page.evaluate(() => new Promise(resolve => setTimeout(resolve, 100)));
        expect(await rows(page)).toEqual([]);
    });

    test('A key that closes the dropdown does not open it again', async ({ page }) => {
        await open(page, true);
        await request(page);
        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW ]);

        await page.keyboard.press('Escape');
        expect(await rows(page)).toEqual([]);
        await page.keyboard.press('a');
        expect(await rows(page)).toEqual([]);
    });

    test('A saved login leaves the field\'s autocomplete, its webauthn token included, until the person presses in it', async ({ page }) => {
        await open(page, false, true);
        expect(await page.getAttribute('#username', 'autocomplete')).toBe('username webauthn');

        await page.click('#username');
        expect(await page.getAttribute('#username', 'autocomplete')).toBe('off');
    });

    test('ArrowDown, which opens the dropdown, turns the field\'s autocomplete off', async ({ page }) => {
        await open(page, false, true);
        await page.evaluate(() => document.getElementById('username').focus());

        await page.keyboard.press('ArrowDown');
        await expect.poll(() => rows(page)).toEqual([ 'login-1' ]);
        expect(await page.getAttribute('#username', 'autocomplete')).toBe('off');
    });

    test('The passkey row\'s dropdown turns the field\'s autocomplete off as it opens', async ({ page }) => {
        await open(page, true);
        await request(page);

        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW ]);
        expect(await page.getAttribute('#username', 'autocomplete')).toBe('off');
    });

    test('A script\'s focus or click is not the person\'s: nothing is picked for them', async ({ page }) => {
        await open(page, true);
        await request(page);
        await page.evaluate(() => {
            const field = document.getElementById('username');
            field.dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
            field.dispatchEvent(new MouseEvent('click', { bubbles: true }));
        });
        expect(await rows(page)).toEqual([]);

        await page.click('#username');
        await expect.poll(() => rows(page)).toEqual([ PASSKEY_ROW ]);
        await page.evaluate((uuid) => {
            const item = Array.from(kpxcUserAutocomplete.list.children).find(i => i.getAttribute('uuid') === uuid);
            item.dispatchEvent(new MouseEvent('click', { bubbles: true }));
        }, PASSKEY_ROW);
        expect(await outcome(page)).toBe('pending');
        expect(await page.evaluate(() => (window as any).signIns)).toEqual([]);
    });
});
