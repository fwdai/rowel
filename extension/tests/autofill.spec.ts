'use strict';

// Rowel: the card and address fill (content/autofill.js) on the checkout
// forms in tests/autofill.html. The stub answers `autofill_request` as the
// background passes on Rowel's reply; the person's part — focusing a field,
// picking the row — is done with real input, since the dropdown takes
// nothing a script dispatches.
import { test, expect, Page } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';

const ORIGIN = 'https://rowel.test';
const ROOT = path.resolve('rowel');

const CARD = {
    cardholder: 'Ada Lovelace',
    number: '4242424242424242',
    expMonth: '04',
    expYear: '2027',
    code: '123'
};

const ADDRESS = {
    given_name: 'Ada',
    family_name: 'Lovelace',
    street: '12 St James\'s Square',
    street2: 'Flat 2',
    city: 'London',
    postal_code: 'SW1Y 4JH',
    country: 'GB',
    phone: '+44 20 7946 0000',
    email: 'ada@example.com'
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

type Options = {
    origin?: string;
    state?: 'UNLOCKED' | 'LOCKED' | 'DISCONNECTED';
    agentMode?: boolean;
    reply?: object;
};

// The fixture at `origin`, Rowel in `state`, its reply to a fill `reply`.
async function open(page: Page, { origin = ORIGIN, state = 'UNLOCKED', agentMode = false, reply = {} }: Options = {}) {
    await page.route(`${origin}/**`, (route) => {
        const file = path.join(ROOT, decodeURIComponent(new URL(route.request().url()).pathname));
        return fs.existsSync(file) ? route.fulfill({ path: file }) : route.fulfill({ status: 404 });
    });
    await page.goto(`${origin}/tests/autofill.html`);
    await page.waitForFunction(() => typeof rowelAutofill === 'object' && typeof kpxc === 'object');
    await page.evaluate(({ replies, settings, state, agentMode, reply }) => {
        browserStub.reset({ ...replies, autofill_request: reply });
        kpxc.settings = { ...settings, agentMode };
        kpxc.databaseState = DatabaseState[state];
    }, { replies: REPLIES, settings: SETTINGS, state, agentMode, reply });
}

const rows = (page: Page) => page.evaluate(() => rowelAutofill.menu.input
    ? Array.from(rowelAutofill.menu.list.children).map(item => item.getAttribute('uuid'))
    : []);

const asked = (page: Page) => page.evaluate(() => browserStub.sentFor('autofill_request').map(m => m.args));

// A real click on the dropdown's row `uuid`, which sits in a closed shadow
// root, once the dropdown has stopped moving into place.
async function pickRow(page: Page, uuid: string) {
    const centre = () => page.evaluate((uuid) => {
        const item = Array.from(rowelAutofill.menu.list.children).find(i => i.getAttribute('uuid') === uuid);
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

test.describe('Cards and addresses from Rowel', () => {
    test('A checkout marked by its tokens: one row, and the form filled from the reply', async ({ page }) => {
        await open(page, { reply: { values: CARD } });

        await page.click('#t-number');
        await expect.poll(() => rows(page)).toEqual([ 'rowel-card' ]);
        expect(await page.evaluate(() => rowelAutofill.menu.list.textContent))
            .toContain('rowelAutofillCard');
        await pickRow(page, 'rowel-card');

        await expect.poll(() => page.inputValue('#t-number')).toBe(CARD.number);
        expect(await asked(page)).toEqual([ [ 'card', [ 'cc-name', 'cc-number', 'cc-exp', 'cc-csc' ] ] ]);
        expect(await page.inputValue('#t-name')).toBe('Ada Lovelace');
        expect(await page.inputValue('#t-exp')).toBe('04/27');
        expect(await page.inputValue('#t-csc')).toBe('123');
        expect(await rows(page)).toEqual([]);
        // The other forms are not this one's.
        expect(await page.inputValue('#n-number')).toBe('');
    });

    test('Enter on the row picks it, as a click does', async ({ page }) => {
        await open(page, { reply: { values: CARD } });
        await page.click('#t-csc');
        await expect.poll(() => rows(page)).toEqual([ 'rowel-card' ]);
        await page.keyboard.press('ArrowDown');
        await page.keyboard.press('Enter');
        await expect.poll(() => page.inputValue('#t-csc')).toBe('123');
        expect(await asked(page)).toHaveLength(1);
    });

    test('A checkout without tokens: the number, expiry and code told by name, and nothing else', async ({ page }) => {
        await open(page, { reply: { values: CARD } });

        await page.click('#n-promo');
        await page.click('#n-holder');
        expect(await rows(page)).toEqual([]);

        await page.click('#n-number');
        await expect.poll(() => rows(page)).toEqual([ 'rowel-card' ]);
        await pickRow(page, 'rowel-card');

        await expect.poll(() => page.inputValue('#n-number')).toBe(CARD.number);
        expect(await asked(page)).toEqual([ [ 'card', [ 'cc-number', 'cc-exp', 'cc-csc' ] ] ]);
        expect(await page.inputValue('#n-exp')).toBe('04/2027');
        expect(await page.inputValue('#n-csc')).toBe('123');
        expect(await page.inputValue('#n-holder')).toBe('');
        expect(await page.inputValue('#n-promo')).toBe('');
    });

    test('Expiry in two selects is set by their options', async ({ page }) => {
        await open(page, { reply: { values: CARD } });
        await page.click('#s-number');
        await expect.poll(() => rows(page)).toEqual([ 'rowel-card' ]);
        await pickRow(page, 'rowel-card');

        await expect.poll(() => page.inputValue('#s-number')).toBe(CARD.number);
        expect(await asked(page)).toEqual([ [ 'card', [ 'cc-number', 'cc-exp-month', 'cc-exp-year', 'cc-csc' ] ] ]);
        expect(await page.inputValue('#s-month')).toBe('4');
        expect(await page.inputValue('#s-year')).toBe('27');
        expect(await page.inputValue('#s-csc')).toBe('123');
    });

    test('An address: the name and street lines joined, the country picked, a hidden field neither asked for nor filled', async ({ page }) => {
        await open(page, { reply: { values: ADDRESS } });
        await page.click('#a-city');
        await expect.poll(() => rows(page)).toEqual([ 'rowel-address' ]);
        await pickRow(page, 'rowel-address');

        await expect.poll(() => page.inputValue('#a-name')).toBe('Ada Lovelace');
        expect(await asked(page)).toEqual([
            [ 'address', [ 'name', 'street-address', 'address-level2', 'postal-code', 'country', 'tel' ] ]
        ]);
        expect(await page.inputValue('#a-street')).toBe('12 St James\'s Square\nFlat 2');
        expect(await page.inputValue('#a-city')).toBe('London');
        expect(await page.inputValue('#a-postal')).toBe('SW1Y 4JH');
        expect(await page.inputValue('#a-country')).toBe('GB');
        expect(await page.inputValue('#a-tel')).toBe('+44 20 7946 0000');
        expect(await page.inputValue('#a-email')).toBe('');
    });

    test('Nothing is filled when Rowel releases nothing', async ({ page }) => {
        await open(page, { reply: { errorCode: 6 } });
        await page.click('#t-number');
        await expect.poll(() => rows(page)).toEqual([ 'rowel-card' ]);
        await pickRow(page, 'rowel-card');

        await expect.poll(() => asked(page)).toHaveLength(1);
        for (const field of [ '#t-name', '#t-number', '#t-exp', '#t-csc' ]) {
            expect(await page.inputValue(field)).toBe('');
        }
    });

    test('Locked: the row offers to unlock Rowel and asks for no card', async ({ page }) => {
        await open(page, { state: 'LOCKED', reply: { values: CARD } });
        await page.click('#t-number');
        await expect.poll(() => rows(page)).toEqual([ 'rowel-unlock' ]);
        await pickRow(page, 'rowel-unlock');

        await expect.poll(() => page.evaluate(() => browserStub.sentFor('get_database_hash').map(m => m.args)))
            .toEqual([ [ false, true ] ]);
        expect(await asked(page)).toEqual([]);
        expect(await page.inputValue('#t-number')).toBe('');
    });

    test('No row in agent mode, or while Rowel is not connected', async ({ page }) => {
        await open(page, { agentMode: true, reply: { values: CARD } });
        await page.click('#t-number');
        await page.click('#a-name');
        expect(await rows(page)).toEqual([]);

        await page.evaluate(() => {
            kpxc.settings = { ...kpxc.settings, agentMode: false };
            kpxc.databaseState = DatabaseState.DISCONNECTED;
        });
        await page.click('#t-csc');
        await page.click('#a-postal');
        expect(await rows(page)).toEqual([]);
        expect(await asked(page)).toEqual([]);
    });

    test('No row on a plain-http page', async ({ page }) => {
        await open(page, { origin: 'http://rowel.test', reply: { values: CARD } });
        await page.click('#t-number');
        await page.click('#a-name');
        expect(await rows(page)).toEqual([]);
        expect(await asked(page)).toEqual([]);
    });

    test('A script\'s focus or click is not the person\'s: no row, and nothing picked for them', async ({ page }) => {
        await open(page, { reply: { values: CARD } });
        await page.evaluate(() => {
            const field = document.getElementById('t-number');
            field.dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
            field.dispatchEvent(new MouseEvent('click', { bubbles: true }));
        });
        expect(await rows(page)).toEqual([]);

        await page.click('#t-number');
        await expect.poll(() => rows(page)).toEqual([ 'rowel-card' ]);
        await page.evaluate(() => {
            const item = rowelAutofill.menu.list.children[0];
            item.dispatchEvent(new MouseEvent('click', { bubbles: true }));
        });
        expect(await asked(page)).toEqual([]);
        expect(await page.inputValue('#t-number')).toBe('');
    });
});
