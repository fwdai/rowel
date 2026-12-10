'use strict';

/**
 * Rowel: a payment card or an address filled from Rowel, each fill chosen in
 * Rowel's own window.
 *
 * A field is a card's or an address's by its autocomplete token (cc-name,
 * cc-number, cc-exp, cc-exp-month, cc-exp-year, cc-csc; given-name,
 * family-name, name, organization, street-address, address-line1,
 * address-line2, address-level2, address-level1, postal-code, country,
 * country-name, tel, email), and a card's number, expiry and security code
 * also by a conservative match on the field's name or id, since many
 * checkouts leave the token out. Focusing one, by a person's own focus or
 * click, shows upstream's dropdown (content/autocomplete.js) with one row,
 * "Fill a card from Rowel…" or "Fill an address from Rowel…". Nothing is
 * asked to draw it, so a page learns nothing of what Rowel holds.
 *
 * Picking the row (a trusted click, or Enter on it) sends the kind and the
 * tokens of its form's visible fields of that kind to the background
 * (`autofill_request`, background/rowel-actions.js), which asks Rowel
 * (`request-autofill`). Rowel asks the person in its own window, and its
 * reply is the values of the item they chose for those fields, which are
 * filled with the events a login fill fires (kpxcFill.setValueWithChange)
 * and then let go. A no, no answer or anything else fills nothing. With
 * Rowel locked the row offers to unlock it, as the login field's icon does.
 *
 * Not drawn on a page that is not https (this machine's own aside), in agent
 * mode, while Rowel is not connected, in a frame the login fill would not
 * fill (isIframeAllowed), on a field upstream's login dropdown already took,
 * or while an ask is out.
 */
const rowelAutofill = (() => {
    const CARD = [ 'cc-name', 'cc-number', 'cc-exp', 'cc-exp-month', 'cc-exp-year', 'cc-csc' ];
    const ADDRESS = [
        'given-name', 'family-name', 'name', 'organization', 'street-address', 'address-line1',
        'address-line2', 'address-level2', 'address-level1', 'postal-code', 'country', 'country-name',
        'tel', 'email'
    ];
    // Read off a field's name or id split into words; month and year before
    // the expiry they also match.
    const BY_NAME = [
        [ 'cc-exp-month', /\b(?:cc|card|exp|expiry|expiration)(?: ?exp)? ?(?:month|mm)\b/ ],
        [ 'cc-exp-year', /\b(?:cc|card|exp|expiry|expiration)(?: ?exp)? ?(?:year|yy|yyyy)\b/ ],
        [ 'cc-number', /\b(?:cc|card) ?(?:number|num|no)\b/ ],
        [ 'cc-exp', /\b(?:cc|card) ?(?:exp|expiry|expiration)\b|\bexp(?:iry|iration)? ?date\b|^(?:exp|expiry|expiration)$/ ],
        [ 'cc-csc', /\b(?:cvc|cvc2|cvv|cvv2|csc|cvn)\b|\bsecurity ?code\b|\bcard ?code\b/ ]
    ];
    const TEXT_TYPES = [ '', 'text', 'tel', 'number', 'password' ];

    // What each field was recognised as, kept: the dropdown turns the token
    // off on the fields it takes (Autocomplete.create).
    const recognised = new WeakMap();
    let asking = false;
    let filling = false;

    const words = (text) => (text ?? '')
        .replace(/([a-z])([A-Z])/g, '$1 $2')
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter(Boolean)
        .join(' ');

    const byName = function(field) {
        const type = (field.getAttribute('type') ?? '').toLowerCase();
        if (field.nodeName === 'INPUT' ? !TEXT_TYPES.includes(type) : field.nodeName !== 'SELECT') {
            return undefined;
        }

        for (const text of [ words(field.name), words(field.id) ]) {
            const match = text && BY_NAME.find(([ token, pattern ]) =>
                pattern.test(text) && (field.nodeName === 'INPUT' || token.startsWith('cc-exp')));
            if (match) {
                return match[0];
            }
        }
        return undefined;
    };

    // { kind, token, group } for a card's or an address's field, `group`
    // being its section and shipping or billing, as the standard reads the
    // attribute; undefined for any other field.
    const read = function(field) {
        if (recognised.has(field)) {
            return recognised.get(field);
        }
        if (![ 'INPUT', 'SELECT', 'TEXTAREA' ].includes(field?.nodeName)) {
            return undefined;
        }

        const parts = (field.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/)
            .filter(part => part && part !== 'webauthn');
        const named = parts.pop() ?? '';
        const group = parts.filter(part => part.startsWith('section-') || part === 'shipping' || part === 'billing')
            .join(' ');
        let found;
        if (CARD.includes(named)) {
            found = { kind: 'card', token: named, group };
        } else if (ADDRESS.includes(named)) {
            found = { kind: 'address', token: named, group };
        } else if ([ '', 'on', 'off' ].includes(named)) {
            const token = byName(field);
            found = token ? { kind: 'card', token, group: '' } : undefined;
        }

        if (found) {
            recognised.set(field, found);
        }
        return found;
    };

    // A page a card may be sent to, as Rowel holds it: https, or plain http
    // on this machine.
    const securePage = function() {
        const host = window.location.hostname;
        return window.location.protocol === 'https:'
            || (window.location.protocol === 'http:'
                && (host === 'localhost' || host === '[::1]' || /^127(\.\d{1,3}){3}$/.test(host)));
    };

    // The fields of `field`'s form, or of its page when it is in none, of
    // the same kind and group and in sight: what the request names and the
    // reply fills. A field hidden from the person is neither.
    const fieldsOf = function(field, found) {
        const root = field.form ?? field.getRootNode();
        return Array.from(root.querySelectorAll('input, select, textarea')).filter((f) => {
            const other = read(f);
            return other?.kind === found.kind && other.group === found.group
                && !f.disabled && !f.readOnly && kpxcFields.isVisible(f);
        });
    };

    const join = (parts, separator) => parts.filter(Boolean).join(separator);

    // A combined expiry as the field asks for it: MM/YYYY where it says so,
    // MMYY in four characters, MM/YY otherwise.
    const expiry = function(field, month, year) {
        const hint = `${field.getAttribute('placeholder') ?? ''} ${field.getAttribute('aria-label') ?? ''}`;
        if (/yyyy|aaaa|jjjj/i.test(hint)) {
            return `${month}/${year}`;
        }
        return field.maxLength === 4 ? `${month}${year.slice(-2)}` : `${month}/${year.slice(-2)}`;
    };

    const valueFor = function(field, token, v) {
        switch (token) {
        case 'cc-name': return v.cardholder;
        case 'cc-number': return v.number;
        case 'cc-exp': return v.expMonth && v.expYear ? expiry(field, v.expMonth, v.expYear) : undefined;
        case 'cc-exp-month': return v.expMonth;
        case 'cc-exp-year': return field.maxLength === 2 ? v.expYear?.slice(-2) : v.expYear;
        case 'cc-csc': return v.code;
        case 'given-name': return v.given_name;
        case 'family-name': return v.family_name;
        case 'name': return join([ v.given_name, v.family_name ], ' ');
        case 'organization': return v.company;
        case 'street-address': return join([ v.street, v.street2 ], field.nodeName === 'TEXTAREA' ? '\n' : ', ');
        case 'address-line1': return v.street;
        case 'address-line2': return v.street2;
        case 'address-level2': return v.city;
        case 'address-level1': return v.region;
        case 'postal-code': return v.postal_code;
        case 'country':
        case 'country-name': return v.country;
        case 'tel': return v.phone;
        case 'email': return v.email;
        default: return undefined;
        }
    };

    // The option of a select that says `value`: by its value or its text,
    // as a number where both are one (04 is 4), a four-digit year also as
    // its last two.
    const optionFor = function(select, value) {
        const wanted = [ value.toLowerCase() ];
        if (/^\d{4}$/.test(value)) {
            wanted.push(value.slice(-2));
        }
        const same = (text, want) => text === want || (/^\d+$/.test(text) && /^\d+$/.test(want) && Number(text) === Number(want));
        return Array.from(select.options).find(option =>
            [ option.value, option.textContent ].some(text =>
                wanted.some(want => same(text.trim().toLowerCase(), want))));
    };

    const put = async function(field, value) {
        if (field.nodeName === 'SELECT') {
            const option = optionFor(field, value);
            if (option) {
                await kpxcFill.setValueWithChange(field, option.value);
            }
            return;
        }
        await kpxcFill.setValueWithChange(field, value);
    };

    const fill = async function(fields, values) {
        filling = true;
        try {
            for (const field of fields) {
                const value = valueFor(field, read(field).token, values);
                if (value) {
                    await put(field, value);
                }
            }
        } finally {
            filling = false;
        }
    };

    const pick = async function(field) {
        const found = read(field);
        if (!found || asking) {
            return;
        }
        if (kpxc.databaseState !== DatabaseState.UNLOCKED) {
            await sendMessage('get_database_hash', [ false, true ]);
            return;
        }

        const fields = fieldsOf(field, found);
        const tokens = [ ...new Set(fields.map(f => read(f).token)) ];
        if (tokens.length === 0) {
            return;
        }

        asking = true;
        let reply;
        try {
            reply = await sendMessage('autofill_request', [ found.kind, tokens ]);
        } finally {
            asking = false;
        }
        if (reply?.values) {
            await fill(fields, reply.values);
        } else if (reply?.retryAfterMs) {
            kpxcUI.createNotification('warning', tr('rowelAutofillBusy'));
        } else if (reply?.errorCode === 12) {
            kpxcUI.createNotification('error', tr('rowelAutofillUnsupported'));
        }
    };

    class FillMenu extends Autocomplete {
        async click(e) {
            if (!e.isTrusted || !this.autocompleteList.includes(e.target)) {
                return;
            }
            e.stopPropagation();
            await this.showList(e.target);
        }

        async itemClick(e, input) {
            if (!e.isTrusted) {
                return;
            }
            e.stopPropagation();
            this.closeList();
            await pick(input);
        }

        async itemEnter() {
            const input = this.input;
            this.closeList();
            pick(input);
        }

        // The one row, with none of the login list's lookups.
        async updateList() {
            this.list.replaceChildren();
            for (const element of this.elements) {
                const item = this.generateItem(element);
                item.addEventListener('click', e => this.itemClick(e, this.input));
                item.addEventListener('mousemove', e => this.mouseMove(e));
                item.addEventListener('mousedown', e => e.stopPropagation());
                item.addEventListener('mouseup', e => e.stopPropagation());
                this.list.append(item);
            }
            this.selectItem();
        }
    }

    const menu = new FillMenu();

    const rowFor = function(kind) {
        const unlocked = kpxc.databaseState === DatabaseState.UNLOCKED;
        const key = {
            card: unlocked ? 'rowelAutofillCard' : 'rowelAutofillUnlockCard',
            address: unlocked ? 'rowelAutofillAddress' : 'rowelAutofillUnlockAddress'
        }[kind];
        return {
            title: tr(key),
            label: tr(key),
            value: window.location.hostname,
            group: '',
            uuid: unlocked ? `rowel-${kind}` : 'rowel-unlock'
        };
    };

    const offered = function(field) {
        return Boolean(read(field)) && !asking && !filling && securePage()
            && typeof kpxc === 'object' && kpxc.databaseState !== DatabaseState.DISCONNECTED
            && !kpxcAgentMode.isOn()
            && !kpxcUserAutocomplete.autocompleteList.includes(field);
    };

    const offer = async function(ev) {
        const field = ev.target;
        if (!ev.isTrusted || menu.input === field || !offered(field)) {
            return;
        }
        if (window.self !== window.top && !await isIframeAllowed()) {
            return;
        }

        const found = read(field);
        await menu.create(field, false, false, false, false);
        menu.elements = [ rowFor(found.kind) ];
        await menu.showList(field);
    };

    document.addEventListener('focusin', offer, true);
    document.addEventListener('click', offer, true);
    document.addEventListener('click', (e) => {
        if (e.isTrusted && e.target !== menu.input) {
            menu.closeList();
        }
    });
    window.addEventListener('resize', () => menu.updatePosition());
    window.addEventListener('scroll', () => menu.updatePosition());

    return { menu, read };
})();
