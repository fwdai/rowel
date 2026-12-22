'use strict';

import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';

// A page chooses its `rp.id`, so looking up that id's related origins is a
// request to an address of the page's choosing, and the app reads no related
// origins. Upstream has the lookup: this fails when a sync brings it back.
test('The background asks for no related origins', () => {
    const source = readFileSync('rowel/background/keepass.js', 'utf8');
    expect(source).not.toContain('.well-known/webauthn');
    expect(source).not.toContain('relatedOrigins');
});
