import {
  chord,
  createLogin,
  resetEmpty,
  unlock,
  waitFor,
} from "../helpers";

// The command palette: its chord is the only way in (nothing else calls
// `openPalette`), it lists the commands a query matches and, below them, the
// items it matches, and choosing either has to actually reach the app, so
// each one asserted here is checked by its effect, not by the row
// disappearing. Every match of a query is the list column's search field's
// (`search-and-scopes.spec.ts`).

const MASTER_PASSWORD = "Fy2$dLw9kXn6bVc!";
const ENTRY_TITLE = "Palette Target Login";
// Saved after the target, so it is the one open when a test starts: the
// target being opened from the palette is then a change that can be seen.
const OTHER_TITLE = "Another Login";

async function openPalette(): Promise<void> {
  await chord("k");
  await waitFor("command-palette");
  await waitFor("command-palette-input");
}

/** The first result whose text contains `label`, or null while none does. */
async function findItem(label: string) {
  const rows = await $$('[data-testid="palette-item"]').getElements();
  for (const row of rows) {
    if ((await row.getText()).includes(label)) return row;
  }
  return null;
}

/** Type a query and wait for `label` to surface as a result row. */
async function query(text: string, label: string): Promise<void> {
  await $('[data-testid="command-palette-input"]').setValue(text);
  await waitFor("palette-item");
  await browser.waitUntil(async () => (await findItem(label)) !== null, {
    timeout: 10_000,
    timeoutMsg: `"${label}" never surfaced for the query "${text}"`,
  });
}

/** The item result whose text contains `label`, or null while none does. */
async function findEntry(label: string) {
  const rows = await $$('[data-testid="palette-entry"]').getElements();
  for (const row of rows) {
    if ((await row.getText()).includes(label)) return row;
  }
  return null;
}

/** The title of the row the list has open, or "" when none is. */
async function openTitle(): Promise<string> {
  const selected = await $('[data-testid="entry-item"][aria-selected="true"]');
  return (await selected.isExisting()) ? selected.getText() : "";
}

/** Run the result matching `label`. */
async function runItem(label: string): Promise<void> {
  const row = await findItem(label);
  if (!row) throw new Error(`[e2e] no palette row matching "${label}"`);
  await row.click();
}

const theme = () =>
  browser.execute(() => document.documentElement.getAttribute("data-theme"));

describe("command palette", () => {
  before(async () => {
    await resetEmpty(MASTER_PASSWORD);
    await unlock(MASTER_PASSWORD);
    await createLogin({
      title: ENTRY_TITLE,
      username: "palette@example.com",
      password: "P4lette-Search-Key-3!",
    });
    await createLogin({
      title: OTHER_TITLE,
      username: "other@example.com",
      password: "0ther-Login-Key-7!",
    });
  });

  it("lists an item its query matches, and opens it", async () => {
    // The other login is the one open, so the check below cannot pass on
    // what the setup left selected.
    await browser.waitUntil(
      async () => (await openTitle()).includes(OTHER_TITLE),
      { timeout: 10_000, timeoutMsg: `"${OTHER_TITLE}" is not the open item` },
    );

    await openPalette();
    await $('[data-testid="command-palette-input"]').setValue("Palette Target");
    await browser.waitUntil(async () => (await findEntry(ENTRY_TITLE)) !== null, {
      timeout: 10_000,
      timeoutMsg: `"${ENTRY_TITLE}" never surfaced as an item`,
    });
    expect(await findEntry(OTHER_TITLE)).toBeNull();
    await (await findEntry(ENTRY_TITLE))!.click();

    await expect($('[data-testid="command-palette"]')).not.toBeDisplayed();
    await browser.waitUntil(
      async () => (await openTitle()).includes(ENTRY_TITLE),
      {
        timeout: 10_000,
        timeoutMsg: `"${ENTRY_TITLE}" was not opened from the palette`,
      },
    );
  });

  it("runs Lock vault", async () => {
    await openPalette();
    await query("Lock", "Lock vault");
    await runItem("Lock vault");

    await waitFor("unlock-password-input");
    await unlock(MASTER_PASSWORD);
  });

  it("runs Toggle theme", async () => {
    const before = await theme();

    await openPalette();
    await query("Toggle theme", "Toggle theme");
    await runItem("Toggle theme");

    await browser.waitUntil(async () => (await theme()) !== before, {
      timeout: 10_000,
      timeoutMsg: `<html data-theme> stayed at "${before}"`,
    });

    // The theme is persisted to `settings.json`, which only the next `reset()`
    // clears — put it back so this spec leaves nothing behind for whatever runs
    // before that.
    await openPalette();
    await query("Toggle theme", "Toggle theme");
    await runItem("Toggle theme");
    await browser.waitUntil(async () => (await theme()) === before, {
      timeout: 10_000,
      timeoutMsg: `<html data-theme> never returned to "${before}"`,
    });
  });
});
