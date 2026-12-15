import {
  createLogin,
  openEntry,
  resetEmpty,
  startEdit,
  unlock,
  waitFor,
} from "../helpers";

// The Health view behind the rail's shield tile: the items with something
// wrong, one row each, beside the report on the lockbox — and each of those
// items saying for itself, at the top of its detail, what is wrong and how to
// fix it.
//
// Everything asserted here is seeded, never sampled: two logins share a
// password (reused), one carries a trivially guessable one (weak). Breaches
// are deliberately excluded — the check is the opt-in HIBP lookup, a network
// call (`hibp::check_all`), so the spec asserts it reads as not checked
// rather than depending on what a live range query would answer.

const MASTER_PASSWORD = "Pd3$wKn7yBq2xMt!";

const SHARED_PASSWORD = "Rk7#zVm4tQx9pLd!";
const WEAK_PASSWORD = "abc";
const FIXED_WEAK_PASSWORD = "Jw5&hCf8nZr3bXq!";
const FIXED_REUSE_PASSWORD = "Lb9@sPu6dKv1mTy!";

const REUSED_A = "Reused Alpha";
const REUSED_B = "Reused Beta";
const WEAK_ONE = "Weak One";

/**
 * The figure on one issue's row of the report: its count, 0 for "None found",
 * NaN while there is no answer ("—").
 */
async function issueCount(kind: string): Promise<number> {
  await waitFor(`health-issue-${kind}-count`);
  const text = (await $(`[data-testid="health-issue-${kind}-count"]`).getText()).trim();
  return text === "None found" ? 0 : Number(text);
}

// The audit is recomputed in the background after every write (`saveEntry`
// re-runs `get_audit`), so a count is polled rather than read once — never a
// fixed pause.
async function expectIssues(kind: string, expected: number): Promise<void> {
  await browser.waitUntil(async () => (await issueCount(kind)) === expected, {
    timeout: 15_000,
    timeoutMsg: `health-issue-${kind}-count never reached ${expected}`,
  });
}

// The rail's tile, which also takes the view back to the report from an open
// item.
async function openHealth(): Promise<void> {
  await waitFor("view-health");
  await $('[data-testid="view-health"]').click();
  await waitFor("health-score");
}

// The audit a write asked for has landed: the report's header says when the
// lockbox was checked, no longer that it is checking.
async function auditLanded(): Promise<void> {
  await waitFor("health-checked");
  await browser.waitUntil(
    async () => (await $('[data-testid="health-checked"]').getText()).startsWith("Checked"),
    { timeout: 15_000, timeoutMsg: "the audit after the save never landed" },
  );
}

async function healthScore(): Promise<number> {
  await waitFor("health-score");
  return Number(await $('[data-testid="health-score"]').getText());
}

async function rowTitles(): Promise<string[]> {
  const titles: string[] = [];
  for (const title of await $$('[data-testid="entry-item-title"]').getElements())
    titles.push(await title.getText());
  return titles;
}

/**
 * An item's issue notice is one line until pressed: unfold it to its lines and
 * fixes. Waits for a folded one first, so that pressed right after a move to
 * another item it is that item's notice and not the one being left.
 */
async function unfoldIssues(): Promise<void> {
  await waitFor("entry-issues-toggle");
  const toggle = $('[data-testid="entry-issues-toggle"]');
  await browser.waitUntil(async () => (await toggle.getAttribute("aria-expanded")) === "false", {
    timeout: 10_000,
    timeoutMsg: "the issue notice never showed folded",
  });
  await toggle.click();
}

/** Leave Health for the entry list, then select a login by its title. */
async function selectLogin(title: string): Promise<void> {
  await waitFor("view-items");
  await $('[data-testid="view-items"]').click();
  await openEntry(title);
}

/** Open a login in the editor and replace just its password. */
async function repassword(title: string, password: string): Promise<void> {
  await selectLogin(title);

  await startEdit();

  // Secrets arrive via `revealEntry`, so the field is empty for a beat after
  // the editor opens; typing before it lands would be overwritten. Only the
  // arrival is waited on, never the value: `useRevealed` caches by entry id, so
  // a re-opened entry can still hand back its pre-edit secret (known bug, out
  // of scope here — the audit itself recomputes from the saved vault).
  const field = $('input[name="password"]');
  await field.waitForDisplayed({ timeout: 10_000 });
  await browser.waitUntil(async () => (await field.getValue()) !== "", {
    timeout: 10_000,
    timeoutMsg: "the editor never filled in the existing password",
  });

  await field.setValue(password);
  await expect(field).toHaveValue(password);

  await $('[data-testid="save-entry-button"]').click();
  await $('[data-testid="entry-sheet"]').waitForDisplayed({
    reverse: true,
    timeout: 15_000,
  });
}

describe("lockbox health", () => {
  before(async () => {
    // Breach monitoring is opt-in (`breachCheck` in settings.json, off by
    // default) and `reset()` clears the webview storage a previous spec could
    // have left it on in, so the reset is the pin.
    await resetEmpty(MASTER_PASSWORD);
    await unlock(MASTER_PASSWORD);

    await createLogin({
      title: REUSED_A,
      username: "alpha@example.com",
      password: SHARED_PASSWORD,
    });
    await createLogin({
      title: REUSED_B,
      username: "beta@example.com",
      password: SHARED_PASSWORD,
    });
    await createLogin({
      title: WEAK_ONE,
      username: "weak@example.com",
      password: WEAK_PASSWORD,
    });
  });

  it("scores the lockbox and counts the weak and reused passwords", async () => {
    await openHealth();

    expect(await healthScore()).toBeLessThan(70);

    // One trivially guessable password; both copies of the shared one count.
    await expectIssues("weak", 1);
    await expectIssues("reused", 2);

    // Opted out of the breach lookup, so there is no answer rather than none.
    expect(await issueCount("breached")).toBeNaN();
    await $('[data-testid="list-title"]').click();
    await expect($('[data-testid="scope-option-breached-count"]')).toHaveText("—");
    await $('[data-testid="list-title"]').click();
  });

  it("lists each item once, and the reused pair together", async () => {
    await openHealth();
    await browser.waitUntil(async () => (await rowTitles()).length === 3, {
      timeout: 15_000,
      timeoutMsg: "the Health list never showed the three items",
    });

    await $('[data-testid="list-title"]').click();
    await $('[data-testid="scope-option-reused"]').click();
    const cluster = $('[data-testid="health-cluster"]');
    await cluster.waitForDisplayed({ timeout: 10_000 });
    await expect(cluster.$('[data-testid="health-cluster-caption"]')).toHaveText(
      expect.stringContaining("2"),
    );
    expect((await rowTitles()).sort()).toEqual([REUSED_A, REUSED_B]);

    await $('[data-testid="list-title"]').click();
    await $('[data-testid="scope-option-all"]').click();
  });

  it("says on the item what is wrong with it, and offers the fix", async () => {
    // The reused line names the other login, and opens it where it stands:
    // All Items lists it.
    await selectLogin(REUSED_A);
    await unfoldIssues();
    await expect($('[data-testid="entry-issue-reused"]')).toHaveText(
      expect.stringContaining(REUSED_B),
    );
    await expect($('[data-testid="entry-issue-breached"]')).not.toBeExisting();
    await $('[data-testid="entry-issue-sibling"]').click();
    // The other login opens with its own notice, folded like any item's.
    await unfoldIssues();
    await browser.waitUntil(
      async () =>
        (await $('[data-testid="entry-issue-reused"]').getText()).includes(REUSED_A),
      { timeout: 10_000, timeoutMsg: "the sibling link never opened the other login" },
    );
    await expect($('[data-testid="view-items"]')).toHaveAttribute("aria-pressed", "true");

    // "Generate new password" is the edit, with the generator already over the
    // password row. Discarded here: the next case fixes the logins itself.
    await selectLogin(WEAK_ONE);
    await unfoldIssues();
    await waitFor("entry-issue-weak");
    await $('[data-testid="entry-issue-generate"]').click();
    await waitFor("entry-sheet");
    await waitFor("generator-dialog");
    // Use stays disabled until the first value arrives from the async
    // `generate` call.
    const output = $('[data-testid="generator-output"]');
    await browser.waitUntil(async () => (await output.getText()) !== "", {
      timeout: 10_000,
      timeoutMsg: "the generator never produced a value",
    });
    const generated = await output.getText();
    await $('[data-testid="generator-use-button"]').click();
    await expect($('[data-testid="generator-dialog"]')).not.toBeDisplayed();
    await expect($('input[name="password"]')).toHaveValue(generated);

    // Cancel arms, the second press discards; nothing was saved, so the item
    // still says what it said.
    await $('[data-testid="cancel-entry-button"]').click();
    await $('[data-testid="cancel-entry-button"]').click();
    await $('[data-testid="entry-sheet"]').waitForDisplayed({
      reverse: true,
      timeout: 10_000,
    });
    await waitFor("entry-issues");
  });

  it("drops the counts and lifts the score once the entries are fixed", async () => {
    await openHealth();
    const before = await healthScore();

    await repassword(WEAK_ONE, FIXED_WEAK_PASSWORD);
    await openHealth();
    await expectIssues("weak", 0);
    await expectIssues("reused", 2);

    // With the new audit in, the item has nothing left to say about itself.
    // The weak count reads 0 as soon as the save drops the old answer, so
    // the audit's landing is waited on by itself.
    await auditLanded();
    await selectLogin(WEAK_ONE);
    await waitFor("entry-footer");
    await expect($('[data-testid="entry-issues"]')).not.toBeExisting();

    // Breaking the pair clears both of its entries, not just the edited one.
    await repassword(REUSED_B, FIXED_REUSE_PASSWORD);
    await openHealth();
    await expectIssues("reused", 0);

    expect(await healthScore()).toBeGreaterThan(before);
  });
});
