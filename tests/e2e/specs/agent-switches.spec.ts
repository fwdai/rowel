import { resetEmpty, unlock, waitFor } from "../helpers";
import { Agent, Closed, Refused, turnAgentsOn } from "../helpers/agent";

/**
 * The two switches of Settings › Browser & agents, flipped the way a person
 * flips them, with clients on the app's broker socket (helpers/agent.ts)
 * watching what each one changes: either switch has the app answer on the
 * socket, each lets in only its own kind of client, and neither interrupts
 * the other's.
 */

const MASTER_PASSWORD = "Sw1tches$agents!e2e";
const AGENTS_DISABLED = 46;

type Switch = "settings-agents-toggle" | "settings-browser-toggle";

const testid = (id: string) => $(`[data-testid="${id}"]`);

async function openBrowserSettings(): Promise<void> {
  if (!(await testid("settings-modal").isDisplayed())) {
    await waitFor("settings-button");
    await testid("settings-button").click();
    await waitFor("settings-modal");
  }
  await testid("settings-nav-browser").click();
  await waitFor("settings-agents-toggle");
}

async function closeSettings(): Promise<void> {
  await testid("modal-close").click();
  await testid("settings-modal").waitForExist({ reverse: true, timeout: 15_000 });
}

/** Both switches as Settings shows them. */
async function switches(): Promise<{ agents: boolean; autofill: boolean }> {
  await openBrowserSettings();
  const on = async (toggle: Switch) =>
    (await testid(toggle).getAttribute("aria-checked")) === "true";
  const state = {
    agents: await on("settings-agents-toggle"),
    autofill: await on("settings-browser-toggle"),
  };
  await closeSettings();
  return state;
}

/** Flip one switch in Settings, and wait for the row to say the change landed. */
async function flip(toggle: Switch, on: boolean): Promise<void> {
  await openBrowserSettings();
  const row = testid(toggle);
  await row.waitForEnabled({ timeout: 15_000 });
  if ((await row.getAttribute("aria-checked")) !== String(on)) await row.click();
  await browser.waitUntil(
    async () =>
      (await row.getAttribute("aria-checked")) === String(on) && (await row.isEnabled()),
    { timeout: 15_000, timeoutMsg: `[e2e] ${toggle} never showed ${on ? "on" : "off"}` },
  );
  await closeSettings();
}

/** Answer the associate dialog a client's `associate` raised. */
async function letIn(asked: Promise<unknown>): Promise<void> {
  await waitFor("browser-associate-modal", 30_000);
  await testid("browser-associate-allow").click();
  await asked;
}

/** What became of a request: the reply, the broker's refusal, or a hang-up. */
async function outcome(request: Promise<unknown>): Promise<"answered" | "closed" | number> {
  try {
    await request;
    return "answered";
  } catch (error) {
    if (error instanceof Closed) return "closed";
    if (error instanceof Refused) return error.code;
    throw error;
  }
}

describe("the Agents and autofill switches", () => {
  let agent: Agent | undefined;
  let extension: Agent | undefined;

  before(async () => {
    await resetEmpty(MASTER_PASSWORD);
    await unlock(MASTER_PASSWORD);
  });

  after(() => {
    agent?.close();
    extension?.close();
  });

  it("answers nobody while both switches are off", async () => {
    expect(await switches()).toEqual({ agents: false, autofill: false });
    expect(await Agent.reachable()).toBe(false);
  });

  it("lets an agent in with Agents alone, autofill still off", async () => {
    await flip("settings-agents-toggle", true);
    expect(await switches()).toEqual({ agents: true, autofill: false });
    // The lockbox's own agent access; the Agents switch is on already.
    await turnAgentsOn();

    agent = await Agent.connect();
    await letIn(agent.associate("claude-code"));
    expect(await outcome(agent.listVisible())).toBe("answered");
  });

  it("refuses an extension while autofill is off, before any dialog", async () => {
    const stranger = await Agent.connect();
    expect(typeof (await outcome(stranger.associateExtension()))).toBe("number");
    await expect(testid("browser-associate-modal")).not.toBeDisplayed();
    stranger.close();
  });

  it("turning autofill on and off leaves the agent connected, and ends the extension's connection", async () => {
    await flip("settings-browser-toggle", true);
    expect(await outcome(agent!.listVisible())).toBe("answered");

    extension = await Agent.connect();
    await letIn(extension.associateExtension());
    // Answered, if only to say this lockbox has no login for the page.
    expect(typeof (await outcome(extension.call("get-logins", { url: "https://example.com" })))).toBe(
      "number",
    );

    await flip("settings-browser-toggle", false);
    expect(await outcome(agent!.listVisible())).toBe("answered");
    expect(await outcome(extension.call("get-logins", { url: "https://example.com" }))).toBe(
      "closed",
    );
  });

  it("with autofill alone the app answers, and the agent is refused", async () => {
    await flip("settings-browser-toggle", true);
    await flip("settings-agents-toggle", false);

    expect(await Agent.reachable()).toBe(true);
    expect(await outcome(agent!.listVisible())).toBe(AGENTS_DISABLED);
  });

  it("answers nobody again once both are off", async () => {
    await flip("settings-browser-toggle", false);

    expect(await Agent.reachable()).toBe(false);
    expect(await outcome(agent!.listVisible())).toBe("closed");
  });
});
