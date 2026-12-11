import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import type { OsLockStatus } from './app'
import type { AgentGrantAsk, AssociateAsk, PasskeyAsk } from './browser'
import type { ExchangeHeld } from './imports'
import type { NearbyStatus } from './nearby'
import type { OrgConnectStatus } from './org'
import type { RemotePack } from './setup'
import type { SyncStatus } from './sync'
import type { EntryMeta, UnlockResult } from './types'

/**
 * The event catalog. The backend `emit`s these; the frontend `listen`s. Used for
 * background work (sync, auto-lock, a long import) that is not a direct
 * request/response command.
 *
 * `setup:account:pending` → `setup:account:probed` | `setup:account:error` |
 * `setup:account:cancelled` is a consent flow out with the browser against an
 * account there is no vault behind yet. The backend owns all three: it is what opens the browser and what hears
 * back from it, so the frontend mirrors these rather than guessing from a click
 * — the command itself resolves the moment the browser is on screen. An empty
 * `files` there is an account with no Rowel data in it, a fact rather than a
 * failure, so it is not an error event.
 */
export interface EventPayloads {
  /** `epoch`: where the lock left the session; older unlock results are stale. */
  'vault:locked': { epoch: number }
  /**
   * An unlock asked for by the window labelled `window` opened the vault, with
   * the answer that window was given. The window that asked enters through its
   * own answer; another one showing the lock screen enters the same session.
   */
  'vault:unlocked': UnlockResult & { window: string }
  /**
   * The quick window was put on screen: it reads the list again and starts on
   * an empty search. Only the quick window acts on it. Desktop only.
   */
  'quick:shown': void
  /**
   * "Open in Rowel" from the quick window: the main window, now in front,
   * shows item `id`. Only the main window acts on it. Desktop only.
   */
  'quick:open': { id: string }
  /**
   * A sync pulled entries this device did not have. Carries the whole refreshed
   * list rather than a "reload" ping so the store updates in one render, and
   * because the backend has already paid for the query.
   */
  'vault:merged': { entries: EntryMeta[] }
  /**
   * The whole of sync, every time anything about it changes: a consent flow
   * opening or closing, a run starting or ending. The frontend stores it as-is
   * — there is no sequence of events to reconstruct state from.
   */
  'sync:status': SyncStatus
  /**
   * The whole of nearby sync, on every transition: the switch, a device
   * appearing or going, a run.
   * Stored as-is, by `seq`, as `sync:status` is.
   */
  'nearby:status': NearbyStatus
  'import:progress': { done: number; total: number }
  'setup:account:pending': void
  /** Every vault the account holds, newest first; empty is "nothing to restore". */
  'setup:account:probed': { files: RemotePack[] }
  'setup:account:error': { error: string }
  /**
   * The user ended the connect themselves, by closing the folder dialog
   * without a choice: nothing failed, and the choice of provider is back.
   */
  'setup:account:cancelled': void
  /**
   * After every sync run: the account's vaults that no workspace on this
   * device holds, newest first, in the probe's shape because Settings ›
   * Workspaces offers them through the same picker. Empty means every vault in
   * the account is already here.
   */
  'workspaces:remote': { files: RemotePack[] }
  /**
   * A vault from the account was added as a workspace without being asked
   * for: the password that just opened a vault opened it too. Nothing has
   * switched; the list of workspaces has grown by `name`.
   */
  'workspaces:added': { name: string }
  /**
   * A sync pulled a newer name for the open workspace — it was renamed on
   * another device. No payload: names live on `app_status`, so the frontend
   * re-reads that and the header and Workspaces list redraw from it.
   */
  'workspaces:renamed': void
  /**
   * The items of a lockbox that is not the open one changed: some were moved
   * or copied into it, or a sync or a nearby exchange merged rows into it. No
   * payload: the page holds those rows only for search, and reads them again.
   */
  'workspaces:items': void
  /**
   * A lockbox's recovery slot changed without the user's doing it here: a
   * sync or a nearby exchange brought in a newer one (a kit made or replaced
   * on another device), or adopting a password changed elsewhere ended it. No
   * payload: the kit's status lives on `app_status`, which the frontend
   * re-reads.
   */
  'recovery:changed': void
  /**
   * The OS opened a backup with the app — a double-clicked `.rowel` or
   * `.swftx`. Rust also parks the path for a shell that was not yet listening
   * (`takeOpenedFile` in `api/app`), so a launch by double-click and an open
   * while running both end up in `store/app`'s `fileOpened`.
   */
  'file:opened': { path: string }
  /**
   * What Rust holds of another password manager's data changed: a transfer
   * arrived through the system (iOS 26's "Export Data to Another App"), or the
   * one held was imported or let go of. Only which transfer is held now: the
   * data stays in Rust, and the import that reads it answers with a report
   * only. What was held before the shell listened is asked after
   * (`exchangeHeld` in `api/imports`); both end up in `store/app`'s
   * `setExchange`.
   */
  'exchange:held': ExchangeHeld
  /**
   * A client — a browser extension, or an agent — asks to be let in. `key` is
   * its identification public key, base64, for the consent dialog to show a
   * fingerprint of; `id` names this ask, and the answer goes back through
   * `browser_respond` under it, so a dialog left up past its ask cannot
   * answer the next. Desktop only.
   */
  'browser:associate': AssociateAsk
  /**
   * A page asks, through the extension, for a passkey ceremony. Rust holds the
   * request open until `browser_passkey_respond`, or a minute. Desktop only.
   */
  'browser:passkey': PasskeyAsk
  /**
   * An extension was let into the open vault by the consent dialog. Settings ›
   * Browser extension re-reads its status on it; no payload, since that status
   * is the one answer its list is drawn from. Desktop only.
   */
  'browser:clients': void
  /**
   * A client asks, through the extension in agent mode, to use a login. Rust
   * holds the request open until `agent_grant_respond`, or a minute. Desktop
   * only.
   */
  'agent:grant': AgentGrantAsk
  /**
   * The grant ask up under `id` was refused without its dialog: the Agents
   * switch, or the lockbox's agent access, went off while it was up. The
   * dialog closes; a yes it gave now would reach no ask. Desktop only.
   */
  'agent:grant:closed': { id: string }
  /**
   * A standing rule or a grant came or went behind Settings' back — a dialog
   * answered "for N days", a grant expired or was ended. Settings › Browser &
   * agents re-reads both lists; no payload. Desktop only.
   */
  'agents:changed': void
  /**
   * A sign-in to a Rowel Server, as it goes: the browser is open, the member
   * is signed in and this device enrolled, or it failed. The command that
   * started it resolves as soon as the browser is up, so this is the only
   * route the outcome has. Desktop only.
   */
  'org:connect': OrgConnectStatus
  /**
   * Connections, devices or lockboxes changed on the Rust side — a device was
   * approved from elsewhere, the server listed a new lockbox, a sign-in
   * expired. Settings › Lockboxes re-reads what it has on screen; no payload.
   */
  'org:changed': void
  /** Whether Rust hears the OS locking, on every change. Desktop only. */
  'oslock:status': OsLockStatus
}

export type EventName = keyof EventPayloads

type Camel<S extends string> = S extends `${infer Head}:${infer Tail}`
  ? `${Head}${Capitalize<Camel<Tail>>}`
  : S

/**
 * Call-site names for the events. Derived from `EventPayloads`, so adding an
 * event without a key here — or keeping a key whose event is gone — fails the
 * build rather than drifting.
 */
export const EVENTS: { [K in EventName as Camel<K>]: K } = {
  vaultLocked: 'vault:locked',
  vaultUnlocked: 'vault:unlocked',
  quickShown: 'quick:shown',
  quickOpen: 'quick:open',
  vaultMerged: 'vault:merged',
  syncStatus: 'sync:status',
  nearbyStatus: 'nearby:status',
  importProgress: 'import:progress',
  setupAccountPending: 'setup:account:pending',
  setupAccountProbed: 'setup:account:probed',
  setupAccountError: 'setup:account:error',
  setupAccountCancelled: 'setup:account:cancelled',
  workspacesRemote: 'workspaces:remote',
  workspacesAdded: 'workspaces:added',
  workspacesRenamed: 'workspaces:renamed',
  workspacesItems: 'workspaces:items',
  recoveryChanged: 'recovery:changed',
  fileOpened: 'file:opened',
  exchangeHeld: 'exchange:held',
  browserAssociate: 'browser:associate',
  browserPasskey: 'browser:passkey',
  browserClients: 'browser:clients',
  agentGrant: 'agent:grant',
  agentGrantClosed: 'agent:grant:closed',
  agentsChanged: 'agents:changed',
  orgConnect: 'org:connect',
  orgChanged: 'org:changed',
  oslockStatus: 'oslock:status'
}

// Typed wrapper over Tauri's `listen`.
export const on = <E extends EventName>(
  event: E,
  handler: (payload: EventPayloads[E]) => void
): Promise<UnlistenFn> => listen<EventPayloads[E]>(event, e => handler(e.payload))
