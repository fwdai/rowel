import type { InvokeArgs, InvokeOptions } from '@tauri-apps/api/core'
import type { BackendError } from '@/api/errors'
import type { AppStatus, Settings } from '@/api/app'
import type { BrowserStatus } from '@/api/browser'
import type { NearbyStatus } from '@/api/nearby'
import type { Attachment } from '@/api/types'
import { EVENTS } from '@/api/events'
import { emitEventSoon } from './events'

/**
 * The fake Rust backend. One mock of `@tauri-apps/api/core` stands in for every
 * command, keyed by the name Rust registers it under, so a new wrapper needs no
 * new mock and a renamed one fails loudly instead of silently resolving.
 */

type Args = Record<string, unknown>
type Handler = (args: Args, options?: InvokeOptions) => unknown

const reject = (error: BackendError) => () => Promise.reject(error)

const meta = (id: string, type = 'login', title = '', favorite = false) => ({
  id,
  type,
  title,
  tags: [],
  urlHost: '',
  favorite
})

const session = { entries: [], syncConfigured: false }

const autoBackup = (enabled: boolean) => ({
  seq: 0,
  enabled,
  folder: '/Users/me/Documents/Rowel Backups',
  lastAt: null,
  failed: null
})

// Rust's session epoch: every open and every lock moves it on.
let epoch = 0
const opened = () => ({ ...session, session: ++epoch })
const locked = () => emitEventSoon(EVENTS.vaultLocked, { epoch: ++epoch })

// The preferences Rust would hand back on a fresh install, and the file it
// would hand them back from: `set_settings` merges into this the way the real
// command merges into `settings.json`, so a component sees its own write come
// back round. Reset with the rest of the fakes between tests.
//
// Spelled out rather than imported from `store/prefs`: this file is what the
// `@tauri-apps/api/core` mock loads, and anything in the store reaches that
// same module through `api/client` — the mock factory would be re-entered
// while it is still resolving. It is Rust's `settings.rs` both copies mirror,
// and `prefs.test` asserts the two agree, which is what caught them drifting
// by a generator flag.
const DEFAULT_SETTINGS: Settings = {
  autolockSecs: 60,
  autolockFollowsOs: false,
  clipboardTimeoutMs: 30000,
  hideOnCopy: false,
  autoUpdate: true,
  allowScreenshots: false,
  fetchIcons: true,
  dateFormat: 'MM/DD/YYYY',
  sort: 'recent',
  theme: 'light',
  accent: 'ink',
  locale: null,
  breachCheck: false,
  generator: {
    length: 20,
    numbers: true,
    symbols: true,
    uppercase: true,
    lowercase: true,
    exclude: '',
    excludeSimilarCharacters: false
  },
  shortcuts: {},
  passwordReentryDays: 14,
  scanFolders: []
}

let settings: Settings = DEFAULT_SETTINGS

// The files the fake vault holds: what `attachment_add` stored, or a spec
// seeded with `seedAttachments`. Listed by entry, so a reread finds them.
let attachments: Attachment[] = []

export const seedAttachments = (files: Attachment[]): void => {
  attachments = files
}

/**
 * The launch probe's answer on a plain desktop with nothing enrolled. Exported
 * because the store now holds it too: `renderWithStore` seeds the same object
 * `boot.ts` would have put there (see test/utils).
 */
export const appStatusDefault = (): AppStatus => ({
  initialized: true,
  version: '1.0.0',
  locale: 'en-US',
  settings,
  sync: {
    configured: false,
    provider: null,
    account: null,
    pending: false,
    inProgress: false,
    error: null,
    errorKind: null,
    lastSyncedAt: null,
    seq: 0
  },
  // The two every build has. iCloud is an Apple-signed build's to report, so a
  // suite about it seeds the third.
  providers: ['googleDrive', 'dropbox'],
  // Off by default, so no suite sees a scan affordance it did not ask for.
  scanSupported: false,
  // The desktop's answer: a Rowel Server can be connected. A suite about the
  // phone seeds false.
  orgConnect: true,
  // The desktop's gate, and what every pre-existing spec asserts by name.
  biometric: { available: false, canEnroll: false, type: 'touch', mode: null },
  // One workspace: the ordinary install, where nothing about workspaces is on
  // screen. A suite about them seeds a second entry.
  workspaces: [{ id: 'default', name: null }],
  activeWorkspace: 'default',
  // A vault that could have a recovery kit and has none: what a fresh one is.
  recoveryKit: { state: 'none', createdAt: null }
})

/** `nearby_status` on a build without nearby sync. */
export const nearbyUnavailable = (): NearbyStatus => ({
  available: false,
  enabled: false,
  deviceName: 'This Mac',
  devices: [],
  seq: 0
})

const BROWSER_OFF: BrowserStatus = {
  enabled: false,
  keepassxcCompat: true,
  agents: { enabled: false, defaultStandingDays: 7 },
  sshAgent: {
    enabled: false,
    socket: '/Users/me/Library/Application Support/app.rowel.desktop/ssh-agent.sock'
  },
  browsers: [
    { id: 'chrome', label: 'Google Chrome', detected: true, installed: false, conflict: false }
  ],
  clients: []
}

const DEFAULTS: Record<string, Handler> = {
  app_status: appStatusDefault,
  app_ready: () => undefined,
  // Nothing was double-clicked to launch the app, which is every ordinary run.
  take_opened_file: () => null,
  os_lock_status: () => ({ supported: false, seq: 0 }),

  setup: () => undefined,
  unlock: opened,
  // Rust seals the vault and says so (`session::lock`); the frontend does
  // nothing about a lock until the event lands, so the fake has to emit it too
  // — after this promise resolves, as the real one does.
  lock: locked,
  // The idle-clock ping `Main` sends on mount and on input; nothing to answer.
  touch_activity: () => undefined,
  unlock_biometric: opened,
  enable_biometric: () => 'protected',
  disable_biometric: () => undefined,
  confirm_master_password: () => undefined,
  change_master_password: () => undefined,

  // The recovery kit. A begun code is this fixed one, asking for its third
  // group; a spec about another answer mocks the command.
  recovery_kit_begin: () => ({
    code: 'ABCDE-FGHJK-MNPQR-STVWX-YZ012-34567',
    group: 3,
    createdAt: Date.UTC(2026, 11, 8)
  }),
  recovery_kit_confirm: ({ group }) =>
    String(group).trim().toUpperCase() === 'MNPQR'
      ? undefined
      : Promise.reject({ kind: 'recoveryGroupMismatch', message: 'that is not the group' }),
  recovery_kit_cancel: () => undefined,
  recovery_kit_replace: () => ({
    unchanged: [],
    kit: { code: 'ABCDE-FGHJK-MNPQR-STVWX-YZ012-34567', group: 3, createdAt: 0 }
  }),
  recovery_kit_remove: () => ({ unchanged: [], kit: null }),
  recovery_code_check: () => undefined,
  recover_with_code: () => ({ unlock: opened(), unchanged: [] }),

  // A new workspace arrives active and unlocked, so it answers like an unlock.
  workspace_create: opened,
  // Nothing of the user's syncs: a new lockbox would stay on this device.
  workspace_create_destination: () => null,
  // Onboarding's connect, reached from Settings: the probe's answer comes back
  // as `setup:account:*`, never through this promise.
  workspace_connect: () => undefined,
  // A restored one arrives the same way, but connected — its account was sealed
  // under the restored vault's key on the way in.
  workspace_restore_from_pending: () => ({ entries: [], syncConfigured: true }),
  // The same landing from the open workspace's own account: no sign-in first.
  workspace_restore_from_account: () => ({ entries: [], syncConfigured: true }),
  // And from a backup file, which comes with no account: it arrives local.
  workspace_restore_from_file: () => ({ entries: [], syncConfigured: false }),
  // A switch to a workspace Rust holds no key for: it ends as the lock it is,
  // announced like any other. (One it does hold answers like an unlock — a
  // spec that wants that path mocks the command with a session.)
  workspace_select: locked,
  // A lockbox that opened with a password of its own, moved onto the vault
  // password. A spec about a wrong vault password rejects `invalidPassword`.
  workspace_adopt_vault_password: () => undefined,
  workspace_rename: () => undefined,
  // Registry only in Rust, and the fake keeps no registry: the list a spec
  // sees is the `app_status` it mocks, so a recolour there is the spec's to set.
  workspace_set_color: () => undefined,
  workspace_set_agents: () => undefined,
  workspace_set_fill: () => undefined,

  // First run. The probe's result never comes back through these promises —
  // it arrives as `setup:account:*`, which a spec drives through the store.
  setup_connect: () => undefined,
  setup_disconnect: () => undefined,
  setup_create: opened,
  setup_restore_from_account: () => ({ entries: [], syncConfigured: true }),
  setup_restore_from_file: opened,
  setup_restore_from_legacy: opened,
  setup_restore_from_account_with_code: () => ({ entries: [], syncConfigured: true, session: ++epoch }),
  setup_restore_from_file_with_code: opened,

  reveal_entry: ({ id }) => ({ id, type: 'login', title: '' }),
  save_entry: ({ entry }) => {
    const { id, type, title } = entry as { id: string; type: string; title: string }
    return meta(id, type, title)
  },
  delete_entry: () => undefined,
  list_deleted: () => [],
  restore_entry: ({ id }) => meta(id as string),
  purge_entry: () => undefined,
  set_favorite: ({ id, favorite }) => meta(id as string, 'login', '', favorite as boolean),

  import_entries: ({ dryRun }) => ({
    total: 0,
    imported: 0,
    attached: 0,
    skipped: 0,
    duplicates: 0,
    dryRun: dryRun as boolean,
    errors: [],
    warnings: [],
    entries: []
  }),
  // Pictures with no authenticator's QR code in them.
  import_qr_images: reject({ kind: 'unrecognized', message: 'nothing recognized' }),
  // The desktop's answers: no other app can hand its data over, so none has,
  // and an import of it finds nothing held. A spec about a transfer answers as
  // an iPhone that received one would.
  exchange_supported: () => false,
  exchange_held: () => ({ arrival: null, change: 0 }),
  import_exchange: reject({
    kind: 'other',
    message: 'that transfer is no longer waiting; export from the other app again'
  }),
  export_entries: () => ({ path: null, skipped: 0 }),
  read_env_file: reject({ kind: 'fileNotText', message: 'the file is not text' }),

  // Items across lockboxes: the others hold nothing a search could find, and
  // every move or copy lands whole. A spec about either seeds its own answer.
  other_lockbox_entries: () => [],
  entries_move: ({ ids }) => ({ done: ids, failed: [] }),
  entries_copy: ({ ids }) => ({ done: ids, failed: [] }),

  import_swftx: () => ({ count: 0, entries: [] }),
  export_vault: () => null,
  // Automatic backups as a fresh install has them: off, into the default
  // folder, none made.
  auto_backup_status: () => autoBackup(false),
  auto_backup_set_enabled: ({ enabled }) => autoBackup(enabled as boolean),
  auto_backup_choose_folder: () => autoBackup(false),
  save_env_file: () => null,

  // Attachments: none until a spec adds one, and a save dialog dismissed.
  attachment_list: ({ entryId }) => attachments.filter(file => file.entryId === entryId),
  attachment_add: ({ entryId, path }) => {
    const file: Attachment = {
      id: 'a1',
      entryId: String(entryId),
      name: String(path).replace(/^.*[\\/]/, ''),
      size: 2048,
      createdAt: '2024-01-01T00:00:00.000Z'
    }
    attachments = [...attachments, file]
    return file
  },
  // The phone's add: the file is the body, its entry and name the headers, as
  // Rust reads them.
  attachment_add_bytes: (body, options) => {
    const headers = (options?.headers ?? {}) as Record<string, string>
    const file: Attachment = {
      id: 'a1',
      entryId: headers['x-entry-id'],
      name: decodeURIComponent(headers['x-file-name']),
      size: (body as unknown as Uint8Array).byteLength,
      createdAt: '2024-01-01T00:00:00.000Z'
    }
    attachments = [...attachments, file]
    return file
  },
  attachment_save: () => null,
  // Bytes, as the real command answers: raw, which `invoke` hands over as a
  // buffer. Empty, since a spec about what a file *shows* seeds its own.
  attachment_read: () => new ArrayBuffer(0),
  attachment_render: () => new ArrayBuffer(0),
  attachment_thumbnail: () => new ArrayBuffer(0),
  attachment_delete: ({ id }) => {
    attachments = attachments.filter(file => file.id !== id)
  },
  attachment_usage: () => ({ used: 0, limit: 128 * 1024 * 1024 }),

  generate_password: () => 'Generated123!',
  generate_ssh_key: () => ({
    privateKey:
      '-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0\n-----END OPENSSH PRIVATE KEY-----\n',
    publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI',
    fingerprint: 'SHA256:GeneratedFingerprint'
  }),
  generate_otp: () => ({ code: '123456', time: 30 }),
  get_audit: () => ({}),
  fetch_favicon: () => null,
  fetch_emblem: () => null,
  copy_to_clipboard: () => undefined,
  hide_window: () => undefined,
  scan_image: reject({ kind: 'unrecognized', message: 'nothing recognized' }),
  scan_image_bytes: reject({ kind: 'unrecognized', message: 'nothing recognized' }),
  // A picture with no QR code in it, wherever it came from.
  scan_otp_qr: () => ({ status: 'none' }),
  scan_otp_qr_bytes: () => ({ status: 'none' }),
  scan_otp_qr_clipboard: () => ({ status: 'none' }),
  // The dialog Rust opens: nothing picked unless a test says otherwise.
  pick_file: () => null,
  pick_files: () => [],

  set_settings: ({ patch }) => {
    settings = { ...settings, ...(patch as Partial<Settings>) }
    return settings
  },

  sync_connect: () => undefined,
  sync_disconnect: () => undefined,
  sync_now: () => undefined,
  sync_check: () => undefined,
  // The account taking the open vault (it was empty, or already held this
  // vault); the run it starts reports on `sync:status`, never through this
  // promise. A spec about an account holding other vaults rejects it with
  // `vaultNotInAccount` instead.
  sync_adopt_pending: () => undefined,
  sync_reupload: () => undefined,
  // The new password accepted, and every lockbox beside it moved along with
  // it. A spec about a wrong password rejects with `invalidPassword`; one
  // about a lockbox on its own password resolves its id.
  sync_adopt_password: () => [],
  sync_replace_remote: () => undefined,

  // Nearby sync: a build that cannot do it, so no suite draws what it did not
  // ask for. Every change reports through `nearby:status`, never through its
  // promise, so a spec drives the status itself (`setNearbyStatus`).
  nearby_status: nearbyUnavailable,
  nearby_set_enabled: () => undefined,
  nearby_pause: () => undefined,
  nearby_remove: () => undefined,

  // Sharing. The link is the shape the backend hands back — file id plus key —
  // and `share_open` resolves a plain login, so a suite only overrides the one
  // call it is about.
  share_create: () => ({
    link: 'rowel://share#v1.file-1.a2V5LTFrZXktMWtleS0xa2V5LTFrZXktMWtleS0xa2V5',
    fileId: 'file-1',
    expiresAt: '2024-01-02T00:00:00.000Z'
  }),
  share_open: () => ({
    id: '',
    type: 'login',
    title: 'Shared Netflix',
    website: 'https://netflix.com',
    username: 'shared@example.com',
    password: 'from-a-friend',
    email: '',
    note: '',
    otp: ''
  }),
  share_revoke: () => undefined,
  share_list: () => [],

  // The extension host, off, with nothing let in. Every change answers with
  // the status as Rust would then have it.
  browser_status: () => BROWSER_OFF,
  browser_set_enabled: ({ enabled }) => ({ ...BROWSER_OFF, enabled: enabled as boolean }),
  browser_set_keepassxc_compat: ({ enabled }) => ({
    ...BROWSER_OFF,
    keepassxcCompat: enabled as boolean
  }),
  browser_respond: () => undefined,
  browser_passkey_respond: () => undefined,
  browser_unlock_finished: () => undefined,
  browser_forget_client: () => BROWSER_OFF,
  browser_set_driven_by_agent: () => BROWSER_OFF,
  // Agents: the switch answers with the status as Rust would then have it;
  // nothing is listed until a spec seeds a rule or a grant.
  browser_set_agents_enabled: ({ enabled }) => ({
    ...BROWSER_OFF,
    agents: { ...BROWSER_OFF.agents, enabled: enabled as boolean }
  }),
  browser_set_agents_standing_days: ({ days }) => ({
    ...BROWSER_OFF,
    agents: { ...BROWSER_OFF.agents, defaultStandingDays: days as number }
  }),
  browser_set_ssh_agent_enabled: ({ enabled }) => ({
    ...BROWSER_OFF,
    sshAgent: { ...BROWSER_OFF.sshAgent, enabled: enabled as boolean }
  }),
  agent_grant_respond: () => undefined,
  agent_rules: () => [],
  agent_grants: () => [],
  agent_revoke_rule: () => undefined,
  agent_end_grant: () => undefined,

  // A Rowel Server: this device's key as a fingerprint, and nothing connected.
  // A connect answers with the attempt it began; its outcome arrives as
  // `org:connect` under that id, never through the promise. A spec about a
  // connection seeds `org_connections` and the lists under it.
  org_enrollment_fingerprint: () => '1a92 f238 52dc 908d',
  org_connections: () => [],
  org_connect: () => 1,
  org_cancel_connect: () => undefined,
  org_disconnect: () => undefined,
  org_devices: () => [],
  org_approve_device: () => undefined,
  org_lockboxes: () => [],
  org_add_lockbox: () => 'w-org',
  org_refresh_lockbox_key: () => undefined,

  // The command line tool: a dev build, with nothing bundled beside it. A
  // spec about the Install button mocks a bundled one.
  cli_status: () => ({ bundled: null, installed: null, installDir: null, onPath: false }),
  cli_install: reject({ kind: 'other', message: 'the command line tool is not bundled with this build' }),

  // Agents on this machine: none Rust knows of, so the group is not drawn. A spec
  // about connecting one seeds the list.
  local_agents_status: () => [],

  // Health's "On this computer": a check that finds nothing, and a folder
  // dialog that is dismissed. A spec about a finding seeds the scan and the
  // action it is about.
  plaintext_scan: () => ({ home: '/home/me', findings: [] }),
  plaintext_move_env: reject({ kind: 'unsupported', message: 'this file was not found by the last check' }),
  plaintext_reveal: () => undefined,
  plaintext_add_folder: () => null,
  plaintext_remove_folder: ({ path }) => settings.scanFolders.filter(folder => folder !== path)
}

const overrides = new Map<string, Handler>()
const queued = new Map<string, Handler[]>()
const recorded = new Map<string, Args[]>()

/**
 * What `@tauri-apps/api/core`'s `invoke` is replaced with (see test/setup.ts).
 * Named arguments as a rule; the commands that take a file (`scan_image_bytes`,
 * `attachment_add_bytes`) get its bytes instead, recorded as they came — and
 * when the call carried headers, recorded as `{ body, headers }`, so a spec
 * can see both halves of what Rust would.
 */
export const invokeMock = (
  command: string,
  args: InvokeArgs = {},
  options?: InvokeOptions
): Promise<unknown> => {
  const seen = options?.headers ? { body: args, headers: options.headers } : args
  recorded.set(command, [...(recorded.get(command) ?? []), seen as Args])
  const handler =
    queued.get(command)?.shift() ?? overrides.get(command) ?? DEFAULTS[command]
  if (!handler)
    return Promise.reject({ kind: 'other', message: `no mock for ${command}` } as BackendError)
  // Called synchronously, like the mock it replaces: a spec that hands back a
  // promise it resolves by hand needs the handler to have run by the time the
  // call returns.
  try {
    return Promise.resolve(handler(args as Args, options))
  } catch (error) {
    return Promise.reject(error)
  }
}

/** Stand in for one command for the rest of this test. Reset between tests. */
export const mockCommand = (command: string, impl: Handler): void => {
  overrides.set(command, impl)
}

/** Stand in for the next call only; queue several to script a sequence. */
export const mockCommandOnce = (command: string, impl: Handler): void => {
  queued.set(command, [...(queued.get(command) ?? []), impl])
}

/** Every argument object one command was invoked with, in order. */
export const calls = (command: string): Args[] => recorded.get(command) ?? []

/** Forget one command's calls, to count only what happens from here on. */
export const clearCalls = (command: string): void => {
  recorded.delete(command)
}

export const resetIpc = (): void => {
  overrides.clear()
  queued.clear()
  recorded.clear()
  settings = DEFAULT_SETTINGS
  attachments = []
  epoch = 0
}
