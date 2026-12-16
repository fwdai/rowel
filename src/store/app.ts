import { create } from 'zustand'
import type { UnlockResult } from '@/api/types'
import { appStatus, type AppStatus, type OsLockStatus } from '@/api/app'
import { lock } from '@/api/auth'
import { exchangeHeld, type ExchangeHeld } from '@/api/imports'
import type { Provider } from '@/api/provider'
import type { RemotePack } from '@/api/setup'
import { syncNow, syncProvider, type SyncStatus } from '@/api/sync'
import type { NearbyStatus } from '@/api/nearby'
import { checkForUpdate, type UpdateCheckResult } from '@/api/autoUpdate'
import { refreshEmblems, resetEmblems } from '@/hooks/useEmblem'
import { refreshFavicons, resetFavicons } from '@/hooks/useFavicon'
import { setEntries, resetVault } from './vault'
import { dropOtherLockboxes } from './across'
import { isMobile } from '@/lib/platform'
import { t } from '@/i18n'
import { focusSearch, openPasswordConfirm, openSettings, resetUi, showNotice } from './ui'
import { hydratePrefs, hydrateFromProbe, prefsMark, usePrefs, writePref } from './prefs'
import { resetPlaintext } from './plaintext'

/**
 * State that lives as long as the app does, across locks: which flow is on
 * screen and the lock screen's gate, the backend's sync and first-run account
 * probe as it reports them, and a newer release a check found.
 */

export type FlowName = 'setup' | 'auth' | 'main'

export type UpdateCheckStatus = 'checking' | 'uptodate' | 'error' | null

/**
 * `signIn`  — the WebDAV form is up, where a consent would have opened
 * `pending` — consent is out with the browser
 * `found`   — the probe came back with at least one pack to restore
 * `empty`   — the probe came back with nothing; the account is usable, just bare
 * `error`   — the connect or the probe failed
 * `restoring` — a pack from `found` is being unsealed into a workspace; the
 *               account is spoken for until that lands one way or the other
 */
export type SetupAccountStatus =
  | 'idle'
  | 'signIn'
  | 'pending'
  | 'found'
  | 'empty'
  | 'error'
  | 'restoring'

/**
 * The first run's account probe, which has no vault behind it yet — so it
 * cannot live in `sync`, whose `configured` means "this vault syncs".
 *
 * `provider` is the cloud the flow is with. The press that starts a connect
 * sets it, so every screen can name the provider before the probe answers, and
 * Try again and Switch account go back to the same one.
 *
 * `files` is every vault the account holds, newest first, because one account
 * can hold several: two installs syncing their own primary each mint a vault
 * id. `selectedId` is the one the next step acts on — restore unseals it,
 * "start fresh" archives it — defaulting to the newest until the user says
 * otherwise, so the single-vault case never asks a question it has one answer
 * to.
 */
export interface SetupAccountState {
  status: SetupAccountStatus
  provider: Provider | null
  files: RemotePack[]
  selectedId: string | null
  error: string | null
}

export interface AppState {
  flow: FlowName
  /**
   * The launch probe's last answer, in one place. It was eight `app_status`
   * calls racing each other — one per screen that wanted a leaf of it — so
   * every screen reads this instead and re-renders when it is refreshed. The
   * lock screen's gate (`biometric.available`, `biometric.type`) is read off it
   * rather than copied out at each flow change.
   *
   * Null until the boot probe lands (`boot.ts`), and on a host where that call
   * failed outright; every reader treats that as "nothing known yet".
   */
  status: AppStatus | null
  /**
   * A workspace switch is in flight: the backend may already be pointed at the
   * next workspace while `status` still describes the one being left. The lock
   * screen keeps drawing what it has — the chip and the gate change together,
   * in the render the probe lands — but takes no attempt meanwhile, since one
   * would reach a vault other than the one on screen (see `switchWorkspace`).
   */
  switching: boolean
  /**
   * The backend's sync status, verbatim. It owns every flow — it opens the
   * browser, hears back from it, runs the sync — so it is the one that can say;
   * every change arrives whole as `sync:status` and is stored as-is, and the
   * launch probe carries the same snapshot to start from (`status.sync`).
   *
   * The one place "does this vault sync" is read from. It used to be two — a
   * copy on `status` that only the probe refreshed, and this — so connecting
   * an account in Settings left the footer on the same screen saying the vault was
   * local until the next lock.
   */
  sync: SyncStatus
  /**
   * The backend's nearby sync status, verbatim, from `nearby:status` and the
   * one `nearby_status` read made once that is listened for. Null until either
   * lands, which every reader treats as "this build cannot do it": nothing
   * about nearby is drawn on a guess.
   */
  nearby: NearbyStatus | null
  /** Whether Rust hears the OS locking; changes between probes (`OsLockStatus`). */
  osLock: OsLockStatus
  setupAccount: SetupAccountState
  /**
   * The account's vaults that are not workspaces on this device, as the last
   * sync run reported them (`workspaces:remote`). Settings › Workspaces offers
   * to restore them. They are one connection's listing, and last no longer
   * than it does: dropped with the session, since they are the open
   * workspace's account's, and dropped when that connection ends or becomes
   * another (`adoptSync`). The next run of whatever is connected says again.
   */
  remoteVaults: RemotePack[]
  /**
   * How many sessions have been dropped (`clearSession`): a stamp for work in
   * the webview that awaits with nothing of the session in hand — a photo being
   * read for a scan — so it can tell, on resuming, that the session that asked
   * is gone and the one now open (this vault's or another workspace's) never
   * asked for it. The Rust side keeps the same check around its own awaits.
   */
  locks: number
  /** The latest `vault:locked` epoch; `enterMain` refuses results older than it. */
  lockedAt: number
  /**
   * A backup the OS asked the app to open (`file:opened`), waiting for a
   * screen that can take it: the restore step on a fresh install, Settings ›
   * Import once a vault is open. Kept across a lock — the vault has to be
   * unlocked before anything can be imported into it — and cleared by the
   * screen that takes it (`claimOpenedFile`).
   */
  openedFile: string | null
  /**
   * The transfer another app handed over through the system, as Rust holds it:
   * which arrival, and whether Import has put it on screen yet. `null` when
   * none is held. Rust is what knows, and says so whenever it changes; this is
   * a copy, kept so that what routes to Import can read it (`setExchange`).
   */
  exchange: { arrival: number; shown: boolean } | null
  /** The newest of Rust's tellings of that to have been applied. */
  exchangeChange: number
  /**
   * The invitation to type the master password once (`ConfirmPassword`) has
   * been up since the app started. It comes up at most once per launch: with
   * the default one-minute auto-lock, a device that unlocks by biometrics
   * alone would otherwise meet it at every unlock. Not persisted, and kept
   * across locks.
   */
  passwordConfirmShown: boolean
  update: {
    // Version + release notes of a newer release a check found (null = none).
    version: string | null
    notes: string | null
    // Whether that release is downloaded and waiting for a restart, or only
    // known of: found with automatic updates off and not asked for yet.
    staged: boolean
    // Transient status of a manual update check (null = idle).
    status: UpdateCheckStatus
  }
}

const NO_UPDATE: AppState['update'] = { version: null, notes: null, staged: false, status: null }

const ACCOUNT_IDLE: SetupAccountState = {
  status: 'idle',
  provider: null,
  files: [],
  selectedId: null,
  error: null
}

export const initialApp: AppState = {
  // The auth screen is the default; setup is reached explicitly via `flowSetup`
  // once the probe says there is nothing on disk. With `status` null nothing
  // biometric is drawn before the probe answers.
  flow: 'auth',
  status: null,
  switching: false,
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
  nearby: null,
  osLock: { supported: false, seq: 0 },
  setupAccount: ACCOUNT_IDLE,
  remoteVaults: [],
  locks: 0,
  lockedAt: 0,
  openedFile: null,
  exchange: null,
  exchangeChange: 0,
  passwordConfirmShown: false,
  update: NO_UPDATE
}

export const useApp = create<AppState>()(() => initialApp)

// --- launch probe -----------------------------------------------------------------

/**
 * Take a probe's answer wholesale (see `boot.ts`). `sync` is lifted out of it
 * into its own slot rather than read off `status`: the probe is only one of
 * the two things that report sync, and the events that report the rest write
 * here too — so its snapshot goes through the same ordering they do.
 *
 * The settings it carries go to the prefs store every time, not only at boot:
 * a probe that answers late — the shell's own re-ask after the boot probe
 * failed — is then the first word on the stored theme and accent, and the
 * prefs store's subscriber paints the document from whatever changed.
 *
 * With a `mark` (see `prefsMark`, taken when the probe went out) the settings
 * are taken only if no preference write has overtaken the probe since; the
 * boot path passes none, since nothing can have been written before it.
 */
export const setApp = (status: AppStatus, mark?: number) => {
  const before = useApp.getState().status?.workspaces
  useApp.setState(state => ({ status, ...adoptSync(state, newer(state.sync, status.sync)) }))
  // A lockbox came or went: what search holds of the others is not all of them.
  if (before && lockboxIds(before) !== lockboxIds(status.workspaces)) dropOtherLockboxes()
  if (mark === undefined) hydratePrefs(status.settings)
  else hydrateFromProbe(status.settings, mark)
}

const lockboxIds = (workspaces: AppStatus['workspaces']) => workspaces.map(w => w.id).join('\n')

/**
 * Of two snapshots, the one the backend produced later. The probe and the
 * `sync:status` event are two routes for the same fact, and a probe taken just
 * before a transition can resolve after the event that transition emitted;
 * without this it would put the older state back on screen. Equal sequence
 * numbers mean the same transition, and the incoming copy is taken so a
 * `configured` that changed without a transition still lands. The same holds
 * for any status that reaches the webview both as an answer and as an event.
 */
export const newer = <T extends { seq: number }>(held: T, incoming: T): T =>
  incoming.seq >= held.seq ? incoming : held

/**
 * The one way a sync status enters the store, whichever route brought it (the
 * probe, the `sync:status` event, an unlock's result), so that what belongs to
 * a connection goes when the connection does.
 *
 * `remoteVaults` is the listing of the account that was connected when a run
 * reported it. Once the status says that connection has ended, or names
 * another provider, the listing describes an account this vault no longer
 * reaches: kept, it would be offered for restore with no credentials behind
 * it, and counted as the next account's until a run of that one succeeded. A
 * status names a provider, not an account, which is enough: moving to another
 * account of the same provider passes through a disconnect.
 */
const adoptSync = (
  state: AppState,
  sync: SyncStatus
): Pick<AppState, 'sync' | 'remoteVaults'> => {
  const was = syncProvider(state.sync)
  const kept = was === null || was === syncProvider(sync)
  return { sync, remoteVaults: kept ? state.remoteVaults : [] }
}

/**
 * Whether this platform has a text recognizer at all — a build-time fact about
 * the OS, so it is read off the probe rather than copied into the session's own
 * state and re-asked on every unlock.
 */
export const useScanSupported = () => useApp(state => state.status?.scanSupported ?? false)

const NO_PROVIDERS: Provider[] = []

/**
 * The providers this build can connect, as the probe reported them — a fact
 * about the build, like `scanSupported`. Nothing before the probe lands: every
 * picker sits on a screen the probe's answer routed to, so none is drawn with
 * nothing known, and an empty row is the honest fallback if one ever were.
 */
export const useProviders = () => useApp(state => state.status?.providers ?? NO_PROVIDERS)

/**
 * Ask again, after something that can change the answer: an unlock, a lock, an
 * enrollment. Resolves with what it stored — or null, keeping the last known
 * answer, if the call failed — and never rejects, so no caller has to guard it.
 */
export const refreshApp = (): Promise<AppStatus | null> => {
  // Stamped before the request leaves, so a write issued while it is out — or
  // still unanswered — outranks the settings it brings back.
  const mark = prefsMark()
  return appStatus()
    .then(status => {
      setApp(status, mark)
      return status
    })
    .catch(() => null)
}

// --- flow -----------------------------------------------------------------------

export const flowSetup = () => useApp.setState({ flow: 'setup' })
const flowAuth = () => useApp.setState({ flow: 'auth' })
export const flowMain = () => useApp.setState({ flow: 'main' })

// The lock screen reads its gate off `status`, so a lock re-runs the probe:
// whether a key is enrolled can have changed since the last one. Asked rather
// than assumed — hardcoding `false` here is how the Touch ID button used to
// vanish on every in-session lock.
//
// Routed first, probed second. The session is already gone by the time this
// runs, and waiting on the probe kept the main shell — with its live chords and
// an empty list — on screen until the answer came back. The lock screen draws
// the last known gate meanwhile and re-renders when the probe lands.
export const showLockScreen = () => {
  flowAuth()
  return refreshApp()
}

/**
 * Forget whether biometrics open the vault, for when the probe that would say
 * could not be had after a workspace switch. One enrollment serves the device,
 * but whether it opens a given workspace is that workspace's own answer (its
 * key has to be sealed under the enrolled one), so the gate last known belongs
 * to the workspace that was left. `false` is the safe default: a gate that is
 * not offered, rather than one that is offered and refused.
 *
 * Only a fallback. Clearing it up front, ahead of every switch, took the Touch
 * ID segment off the passphrase card for the round trip and put it back when
 * the probe landed — the card visibly blinked on each switch.
 */
export const forgetBiometricGate = () =>
  useApp.setState(state =>
    state.status
      ? { status: { ...state.status, biometric: { ...state.status.biometric, available: false } } }
      : {}
  )

export const setSwitching = (switching: boolean) => useApp.setState({ switching })

// Everything the unlocked session put in the stores. A lock has to drop all of
// it — it outlives the session otherwise, and the next unlock (of this or any
// other vault) opens onto the previous one's rows. Session-shaped state (flow,
// sync, update, prefs, locale) is deliberately kept.
//
// The favicon cache goes with them: it is keyed by hostname and holds the icons
// of the rows that were on screen, so leaving it would carry one vault's sites
// into the next unlock — of this vault or of another workspace. The emblem
// cache goes for the same reason, with its passports' countries.
export const clearSession = () => {
  resetVault()
  resetUi()
  resetPlaintext()
  dropOtherLockboxes()
  resetFavicons()
  resetEmblems()
  cancelScheduledSync()
  useApp.setState(state => ({ remoteVaults: [], locks: state.locks + 1 }))
}

// "Download icons" is honoured by Rust, which answers a lookup from the
// lockbox's cache alone while it is off. Switched on, everything on screen
// asks again, since what it was told while off is no longer the answer — but
// only once Rust holds the new value, or the asking would be answered by the
// old one. Switched off, nothing is withdrawn: the icons already shown are the
// cached ones, which stay.
//
// A write Rust did not keep is not left looking as if it had been: Rust goes
// on acting on the value it holds, and a switch that reads off while icons are
// still being downloaded says the opposite of what is happening. The switch
// goes back to that value and says so.
//
// The switch itself moves at once, every time. The writes behind it go out
// one at a time, each for the choice as it stands when the one before has
// been answered, until Rust holds it — so what Rust holds is always known,
// which two writes out together would each have to guess at, and a flip made
// while a write is out is neither lost nor shown late.
let iconsWanted = true
let iconsSaving = false

export const setFetchIcons = (on: boolean) => {
  // What Rust holds, when nothing is being written.
  const held = usePrefs.getState().fetchIcons
  iconsWanted = on
  usePrefs.setState({ fetchIcons: on })
  if (!iconsSaving) void saveFetchIcons(held)
}

const saveFetchIcons = async (held: boolean) => {
  iconsSaving = true
  while (iconsWanted !== held) {
    const want = iconsWanted
    if (!(await writePref('fetchIcons', want))) {
      iconsWanted = held
      showNotice(t('Could not save. Please try again.'))
      break
    }
    held = want
    if (want) {
      refreshFavicons()
      refreshEmblems()
    }
  }
  // Over the last answer, which showed the choice it was written for.
  usePrefs.setState({ fetchIcons: held })
  iconsSaving = false
}

/**
 * `request`'s answer, or `null` when the session that asked is gone by the time
 * it lands (`locks`): the vault locked, or another lockbox was opened. What
 * Rust answers then — rows, an id to select, an error to tell — belongs to the
 * lockbox that was open, and the one open now never asked for it. Rust keeps
 * the same check around its own awaits, so nothing is written there either.
 *
 * For a write whose caller shows nothing once the session is gone: a save, a
 * copy. A caller that reports the outcome itself — a `.env` moved out of a
 * file on disk — must hear the error, and keeps its own check.
 */
export const inSession = async <T>(request: () => Promise<T>): Promise<T | null> => {
  const session = useApp.getState().locks
  const gone = () => useApp.getState().locks !== session
  try {
    const answer = await request()
    return gone() ? null : answer
  } catch (error) {
    if (gone()) return null
    throw error
  }
}

/** What the last sync run found in the account and not here. */
export const setRemoteVaults = (files: RemotePack[]) => useApp.setState({ remoteVaults: files })

// Manual lock, from anywhere (top chrome, Settings, palette). Nothing to do
// here but ask: the backend emits `vault:locked` for every lock there is, and
// the single reaction to it (events.ts) drops the session and shows the lock
// screen — for this, for the autolock, for the tray and for a workspace switch.
export const lockVault = () => lock().catch(() => {})

export const lockHeard = (epoch: number) =>
  useApp.setState(state => ({ lockedAt: Math.max(state.lockedAt, epoch) }))

/**
 * The one way into the vault's screens. Refuses a result whose session a lock
 * has since ended, as its response can arrive after the lock's event.
 */
export const enterMain = async (result: UnlockResult): Promise<boolean> => {
  if (result.session < useApp.getState().lockedAt) return false
  // The rows, and with them the session's first audit (see `setEntries`).
  setEntries(result.entries)
  flowMain()
  // A biometric unlock on a device with no typed proof of the master password
  // asks for one, now that it is the session on screen: raised any earlier, a
  // lock racing the answer would leave it up for whatever unlock came next.
  // Once per launch, whatever became of it.
  if (result.confirmPassword && !useApp.getState().passwordConfirmShown) {
    useApp.setState({ passwordConfirmShown: true })
    openPasswordConfirm()
  }
  // A backup the OS opened while the vault was locked (or before it existed),
  // or another app's data handed over then, has waited for this: the only
  // screen that can import it is now reachable.
  if (importWaiting(useApp.getState())) openSettings('import')
  // Not on mobile, where focusing raises the on-screen keyboard.
  else if (!isMobile) focusSearch()
  // The unlock result carries whether this vault syncs; everything else about
  // sync arrives as `sync:status` once a flow or a run happens. No re-probe:
  // `initialized` and `scanSupported` cannot have changed, and this is the one
  // answer an unlock does change.
  //
  // Which provider: the status the launch probe gave for an existing vault,
  // or — for a vault that was just created or restored behind a first-run or
  // Settings connect, which no status has described yet — the account that
  // connect was for. Without that, the gap until the first run's status read
  // as Google Drive (`syncProvider`'s fallback) and showed Drive-only controls
  // over a Dropbox vault.
  useApp.setState(state =>
    adoptSync(state, {
      ...state.sync,
      configured: result.syncConfigured,
      provider: result.syncConfigured
        ? (state.sync.provider ?? state.setupAccount.provider)
        : null
    })
  )
  // One run on unlock: this device may have been off while another pushed,
  // and it may itself be holding writes a previous session never published.
  if (result.syncConfigured) syncNow().catch(() => {})
  return true
}

// --- a backup the OS opened with the app -------------------------------------------

/**
 * The OS handed over a backup (a double-clicked `.rowel` or `.swftx`). Where it
 * goes depends on the flow: the first run's restore step and Settings › Import
 * each watch `openedFile` and claim it when they are on screen. An unlocked
 * vault is sent to Import at once; a locked one gets there through `enterMain`.
 */
export const fileOpened = (path: string) => {
  useApp.setState({ openedFile: path })
  if (useApp.getState().flow === 'main') openSettings('import')
}

/** A screen took the file, so nothing else offers it again. */
export const claimOpenedFile = (): string | null => {
  const path = useApp.getState().openedFile
  if (path) useApp.setState({ openedFile: null })
  return path
}

// --- another app's data, handed over through the system ----------------------------

/**
 * What Rust holds now: announced (`exchange:held`), or asked (`syncExchange`).
 * A telling older than one already applied is dropped — the answer to the
 * launch's question can land after the arrival that followed it.
 *
 * A transfer not known before is new, and is routed as an opened backup is,
 * though only Settings › Import takes it: it merges into an open vault, so an
 * unlocked one is sent there at once and a locked one gets there through
 * `enterMain`. One already known is left as it is, shown or not.
 */
export const setExchange = ({ arrival, change }: ExchangeHeld) => {
  const state = useApp.getState()
  if (change <= state.exchangeChange) return
  const known = arrival === (state.exchange?.arrival ?? null)
  useApp.setState({
    exchangeChange: change,
    ...(!known && { exchange: arrival === null ? null : { arrival, shown: false } })
  })
  if (!known && arrival !== null && state.flow === 'main') openSettings('import')
}

/**
 * Ask Rust what it holds: once the shell listens, for a transfer that arrived
 * before it did and was never heard announced.
 */
export const syncExchange = () =>
  exchangeHeld()
    .then(setExchange)
    .catch(() => {})

/**
 * Import put the transfer on screen, so nothing else is sent there for it. It
 * is still held, and still Import's to show whenever that section comes back.
 */
export const exchangeShown = (arrival: number) =>
  useApp.setState(state =>
    state.exchange?.arrival === arrival ? { exchange: { arrival, shown: true } } : {}
  )

/**
 * Whether something is waiting for Settings › Import to take it: a backup the
 * OS opened, or a transfer it has not shown yet. What decides that Import is
 * where to go.
 */
export const importWaiting = (state: AppState) =>
  state.openedFile !== null || (state.exchange !== null && !state.exchange.shown)

// --- sync -----------------------------------------------------------------------

/**
 * How long a write waits before it is published.
 *
 * A push is the whole vault, so firing one per write would send the same
 * snapshot several times over during a run of quick edits. The timer resets on
 * every write, so a burst costs one push once it settles — and two seconds is
 * enough to settle a burst, since writes are form submits rather than
 * keystrokes. A write that lands while a run is already in flight is not lost
 * either: the backend keeps the request and runs once more when that run ends.
 * The debounce lives here rather than in the backend because the backend has
 * no write hook. A quit inside the window loses nothing: the next unlock runs
 * a sync anyway.
 */
const SYNC_DEBOUNCE_MS = 2_000

let syncTimer: ReturnType<typeof setTimeout> | undefined

// Drops a write waiting to be published. Called on lock: the backend has no key
// to push with any more, and the next unlock syncs anyway.
const cancelScheduledSync = () => {
  if (syncTimer) clearTimeout(syncTimer)
  syncTimer = undefined
}

export const scheduleSync = () => {
  if (!useApp.getState().sync.configured && !useApp.getState().nearby?.enabled) return
  cancelScheduledSync()
  syncTimer = setTimeout(() => {
    syncTimer = undefined
    syncNow().catch(() => {})
  }, SYNC_DEBOUNCE_MS)
}

export const setSyncStatus = (sync: SyncStatus) =>
  useApp.setState(state => adoptSync(state, newer(state.sync, sync)))

export const setNearbyStatus = (nearby: NearbyStatus) =>
  useApp.setState(state => ({ nearby: state.nearby ? newer(state.nearby, nearby) : nearby }))

export const setOsLockStatus = (osLock: OsLockStatus) =>
  useApp.setState(state => ({ osLock: newer(state.osLock, osLock) }))

// --- first-run account probe -------------------------------------------------------

/**
 * Consent is out. From a press, `provider` says with whom; from the backend's
 * `setup:account:pending`, which names nobody, the one already held stays.
 */
export const setupAccountPending = (provider?: Provider) =>
  useApp.setState(state => ({
    setupAccount: {
      ...ACCOUNT_IDLE,
      status: 'pending',
      provider: provider ?? state.setupAccount.provider
    }
  }))
export const setupAccountProbed = (files: RemotePack[]) =>
  useApp.setState(state => ({
    setupAccount: {
      status: files.length > 0 ? 'found' : 'empty',
      provider: files[0]?.provider ?? state.setupAccount.provider,
      files,
      selectedId: files[0]?.id ?? null,
      error: null
    }
  }))
export const setupAccountFailed = (error: string) =>
  useApp.setState(state => ({
    setupAccount: {
      ...ACCOUNT_IDLE,
      status: 'error',
      provider: state.setupAccount.provider,
      error
    }
  }))
export const setupAccountReset = () => useApp.setState({ setupAccount: ACCOUNT_IDLE })

/**
 * A WebDAV server was picked: its sign-in is typed, so the form takes the
 * place of the consent every other provider's press opens.
 */
export const setupAccountSignIn = () =>
  useApp.setState({ setupAccount: { ...ACCOUNT_IDLE, status: 'signIn', provider: 'webDav' } })

/**
 * Whether the WebDAV form is what the account's screens show: from the pick
 * until the probe answers, and back on it with the reason when the connect
 * failed, so what was typed can be put right where it was typed.
 */
export const typingWebDavSignIn = (account: SetupAccountState): boolean =>
  account.provider === 'webDav' &&
  (account.status === 'signIn' || account.status === 'pending' || account.status === 'error')

/**
 * The restore is in flight. The list and the pick stay, because a wrong
 * password comes straight back to them.
 */
export const setupAccountRestoring = () =>
  useApp.setState(state => ({ setupAccount: { ...state.setupAccount, status: 'restoring' } }))

/**
 * The restore failed and the form is back in the user's hands. Only from
 * `restoring`: the screen may have been left and reset meanwhile, and a form
 * over an emptied list would be worse than the idle row.
 */
export const setupAccountRestoreFailed = () =>
  useApp.setState(state =>
    state.setupAccount.status === 'restoring'
      ? { setupAccount: { ...state.setupAccount, status: 'found' } }
      : {}
  )

/** The user picked one of several vaults; every later step follows this. */
export const setupAccountSelect = (id: string) =>
  useApp.setState(state => ({ setupAccount: { ...state.setupAccount, selectedId: id } }))

/**
 * The vault the flow is about, for the screens that describe or act on one.
 * A selector rather than stored state: it is `files` and `selectedId` read
 * together, and there is nothing to keep in step.
 */
export const selectedRemotePack = (state: AppState): RemotePack | null =>
  state.setupAccount.files.find(file => file.id === state.setupAccount.selectedId) ?? null

// --- updates ----------------------------------------------------------------------

type FoundUpdate = Extract<UpdateCheckResult, { kind: 'available' | 'staged' }>

// Records a release a check found (drives the install / restart toast). One
// that is only available never takes the place of a staged one: the staged
// release is on disk and still waiting for its restart, whichever check
// answered last.
export const setUpdateFound = ({ kind, version, notes }: FoundUpdate) =>
  useApp.setState(state => ({
    update:
      kind === 'available' && state.update.staged
        ? { ...state.update, status: null }
        : { version, notes, staged: kind === 'staged', status: null }
  }))

// Dismisses the toast. A staged update still applies on next launch; one that
// was only found is offered again by the next check.
export const dismissUpdate = () =>
  useApp.setState(state => ({ update: { ...NO_UPDATE, status: state.update.status } }))

const setUpdateStatus = (status: UpdateCheckStatus) =>
  useApp.setState(state => ({ update: { ...state.update, status } }))

// One check with visible feedback for every outcome.
const checkAndReport = async (install: () => boolean) => {
  if (useApp.getState().update.status === 'checking') return
  setUpdateStatus('checking')

  const result = await checkForUpdate(install)
  if (result.kind === 'available' || result.kind === 'staged') {
    setUpdateFound(result)
    return
  }
  // Nothing to report on a build without an updater (mobile ships through the
  // App Store); the control that starts a check is hidden there anyway.
  if (result.kind === 'unsupported') {
    setUpdateStatus(null)
    return
  }

  const status = result.kind === 'uptodate' ? 'uptodate' : 'error'
  // A release that was only found gives way to the outcome, which the toast
  // would otherwise sit on top of. A staged one stays: it is already on disk.
  useApp.setState(state => ({
    update: state.update.staged ? { ...state.update, status } : { ...NO_UPDATE, status }
  }))
  setTimeout(
    () => {
      if (useApp.getState().update.status === status) setUpdateStatus(null)
    },
    status === 'uptodate' ? 4000 : 6000
  )
}

const automatic = () => usePrefs.getState().autoUpdate

// On-demand check. Installs what it finds only when automatic updates are on.
export const runUpdateCheck = () => checkAndReport(automatic)

// The user asked for the release a check found: download and stage it.
export const installUpdate = () => checkAndReport(() => true)

// Launch check: silent unless it finds something, and a no-op in dev (unsigned,
// no endpoint). Follows the same preference as the on-demand one.
export const runStartupUpdateCheck = async () => {
  if (import.meta.env.DEV) return

  const result = await checkForUpdate(automatic)
  if (result.kind === 'available' || result.kind === 'staged') setUpdateFound(result)
}
