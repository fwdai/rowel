import { create } from 'zustand'
import type { EntryMeta, EntryType } from '@/api/types'
import type { SshKeyPair } from '@/api/tools'
import type { AgentGrantAsk, AssociateAsk, BrowserConsent, PasskeyAsk } from '@/api/browser'
import type { KitDraft } from '@/api/recovery'
import type { TransferMode } from './across'
import { inFilter, type HealthFilter } from '@/health/rows'
import { loadArchive, setCurrentEntry, setNoEntry, useVault, selectCurrent } from './vault'

/**
 * The surfaces open over the vault and how the list is narrowed. Everything
 * here is session data — a lock drops it with the rows (`clearSession`): a
 * share dialog's link is live credentials that must not stay on screen behind
 * whoever unlocks next. Nothing that outlives a session belongs here, which is
 * why what the *platform* can do (scanning) is read off the launch probe.
 */

// `tags` is the vault by one tag (`filterTag`): every item carrying it, from
// across the vault, with the Tags tile lit. Entered through `showTag`.
// `health` is the audit's report, with the items it found something wrong
// with listed beside it (`healthFilter`).
export type View = 'items' | 'favorites' | 'health' | 'archive' | 'tags'

// The Settings sections, in nav order.
export type Section =
  | 'sync'
  | 'security'
  | 'audit'
  | 'import'
  | 'language'
  | 'keyboard'
  | 'browser'
  | 'workspaces'

/** Why a scan produced no fields. The copy for each lives in `Scan/Status`. */
export type ScanError = 'unreadable' | 'unsupported' | 'failed'

// Receives the generated value when the user confirms. The login form supplies
// one to fill its password field; the standalone ⌘G flow leaves it null and the
// dialog just copies.
export type GeneratorApply = (value: string) => void

// The SSH counterpart: a key is three draft fields, not one string, so the ssh
// editor's Generate button takes the whole pair. Opening this way also picks
// the dialog's mode — there is nothing else to generate from that row.
export type SshApply = (pair: SshKeyPair) => void

export interface Generator {
  open: boolean
  apply: GeneratorApply | null
  ssh: SshApply | null
}

export interface UiState {
  view: View
  // `null` is "All Items"; a kind is only ever open in the items view.
  filterType: EntryType | null
  // Only the Tags view holds one.
  filterTag: string | null
  // Which issues the Health view lists. Set from its filter and from the
  // report's links alike.
  healthFilter: HealthFilter
  query: string
  palette: boolean
  settings: boolean
  settingsSection: Section
  /**
   * Settings may not be closed or moved off its section: an operation on the
   * open section has claimed something the backend will not give back until it
   * lands (a workspace restore holds the pending Google account), so leaving
   * would only look like backing out. Set by the operation, not by the shell.
   */
  settingsLocked: boolean
  /**
   * A section asked for while Settings was locked (`openSettings` from outside
   * the shell: a backup the OS opened, the palette), gone to when the lock is
   * released. The move is put off rather than refused: what asked for it (the
   * opened file) is still waiting for that section to take it.
   */
  settingsPending: Section | null
  /**
   * A section asked for by name (`openSettings('import')`), until the phone's
   * Settings has gone there. The wide modal needs nothing more than
   * `settingsSection`, which the same ask sets; the phone's holds its own
   * "root or pane" and reads that field never (see `Compact/Settings`), so
   * this is how a move from outside it reaches it.
   */
  settingsRequest: Section | null
  addPicker: boolean
  /**
   * The kind whose second question the picker is on (which document an
   * identity is), or null while it is asking which kind. A surface that
   * already knows the kind opens the picker here (the palette's "Add an
   * identity"); the picker itself steps in and back.
   */
  addPickerKind: EntryType | null
  generator: Generator
  /** The entry being shared, or null when the send dialog is closed. */
  sendFor: string | null
  /**
   * The items about to be moved or copied into another lockbox, while the
   * picker that asks which is up (`Transfer`, mounted once in `Main`).
   */
  transfer: { mode: TransferMode; ids: string[] } | null
  receiveOpen: boolean
  /**
   * File ids of shares that were published after their dialog had moved on,
   * whose revoke has not yet succeeded. A seal that lands late is a live link
   * in the sender's Drive that no screen ever showed; it stays here until it
   * is taken back, and every share surface retries on the way in.
   */
  orphans: string[]
  /**
   * A request to put the caret in the list's search field, as a tick rather
   * than a flag: ⌘F pressed twice running is two requests, and a flag that is
   * already raised is not a second one. `ListColumn/Search` watches it and
   * nothing ever lowers it.
   */
  searchFocus: number
  // Image scanning: the current run. Whether the platform can scan at all is
  // the probe's answer, not session state (`useScanSupported` in `store/app`).
  scanBusy: boolean
  scanError: ScanError | null
  // The phone's "where from?" sheet for a scan (camera, photo library or
  // Files) is up, in place of the Add picker that asked.
  scanSource: boolean
  // The app-level "Copied to Clipboard" pill is up. Raised by `flashCopied`
  // and lowered by it alone, so nothing else has to know the timing.
  copied: boolean
  /**
   * A sentence worth a moment of the user's attention and nothing more — a
   * vault the account held arriving as a workspace on its own, say. Shown by
   * `NoticeToast` for a few seconds, then gone; `null` between notices.
   */
  notice: string | null
  /**
   * The one security decision the browser extension has put to the user —
   * an extension asking to connect, a page's passkey ceremony, or an agent's
   * grant — while its dialog is up. One field for every kind: Rust holds one
   * ask at a time in one slot and gives up on it by itself after a minute,
   * and a newer ask of any kind replaces whatever dialog was left up, so two
   * decisions are never on screen together.
   */
  consentAsk: BrowserConsent | null
  /**
   * How many times the open vault's list of let-in extensions has changed
   * behind the frontend's back — a consent dialog answered while Settings ›
   * Browser extension is open. That section re-reads its status when this
   * moves; nothing renders the number itself.
   */
  browserClientsSeq: number
  /**
   * The same for the agents' rules and grants: a grant dialog answered "for N
   * days", a grant expired or ended. Settings › Browser & agents re-reads
   * both lists when this moves.
   */
  agentsSeq: number
  /**
   * The prompt for the master password another device changed this vault to
   * is up (`PasswordChanged`). Raised from wherever the failure is shown —
   * Settings › Lockboxes, the header's sync chip — and mounted once, in
   * `Main`, so both open the same dialog.
   */
  passwordPrompt: boolean
  /**
   * The recovery kit dialog, mounted once in `Main` (`RecoveryKit`): an offer
   * to make one now, after a password change or a recovery left the session
   * one it may make without the password typed again; or a code already
   * begun (Settings › Security) to show and confirm. `unchanged` names the
   * lockboxes the re-key before it did not reach.
   */
  recoveryKit: RecoveryKitDialog | null
  /**
   * The invitation to type the master password once (`ConfirmPassword`), up
   * once a biometric unlock Rust said should ask for it has been entered
   * (`enterMain`, which raises it at most once per launch). Dropped with the
   * session, and not raised again until the app is started again.
   */
  passwordConfirm: boolean
}

export type RecoveryKitDialog =
  | { step: 'offer'; reason: 'changed' | 'recovered'; unchanged: string[] }
  | { step: 'draft'; draft: KitDraft; unchanged: string[] }

const GENERATOR_CLOSED: Generator = { open: false, apply: null, ssh: null }

const COPIED_TIMEOUT = 2000

// Module-level rather than in the state: the pill's countdown is not something
// anything renders, and keeping it out means `flashCopied` is the only writer
// of `copied`.
let copiedTimer: ReturnType<typeof setTimeout>

export const initialUi: UiState = {
  view: 'items',
  filterType: null,
  filterTag: null,
  healthFilter: 'all',
  query: '',
  palette: false,
  settings: false,
  // General, the first item in the nav. A deep link (the sync chip, an opened
  // backup) says otherwise for its own opening.
  settingsSection: 'language',
  settingsLocked: false,
  settingsPending: null,
  settingsRequest: null,
  addPicker: false,
  addPickerKind: null,
  generator: GENERATOR_CLOSED,
  sendFor: null,
  transfer: null,
  receiveOpen: false,
  orphans: [],
  searchFocus: 0,
  scanBusy: false,
  scanError: null,
  scanSource: false,
  copied: false,
  notice: null,
  consentAsk: null,
  browserClientsSeq: 0,
  agentsSeq: 0,
  passwordPrompt: false,
  recoveryKit: null,
  passwordConfirm: false
}

export const useUi = create<UiState>()(() => initialUi)

// --- transient notices -----------------------------------------------------------

const NOTICE_TIMEOUT = 5000
let noticeTimer: ReturnType<typeof setTimeout>

// A second notice while one is up replaces it and restarts the clock, so the
// later one gets its full few seconds.
export const showNotice = (text: string) => {
  clearTimeout(noticeTimer)
  noticeTimer = setTimeout(() => useUi.setState({ notice: null }), NOTICE_TIMEOUT)
  useUi.setState({ notice: text })
}

// --- clipboard feedback ----------------------------------------------------------

// A copy while the pill is still up restarts its two seconds rather than
// letting the first copy's timer take it down early.
export const flashCopied = () => {
  clearTimeout(copiedTimer)
  copiedTimer = setTimeout(() => useUi.setState({ copied: false }), COPIED_TIMEOUT)
  useUi.setState({ copied: true })
}

// --- views and filters -----------------------------------------------------------

// A tag belongs to the Tags view and a kind to All Items; leaving drops both.
// The Health filter starts over on the way in, and is kept when Health is
// entered again from itself: its tile pressed over an open item goes back to
// the report, not back to the start of the list.
const enterView = (view: View, patch: Partial<UiState> = {}) => {
  useUi.setState(state => ({
    view,
    filterTag: null,
    filterType: null,
    healthFilter: state.view === view ? state.healthFilter : 'all',
    ...patch
  }))
  setNoEntry()
  // Tombstones are not part of the unlock payload, so the Archive reads them
  // when it is opened. Refetching on every visit is also what keeps it honest
  // after a sync merged a peer's deletes.
  if (view === 'archive') void loadArchive()
}

export const setView = (view: View) => enterView(view)

export const showTag = (tag: string) => enterView('tags', { filterTag: tag })

export const setFilterQuery = (query: string) => useUi.setState({ query })

// ⌘F comes off the window, where there is no ref to the field. Asked of the
// store rather than of the DOM: the field is one of ours, so what it should be
// doing is state like everything else on this screen.
export const focusSearch = () =>
  useUi.setState(state => ({ searchFocus: state.searchFocus + 1 }))

// A selection the new filter still shows is kept — narrowing to the kind you
// are already reading shouldn't close it. Only a selection the filter would
// hide is dropped, along with any in-progress new/edit.
const dropHidden = (hidden: (current: EntryMeta) => boolean) => {
  const current = selectCurrent(useVault.getState())
  if (current && hidden(current)) setNoEntry()
}

export const setFilterType = (type: EntryType | null) => {
  useUi.setState({ filterType: type })
  if (type) dropHidden(current => current.type !== type)
}

export const setFilterTag = (tag: string | null) => {
  useUi.setState({ filterTag: tag })
  if (tag) dropHidden(current => !current.tags.includes(tag))
}

export const setHealthFilter = (filter: HealthFilter) => {
  useUi.setState({ healthFilter: filter })
  const { audit } = useVault.getState()
  dropHidden(current => !inFilter(audit?.[current.id], filter))
}

/**
 * Open an item another item's banner names as sharing its password: where it
 * stands, when the list shows it (`order`, the rows as the list draws them);
 * otherwise — outside Favorites or the tag on view, past the search, under
 * another Health filter — in Health under Reused, which lists it with the rest
 * of its cluster. The query goes on the way there: Health is narrowed by it
 * too, and the one that hid the item would hide it again. Either way the row
 * lit in the list is the item open beside it.
 */
export const openReused = (id: string, order: readonly string[]) => {
  if (!order.includes(id)) enterView('health', { healthFilter: 'reused', query: '' })
  setCurrentEntry(id)
}

// --- overlays -----------------------------------------------------------------------

/**
 * The modal surfaces on screen right now, by the id each registered under
 * (`hooks/useDialogPresence`, which every dialog frame calls through the
 * shared focus hook).
 *
 * Window- and document-level accelerators (the detail pane's bare ⏎, the
 * editor's Esc and ⌘⏎, every ⌘ chord in `useShortcuts`) have to stand down
 * while something modal is up, or they fire *behind* it — dismissing a dialog
 * would also discard the draft underneath. Drops are the same question: the
 * open modal may have a drop zone of its own (Settings › Import).
 *
 * Presence rather than a list of this store's own fields: a prompt a component
 * keeps in its own state (the env editor's replace-or-merge question) is as
 * modal as a Settings dialog, and a list here would not know about it. Kept out
 * of `useUi` so a lock's reset cannot zero it under frames that are still
 * mounted and about to unregister themselves.
 */
const useDialogs = create<{ open: ReadonlySet<string> }>()(() => ({ open: new Set() }))

export const registerDialog = (id: string) =>
  useDialogs.setState(state => ({ open: new Set(state.open).add(id) }))

export const unregisterDialog = (id: string) =>
  useDialogs.setState(state => {
    const open = new Set(state.open)
    open.delete(id)
    return { open }
  })

/** Whether a modal surface owns the keyboard and the window, for an event handler. */
export const isModalOpen = () => useDialogs.getState().open.size > 0

/**
 * The surfaces that take an image dropped on the window for themselves — the
 * one-time-code row of a login being edited — so the window-wide scan of a
 * card or a document stands aside while one is mounted. Presence, as for the
 * dialogs above, and kept out of `useUi` for the same reason.
 */
const useImageDrops = create<{ held: ReadonlySet<string> }>()(() => ({ held: new Set() }))

export const claimImageDrops = (id: string) =>
  useImageDrops.setState(state => ({ held: new Set(state.held).add(id) }))

export const releaseImageDrops = (id: string) =>
  useImageDrops.setState(state => {
    const held = new Set(state.held)
    held.delete(id)
    return { held }
  })

/** Whether a dropped image is some surface's other than the scanner's, for an event handler. */
export const imageDropsClaimed = () => useImageDrops.getState().held.size > 0

export const openPalette = () => useUi.setState({ palette: true })
export const closePalette = () => useUi.setState({ palette: false })

// Without a section the modal reopens where it was left, so a deep link (the
// palette, a prompt in the list, something Import must take) is the only thing
// that moves it. Under the lock it opens but moves nothing yet: the section
// asked for waits for `lockSettings(false)`.
export const openSettings = (section?: Section) =>
  useUi.setState(state => ({
    palette: false,
    settings: true,
    ...(state.settingsLocked
      ? { settingsPending: section ?? state.settingsPending }
      : {
          settingsSection: section ?? state.settingsSection,
          settingsRequest: section ?? state.settingsRequest
        })
  }))
// Both refuse while locked, and refuse *here* rather than in the shell: the X,
// Escape, the backdrop, the rail tile and the palette all end up in these
// three, and a lock that any of them could walk around is not one.
export const closeSettings = () =>
  useUi.setState(state => (state.settingsLocked ? {} : { settings: false, settingsRequest: null }))
/** The phone's Settings went where it was asked to, so it is not asked again. */
export const takeSettingsRequest = () => useUi.setState({ settingsRequest: null })
export const setSettingsSection = (section: Section) =>
  useUi.setState(state =>
    state.settingsLocked ? {} : { settingsSection: section, settingsRequest: null }
  )
/**
 * Hold Settings on its current section until `lockSettings(false)`, which
 * then goes to the section asked for meanwhile, if one was.
 */
export const lockSettings = (locked: boolean) =>
  useUi.setState(state =>
    locked
      ? { settingsLocked: true }
      : {
          settingsLocked: false,
          settingsPending: null,
          settingsSection: state.settingsPending ?? state.settingsSection,
          settingsRequest: state.settingsPending ?? state.settingsRequest
        }
  )

// Parameterless on purpose: it is handed straight to buttons and shortcuts as
// their handler, and must not read the event they pass as a kind.
export const openAddPicker = () =>
  useUi.setState({ palette: false, addPicker: true, addPickerKind: null })
/** Open the picker past the kinds, on `kind`'s own question. */
export const openAddPickerAt = (kind: EntryType) =>
  useUi.setState({ palette: false, addPicker: true, addPickerKind: kind })
export const setAddPickerKind = (kind: EntryType | null) => useUi.setState({ addPickerKind: kind })
export const closeAddPicker = () => useUi.setState({ addPicker: false, addPickerKind: null })

export const openGenerator = (apply?: GeneratorApply) =>
  useUi.setState({ generator: { ...GENERATOR_CLOSED, open: true, apply: apply ?? null } })
export const openSshGenerator = (ssh: SshApply) =>
  useUi.setState({ generator: { ...GENERATOR_CLOSED, open: true, ssh } })
export const closeGenerator = () => useUi.setState({ generator: GENERATOR_CLOSED })

// --- sharing -----------------------------------------------------------------------

export const openSend = (entryId: string) => useUi.setState({ sendFor: entryId })
export const closeSend = () => useUi.setState({ sendFor: null })
export const openReceive = () => useUi.setState({ receiveOpen: true })
export const closeReceive = () => useUi.setState({ receiveOpen: false })

// --- moving and copying to another lockbox ------------------------------------------

export const openTransfer = (mode: TransferMode, ids: string[]) =>
  useUi.setState({ palette: false, transfer: { mode, ids } })
export const closeTransfer = () => useUi.setState({ transfer: null })

export const queueOrphan = (fileId: string) =>
  useUi.setState(state => ({
    orphans: state.orphans.includes(fileId) ? state.orphans : [...state.orphans, fileId]
  }))
export const dropOrphan = (fileId: string) =>
  useUi.setState(state => ({ orphans: state.orphans.filter(id => id !== fileId) }))

// --- browser extension -------------------------------------------------------------

export const askBrowser = (ask: AssociateAsk) =>
  useUi.setState({ consentAsk: { kind: 'associate', ask } })
export const askPasskey = (ask: PasskeyAsk) =>
  useUi.setState({ consentAsk: { kind: 'passkey', ask } })
export const askGrant = (ask: AgentGrantAsk) =>
  useUi.setState({ consentAsk: { kind: 'grant', ask } })
/** Close the dialog up for ask `id`, whichever kind — and only that one, not a later ask's. */
export const closeConsentAsk = (id: string) =>
  useUi.setState(state => (state.consentAsk?.ask.id === id ? { consentAsk: null } : {}))
/** Close the grant dialog up for ask `id` — and only that one, not a later ask's. */
export const closeGrantAsk = (id: string) =>
  useUi.setState(state =>
    state.consentAsk?.kind === 'grant' && state.consentAsk.ask.id === id
      ? { consentAsk: null }
      : {}
  )
export const browserClientsChanged = () =>
  useUi.setState(state => ({ browserClientsSeq: state.browserClientsSeq + 1 }))
export const agentsChanged = () => useUi.setState(state => ({ agentsSeq: state.agentsSeq + 1 }))

// --- scanning ---------------------------------------------------------------------

// A new run replaces the previous run's complaint: the user is answering it.
export const openPasswordPrompt = () => useUi.setState({ passwordPrompt: true })
export const closePasswordPrompt = () => useUi.setState({ passwordPrompt: false })

export const offerRecoveryKit = (reason: 'changed' | 'recovered', unchanged: string[] = []) =>
  useUi.setState({ recoveryKit: { step: 'offer', reason, unchanged } })
export const showRecoveryKit = (draft: KitDraft, unchanged: string[] = []) =>
  useUi.setState({ recoveryKit: { step: 'draft', draft, unchanged } })
export const closeRecoveryKit = () => useUi.setState({ recoveryKit: null })

/** After a biometric unlock: invite a typed proof when Rust has none on record. */
export const openPasswordConfirm = () => useUi.setState({ passwordConfirm: true })
export const closePasswordConfirm = () => useUi.setState({ passwordConfirm: false })

export const scanStarted = () => useUi.setState({ scanBusy: true, scanError: null })
export const scanFinished = (error?: ScanError | null) =>
  useUi.setState({ scanBusy: false, scanError: error ?? null })
export const dismissScan = () => useUi.setState({ scanError: null })
export const openScanSource = () => useUi.setState({ scanSource: true })
export const closeScanSource = () => useUi.setState({ scanSource: false })

export const resetUi = () => useUi.setState(initialUi, true)
