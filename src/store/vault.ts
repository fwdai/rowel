import { create } from 'zustand'
import type { Entry, EntryMeta, EntryType } from '@/api/types'
import {
  saveEntry as saveEntryCmd,
  deleteEntry as deleteEntryCmd,
  listDeleted,
  restoreEntry as restoreEntryCmd,
  purgeEntry as purgeEntryCmd,
  setFavorite,
  clearPasswordHistory as clearPasswordHistoryCmd,
  duplicateEntry as duplicateEntryCmd
} from '@/api/vault'
import { addAttachment, addAttachmentBytes, deleteAttachment } from '@/api/attachments'
import { getAudit, type Audit } from '@/api/tools'
import type { EntryDraft } from '@/kinds/draft'
import { isKnownKind } from '@/kinds/known'
import { usePrefs, setPref } from './prefs'
import { useUi, setFilterType, setView } from './ui'
import { inSession, scheduleSync } from './app'

/**
 * What the unlocked vault put on screen: the rows, which one is selected and
 * whether it is being written, plus the audit of them. All of it is session
 * data — `clearSession` wipes it on lock so the next unlock (of this or any
 * other vault) never opens onto the previous one's rows.
 */
export interface VaultState {
  items: EntryMeta[]
  // Tombstones, as the Archive view lists them. Not part of the unlock payload,
  // so this stays empty until the Archive is opened.
  archive: EntryMeta[]
  /**
   * The selected row, by id across live rows and tombstones alike. While a
   * batch is picked it is only where the keyboard sits: nothing is open.
   */
  currentId: string | null
  /**
   * The rows picked for a batch action (⌘-click, ⇧-click, ⌘A): two or more,
   * or none at all — one row picked is just the selection.
   */
  picked: ReadonlySet<string>
  /** Where a ⇧ range grows from, once it is not the selection itself. */
  anchor: string | null
  /** The selected row is open in the editor. */
  editing: boolean
  /** The kind of a new entry being drafted, or null when none is. */
  creating: EntryType | null
  /**
   * The editor that is open holds something not settled yet: changes nobody
   * saved, or a save still out with the backend. Its own word (`useDraft`),
   * kept here for what would take the editor away from outside it
   * (`openItem`) to ask before it does.
   */
  draftPending: boolean
  // Field values waiting for an editor to take them (what a scan read out of an
  // image). Consumed once — `useDraft` folds them into the draft and clears
  // them, so nothing is left to seed the next entry with.
  prefill: Record<string, string> | null
  /**
   * The editor about to open is to come up with the generator over its
   * password row (`editWithGenerator`). Taken once, by that row as it mounts
   * (`takeGenerator`), and set afresh by every way into an editor, so an ask
   * whose editor never opened cannot open the next one's.
   */
  generatorAsked: boolean
  /**
   * What the audit found, by entry id — only ever about rows in `items`, at the
   * versions they are now (see "the audit" below). An entry with no result has
   * no answer yet. Null while there is no answer for anything: before the
   * session's first audit lands, or once every result was dropped.
   */
  audit: Audit | null
  /**
   * When the audit on screen landed (an ISO timestamp), or null before the
   * first. For the report to say; nothing decides anything by it.
   */
  auditedAt: string | null
  /**
   * An answer is on its way: true from any request for an audit until the
   * latest run of this session settles, landed or failed.
   */
  auditing: boolean
  /**
   * Bumped whenever what the vault holds may have changed: every `setEntries`
   * (our writes, a sync merge, an import) and every attachment write. A view
   * that keeps a copy of its own — an entry's files — rereads on it.
   */
  revision: number
}

const NONE: ReadonlySet<string> = new Set()

export const initialVault: VaultState = {
  items: [],
  archive: [],
  currentId: null,
  picked: NONE,
  anchor: null,
  editing: false,
  creating: null,
  draftPending: false,
  prefill: null,
  generatorAsked: false,
  audit: null,
  auditedAt: null,
  auditing: false,
  revision: 0
}

export const useVault = create<VaultState>()(() => initialVault)

// --- selectors ---------------------------------------------------------------

const findEntry = (state: Pick<VaultState, 'items' | 'archive'>, id: string | null) =>
  id === null
    ? null
    : (state.items.find(e => e.id === id) ?? state.archive.find(e => e.id === id) ?? null)

// The selection is an id, so the row it names is always the current one: a
// merge that renamed it shows the new title, one that dropped it shows nothing.
// A batch has no current entry, so everything that acts on the open one — ⌘E,
// the copy chords, a dropped file, the palette — stands down while it is up.
export const selectCurrent = (state: VaultState): EntryMeta | null =>
  selectBatch(state) ? null : findEntry(state, state.currentId)

/**
 * A batch is up. The one test of it, for every surface that changes with it —
 * the bar, the detail pane, the list's padding, the phone's push — so none can
 * think a batch is up while another has let it go.
 */
export const selectBatch = (state: VaultState): boolean => state.picked.size > 0

export const useCurrentEntry = () => useVault(selectCurrent)

// --- selection and drafting ----------------------------------------------------

const NO_BATCH = { picked: NONE, anchor: null }

const NOTHING_OPEN = { currentId: null, editing: false, creating: null, prefill: null, ...NO_BATCH }

export const setNoEntry = () => useVault.setState(NOTHING_OPEN)

/** The open editor's word on whether it holds anything unsettled (`useDraft`). */
export const setDraftPending = (pending: boolean) => useVault.setState({ draftPending: pending })

// Also what a save lands on: selecting the row just written is the same state
// change as selecting any other row.
export const setCurrentEntry = (id: string) =>
  useVault.setState({ currentId: id, creating: null, editing: false, ...NO_BATCH })

export const newEntry = (type: EntryType, prefill?: Record<string, string>) =>
  useVault.setState({
    creating: type,
    editing: false,
    currentId: null,
    prefill: prefill ?? null,
    generatorAsked: false,
    ...NO_BATCH
  })

// --- batch selection -----------------------------------------------------------

// Finder's grammar, which every desktop list shares. Each takes `order`, the
// rows as the list draws them: a range is a run of what is on screen, and a
// selection a query has hidden is never swept into a batch.

// What is picked before this gesture: the batch, or else the open row.
const pickedIn = (state: VaultState, order: readonly string[]): string[] =>
  order.filter(id => (selectBatch(state) ? state.picked.has(id) : id === state.currentId))

// Two rows or more are a batch, with the keyboard on `cursor`; one is simply
// that row selected; none is nothing open.
const settle = (picked: Set<string>, cursor: string, anchor: string | null) => {
  if (picked.size > 1) return { picked, currentId: cursor, anchor, editing: false, creating: null }
  const [only] = picked
  return only ? { currentId: only, editing: false, creating: null, ...NO_BATCH } : NOTHING_OPEN
}

/** ⌘-click: put a row into the batch, or take it out. */
export const togglePicked = (id: string, order: readonly string[]) =>
  useVault.setState(state => {
    const picked = new Set(pickedIn(state, order))
    if (!picked.delete(id)) picked.add(id)
    return settle(picked, id, id)
  })

/**
 * ⇧-click and ⇧↑↓: every row from the anchor to `id`. With `add` (⌘⇧-click)
 * the run joins what is already picked instead of replacing it. The anchor
 * stays put, so a second ⇧-click re-draws the run from the same row.
 */
export const pickRange = (id: string, order: readonly string[], add = false) =>
  useVault.setState(state => {
    const anchor = state.anchor ?? state.currentId
    const from = anchor === null ? -1 : order.indexOf(anchor)
    const to = order.indexOf(id)
    if (from === -1 || to === -1) return settle(new Set([id]), id, null)
    const run = order.slice(Math.min(from, to), Math.max(from, to) + 1)
    return settle(new Set([...(add ? pickedIn(state, order) : []), ...run]), id, anchor)
  })

/** ⌘A: every row the list shows. The keyboard stays where it was. */
export const pickAll = (order: readonly string[]) =>
  useVault.setState(state => {
    if (order.length === 0) return {}
    const { currentId } = state
    const cursor = currentId !== null && order.includes(currentId) ? currentId : order[0]
    return settle(new Set(order), cursor, state.anchor)
  })

/**
 * Hold the batch to the rows the list shows, whatever took the others out of
 * view: a query, a filter, a sync that unstarred or retagged them, a delete.
 * The list calls it each time what it shows changes (List/Manager), so a batch
 * is always a pick out of what is on screen — one row left is simply
 * selected, none is nothing open.
 */
export const keepPicked = (order: readonly string[]) =>
  useVault.setState(state => {
    const kept = new Set(order.filter(id => state.picked.has(id)))
    if (kept.size === state.picked.size) return {}
    const { currentId, anchor } = state
    const cursor = currentId !== null && order.includes(currentId) ? currentId : [...kept][0]
    return settle(kept, cursor, anchor !== null && order.includes(anchor) ? anchor : null)
  })

/**
 * End the batch (Esc, the bar's close) on the row the keyboard is on, opening
 * it: the list keeps its place rather than dropping back to nothing.
 */
export const clearPicked = () =>
  useVault.setState(state => (selectBatch(state) ? NO_BATCH : {}))

export const setPrefill = (prefill: Record<string, string>) => useVault.setState({ prefill })
export const clearPrefill = () => useVault.setState({ prefill: null })

// A tombstone has no editable form: `reveal_entry` refuses deleted rows, so an
// edit would open a pane that can never load its own values and whose save
// would resurrect the entry behind the user's back. Refusing here rather than
// at each entry point means ⌘E, the read header, the palette and anything
// added later all inherit it. An item of a kind this build does not know has
// no form either: it is never revealed, and this build has no fields for it.
const edit = (generator: boolean) => {
  const current = selectCurrent(useVault.getState())
  if (!current || current.deletedAt || !isKnownKind(current.type)) return
  useVault.setState({ editing: true, creating: null, generatorAsked: generator })
}

export const editEntry = () => edit(false)

/**
 * The read view's "Generate new password": the same edit, with the generator
 * coming up over the password row as the editor opens. The row opens it the
 * way its own Generate button does, so the value lands in the draft and the
 * old password goes to the history on save like any other change.
 */
export const editWithGenerator = () => edit(true)

/** Whether the editor just opened was asked for the generator; asks no more. */
export const takeGenerator = (): boolean => {
  const asked = useVault.getState().generatorAsked
  if (asked) useVault.setState({ generatorAsked: false })
  return asked
}

// Starts a new entry of `type` from anywhere (kind picker, palette command,
// a scan), leaving any other view first — a new entry belongs to All Items.
// `setView` clears any half-written draft, so it has to run before `newEntry`.
export const startEntry = (type: EntryType, prefill?: Record<string, string>) => {
  // Only All Items can hold a draft: every other view is a filtered or
  // read-only surface the new entry would immediately fall out of.
  if (useUi.getState().view !== 'items') setView('items')
  newEntry(type, prefill)
}

// --- rows ---------------------------------------------------------------------

// The list is replaced wholesale by a sync merge, an import and our own writes
// alike, so this is where the audit is kept to the rows (see "the audit").
// A selection the incoming rows no longer have is dropped, and the edit with
// it: an edit is an edit *of* the selection, and the phone (whose form is a
// whole screen) would otherwise draw a form with no subject and no way back.
// A batch is held to what the list then shows by the list itself (`keepPicked`).
//
// `samePasswords` is for a write that restamps rows but cannot have touched a
// password — a tag, a star, a cleared history. Their results stay as they
// are, since what was audited has not changed, and no audit is asked for.
// Left out, a write is taken to have changed whatever it restamped: the safe
// reading, and the only cost of a caller forgetting the flag is an audit.
export const setEntries = (items: EntryMeta[], { samePasswords = false } = {}) => {
  const before = useVault.getState()
  const was = versionsOf(before.items)
  const changed =
    !samePasswords &&
    (items.length !== before.items.length || items.some(row => !unchanged(was, row)))

  useVault.setState(state => {
    const kept = findEntry({ items, archive: state.archive }, state.currentId) !== null
    return {
      items,
      currentId: kept ? state.currentId : null,
      editing: kept && state.editing,
      revision: state.revision + 1,
      ...(changed && state.audit && { audit: stillCurrent(state.audit, was, items) })
    }
  })

  // Rows at new versions have no answer until an audit of them lands; a list
  // no audit has described yet, with none out, has none at all.
  if (changed || (before.audit === null && !before.auditing)) void runAudit()
}

const bumpRevision = () => useVault.setState(state => ({ revision: state.revision + 1 }))

export const setArchive = (archive: EntryMeta[]) => useVault.setState({ archive })

// --- the audit -------------------------------------------------------------------

// What the audit on screen says, and whether an answer is on its way, are
// decided here and nowhere else — so no surface that shows a result has to ask
// whether it is still true.
//
// - A result is about the version of its row that was on screen when it was
//   asked for. `setEntries` drops every result whose row is gone or carries a
//   different `updatedAt`, and asks for a new audit whenever the rows' versions
//   change: a save, an archive or a restore, a sync merge, an import are each
//   followed by one. A dropped entry has no result until that audit lands;
//   the report stands on the rest meanwhile and says an audit is out
//   (`auditing`). If that audit fails there is no audit at all: what was on
//   screen may be missing rows, and the report says the check failed rather
//   than go on speaking for the lockbox. The writes that cannot touch a password — a tag, a star, a
//   cleared history — say so (`samePasswords`) and keep their results.
// - Every request is a run, and only the latest run of the session settles
//   anything. An earlier one finishing after it (a check started with
//   monitoring on, outlasting the one started when it was turned off), or one
//   from before a lock, changes nothing: no result stored, `auditing` left as
//   the latest run has it.

let auditRun = 0

// Each row's version, by id: what a result is about.
const versionsOf = (items: readonly EntryMeta[]) =>
  new Map(items.map(row => [row.id, row.updatedAt]))

// Whether a row is at the version an earlier list had it at. Compared for
// equality alone, never ordered: a row merged in from another device can carry
// an older stamp than anything here and still be a new version of it.
const unchanged = (was: ReadonlyMap<string, string | undefined>, row: EntryMeta) =>
  was.has(row.id) && was.get(row.id) === row.updatedAt

// The audit as it stands over a new list: the results still about their rows.
// With none left there is no audit at all, as before the first — an empty one
// says the lockbox holds no password, which nobody has checked.
const stillCurrent = (
  audit: Audit,
  was: ReadonlyMap<string, string | undefined>,
  items: readonly EntryMeta[]
): Audit | null => {
  const kept = items.filter(row => row.id in audit && unchanged(was, row))
  return kept.length > 0 ? Object.fromEntries(kept.map(row => [row.id, audit[row.id]])) : null
}

/** An audit's answer, taken as the current one: a run still out was asked before it. */
export const auditDone = (audit: Audit) => {
  auditRun++
  useVault.setState({ audit, auditedAt: new Date().toISOString(), auditing: false })
}

/** Audit the rows as they are now. */
export const runAudit = () => {
  const run = ++auditRun
  useVault.setState({ auditing: true })
  return getAudit(usePrefs.getState().breachCheck).then(
    audit => {
      if (run === auditRun) auditDone(audit)
    },
    () => {
      if (run === auditRun) useVault.setState({ audit: null, auditedAt: null, auditing: false })
    }
  )
}

// What an audit run with monitoring off says about leaks: nothing, either way.
const withoutBreaches = (audit: Audit): Audit =>
  Object.fromEntries(
    Object.entries(audit).map(([id, item]) => [
      id,
      { ...item, breached: false, breachCount: undefined }
    ])
  )

// Breach monitoring decides what the audit reports, so flipping it re-runs the
// audit at once. Switched off, the last run's lookups are withdrawn on the
// spot rather than when the new run lands: nothing is being looked up, so
// nothing on screen may say what a lookup found.
export const setBreachCheck = (on: boolean) => {
  setPref('breachCheck', on)
  if (!on) useVault.setState(state => ({ audit: state.audit && withoutBreaches(state.audit) }))
  void runAudit()
}

const now = () => new Date().toISOString()

// Complete a draft into a full entry: existing entries keep their id/createdAt,
// new ones get a fresh id and timestamps. The backend restamps updatedAt on save.
const buildEntry = (draft: EntryDraft): Entry =>
  draft.id
    ? ({ ...draft, updatedAt: now() } as Entry)
    : ({ ...draft, id: crypto.randomUUID(), createdAt: now(), updatedAt: now() } as Entry)

// Insert or replace metadata rows in the list, keeping it a fresh array.
const upsert = (items: EntryMeta[], ...metas: EntryMeta[]): EntryMeta[] => {
  const fresh = new Map(metas.map(meta => [meta.id, meta]))
  const known = new Set(items.map(item => item.id))
  return [
    ...items.map(item => fresh.get(item.id) ?? item),
    ...metas.filter(meta => !known.has(meta.id))
  ]
}

// The core takes one row per command, so a batch is that many calls at once.
// What lands is applied whatever else fails — those rows really did change —
// and the first failure is thrown after, for the caller to report.
const each = async <T>(ids: readonly string[], op: (id: string) => Promise<T>) => {
  const results = await Promise.allSettled(ids.map(id => op(id)))
  const failure = results.find(result => result.status === 'rejected')
  return {
    done: new Set(ids.filter((_, i) => results[i].status === 'fulfilled')),
    values: results.flatMap(result => (result.status === 'fulfilled' ? [result.value] : [])),
    rethrow: () => {
      if (failure) throw failure.reason
    }
  }
}

export const saveEntry = async (draft: EntryDraft) => {
  const meta = await inSession(() => saveEntryCmd(buildEntry(draft)))
  if (!meta) return
  setEntries(upsert(useVault.getState().items, meta))
  landOn(meta)
  scheduleSync()
}

// A row just written — saved, or made as a copy — always lands somewhere the
// user can see it, open: a filter or a view that would hide it is left rather
// than silently swallowing it. A kind filter that is not its kind is dropped.
// The Tags view without its tag — an edit dropped it — is nothing, and
// Favorites does not list a row with no star, which a copy never has: both
// give way to All Items.
const landOn = (meta: EntryMeta) => {
  const { view, filterType, filterTag } = useUi.getState()
  if (filterType && filterType !== meta.type) setFilterType(null)
  if (filterTag && !meta.tags.includes(filterTag)) setView('items')
  if (view === 'favorites' && !meta.favorite) setView('items')
  setCurrentEntry(meta.id)
}

// Writes an entry's tags back without an editor — the phone's picker. The
// secrets go back exactly as they were revealed, so to the core this is an
// edit that changed nothing but the tags: the row restamps, re-reveals and
// syncs as after any save, and what the audit said of it stands. Unlike
// `saveEntry` it leaves the screen alone: the picker has closed before the write lands, and by then the
// user may have gone back or opened a draft, which a re-selection here would
// take away. The row is replaced where it is; the selection, if it is still
// this row, stays by `setEntries`'s own rule.
//
// A write for a row that is no longer live is dropped, and so is the answer
// to one that was live when it left: the picker queues its saves, and one
// still waiting when the entry is archived (or a sync merge takes it) must
// not reach the core, whose save would bring the row back — `save_entry` is
// an upsert, and a tombstone saved over is a tombstone no more. One already
// out when the archive lands comes back with a row the list no longer has,
// which `upsert` would append as live again; it is let go instead.
export const saveTags = async (entry: Entry, tags: string[]) => {
  const live = () => useVault.getState().items.some(row => row.id === entry.id)
  if (!live()) return
  const meta = await saveEntryCmd(buildEntry({ ...entry, tags }))
  if (!live()) return
  setEntries(upsert(useVault.getState().items, meta), { samePasswords: true })
  scheduleSync()
}

// What the UI calls "Archive": the backend op is a tombstone, so the rows only
// leave All Items — `loadArchive` still lists them.
export const deleteEntries = async (ids: readonly string[]) => {
  const { done, rethrow } = await each(ids, deleteEntryCmd)
  if (done.size) {
    setEntries(useVault.getState().items.filter(e => !done.has(e.id)))
    setNoEntry()
    scheduleSync()
  }
  rethrow()
}

export const deleteEntry = (id: string) => deleteEntries([id])

export const loadArchive = async () => {
  try {
    setArchive(await listDeleted())
  } catch {
    // Keep the last known list: a failed read is not an empty Archive, and
    // there is nothing the user can do about it from here.
  }
}

// Restore and purge both take the rows out of the Archive and leave nothing
// selected: the detail pane must not keep showing a row this view no longer has.
const dropFromArchive = (ids: ReadonlySet<string>) => {
  setArchive(useVault.getState().archive.filter(e => !ids.has(e.id)))
  setNoEntry()
}

export const restoreEntries = async (ids: readonly string[]) => {
  const { done, values, rethrow } = await each(ids, restoreEntryCmd)
  if (done.size) {
    setEntries(upsert(useVault.getState().items, ...values))
    dropFromArchive(done)
    scheduleSync()
  }
  rethrow()
}

export const restoreEntry = (id: string) => restoreEntries([id])

export const purgeEntries = async (ids: readonly string[]) => {
  const { done, rethrow } = await each(ids, purgeEntryCmd)
  if (done.size) {
    dropFromArchive(done)
    scheduleSync()
  }
  rethrow()
}

export const purgeEntry = (id: string) => purgeEntries([id])

// Stars or unstars a batch. The rows stay picked — they are all still there —
// except where unstarring takes them out of the view, as in Favorites.
export const favoriteEntries = async (ids: readonly string[], favorite: boolean) => {
  const { values, rethrow } = await each(ids, id => setFavorite(id, favorite))
  if (values.length) {
    setEntries(upsert(useVault.getState().items, ...values), { samePasswords: true })
    if (!favorite && useUi.getState().view === 'favorites') setNoEntry()
    scheduleSync()
  }
  rethrow()
}

export const toggleFavorite = async (id: string) => {
  const entry = useVault.getState().items.find(e => e.id === id)
  if (!entry) return
  const meta = await setFavorite(id, !entry.favorite)
  setEntries(upsert(useVault.getState().items, meta), { samePasswords: true })
  // Un-starring inside Favorites drops the row out of the view, so keeping it
  // selected would leave the detail pane on an entry the list no longer has.
  if (useUi.getState().view === 'favorites' && !meta.favorite) setNoEntry()
  else setCurrentEntry(meta.id)
  scheduleSync()
}

// A row Rust wrote on its own — a `.env` moved in from Health's "On this
// computer" — listed and synced as a save is. It holds no password, so what
// the audit said stands.
export const addWritten = (meta: EntryMeta) => {
  setEntries(upsert(useVault.getState().items, meta), { samePasswords: true })
  scheduleSync()
}

// The row's `updatedAt` moves, which is what makes the open entry reveal
// itself again (see `useRevealed`) — and come back without its history.
export const clearPasswordHistory = async (id: string) => {
  const meta = await clearPasswordHistoryCmd(id)
  setEntries(upsert(useVault.getState().items, meta), { samePasswords: true })
  scheduleSync()
}

// Copies an item into a new one and opens the copy in the editor, where its
// title is the first thing to change. Answers how many of the original's
// files did not come along (see `Duplicated`), and nothing of a copy asked
// for in a session that is gone (`inSession`).
//
// A copy with files takes a while, and the user is not held for it. The copy
// is opened only if the screen is still where it was asked from: the original
// open, nothing being edited or drafted. Anywhere else — another item open,
// an editor with whatever was typed into it — the copy is listed and left at
// that, rather than taking the screen from what the user has gone on to.
export const duplicateEntry = async (id: string, title: string): Promise<number> => {
  const duplicated = await inSession(() => duplicateEntryCmd(id, title))
  if (!duplicated) return 0
  const { entry, attachmentsSkipped } = duplicated
  setEntries(upsert(useVault.getState().items, entry))
  const { currentId, editing, creating } = useVault.getState()
  if (currentId === id && !editing && creating === null) {
    landOn(entry)
    edit(false)
  }
  scheduleSync()
  return attachmentsSkipped
}

// --- attachments ----------------------------------------------------------------

// An entry's files are listed by the entry itself (`useAttachments`), but a
// change to them is a change to the vault like any other: published, and
// announced through `revision` so the open list rereads.

export const attachFile = async (entryId: string, path: string) => {
  await addAttachment(entryId, path)
  bumpRevision()
  scheduleSync()
}

// The same write, for a file the webview holds rather than one on disk.
export const attachBytes = async (entryId: string, name: string, bytes: Uint8Array) => {
  await addAttachmentBytes(entryId, name, bytes)
  bumpRevision()
  scheduleSync()
}

export const removeAttachment = async (id: string) => {
  await deleteAttachment(id)
  bumpRevision()
  scheduleSync()
}

// A run still out when the vault locks is the locked session's: it settles
// nothing (see "the audit").
export const resetVault = () => {
  auditRun++
  useVault.setState(initialVault, true)
}
