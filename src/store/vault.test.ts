import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import type { Entry, EntryMeta, Passkey } from '@/api/types'
import type { Audit, AuditItem } from '@/api/tools'
import { calls, clearCalls, mockCommand, mockCommandOnce, nearbyUnavailable } from '../test/ipc'
import { toEntryMeta } from '../test/meta'
import { deferred, loginEntry } from '../test/utils'
import { subscribeToEvents } from './events'
import {
  useApp,
  usePrefs,
  useUi,
  useVault,
  auditDone,
  runAudit,
  saveTags,
  selectCurrent,
  setEntries,
  setArchive,
  setCurrentEntry,
  editEntry,
  editWithGenerator,
  takeGenerator,
  newEntry,
  saveEntry,
  duplicateEntry,
  clearSession,
  deleteEntry,
  attachFile,
  removeAttachment,
  enterMain,
  setSyncStatus,
  setNearbyStatus,
  setupAccountPending,
  initialApp,
  setFilterType,
  setView,
  lockVault,
  togglePicked,
  pickAll,
  keepPicked,
  setBreachCheck
} from './index'

const meta = (id: string, title = id): EntryMeta =>
  ({ id, type: 'login', title, tags: [], urlHost: '', favorite: false })

const current = () => selectCurrent(useVault.getState())

const connected = () => setSyncStatus({ ...initialApp.sync, configured: true })

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  // A lock is an event: nothing reacts to one without the subscription.
  subscribeToEvents()
  // Echo back the saved entry's metadata, as the real backend does.
  mockCommand('save_entry', ({ entry }) => toEntryMeta(entry as Entry))
})

afterEach(() => vi.useRealTimers())

describe('saveEntry', () => {
  it('creates a new entry and selects it', async () => {
    await saveEntry({ type: 'login', title: 'New', username: 'u', password: 'p' })

    const { items } = useVault.getState()
    expect(items).toHaveLength(1)
    expect(items[0].title).toBe('New')
    expect(current()?.id).toBe(items[0].id)
    expect(calls('save_entry')).toHaveLength(1)
    // Nothing to sync to: this vault is local-only.
    await vi.advanceTimersByTimeAsync(60_000)
    expect(calls('sync_now')).toHaveLength(0)
  })

  it('updates an existing entry', async () => {
    setEntries([meta('a', 'Old')])
    await saveEntry({ id: 'a', type: 'login', title: 'Updated', username: 'u', password: 'p' })

    const { items } = useVault.getState()
    expect(items).toHaveLength(1)
    expect(items[0].title).toBe('Updated')
  })

  it('drops a kind filter that would hide the entry just saved', async () => {
    setFilterType('login')

    await saveEntry({
      type: 'card',
      title: 'Travel Card',
      number: '4111111111111111',
      month: '12',
      year: '30',
      cvc: '123'
    })

    // The row has to be visible for the selection to mean anything.
    expect(useUi.getState().filterType).toBeNull()
    expect(current()?.title).toBe('Travel Card')
  })

  it('keeps a kind filter the saved entry still matches', async () => {
    setFilterType('login')

    await saveEntry({ type: 'login', title: 'New', username: 'u', password: 'p' })

    expect(useUi.getState().filterType).toBe('login')
    expect(current()?.title).toBe('New')
  })

  // A draft spread from a revealed login carries its passkeys, and they reach
  // the backend untouched — while staying out of the list metadata.
  it('carries a login draft passkeys through to the backend', async () => {
    const passkeys: Passkey[] = [
      {
        credentialId: 'Y3JlZDE',
        rpId: 'acme.test',
        userHandle: 'dWgx',
        userName: 'alice',
        userDisplayName: 'Alice',
        counter: 0
      }
    ]

    await saveEntry({ type: 'login', title: 'Acme', username: 'u', password: 'p', passkeys })

    const saved = calls('save_entry')[0].entry as Entry
    expect(saved.type === 'login' && saved.passkeys).toEqual(passkeys)
    expect(useVault.getState().items[0]).not.toHaveProperty('passkeys')
  })
})

// A new item has no star, so Favorites would not list what was just saved in
// it: the save lands in All Items, as it does past a kind filter. A starred
// item edited in Favorites stays there.
describe('a save in Favorites', () => {
  it('lands a row Favorites would not list in All Items, and leaves a starred one', async () => {
    setEntries([{ ...meta('a'), favorite: true }])
    setView('favorites')
    mockCommand('save_entry', ({ entry }) => ({ ...toEntryMeta(entry as Entry), favorite: true }))
    await saveEntry({ id: 'a', type: 'login', title: 'Starred', username: 'u', password: 'p' })
    expect(useUi.getState().view).toBe('favorites')
    expect(current()?.id).toBe('a')

    mockCommand('save_entry', ({ entry }) => toEntryMeta(entry as Entry))
    await saveEntry({ type: 'login', title: 'New', username: 'u', password: 'p' })
    expect(useUi.getState().view).toBe('items')
    expect(current()?.title).toBe('New')
  })
})

describe('duplicateEntry', () => {
  it('lists the copy and opens it for editing', async () => {
    mockCommand('duplicate_entry', () => meta('a-copy'))
    setEntries([meta('a'), meta('b')])
    setCurrentEntry('a')

    await duplicateEntry('a', 'a copy')

    expect(useVault.getState().items.map(item => item.id)).toContain('a-copy')
    expect(useVault.getState().currentId).toBe('a-copy')
    expect(useVault.getState().editing).toBe(true)
  })
})

// A write's answer is the row to list and select. One that lands after the
// session that asked is gone — the vault locked, another lockbox opened — is
// that lockbox's row, and the one open now never asked for it.
describe('an answer that outlives its session', () => {
  it.each([
    [
      'a save',
      'save_entry',
      () => saveEntry({ type: 'login', title: 'Old lockbox', username: 'u', password: 'p' }),
      meta('late', 'Old lockbox')
    ],
    [
      'a duplicate',
      'duplicate_entry',
      () => duplicateEntry('a', 'Old lockbox copy'),
      meta('late', 'Old lockbox copy')
    ]
  ])('%s is left out of the lockbox open now', async (_, command, write, answered) => {
    const answer = deferred<unknown>()
    mockCommand(command, () => answer.promise)
    setEntries([meta('a')])
    const written = write()

    clearSession()
    setEntries([meta('b')])
    answer.resolve(answered)

    await written
    expect(useVault.getState().items.map(item => item.id)).toEqual(['b'])
    expect(useVault.getState().currentId).toBeNull()
    expect(useVault.getState().editing).toBe(false)
  })

  it('tells nobody of a write that failed after its session went', async () => {
    const answer = deferred<unknown>()
    mockCommand('duplicate_entry', () => answer.promise)
    const written = duplicateEntry('a', 'Old lockbox copy')

    clearSession()
    answer.reject({ kind: 'locked' })

    await expect(written).resolves.toBeUndefined()
  })
})

describe('selection', () => {
  it('resolves the selected row across live rows and tombstones', () => {
    setEntries([meta('a')])
    setArchive([{ ...meta('t'), deletedAt: '2024-01-05T00:00:00.000Z' }])

    setCurrentEntry('t')
    expect(current()?.id).toBe('t')
  })

  it('refuses to open a tombstone in the editor', () => {
    setArchive([{ ...meta('t'), deletedAt: '2024-01-05T00:00:00.000Z' }])
    setCurrentEntry('t')

    editEntry()
    expect(useVault.getState().editing).toBe(false)

    editWithGenerator()
    expect(useVault.getState()).toMatchObject({ editing: false, generatorAsked: false })
  })

  it('asks the editor for the generator once, and only the editor it opened', () => {
    setEntries([meta('a')])
    setCurrentEntry('a')

    editWithGenerator()
    expect(useVault.getState()).toMatchObject({ editing: true, generatorAsked: true })
    expect(takeGenerator()).toBe(true)
    expect(takeGenerator()).toBe(false)

    // An ask whose editor never took it (the reveal never landed, say) does
    // not carry over to the next way into an editor.
    editWithGenerator()
    setCurrentEntry('a')
    editEntry()
    expect(takeGenerator()).toBe(false)
    editWithGenerator()
    newEntry('login')
    expect(takeGenerator()).toBe(false)
  })

  it('ends an edit whose row a list replacement dropped', () => {
    setEntries([meta('a')])
    setCurrentEntry('a')
    editEntry()
    expect(useVault.getState().editing).toBe(true)

    setEntries([])

    expect(useVault.getState().editing).toBe(false)
    expect(current()).toBeNull()
  })

  // Everything that acts on the open entry (⌘E, the copy chords, a dropped
  // file) reads it through `selectCurrent`, so a batch opens nothing.
  it('has no current entry while a batch is picked', () => {
    setEntries([meta('a'), meta('b')])
    setCurrentEntry('a')
    togglePicked('b', ['a', 'b'])

    expect([...useVault.getState().picked]).toEqual(['a', 'b'])
    expect(current()).toBeNull()
  })

  // `keepPicked` is what the list calls with the rows it shows: a batch never
  // holds a row out of sight, and never stays up with fewer than two.
  it('holds a batch to the rows shown, settling to a selection when one is left', () => {
    setEntries([meta('a'), meta('b'), meta('c')])
    pickAll(['a', 'b', 'c'])

    keepPicked(['a', 'c'])
    expect([...useVault.getState().picked].sort()).toEqual(['a', 'c'])

    keepPicked(['c'])
    expect(useVault.getState().picked.size).toBe(0)
    expect(current()?.id).toBe('c')
  })

  it('opens nothing when a batch has no row left in view', () => {
    setEntries([meta('a'), meta('b')])
    pickAll(['a', 'b'])

    keepPicked([])

    expect(useVault.getState().picked.size).toBe(0)
    expect(useVault.getState().currentId).toBeNull()
  })
})

describe('auto-sync', () => {
  it('debounces a burst of writes into a single push', async () => {
    connected()

    await saveEntry({ type: 'login', title: 'One', username: 'u', password: 'p' })
    await vi.advanceTimersByTimeAsync(1_500)
    await saveEntry({ type: 'login', title: 'Two', username: 'u', password: 'p' })

    // The second write reset the timer, so nothing has gone out yet.
    await vi.advanceTimersByTimeAsync(1_500)
    expect(calls('sync_now')).toHaveLength(0)

    await vi.advanceTimersByTimeAsync(1_500)
    expect(calls('sync_now')).toHaveLength(1)
  })

  it('publishes a save within a couple of seconds', async () => {
    connected()

    await saveEntry({ type: 'login', title: 'One', username: 'u', password: 'p' })
    await vi.advanceTimersByTimeAsync(2_000)
    expect(calls('sync_now')).toHaveLength(1)
  })

  // The nearby devices take the same request, account or not.
  it('publishes a save to nearby devices with no account connected', async () => {
    setNearbyStatus({ ...nearbyUnavailable(), available: true, enabled: true, seq: 1 })

    await saveEntry({ type: 'login', title: 'One', username: 'u', password: 'p' })
    await vi.advanceTimersByTimeAsync(2_000)
    expect(calls('sync_now')).toHaveLength(1)
  })

  it('drops a write still waiting when the vault locks', async () => {
    connected()

    await saveEntry({ type: 'login', title: 'One', username: 'u', password: 'p' })
    await lockVault()
    // The waiting write is dropped by the reaction to `vault:locked`, which
    // lands after the command resolves — as it does in the real app.
    await vi.waitFor(() => expect(useApp.getState().flow).toBe('auth'))

    // The key is gone: a push fired now could only fail, and the next unlock
    // syncs anyway.
    await vi.advanceTimersByTimeAsync(60_000)
    expect(calls('sync_now')).toHaveLength(0)
  })

  it('publishes a delete too', async () => {
    connected()
    setEntries([meta('a')])

    await deleteEntry('a')
    await vi.advanceTimersByTimeAsync(2_000)
    expect(calls('sync_now')).toHaveLength(1)
  })

  // A file is a write to the vault like any other, even with no entry changed.
  it('publishes an attachment added or removed', async () => {
    connected()

    await attachFile('a', '/Users/me/scan.pdf')
    await vi.advanceTimersByTimeAsync(2_000)
    expect(calls('sync_now')).toHaveLength(1)

    await removeAttachment('a1')
    await vi.advanceTimersByTimeAsync(2_000)
    expect(calls('sync_now')).toHaveLength(2)
  })
})

describe('deleteEntry', () => {
  it('removes the entry and clears the selection', async () => {
    setEntries([meta('a'), meta('b')])
    await deleteEntry('a')

    expect(useVault.getState().items.map(e => e.id)).toEqual(['b'])
    expect(current()).toBeNull()
  })
})

describe('the audit', () => {
  const item = (overrides: Partial<AuditItem> = {}): AuditItem => ({
    score: 4,
    isWeak: false,
    isRepeating: false,
    breached: false,
    ...overrides
  })
  const weak = item({ score: 1, isWeak: true })
  const clean: Audit = { a: item() }
  const breached: Audit = { a: item({ breached: true, breachCount: 5 }) }

  const state = () => useVault.getState()
  const settled = () => vi.waitFor(() => expect(state().auditing).toBe(false))

  // Rows at a version, as the backend stamps them.
  const OLD = '2024-01-01T00:00:00.000Z'
  const at = (id: string, updatedAt = OLD): EntryMeta => ({ ...meta(id), updatedAt })

  // The rows on screen, and an audit of them that has landed.
  const audited = (items: EntryMeta[], audit: Audit) => {
    setEntries(items)
    auditDone(audit)
    clearCalls('get_audit')
  }

  // A save answers with the row restamped, as `save_entry` does.
  const restamping = () =>
    mockCommand('save_entry', ({ entry }) => ({
      ...toEntryMeta(entry as Entry),
      updatedAt: (entry as Entry).updatedAt
    }))

  // Monitoring turned off while the check it started is still out: that check
  // lands last, and must not put its breaches back over the newer audit.
  it('keeps the latest request when an earlier one lands after it', async () => {
    const earlier = deferred<Audit>()
    const later = deferred<Audit>()
    mockCommandOnce('get_audit', () => earlier.promise)
    mockCommandOnce('get_audit', () => later.promise)

    usePrefs.setState({ breachCheck: true })
    const first = runAudit()
    usePrefs.setState({ breachCheck: false })
    const second = runAudit()
    expect(calls('get_audit')).toEqual([{ checkBreaches: true }, { checkBreaches: false }])

    later.resolve(clean)
    await second
    earlier.resolve(breached)
    await first

    expect(useVault.getState().audit).toEqual(clean)
  })

  // The lock cleared the audit; the locked session's answer must not refill it.
  it('drops a run still out when the vault locks', async () => {
    const pending = deferred<Audit>()
    mockCommandOnce('get_audit', () => pending.promise)

    const run = runAudit()
    await lockVault()
    await vi.waitFor(() => expect(useApp.getState().flow).toBe('auth'))
    pending.resolve(breached)
    await run

    expect(state()).toMatchObject({ audit: null, auditing: false })
  })

  // A run from the locked session settling while the next session's first
  // audit is out says nothing about either: the new one is still checking.
  it('keeps the next session checking when a run from before the lock settles', async () => {
    const old = deferred<Audit>()
    const fresh = deferred<Audit>()
    mockCommandOnce('get_audit', () => old.promise)
    const before = runAudit()
    await lockVault()
    await vi.waitFor(() => expect(useApp.getState().flow).toBe('auth'))

    mockCommandOnce('get_audit', () => fresh.promise)
    await enterMain({ entries: [meta('a')], syncConfigured: false, session: 100 })
    expect(state().auditing).toBe(true)

    old.resolve(breached)
    await before
    expect(state()).toMatchObject({ audit: null, auditing: true })

    fresh.resolve(clean)
    await settled()
    expect(state().audit).toEqual(clean)
  })

  it('stays busy until the latest of overlapping runs settles', async () => {
    const first = deferred<Audit>()
    const second = deferred<Audit>()
    mockCommandOnce('get_audit', () => first.promise)
    mockCommandOnce('get_audit', () => second.promise)
    const one = runAudit()
    const two = runAudit()
    expect(state()).toMatchObject({ auditing: true, auditedAt: null })

    // Superseded: its landing neither stores its answer nor ends the wait.
    first.resolve(breached)
    await one
    expect(state()).toMatchObject({ auditing: true, audit: null, auditedAt: null })

    second.resolve(clean)
    await two
    expect(state()).toMatchObject({ auditing: false, audit: clean })
    expect(state().auditedAt).toEqual(expect.any(String))
  })

  // The latest answer is that there is none: an older result is not left up
  // as if it were the outcome of the check that just failed.
  it('stops checking when the latest run fails, and holds no audit', async () => {
    audited([meta('a')], clean)
    mockCommandOnce('get_audit', () => Promise.reject({ kind: 'other', message: 'offline' }))

    await runAudit()

    expect(state()).toMatchObject({ auditing: false, audit: null, auditedAt: null })
  })

  it('asks for an audit when the rows change, and only then', () => {
    audited([at('a')], clean)

    setEntries([at('a')])
    expect(calls('get_audit')).toHaveLength(0)

    setEntries([at('a'), at('b')])
    expect(calls('get_audit')).toHaveLength(1)
  })

  // The untouched row keeps its answer; the rewritten one has none until its
  // audit lands, whatever it said before.
  it('drops a saved entry’s result until its audit lands, and keeps the rest', async () => {
    restamping()
    audited([at('a'), at('b')], { a: weak, b: weak })
    const answer = deferred<Audit>()
    mockCommandOnce('get_audit', () => answer.promise)

    await saveEntry({ id: 'a', type: 'login', title: 'a', username: 'u', password: 'new' })
    expect(state()).toMatchObject({ auditing: true, audit: { b: weak } })

    answer.resolve({ a: item(), b: weak })
    await settled()
    expect(state().audit).toEqual({ a: item(), b: weak })
  })

  // A failed audit leaves nothing on screen to speak for the lockbox: the
  // results kept across the save are missing the saved row.
  it('holds no audit at all when the audit after a save fails', async () => {
    restamping()
    audited([at('a'), at('b')], { a: weak, b: weak })
    mockCommandOnce('get_audit', () => Promise.reject({ kind: 'other', message: 'locked' }))

    await saveEntry({ id: 'a', type: 'login', title: 'a', username: 'u', password: 'new' })
    await settled()

    expect(state()).toMatchObject({ auditing: false, audit: null, auditedAt: null })
  })

  // The tag picker's write restamps the row but cannot touch its password, so
  // what the audit said stands and no audit is asked for.
  it('keeps the result across a tag-only save, and asks for no audit', async () => {
    restamping()
    audited([at('a'), at('b')], { a: weak, b: weak })
    clearCalls('get_audit')

    await saveTags(loginEntry({ id: 'a', title: 'a', updatedAt: OLD }), ['work'])
    await settled()

    expect(state()).toMatchObject({ auditing: false, audit: { a: weak, b: weak } })
    expect(calls('get_audit')).toEqual([])
  })

  // An empty audit says there is no password to check; a lockbox whose every
  // result was just dropped has not been shown to be one.
  it('has no audit at all once every result is dropped', () => {
    audited([at('a')], { a: weak })

    setEntries([at('a', '2025-06-01T00:00:00.000Z')])

    expect(state()).toMatchObject({ audit: null, auditing: true })
  })

  it('drops the result of a row that left the list', () => {
    audited([at('a'), at('b')], { a: weak, b: weak })

    setEntries([at('b')])

    expect(state().audit).toEqual({ b: weak })
    expect(calls('get_audit')).toHaveLength(1)
  })

  it('re-runs with breaches when monitoring is switched on', () => {
    setBreachCheck(true)
    expect(usePrefs.getState().breachCheck).toBe(true)
    expect(calls('get_audit')).toEqual([{ checkBreaches: true }])
  })

  // Nothing is being looked up any more, so nothing may say what was found.
  it('withdraws the lookups at once when monitoring is switched off', () => {
    usePrefs.setState({ breachCheck: true })
    audited([meta('a')], breached)

    setBreachCheck(false)

    expect(state().audit?.a).toMatchObject({ breached: false })
    expect(state().audit?.a.breachCount).toBeUndefined()
    expect(calls('get_audit')).toEqual([{ checkBreaches: false }])
  })

  // Monitoring is still on, so the report must not go on saying nothing leaked.
  it('audits again for the setting that stands when the switch could not be saved', async () => {
    mockCommand('set_settings', () => Promise.reject({ kind: 'io', message: 'read-only' }))
    usePrefs.setState({ breachCheck: true })

    setBreachCheck(false)
    await settled()

    expect(usePrefs.getState().breachCheck).toBe(true)
    expect(calls('get_audit')).toEqual([{ checkBreaches: false }, { checkBreaches: true }])
  })

  // On, then off, and the off is refused before the on is answered: the on is
  // what was saved, and nothing has been looked up for it since.
  it('audits again when an earlier switch is saved after a later one was refused', async () => {
    const on = deferred<unknown>()
    const off = deferred<unknown>()
    mockCommandOnce('set_settings', () => on.promise)
    mockCommandOnce('set_settings', () => off.promise)

    setBreachCheck(true)
    setBreachCheck(false)
    off.reject({ kind: 'io', message: 'read-only' })
    await vi.waitFor(() => expect(useUi.getState().notice).not.toBeNull())
    on.resolve({ ...usePrefs.getState(), breachCheck: true })
    await vi.waitFor(() => expect(usePrefs.getState().breachCheck).toBe(true))
    await settled()

    expect(calls('get_audit').slice(-1)).toEqual([{ checkBreaches: true }])
  })
})

describe('enterMain', () => {
  it('loads the vault and switches to the main flow', async () => {
    await enterMain({ entries: [meta('a')], syncConfigured: true, session: 1 })

    expect(useApp.getState().flow).toBe('main')
    expect(useVault.getState().items.map(e => e.id)).toEqual(['a'])
    // A configured vault syncs once on unlock, before any local write.
    expect(useApp.getState().sync.configured).toBe(true)
    expect(calls('sync_now')).toHaveLength(1)
  })

  it('leaves sync off for a vault that has never been connected', async () => {
    await enterMain({ entries: [], syncConfigured: false, session: 1 })

    expect(useApp.getState().sync.configured).toBe(false)
    expect(calls('sync_now')).toHaveLength(0)
  })

  // A vault created or restored behind a connect has had no `sync:status`
  // yet: the provider is the one the connect was for, not the Drive fallback.
  it('takes the provider from the connect that a fresh vault was made behind', async () => {
    setupAccountPending('dropbox')

    await enterMain({ entries: [], syncConfigured: true, session: 1 })

    expect(useApp.getState().sync.provider).toBe('dropbox')
  })

  it('keeps the provider a status already reported over the pending one', async () => {
    setSyncStatus({ ...initialApp.sync, configured: true, provider: 'googleDrive' })
    setupAccountPending('dropbox')

    await enterMain({ entries: [], syncConfigured: true, session: 1 })

    expect(useApp.getState().sync.provider).toBe('googleDrive')
  })
})
