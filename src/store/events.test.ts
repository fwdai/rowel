import { describe, it, expect, beforeEach, vi } from 'vitest'
import { on, EVENTS, type EventName, type EventPayloads } from '@/api/events'
import type { EntryMeta } from '@/api/types'
import type { Audit } from '@/api/tools'
import type { NearbyStatus } from '@/api/nearby'
import {
  appStatusDefault,
  calls,
  clearCalls,
  mockCommand,
  nearbyUnavailable
} from '../test/ipc'
import { deferred } from '../test/utils'
import { subscribeToEvents } from './events'
import {
  useApp,
  useUi,
  useVault,
  auditDone,
  selectCurrent,
  setEntries,
  setArchive,
  setView,
  setCurrentEntry,
  flowMain,
  initialApp,
  lockVault,
  setApp,
  enterMain,
  switchWorkspace,
  closeSettings,
  exchangeShown,
  setExchange,
  syncExchange
} from './index'

const meta = (id: string): EntryMeta => ({
  id,
  type: 'login',
  title: id,
  tags: [],
  urlHost: '',
  favorite: false
})

const current = () => selectCurrent(useVault.getState())

// The handler `subscribeToEvents` registered for one event. `on` is mocked
// globally (src/test/setup.ts), so the subscription is inspectable without a
// Tauri runtime.
const handlerFor = <E extends EventName>(event: E) => {
  const call = vi.mocked(on).mock.calls.find(([name]) => name === event)
  if (!call) throw new Error(`nothing subscribed to ${event}`)
  return call[1] as (payload: EventPayloads[E]) => void
}

// What `app_status` answers about the biometric gate.
const gate = (available: boolean) =>
  mockCommand('app_status', () => ({
    ...appStatusDefault(),
    biometric: { available, canEnroll: available, type: 'touch', mode: null }
  }))

beforeEach(() => {
  vi.clearAllMocks()
  subscribeToEvents()
})

describe('vault:merged', () => {
  it('adopts the entries a sync pulled in from another device', () => {
    setEntries([meta('a')])

    handlerFor(EVENTS.vaultMerged)({ entries: [meta('a'), meta('b')] })

    expect(useVault.getState().items.map(e => e.id)).toEqual(['a', 'b'])
  })

  // The selection is an id, so the row it names is whatever the merged list
  // says it is now.
  it('reads the selected row from the merged list', () => {
    setEntries([meta('a')])
    setCurrentEntry('a')

    handlerFor(EVENTS.vaultMerged)({ entries: [{ ...meta('a'), title: 'Renamed' }] })

    expect(current()?.title).toBe('Renamed')
  })

  it('clears the selection when the merge dropped that row', () => {
    setEntries([meta('a'), meta('b')])
    setCurrentEntry('b')

    handlerFor(EVENTS.vaultMerged)({ entries: [meta('a')] })

    expect(useVault.getState().currentId).toBeNull()
    expect(current()).toBeNull()
  })

  it('re-runs the audit, since the new rows have no strength result yet', () => {
    handlerFor(EVENTS.vaultMerged)({ entries: [meta('b')] })
    expect(calls('get_audit')).toHaveLength(1)
  })

  // Another device's clock can be behind this one's: the merged row is a new
  // version all the same, and the result about the old one goes until the
  // audit of the new one lands.
  it('drops a merged row’s result, however old its stamp, until it is audited', async () => {
    const weak = { score: 1, isWeak: true, isRepeating: false, breached: false }
    const strong = { ...weak, score: 4, isWeak: false }
    setEntries([
      { ...meta('a'), updatedAt: '2030-01-01T00:00:00.000Z' },
      { ...meta('b'), updatedAt: '2030-01-01T00:00:00.000Z' }
    ])
    auditDone({ a: weak, b: weak })
    const answer = deferred<Audit>()
    mockCommand('get_audit', () => answer.promise)

    handlerFor(EVENTS.vaultMerged)({
      entries: [
        { ...meta('a'), updatedAt: '2020-01-01T00:00:00.000Z' },
        { ...meta('b'), updatedAt: '2030-01-01T00:00:00.000Z' }
      ]
    })
    expect(useVault.getState()).toMatchObject({ audit: { b: weak }, auditing: true })

    answer.resolve({ a: strong, b: weak })
    await vi.waitFor(() => expect(useVault.getState().auditing).toBe(false))
    expect(useVault.getState().audit).toEqual({ a: strong, b: weak })
  })

  // A merge can add or drop tombstones too, and the Archive only loads on entry
  // — so an open one has to be told, while a closed one refetches on its own.
  it('re-reads the tombstones when the Archive is the open view', () => {
    setView('archive')
    clearCalls('list_deleted')

    handlerFor(EVENTS.vaultMerged)({ entries: [meta('b')] })

    expect(calls('list_deleted')).toHaveLength(1)
  })

  it('leaves the tombstones alone when the Archive is not open', () => {
    setView('items')
    clearCalls('list_deleted')

    handlerFor(EVENTS.vaultMerged)({ entries: [meta('b')] })

    expect(calls('list_deleted')).toHaveLength(0)
  })
})

// The backend owns sync — the consent flow, the runs, their outcome — and
// reports the whole of it on every change. The frontend stores it verbatim.
describe('sync:status', () => {
  it('is adopted as-is', () => {
    const status = {
      configured: true,
      provider: 'dropbox' as const,
      account: null,
      pending: false,
      inProgress: false,
      error: 'Drive API 403',
      errorKind: 'other' as const,
      lastSyncedAt: '2024-01-01T00:00:00.000Z',
      seq: 1
    }

    handlerFor(EVENTS.syncStatus)(status)

    expect(useApp.getState().sync).toEqual(status)
  })

  it('replaces the previous status rather than merging into it', () => {
    handlerFor(EVENTS.syncStatus)({ ...initialApp.sync, pending: true, seq: 1 })
    handlerFor(EVENTS.syncStatus)({ ...initialApp.sync, configured: true, seq: 2 })

    const { pending, configured } = useApp.getState().sync
    expect(pending).toBe(false)
    expect(configured).toBe(true)
  })

  // The probe and the event are two routes for one fact, and a probe taken
  // just before a transition can resolve after the event it emitted. The
  // backend's sequence number, not arrival order, decides which is newer.
  it('is not put back by a probe that read the state before it', () => {
    handlerFor(EVENTS.syncStatus)({ ...initialApp.sync, inProgress: true, seq: 3 })

    setApp({ ...appStatusDefault(), sync: { ...initialApp.sync, seq: 2 } })
    expect(useApp.getState().sync.inProgress).toBe(true)

    // A probe that saw the later state does land.
    setApp({
      ...appStatusDefault(),
      sync: { ...initialApp.sync, lastSyncedAt: '2024-01-01T00:00:00.000Z', seq: 4 }
    })
    expect(useApp.getState().sync.inProgress).toBe(false)
    expect(useApp.getState().sync.lastSyncedAt).toBe('2024-01-01T00:00:00.000Z')
  })

  it('takes the same transition again, so a configured that changed without one lands', () => {
    handlerFor(EVENTS.syncStatus)({ ...initialApp.sync, seq: 5 })
    setApp({ ...appStatusDefault(), sync: { ...initialApp.sync, configured: true, seq: 5 } })
    expect(useApp.getState().sync.configured).toBe(true)
  })
})

// What a run found in the account is that connection's listing. It is not the
// next account's, and with no account it is nobody's.
describe('the account listing a sync run reported', () => {
  const PACK = {
    id: 'f1',
    name: 'v1.rowel',
    vaultId: 'v1',
    size: 1,
    modifiedTime: '2024-01-01T00:00:00.000Z',
    provider: 'googleDrive' as const
  }
  const drive = { ...initialApp.sync, configured: true, provider: 'googleDrive' as const }
  const listed = () => useApp.getState().remoteVaults

  beforeEach(() => {
    handlerFor(EVENTS.syncStatus)({ ...drive, seq: 1 })
    handlerFor(EVENTS.workspacesRemote)({ files: [PACK] })
  })

  it('stays through the connection that reported it', () => {
    handlerFor(EVENTS.syncStatus)({ ...drive, inProgress: true, seq: 2 })
    handlerFor(EVENTS.syncStatus)({ ...drive, error: 'Drive API 503', errorKind: 'other', seq: 3 })
    expect(listed()).toEqual([PACK])
  })

  it('goes when the account is disconnected, and is not the next account’s', () => {
    handlerFor(EVENTS.syncStatus)({ ...initialApp.sync, seq: 2 })
    expect(listed()).toEqual([])

    // Another account of the same provider, whose first run has not landed
    // (or failed): nothing is listed for it until one says.
    handlerFor(EVENTS.syncStatus)({ ...drive, error: 'Drive API 503', errorKind: 'other', seq: 3 })
    expect(listed()).toEqual([])
  })

  it('goes when the status names another provider, by whichever route it arrives', () => {
    setApp({
      ...appStatusDefault(),
      sync: { ...initialApp.sync, configured: true, provider: 'dropbox', seq: 2 }
    })
    expect(listed()).toEqual([])
  })

  it('is not dropped by a status older than the one held', () => {
    handlerFor(EVENTS.syncStatus)({ ...initialApp.sync, seq: 0 })
    expect(listed()).toEqual([PACK])
  })
})

describe('oslock:status', () => {
  it('follows the listener coming up, then being lost', () => {
    setApp(appStatusDefault())
    expect(useApp.getState().osLock.supported).toBe(false)

    handlerFor(EVENTS.oslockStatus)({ supported: true, seq: 1 })
    expect(useApp.getState().osLock.supported).toBe(true)

    handlerFor(EVENTS.oslockStatus)({ supported: false, seq: 2 })
    expect(useApp.getState().osLock.supported).toBe(false)
  })

  it('is left alone by a later probe', () => {
    handlerFor(EVENTS.oslockStatus)({ supported: true, seq: 1 })

    setApp(appStatusDefault())

    expect(useApp.getState().osLock.supported).toBe(true)
  })

  it('asks once listening, for a change no one was listening for', async () => {
    setApp(appStatusDefault())
    mockCommand('os_lock_status', () => ({ supported: true, seq: 1 }))
    clearCalls('os_lock_status')

    subscribeToEvents()

    await vi.waitFor(() => expect(useApp.getState().osLock.supported).toBe(true))
    expect(calls('os_lock_status')).toHaveLength(1)
  })

  it('keeps a later event over an earlier answer that lands after it', async () => {
    const answer = deferred<{ supported: boolean; seq: number }>()
    mockCommand('os_lock_status', () => answer.promise)
    clearCalls('os_lock_status')
    subscribeToEvents()
    await vi.waitFor(() => expect(calls('os_lock_status')).toHaveLength(1))

    handlerFor(EVENTS.oslockStatus)({ supported: false, seq: 2 })
    answer.resolve({ supported: true, seq: 1 })
    // A macrotask, so the answer's delivery has fully run.
    await new Promise(resolve => setTimeout(resolve, 0))

    expect(useApp.getState().osLock).toEqual({ supported: false, seq: 2 })
  })
})

describe('nearby:status', () => {
  const status = (seq: number, enabled = true): NearbyStatus => ({
    ...nearbyUnavailable(),
    available: true,
    enabled,
    seq
  })

  it('keeps the newest status and ignores one with a lower seq', () => {
    handlerFor(EVENTS.nearbyStatus)(status(2, true))
    handlerFor(EVENTS.nearbyStatus)(status(1, false))

    expect(useApp.getState().nearby).toEqual(status(2, true))
  })

  it('asks once listening, for a status no one was listening for', async () => {
    mockCommand('nearby_status', () => status(1))
    clearCalls('nearby_status')
    useApp.setState({ nearby: null })

    subscribeToEvents()

    await vi.waitFor(() => expect(useApp.getState().nearby).toEqual(status(1)))
    expect(calls('nearby_status')).toHaveLength(1)
  })

  it('keeps a later event over an earlier answer that lands after it', async () => {
    const answer = deferred<NearbyStatus>()
    mockCommand('nearby_status', () => answer.promise)
    clearCalls('nearby_status')
    subscribeToEvents()
    await vi.waitFor(() => expect(calls('nearby_status')).toHaveLength(1))

    handlerFor(EVENTS.nearbyStatus)(status(3, false))
    answer.resolve(status(2, true))
    await new Promise(resolve => setTimeout(resolve, 0))

    expect(useApp.getState().nearby).toEqual(status(3, false))
  })

  it('stays unknown when the read fails', async () => {
    // The subscription every spec here starts with has had its answer.
    await new Promise(resolve => setTimeout(resolve, 0))
    mockCommand('nearby_status', () => Promise.reject({ kind: 'other', message: 'no backend' }))
    useApp.setState({ nearby: null })
    clearCalls('nearby_status')

    subscribeToEvents()
    await vi.waitFor(() => expect(calls('nearby_status')).toHaveLength(1))
    await new Promise(resolve => setTimeout(resolve, 0))

    expect(useApp.getState().nearby).toBeNull()
  })
})

describe('exchange:held', () => {
  it('sends an unlocked vault to Settings › Import', () => {
    flowMain()

    handlerFor(EVENTS.exchangeHeld)({ arrival: 1, change: 1 })

    expect(useApp.getState().exchange).toEqual({ arrival: 1, shown: false })
    expect(useUi.getState().settings).toBe(true)
    expect(useUi.getState().settingsSection).toBe('import')
  })

  it('waits behind a lock, for the unlock that can import it', async () => {
    handlerFor(EVENTS.exchangeHeld)({ arrival: 1, change: 1 })

    expect(useApp.getState().exchange).toEqual({ arrival: 1, shown: false })
    expect(useUi.getState().settings).toBe(false)

    await enterMain({ entries: [], syncConfigured: false, session: 1 })
    expect(useUi.getState().settingsSection).toBe('import')
  })

  // The backend says what it holds every time that changes: an import, or the
  // end of the session a transfer was offered to (a lock, another lockbox),
  // lets go of it, and the copy here follows without anything having to ask.
  it('forgets a transfer the backend let go of', () => {
    flowMain()
    handlerFor(EVENTS.exchangeHeld)({ arrival: 1, change: 1 })
    exchangeShown(1)

    handlerFor(EVENTS.exchangeHeld)({ arrival: null, change: 2 })

    expect(useApp.getState().exchange).toBeNull()
  })

  // Hearing of the transfer it already knows changes nothing: not whether it
  // was shown, and not where the user is. A newer one is offered.
  it('leaves a transfer it already knows as it is', () => {
    flowMain()
    handlerFor(EVENTS.exchangeHeld)({ arrival: 1, change: 1 })
    exchangeShown(1)
    closeSettings()

    setExchange({ arrival: 1, change: 2 })

    expect(useApp.getState().exchange).toEqual({ arrival: 1, shown: true })
    expect(useUi.getState().settings).toBe(false)

    setExchange({ arrival: 3, change: 3 })
    expect(useApp.getState().exchange).toEqual({ arrival: 3, shown: false })
    expect(useUi.getState().settings).toBe(true)
  })

  // Tellings reach the webview out of order: an event sent from another
  // thread, the answer to the launch's question after the arrival that
  // followed it. Each says how many changes it has seen, and an older one
  // never undoes a newer.
  it('drops a telling older than one it has applied', async () => {
    const launch = deferred<{ arrival: number | null; change: number }>()
    mockCommand('exchange_held', () => launch.promise)
    const asked = syncExchange()

    handlerFor(EVENTS.exchangeHeld)({ arrival: 1, change: 1 })
    launch.resolve({ arrival: null, change: 0 })
    await asked
    expect(useApp.getState().exchange).toEqual({ arrival: 1, shown: false })

    // Two events the wrong way round: the import's, then the arrival's.
    handlerFor(EVENTS.exchangeHeld)({ arrival: null, change: 3 })
    handlerFor(EVENTS.exchangeHeld)({ arrival: 2, change: 2 })
    expect(useApp.getState().exchange).toBeNull()
  })

  it('asks once listening, for a transfer that arrived first', async () => {
    mockCommand('exchange_held', () => ({ arrival: 7, change: 7 }))
    clearCalls('exchange_held')

    subscribeToEvents()

    await vi.waitFor(() =>
      expect(useApp.getState().exchange).toEqual({ arrival: 7, shown: false })
    )
    expect(calls('exchange_held')).toHaveLength(1)
  })

  it('offers nothing where none is held', async () => {
    await vi.waitFor(() => expect(calls('exchange_held')).toHaveLength(1))
    await new Promise(resolve => setTimeout(resolve, 0))

    expect(useApp.getState().exchange).toBeNull()
  })
})

describe('vault:locked', () => {
  it('shows the Touch ID button when a key is enrolled, not a hardcoded false', async () => {
    gate(true)
    flowMain()

    handlerFor(EVENTS.vaultLocked)({ epoch: 1 })
    expect(useApp.getState().flow).toBe('auth')

    // The regression: this used to be `flowAuth(false)` unconditionally, so an
    // in-session lock (autolock, tray) never offered Touch ID again until a
    // full app restart. The lock screen reads the gate off the re-run probe,
    // which lands after the routing rather than before it.
    await vi.waitFor(() =>
      expect(useApp.getState().status?.biometric.available).toBe(true)
    )
  })

  // The probe is async; the routing must not wait on it. While it did, the main
  // shell stayed mounted over an emptied store — live chords and all.
  it('leaves the main shell before the probe answers', () => {
    flowMain()
    setEntries([meta('a')])

    handlerFor(EVENTS.vaultLocked)({ epoch: 1 })

    expect(useApp.getState().flow).toBe('auth')
    expect(useVault.getState().items).toEqual([])
  })

  it('drops the session data with the key', async () => {
    flowMain()
    setEntries([meta('a')])
    setArchive([meta('t')])
    setCurrentEntry('a')
    setView('archive')

    handlerFor(EVENTS.vaultLocked)({ epoch: 1 })
    await vi.waitFor(() => expect(useApp.getState().flow).toBe('auth'))

    // Nothing of the unlocked vault survives the lock — the next unlock must
    // not open onto the previous session's rows.
    const vault = useVault.getState()
    expect(vault.items).toEqual([])
    expect(vault.archive).toEqual([])
    expect(vault.currentId).toBeNull()
    expect(useUi.getState().view).toBe('items')
  })

  it('lands on the plain lock screen when the probe never answered', async () => {
    mockCommand('app_status', () => Promise.reject({ kind: 'other', message: 'no backend' }))
    useApp.setState({ status: null })
    flowMain()

    handlerFor(EVENTS.vaultLocked)({ epoch: 1 })
    await vi.waitFor(() => expect(useApp.getState().flow).toBe('auth'))
    // A failed re-probe keeps the last known answer, and there was none.
    expect(useApp.getState().status).toBeNull()
  })

  it('turns away a result the lock overtook, though it arrives after the lock', async () => {
    handlerFor(EVENTS.vaultLocked)({ epoch: 5 })

    const entered = await enterMain({ entries: [meta('a')], syncConfigured: false, session: 4 })

    expect(entered).toBe(false)
    expect(useApp.getState().flow).toBe('auth')
    expect(useVault.getState().items).toEqual([])
  })

  it('enters a result opened after the lock', async () => {
    handlerFor(EVENTS.vaultLocked)({ epoch: 5 })

    const entered = await enterMain({ entries: [meta('a')], syncConfigured: false, session: 6 })

    expect(entered).toBe(true)
    expect(useApp.getState().flow).toBe('main')
  })

  // The switch opens, the OS locks, and the lock's event lands before the answer.
  it('keeps a switch whose result a lock overtook on the lock screen', async () => {
    flowMain()
    const answer = deferred<{ entries: EntryMeta[]; syncConfigured: boolean; session: number }>()
    mockCommand('workspace_select', () => answer.promise)

    const switching = switchWorkspace('w2')
    handlerFor(EVENTS.vaultLocked)({ epoch: 8 })
    answer.resolve({ entries: [meta('secret')], syncConfigured: false, session: 7 })
    await switching

    expect(useApp.getState().flow).toBe('auth')
    expect(useVault.getState().items).toEqual([])
  })
})

// An unlock in the quick window opens the vault for this lock screen too.
describe('vault:unlocked', () => {
  const unlocked = (window: string, session = 1) => ({
    window,
    entries: [meta('a')],
    syncConfigured: false,
    session
  })

  it('enters the session the quick window opened', async () => {
    handlerFor(EVENTS.vaultUnlocked)(unlocked('quick'))

    await vi.waitFor(() => expect(useApp.getState().flow).toBe('main'))
    expect(useVault.getState().items.map(e => e.id)).toEqual(['a'])
  })

  // That one enters through its own answer, after the mascot's hold.
  it('leaves an unlock this window asked for to its lock screen', async () => {
    handlerFor(EVENTS.vaultUnlocked)(unlocked('main'))
    await Promise.resolve()

    expect(useApp.getState().flow).toBe('auth')
    expect(useVault.getState().items).toEqual([])
  })

  it('turns away a session a lock has since ended', async () => {
    handlerFor(EVENTS.vaultLocked)({ epoch: 4 })
    handlerFor(EVENTS.vaultUnlocked)(unlocked('quick', 3))
    await Promise.resolve()

    expect(useApp.getState().flow).toBe('auth')
  })
})

describe('quick:open', () => {
  it('shows the item in All Items', () => {
    flowMain()
    setEntries([meta('a'), meta('b')])
    setView('favorites')

    handlerFor(EVENTS.quickOpen)({ id: 'b' })

    expect(useUi.getState().view).toBe('items')
    expect(current()?.id).toBe('b')
  })

  it('does nothing behind a lock screen', () => {
    handlerFor(EVENTS.quickOpen)({ id: 'b' })

    expect(useVault.getState().currentId).toBeNull()
  })
})

// Every lock — this command, the autolock, the tray, a workspace switch — ends
// in `session::lock` on the Rust side and is announced as `vault:locked`. The
// event is what the frontend acts on, so asking and reacting are no longer two
// copies of the same three lines in three places.
describe('lockVault', () => {
  it('asks the backend and lets the event it answers with do the rest', async () => {
    flowMain()
    setEntries([meta('a')])

    await lockVault()
    await vi.waitFor(() => expect(useApp.getState().flow).toBe('auth'))

    expect(calls('lock')).toHaveLength(1)
    expect(useVault.getState().items).toEqual([])
  })

  it('leaves the screen alone when the backend never announced the lock', async () => {
    flowMain()
    setEntries([meta('a')])
    // The command resolving is not the lock happening: a backend that answered
    // without emitting has not sealed anything, and the rows stay on screen.
    mockCommand('lock', () => undefined)

    await lockVault()
    await Promise.resolve()

    expect(useApp.getState().flow).toBe('main')
    expect(useVault.getState().items.map(e => e.id)).toEqual(['a'])
  })
})
